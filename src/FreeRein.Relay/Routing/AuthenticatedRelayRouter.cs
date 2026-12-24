using System.Collections.Concurrent;
using System.Globalization;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Transport;
using FreeRein.Relay.Metrics;
using FreeRein.Relay.Storage;

namespace FreeRein.Relay.Routing;

/// <summary>
/// Phase 4B production Relay router (ADR-007, ADR-008, ADR-012, protocol doc sections 7 and 10):
/// Ed25519 challenge-response authentication, atomic one-time enrollment invites, strict tenant isolation,
/// dual-signed pair grants, single-use pairing rendezvous (max 6 handshake frames), per-device rate limits,
/// bounded queues with backpressure, Relay-enforced <c>src</c>, and <c>1001 Going Away</c> graceful shutdown.
/// </summary>
public sealed class AuthenticatedRelayRouter : IRelayConnectionRouter
{
    private const int PreAuthMaxFrameBytes = 2048;
    private const int MaxRendezvousHandshakeFrames = 6;
    private static readonly TimeSpan ClockSkewTolerance = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan MaxRendezvousTtl = TimeSpan.FromSeconds(120);

    private readonly RelayOptions options;
    private readonly RelayRegistry registry;
    private readonly RelayMetrics metrics;
    private readonly TimeProvider timeProvider;
    private readonly FrameCodecOptions frameOptions;
    private readonly FrameCodecOptions preAuthFrameOptions = new() { MaxFrameBytes = PreAuthMaxFrameBytes };

    private readonly ConcurrentDictionary<string, List<DeviceConnection>> deviceConnections = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, RendezvousState> rendezvousById = new(StringComparer.Ordinal);
    private readonly object connGate = new();
    private volatile bool shuttingDown;

    /// <summary>Creates the authenticated Relay router.</summary>
    public AuthenticatedRelayRouter(
        RelayOptions options,
        RelayRegistry registry,
        RelayMetrics metrics,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(metrics);

        this.options = options;
        this.registry = registry;
        this.metrics = metrics;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        int cappedMax = Math.Clamp(options.Limits.MaxFrameBytes, 1024, ProtocolConstants.HardMaxFrameBytes);
        frameOptions = new FrameCodecOptions { MaxFrameBytes = cappedMax };
    }

    /// <inheritdoc />
    public async Task HandleWebSocketAsync(HttpContext context, WebSocket socket, CancellationToken cancellationToken)
    {
        if (shuttingDown)
        {
            await TryCloseGoingAwayAsync(socket, CancellationToken.None).ConfigureAwait(false);
            return;
        }

        if (metrics.ActiveConnections >= options.Limits.MaxTotalConnections)
        {
            metrics.RecordRateLimitHit();
            await TryCloseProtocolErrorAsync(socket, ProtocolErrorCode.RateLimited, CancellationToken.None).ConfigureAwait(false);
            return;
        }

        var transportOptions = new WebSocketTransportOptions
        {
            MaxFrameBytes = PreAuthMaxFrameBytes,
            SendQueueMaxFrames = 64,
            SendQueueMaxBytes = 4 * 1024 * 1024,
            BackpressureTimeout = TimeSpan.FromSeconds(10),
            TimeProvider = timeProvider,
        };

        await using var transport = new WebSocketTransportConnection(EndpointKind.Relay, socket, transportOptions);
        metrics.ConnectionOpened();
        DeviceConnection? registeredConn = null;

        try
        {
            // Step 1: Send random 32-byte auth.challenge and authenticate within AuthTimeoutSeconds.
            byte[] challenge = RandomNumberGenerator.GetBytes(32);
            string relayOrigin = string.IsNullOrWhiteSpace(options.PublicUrl) ? "wss://relay.local/ws" : options.PublicUrl;
            long challengeTs = timeProvider.GetUtcNow().ToUnixTimeSeconds();

            string challengeJson = string.Create(
                CultureInfo.InvariantCulture,
                $"{{\"kind\":\"auth.challenge\",\"nonce\":\"{Base64Url.Encode(challenge)}\",\"relayOrigin\":{JsonSerializer.Serialize(relayOrigin)},\"ts\":{challengeTs}}}");
            await transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(challengeJson, preAuthFrameOptions), cancellationToken).ConfigureAwait(false);

            RelayDevice? authedDevice = await AuthenticateAsync(transport, challenge, relayOrigin, cancellationToken).ConfigureAwait(false);
            if (authedDevice is null)
            {
                return;
            }

            // Authentication succeeded: upgrade to full session MaxFrameBytes.
            transport.SetMaxFrameBytes(frameOptions.MaxFrameBytes);
            await registry.TouchDeviceLastSeenAsync(authedDevice.DeviceId, cancellationToken).ConfigureAwait(false);

            registeredConn = new DeviceConnection(
                authedDevice.DeviceId,
                authedDevice.TenantId,
                authedDevice.Ed25519PublicKey,
                socket,
                transport,
                options.Limits.FramesPerSecond,
                options.Limits.BytesPerSecond,
                timeProvider);

            DeviceConnection? superseded = RegisterConnection(registeredConn);
            if (superseded is not null)
            {
                try
                {
                    await superseded.Transport.CloseAsync(ProtocolErrorCode.Superseded, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Superseded connection may already be closing or disposed.
                }
            }

            string authOkJson = $"{{\"kind\":\"auth.ok\",\"deviceId\":\"{authedDevice.DeviceId}\"}}";
            await transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(authOkJson, frameOptions), cancellationToken).ConfigureAwait(false);

            await BroadcastPresenceAsync(authedDevice.DeviceId, online: true, cancellationToken).ConfigureAwait(false);

            // Step 2: Authenticated message loop.
            while (!cancellationToken.IsCancellationRequested && !shuttingDown)
            {
                byte[]? raw = await transport.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (raw is null)
                {
                    break;
                }

                if (!FrameCodec.TryDecode(raw, frameOptions, out Frame frame, out ProtocolError decodeError))
                {
                    await SendControlErrorAsync(transport, decodeError.Code, cancellationToken).ConfigureAwait(false);
                    await transport.CloseAsync(decodeError.Code, CancellationToken.None).ConfigureAwait(false);
                    break;
                }

                if (!registeredConn.TryConsumeRate(raw.Length))
                {
                    metrics.RecordRateLimitHit();
                    await SendControlErrorAsync(transport, ProtocolErrorCode.RateLimited, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (frame.Header.Type == FrameType.RelayControl)
                {
                    await HandleControlMessageAsync(registeredConn, frame.Body, cancellationToken).ConfigureAwait(false);
                }
                else if (frame.Header.Type is FrameType.Handshake or FrameType.Data)
                {
                    await ForwardFrameAsync(registeredConn, frame, cancellationToken).ConfigureAwait(false);
                }
                else if (frame.Header.Type == FrameType.Ping)
                {
                    // Relay-level keepalive frame: ignore or no-op.
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown or client disconnect.
        }
        finally
        {
            if (registeredConn is not null)
            {
                bool becameOffline = UnregisterConnection(registeredConn);
                if (becameOffline && !shuttingDown)
                {
                    await BroadcastPresenceAsync(registeredConn.DeviceId, online: false, CancellationToken.None).ConfigureAwait(false);
                }
            }

            metrics.ConnectionClosed();
        }
    }

    /// <inheritdoc />
    public async Task ShutdownGoingAwayAsync(CancellationToken cancellationToken)
    {
        shuttingDown = true;
        List<DeviceConnection> snapshot = [];
        lock (connGate)
        {
            foreach (List<DeviceConnection> list in deviceConnections.Values)
            {
                snapshot.AddRange(list);
            }
        }

        await Task.WhenAll(snapshot.Select(c => TryCloseGoingAwayAsync(c.Socket, cancellationToken))).ConfigureAwait(false);
    }

    private async Task<RelayDevice?> AuthenticateAsync(
        WebSocketTransportConnection transport,
        byte[] challenge,
        string relayOrigin,
        CancellationToken cancellationToken)
    {
        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(Math.Max(1, options.Limits.AuthTimeoutSeconds)), timeProvider);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        bool enrolledOnThisConnection = false;

        try
        {
            // At most 2 pre-auth messages: optional enroll, followed by mandatory auth.response.
            for (int step = 0; step < 2; step++)
            {
                byte[]? raw = await transport.ReceiveAsync(linkedCts.Token).ConfigureAwait(false);
                if (raw is null)
                {
                    return null;
                }

                if (!FrameCodec.TryDecode(raw, preAuthFrameOptions, out Frame frame, out ProtocolError decodeError))
                {
                    metrics.RecordAuthFailure();
                    await transport.CloseAsync(decodeError.Code, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                if (frame.Header.Type != FrameType.RelayControl)
                {
                    // Before auth.ok, Relay accepts ONLY control messages (auth.response or enroll).
                    metrics.RecordAuthFailure();
                    await SendAuthFailAndCloseAsync(transport, ProtocolErrorCode.NotAuthorized).ConfigureAwait(false);
                    return null;
                }

                using JsonDocument? doc = TryParseControlJson(frame.Body.Span);
                if (doc is null || !doc.RootElement.TryGetProperty("kind", out JsonElement kindEl) || kindEl.ValueKind != JsonValueKind.String)
                {
                    metrics.RecordAuthFailure();
                    await SendAuthFailAndCloseAsync(transport, ProtocolErrorCode.MalformedFrame).ConfigureAwait(false);
                    return null;
                }

                string kind = kindEl.GetString()!;
                if (string.Equals(kind, "enroll", StringComparison.Ordinal) && !enrolledOnThisConnection)
                {
                    RelayDevice? enrolled = await HandleEnrollAsync(doc.RootElement, linkedCts.Token).ConfigureAwait(false);
                    if (enrolled is null)
                    {
                        metrics.RecordAuthFailure();
                        await SendAuthFailAndCloseAsync(transport, ProtocolErrorCode.NotAuthorized).ConfigureAwait(false);
                        return null;
                    }

                    enrolledOnThisConnection = true;
                    string enrollOk = $"{{\"kind\":\"enroll.ok\",\"deviceId\":\"{enrolled.DeviceId}\"}}";
                    await transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(enrollOk, preAuthFrameOptions), linkedCts.Token).ConfigureAwait(false);
                    continue;
                }

                if (string.Equals(kind, "auth.response", StringComparison.Ordinal))
                {
                    RelayDevice? authed = await HandleAuthResponseAsync(doc.RootElement, challenge, relayOrigin, linkedCts.Token).ConfigureAwait(false);
                    if (authed is null)
                    {
                        metrics.RecordAuthFailure();
                        await SendAuthFailAndCloseAsync(transport, ProtocolErrorCode.NotAuthorized).ConfigureAwait(false);
                        return null;
                    }

                    return authed;
                }

                metrics.RecordAuthFailure();
                await SendAuthFailAndCloseAsync(transport, ProtocolErrorCode.NotAuthorized).ConfigureAwait(false);
                return null;
            }

            metrics.RecordAuthFailure();
            await SendAuthFailAndCloseAsync(transport, ProtocolErrorCode.NotAuthorized).ConfigureAwait(false);
            return null;
        }
        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            metrics.RecordAuthFailure();
            await SendAuthFailAndCloseAsync(transport, ProtocolErrorCode.AuthFailed).ConfigureAwait(false);
            return null;
        }
    }

    private async Task<RelayDevice?> HandleEnrollAsync(JsonElement root, CancellationToken ct)
    {
        if (!root.TryGetProperty("invite", out JsonElement invEl) || invEl.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("ed25519Pub", out JsonElement edEl) || edEl.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("x25519Pub", out JsonElement xEl) || xEl.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        if (!Base64Url.TryDecode(edEl.GetString(), 32, out byte[]? edPub) ||
            !Base64Url.TryDecode(xEl.GetString(), 32, out byte[]? xPub))
        {
            return null;
        }

        return await registry.TryEnrollWithInviteAsync(invEl.GetString()!, edPub!, xPub!, ct).ConfigureAwait(false);
    }

    private async Task<RelayDevice?> HandleAuthResponseAsync(JsonElement root, byte[] challenge, string relayOrigin, CancellationToken ct)
    {
        if (!root.TryGetProperty("deviceId", out JsonElement idEl) || idEl.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("ts", out JsonElement tsEl) || !tsEl.TryGetInt64(out long ts) ||
            !root.TryGetProperty("sig", out JsonElement sigEl) || sigEl.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        string deviceId = idEl.GetString()!;
        if (!HeaderRules.IsValidIdentifier(deviceId, 64) || !Base64Url.TryDecode(sigEl.GetString(), 64, out byte[]? sig))
        {
            return null;
        }

        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        if (Math.Abs(ts - now) > (long)ClockSkewTolerance.TotalSeconds)
        {
            return null;
        }

        RelayDevice? device = await registry.GetDeviceAsync(deviceId, ct).ConfigureAwait(false);
        if (device is null || device.RevokedAt.HasValue)
        {
            return null;
        }

        if (!RelayAuthProtocol.VerifyAuthResponse(device.Ed25519PublicKey.Span, relayOrigin, challenge, ts, sig!))
        {
            return null;
        }

        return device;
    }

    private async Task HandleControlMessageAsync(DeviceConnection sender, ReadOnlyMemory<byte> body, CancellationToken ct)
    {
        using JsonDocument? doc = TryParseControlJson(body.Span);
        if (doc is null || !doc.RootElement.TryGetProperty("kind", out JsonElement kindEl) || kindEl.ValueKind != JsonValueKind.String)
        {
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.MalformedFrame, ct).ConfigureAwait(false);
            return;
        }

        string kind = kindEl.GetString()!;
        switch (kind)
        {
            case "rendezvous.open":
                await HandleRendezvousOpenAsync(sender, doc.RootElement, ct).ConfigureAwait(false);
                break;

            case "grant.create":
                await HandleGrantCreateAsync(sender, doc.RootElement, ct).ConfigureAwait(false);
                break;

            case "grant.revoke":
                await HandleGrantRevokeAsync(sender, doc.RootElement, ct).ConfigureAwait(false);
                break;

            case "invite.create":
                await HandleInviteCreateAsync(sender, doc.RootElement, ct).ConfigureAwait(false);
                break;

            default:
                await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.UnsupportedKind, ct).ConfigureAwait(false);
                break;
        }
    }

    private async Task HandleRendezvousOpenAsync(DeviceConnection sender, JsonElement root, CancellationToken ct)
    {
        if (!root.TryGetProperty("rv", out JsonElement rvEl) || rvEl.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("exp", out JsonElement expEl) || !expEl.TryGetInt64(out long exp) ||
            !root.TryGetProperty("sig", out JsonElement sigEl) || sigEl.ValueKind != JsonValueKind.String)
        {
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.InvalidMessage, ct).ConfigureAwait(false);
            return;
        }

        string rv = rvEl.GetString()!;
        DateTimeOffset now = timeProvider.GetUtcNow();
        DateTimeOffset requestedExpiry = DateTimeOffset.FromUnixTimeSeconds(exp);
        // The PC sets exp by its own clock, which may differ from ours by up to the same tolerance as authentication
        // (a Windows PC 35 s ahead was refused when this allowed 5 s). The lifetime itself is enforced on the Relay's
        // clock: the rendezvous lives MaxRendezvousTtl from now, whatever exp says (the PC's QR session expires on its
        // own clock, and the rendezvous stays single use and capped at MaxRendezvousHandshakeFrames).
        if (!HeaderRules.IsValidIdentifier(rv, 64) ||
            requestedExpiry <= now - ClockSkewTolerance ||
            requestedExpiry > now + MaxRendezvousTtl + ClockSkewTolerance ||
            !Base64Url.TryDecode(sigEl.GetString(), 64, out byte[]? sig) ||
            !RelayAuthProtocol.VerifyRendezvous(sender.Ed25519PublicKey.Span, rv, exp, sig!))
        {
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
            return;
        }

        CleanupExpiredRendezvous();
        var state = new RendezvousState(rv, sender.DeviceId, sender.TenantId, now + MaxRendezvousTtl);
        if (!rendezvousById.TryAdd(rv, state))
        {
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
            return;
        }

        string okJson = $"{{\"kind\":\"rendezvous.ok\",\"rv\":\"{rv}\"}}";
        await sender.Transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(okJson, frameOptions), ct).ConfigureAwait(false);
    }

    private async Task HandleGrantCreateAsync(DeviceConnection sender, JsonElement root, CancellationToken ct)
    {
        if (!root.TryGetProperty("statement", out JsonElement stmtEl) || stmtEl.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("sigA", out JsonElement sigAEl) || sigAEl.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("sigB", out JsonElement sigBEl) || sigBEl.ValueKind != JsonValueKind.String)
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.InvalidMessage, ct).ConfigureAwait(false);
            return;
        }

        if (!stmtEl.TryGetProperty("v", out JsonElement vEl) || !vEl.TryGetInt32(out int v) || v != ProtocolConstants.MajorVersion ||
            !stmtEl.TryGetProperty("a", out JsonElement aEl) || aEl.ValueKind != JsonValueKind.String ||
            !stmtEl.TryGetProperty("b", out JsonElement bEl) || bEl.ValueKind != JsonValueKind.String ||
            !stmtEl.TryGetProperty("hh", out JsonElement hhEl) || hhEl.ValueKind != JsonValueKind.String ||
            !stmtEl.TryGetProperty("iat", out JsonElement iatEl) || !iatEl.TryGetInt64(out long iat))
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.InvalidMessage, ct).ConfigureAwait(false);
            return;
        }

        if (!Base64Url.TryDecode(hhEl.GetString(), 32, out byte[]? hh) ||
            !Base64Url.TryDecode(sigAEl.GetString(), 64, out byte[]? sigA) ||
            !Base64Url.TryDecode(sigBEl.GetString(), 64, out byte[]? sigB))
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.InvalidMessage, ct).ConfigureAwait(false);
            return;
        }

        string devA = aEl.GetString()!;
        string devB = bEl.GetString()!;
        if (string.Equals(devA, devB, StringComparison.Ordinal) ||
            (!string.Equals(sender.DeviceId, devA, StringComparison.Ordinal) && !string.Equals(sender.DeviceId, devB, StringComparison.Ordinal)))
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
            return;
        }

        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        if (Math.Abs(iat - now) > (long)ClockSkewTolerance.TotalSeconds)
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
            return;
        }

        RelayDevice? deviceA = await registry.GetDeviceAsync(devA, ct).ConfigureAwait(false);
        RelayDevice? deviceB = await registry.GetDeviceAsync(devB, ct).ConfigureAwait(false);
        if (deviceA is null || deviceB is null || deviceA.RevokedAt.HasValue || deviceB.RevokedAt.HasValue)
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
            return;
        }

        if (!options.Tenancy.AllowCrossTenantPairs && deviceA.TenantId != deviceB.TenantId)
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
            return;
        }

        PairStatement statement;
        try
        {
            statement = new PairStatement(v, devA, devB, hh!, iat);
        }
        catch (ArgumentException)
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.InvalidMessage, ct).ConfigureAwait(false);
            return;
        }

        // BOTH devices must sign the exact PairStatement (prevents unilateral pair grant creation).
        bool okA = PairStatementCodec.Verify(deviceA.Ed25519PublicKey.Span, new SignedPairStatement(statement, sigA!));
        bool okB = PairStatementCodec.Verify(deviceB.Ed25519PublicKey.Span, new SignedPairStatement(statement, sigB!));
        if (!okA || !okB)
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
            return;
        }

        await registry.CreateGrantAsync(devA, devB, deviceA.TenantId, ct).ConfigureAwait(false);
        string okJson = $"{{\"kind\":\"grant.ok\",\"a\":\"{devA}\",\"b\":\"{devB}\"}}";
        await sender.Transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(okJson, frameOptions), ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Remote access plan 10B: an authenticated PC mints a single-use invite for a phone it is about to pair through this
    /// Relay. Allowed only for devices enrolled with an operator-issued invite; TTL at most 5 minutes; at most 10 per hour.
    /// The token goes back to the requesting connection only and is never logged.
    /// </summary>
    private async Task HandleInviteCreateAsync(DeviceConnection sender, JsonElement root, CancellationToken ct)
    {
        TimeSpan ttl = RelayRegistry.MaxDeviceInviteTtl;
        if (root.TryGetProperty("ttl", out JsonElement ttlEl))
        {
            if (!ttlEl.TryGetInt32(out int ttlSeconds) || ttlSeconds <= 0)
            {
                await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.InvalidMessage, ct).ConfigureAwait(false);
                return;
            }

            ttl = TimeSpan.FromSeconds(Math.Min(ttlSeconds, (int)RelayRegistry.MaxDeviceInviteTtl.TotalSeconds));
        }

        (DeviceInviteResult result, CreatedRelayInvite? invite) =
            await registry.CreateDeviceInviteAsync(sender.DeviceId, ttl, ct).ConfigureAwait(false);
        switch (result)
        {
            case DeviceInviteResult.Created:
                string okJson = string.Create(
                    CultureInfo.InvariantCulture,
                    $"{{\"kind\":\"invite.ok\",\"invite\":\"{invite!.Token}\",\"exp\":{invite.ExpiresAt.ToUnixTimeSeconds()}}}");
                await sender.Transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(okJson, frameOptions), ct).ConfigureAwait(false);
                break;

            case DeviceInviteResult.RateLimited:
                metrics.RecordRateLimitHit();
                await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.RateLimited, ct).ConfigureAwait(false);
                break;

            default:
                metrics.RecordRoutingDenial();
                await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
                break;
        }
    }

    private async Task HandleGrantRevokeAsync(DeviceConnection sender, JsonElement root, CancellationToken ct)
    {
        if (!root.TryGetProperty("peer", out JsonElement peerEl) || peerEl.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("ts", out JsonElement tsEl) || !tsEl.TryGetInt64(out long ts) ||
            !root.TryGetProperty("sig", out JsonElement sigEl) || sigEl.ValueKind != JsonValueKind.String)
        {
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.InvalidMessage, ct).ConfigureAwait(false);
            return;
        }

        string peerId = peerEl.GetString()!;
        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        if (!HeaderRules.IsValidIdentifier(peerId, 64) ||
            Math.Abs(ts - now) > (long)ClockSkewTolerance.TotalSeconds ||
            !Base64Url.TryDecode(sigEl.GetString(), 64, out byte[]? sig) ||
            !RelayAuthProtocol.VerifyGrantRevoke(sender.Ed25519PublicKey.Span, sender.DeviceId, peerId, ts, sig!))
        {
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
            return;
        }

        await registry.RevokeGrantAsync(sender.DeviceId, peerId, ct).ConfigureAwait(false);
        string okJson = $"{{\"kind\":\"grant.revoked\",\"peer\":\"{peerId}\"}}";
        await sender.Transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(okJson, frameOptions), ct).ConfigureAwait(false);
    }

    private async Task ForwardFrameAsync(DeviceConnection sender, Frame frame, CancellationToken ct)
    {
        string? dst = frame.Header.Dst;
        if (string.IsNullOrEmpty(dst))
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NoRoute, ct).ConfigureAwait(false);
            return;
        }

        string? targetDeviceId = null;

        // 1. Check active rendezvous (allowed for pairing handshake and pair.confirm data frames while pairing completes).
        if (TryAuthorizeRendezvous(sender, dst, frame.Header.Type, out string? rvTarget))
        {
            targetDeviceId = rvTarget;
        }
        else
        {
            // 2. Standard pair-grant check (same tenant unless AllowCrossTenantPairs, both devices non-revoked).
            bool granted = await registry.HasActiveGrantAsync(sender.DeviceId, dst, options.Tenancy.AllowCrossTenantPairs, ct).ConfigureAwait(false);
            if (!granted)
            {
                metrics.RecordRoutingDenial();
                await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NotAuthorized, ct).ConfigureAwait(false);
                return;
            }

            targetDeviceId = dst;
        }

        DeviceConnection? target = GetLatestConnection(targetDeviceId!);
        if (target is null)
        {
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.NoRoute, ct).ConfigureAwait(false);
            return;
        }

        // Preserve v, t, dst, ch, id verbatim (bound into Noise AEAD AD); ONLY overwrite src from authenticated sender!
        var forwardedHeader = new OuterHeader
        {
            Version = frame.Header.Version,
            Type = frame.Header.Type,
            Dst = frame.Header.Dst,
            Src = sender.DeviceId,
            Channel = frame.Header.Channel,
            Id = frame.Header.Id,
        };

        if (!FrameCodec.TryEncode(forwardedHeader, frame.Body.Span, frameOptions, out byte[]? outbound, out _))
        {
            metrics.RecordRoutingDenial();
            await SendControlErrorAsync(sender.Transport, ProtocolErrorCode.FrameTooLarge, ct).ConfigureAwait(false);
            return;
        }

        try
        {
            await target.Transport.SendAsync(outbound!, ct).ConfigureAwait(false);
            metrics.RecordFrameRouted(outbound!.Length);
        }
        catch (ProtocolException pex) when (pex.Error.Code == ProtocolErrorCode.BackpressureTimeout)
        {
            metrics.RecordQueueDrop();
            await target.Transport.CloseAsync(ProtocolErrorCode.BackpressureTimeout, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            metrics.RecordQueueDrop();
        }
    }

    private bool TryAuthorizeRendezvous(DeviceConnection sender, string dst, FrameType frameType, out string? targetDeviceId)
    {
        targetDeviceId = null;
        DateTimeOffset now = timeProvider.GetUtcNow();

        // Case A: Mobile -> PC via rendezvous ID (dst == rv).
        if (rendezvousById.TryGetValue(dst, out RendezvousState? rv))
        {
            lock (rv.Gate)
            {
                if (now >= rv.ExpiresAt || rv.ExpiredOrExhausted)
                {
                    rendezvousById.TryRemove(dst, out _);
                    return false;
                }

                if (!options.Tenancy.AllowCrossTenantPairs && sender.TenantId != rv.TenantId)
                {
                    return false;
                }

                if (string.Equals(sender.DeviceId, rv.OwnerDeviceId, StringComparison.Ordinal))
                {
                    return false;
                }

                if (rv.BoundPeerDeviceId is null)
                {
                    if (frameType != FrameType.Handshake)
                    {
                        return false;
                    }

                    rv.BoundPeerDeviceId = sender.DeviceId;
                }
                else if (!string.Equals(rv.BoundPeerDeviceId, sender.DeviceId, StringComparison.Ordinal))
                {
                    return false;
                }

                if (frameType == FrameType.Handshake && ++rv.HandshakeFramesUsed > MaxRendezvousHandshakeFrames)
                {
                    rv.ExpiredOrExhausted = true;
                    rendezvousById.TryRemove(dst, out _);
                    return false;
                }

                targetDeviceId = rv.OwnerDeviceId;
                return true;
            }
        }

        // Case B: PC -> bound Mobile reply during an active rendezvous.
        foreach (RendezvousState candidate in rendezvousById.Values)
        {
            lock (candidate.Gate)
            {
                if (now >= candidate.ExpiresAt || candidate.ExpiredOrExhausted)
                {
                    continue;
                }

                if (string.Equals(sender.DeviceId, candidate.OwnerDeviceId, StringComparison.Ordinal) &&
                    string.Equals(dst, candidate.BoundPeerDeviceId, StringComparison.Ordinal))
                {
                    if (frameType == FrameType.Handshake && ++candidate.HandshakeFramesUsed > MaxRendezvousHandshakeFrames)
                    {
                        candidate.ExpiredOrExhausted = true;
                        rendezvousById.TryRemove(candidate.RendezvousId, out _);
                        return false;
                    }

                    targetDeviceId = candidate.BoundPeerDeviceId;
                    return true;
                }
            }
        }

        return false;
    }

    private void CleanupExpiredRendezvous()
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        foreach (KeyValuePair<string, RendezvousState> kvp in rendezvousById)
        {
            if (now >= kvp.Value.ExpiresAt || kvp.Value.ExpiredOrExhausted)
            {
                rendezvousById.TryRemove(kvp.Key, out _);
            }
        }
    }

    private DeviceConnection? RegisterConnection(DeviceConnection conn)
    {
        int maxPerDevice = Math.Max(1, options.Limits.MaxConnectionsPerDevice);
        lock (connGate)
        {
            if (!deviceConnections.TryGetValue(conn.DeviceId, out List<DeviceConnection>? list))
            {
                list = [];
                deviceConnections[conn.DeviceId] = list;
            }

            list.Add(conn);
            if (list.Count > maxPerDevice)
            {
                DeviceConnection oldest = list[0];
                list.RemoveAt(0);
                return oldest;
            }

            return null;
        }
    }

    private bool UnregisterConnection(DeviceConnection conn)
    {
        lock (connGate)
        {
            if (!deviceConnections.TryGetValue(conn.DeviceId, out List<DeviceConnection>? list))
            {
                return false;
            }

            list.Remove(conn);
            if (list.Count == 0)
            {
                deviceConnections.TryRemove(conn.DeviceId, out _);
                return true;
            }

            return false;
        }
    }

    private DeviceConnection? GetLatestConnection(string deviceId)
    {
        lock (connGate)
        {
            if (deviceConnections.TryGetValue(deviceId, out List<DeviceConnection>? list) && list.Count > 0)
            {
                return list[^1];
            }

            return null;
        }
    }

    private async Task BroadcastPresenceAsync(string deviceId, bool online, CancellationToken ct)
    {
        IReadOnlyList<string> peers = await registry.ListGrantedPeersAsync(deviceId, options.Tenancy.AllowCrossTenantPairs, ct).ConfigureAwait(false);
        if (peers.Count == 0)
        {
            return;
        }

        string presenceJson = $"{{\"kind\":\"presence\",\"peer\":\"{deviceId}\",\"online\":{(online ? "true" : "false")}}}";
        byte[] frame = RelayAuthProtocol.EncodeControlFrame(presenceJson, frameOptions);

        foreach (string peerId in peers)
        {
            DeviceConnection? target = GetLatestConnection(peerId);
            if (target is not null)
            {
                try
                {
                    await target.Transport.SendAsync(frame, ct).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort presence notification.
                }
            }
        }
    }

    private static JsonDocument? TryParseControlJson(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty || body.Length > 4096)
        {
            return null;
        }

        try
        {
            var opts = new JsonDocumentOptions { MaxDepth = 6, AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow };
            JsonDocument doc = JsonDocument.Parse(body.ToArray(), opts);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                doc.Dispose();
                return null;
            }

            return doc;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private async Task SendControlErrorAsync(WebSocketTransportConnection transport, ProtocolErrorCode code, CancellationToken ct)
    {
        string wire = ProtocolErrorCodeWire.ToWire(code) ?? "NOT_AUTHORIZED";
        string json = $"{{\"kind\":\"error\",\"code\":\"{wire}\"}}";
        try
        {
            await transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(json, frameOptions), ct).ConfigureAwait(false);
        }
        catch
        {
            // Ignore send failure on closing socket.
        }
    }

    private async Task SendAuthFailAndCloseAsync(WebSocketTransportConnection transport, ProtocolErrorCode code)
    {
        string wire = ProtocolErrorCodeWire.ToWire(code) ?? "NOT_AUTHORIZED";
        string json = $"{{\"kind\":\"auth.fail\",\"code\":\"{wire}\"}}";
        try
        {
            await transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(json, preAuthFrameOptions), CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Ignore send failure before close.
        }

        await transport.CloseAsync(code, CancellationToken.None).ConfigureAwait(false);
    }

    private static async Task TryCloseGoingAwayAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        if (socket.State is not (WebSocketState.Open or WebSocketState.CloseReceived))
        {
            return;
        }

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        try
        {
            await socket.CloseOutputAsync(WebSocketCloseStatus.EndpointUnavailable, "GOING_AWAY", linked.Token).ConfigureAwait(false);
        }
        catch
        {
            socket.Abort();
        }
    }

    private static async Task TryCloseProtocolErrorAsync(WebSocket socket, ProtocolErrorCode code, CancellationToken cancellationToken)
    {
        if (socket.State is not (WebSocketState.Open or WebSocketState.CloseReceived))
        {
            return;
        }

        try
        {
            await socket.CloseOutputAsync(
                WebSocketCloseStatus.PolicyViolation,
                ProtocolErrorCodeWire.ToWire(code),
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            socket.Abort();
        }
    }

    private sealed class RendezvousState(string rendezvousId, string ownerDeviceId, long tenantId, DateTimeOffset expiresAt)
    {
        public object Gate { get; } = new();
        public string RendezvousId { get; } = rendezvousId;
        public string OwnerDeviceId { get; } = ownerDeviceId;
        public long TenantId { get; } = tenantId;
        public DateTimeOffset ExpiresAt { get; } = expiresAt;
        public string? BoundPeerDeviceId { get; set; }
        public int HandshakeFramesUsed { get; set; }
        public bool ExpiredOrExhausted { get; set; }
    }

    private sealed class DeviceConnection
    {
        private readonly int maxFramesPerSecond;
        private readonly int maxBytesPerSecond;
        private readonly TimeProvider timeProvider;
        private readonly object rateGate = new();
        private long windowStartTick;
        private int windowFrames;
        private long windowBytes;

        public DeviceConnection(
            string deviceId,
            long tenantId,
            ReadOnlyMemory<byte> ed25519PublicKey,
            WebSocket socket,
            WebSocketTransportConnection transport,
            int maxFramesPerSecond,
            int maxBytesPerSecond,
            TimeProvider timeProvider)
        {
            DeviceId = deviceId;
            TenantId = tenantId;
            Ed25519PublicKey = ed25519PublicKey;
            Socket = socket;
            Transport = transport;
            this.maxFramesPerSecond = Math.Max(1, maxFramesPerSecond);
            this.maxBytesPerSecond = Math.Max(1024, maxBytesPerSecond);
            this.timeProvider = timeProvider;
            windowStartTick = timeProvider.GetTimestamp();
        }

        public string DeviceId { get; }
        public long TenantId { get; }
        public ReadOnlyMemory<byte> Ed25519PublicKey { get; }
        public WebSocket Socket { get; }
        public WebSocketTransportConnection Transport { get; }

        public bool TryConsumeRate(int frameBytes)
        {
            lock (rateGate)
            {
                long now = timeProvider.GetTimestamp();
                if (timeProvider.GetElapsedTime(windowStartTick, now) >= TimeSpan.FromSeconds(1))
                {
                    windowStartTick = now;
                    windowFrames = 0;
                    windowBytes = 0;
                }

                if (windowFrames + 1 > maxFramesPerSecond || windowBytes + frameBytes > maxBytesPerSecond)
                {
                    return false;
                }

                windowFrames++;
                windowBytes += frameBytes;
                return true;
            }
        }
    }
}

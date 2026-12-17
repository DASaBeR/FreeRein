using System.Globalization;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.Channels;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;

namespace FreeRein.Connectivity.Transport;

/// <summary>Configuration for <see cref="RelayClient"/>.</summary>
public sealed class RelayClientOptions
{
    /// <summary>
    /// Optional leaf-certificate SPKI pin (<c>sha256/&lt;base64&gt;</c>) for a Relay with a self-signed certificate (IP mode).
    /// The system trust check always runs first; the pin is only consulted when that check fails (same rule as Android).
    /// </summary>
    public string? SpkiPin { get; init; }

    /// <summary>Optional default Relay URI used when <see cref="RelayClient.EnrollAsync"/> is called before connecting.</summary>
    public Uri? RelayUri { get; init; }

    /// <summary>Frame codec options. Default <see cref="FrameCodecOptions.Default"/>.</summary>
    public FrameCodecOptions FrameOptions { get; init; } = FrameCodecOptions.Default;

    /// <summary>Optional transport options for the underlying <see cref="WebSocketTransportConnection"/>.</summary>
    public WebSocketTransportOptions? TransportOptions { get; init; }

    /// <summary>Timeout for authentication and control RPC replies. Default 10 s.</summary>
    public TimeSpan ControlTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Time provider for timestamps and timeouts.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>
    /// Optional WebSocket factory (defaults to opening a <see cref="ClientWebSocket"/>).
    /// Useful for in-process testing against <c>WebApplicationFactory</c>'s <c>TestServer</c>.
    /// </summary>
    public Func<Uri, CancellationToken, ValueTask<WebSocket>>? WebSocketFactory { get; init; }
}

/// <summary>
/// Mode C Relay client (ADR-007, ADR-008, protocol doc section 7):
/// connects to a self-hosted Relay over WebSocket, performs Ed25519 challenge-response authentication
/// (and optional one-time invite enrollment), manages rendezvous and dual-signed pair grants, dispatches
/// presence updates, and forwards opaque outer-framed Noise messages.
/// </summary>
public sealed class RelayClient : IRelayClient
{
    private readonly DeviceIdentity identity;
    private readonly RelayClientOptions options;
    private readonly Channel<byte[]> inboundDataFrames = Channel.CreateBounded<byte[]>(
        new BoundedChannelOptions(128) { SingleReader = false, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });

    private readonly SemaphoreSlim controlRpcLock = new(1, 1);
    private readonly object waiterGate = new();
    private TaskCompletionSource<ControlReply>? pendingControlReply;

    private WebSocket? socket;
    private WebSocketTransportConnection? transport;
    private CancellationTokenSource? receiveLoopCts;
    private Task? receiveLoopTask;
    private volatile RelayClientState state = RelayClientState.Disconnected;
    private ProtocolErrorCode? lastError;
    private bool disposed;

    /// <summary>Creates a new Mode C Relay client for <paramref name="identity"/>.</summary>
    public RelayClient(DeviceIdentity identity, RelayClientOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        this.identity = identity;
        this.options = options ?? new RelayClientOptions();
    }

    /// <inheritdoc />
    public RelayClientState State => state;

    /// <summary>Most recent protocol error reported by the Relay or transport, if any.</summary>
    public ProtocolErrorCode? LastError => lastError;

    /// <inheritdoc />
    public event EventHandler<RelayPresenceEvent>? PresenceChanged;

    /// <summary>Raised when the Relay delivers an asynchronous control <c>error</c> frame (for example <c>NO_ROUTE</c> or <c>NOT_AUTHORIZED</c>).</summary>
    public event EventHandler<ProtocolErrorCode>? ControlErrorReceived;

    /// <inheritdoc />
    public async ValueTask ConnectAsync(Uri relayUri, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ArgumentNullException.ThrowIfNull(relayUri);
        await ConnectInternalAsync(relayUri, inviteToken: null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Connects to <paramref name="relayUri"/>, enrolls this device using <paramref name="inviteToken"/>, and authenticates.</summary>
    public async ValueTask ConnectAndEnrollAsync(Uri relayUri, string inviteToken, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ArgumentNullException.ThrowIfNull(relayUri);
        ArgumentException.ThrowIfNullOrWhiteSpace(inviteToken);
        await ConnectInternalAsync(relayUri, inviteToken, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask EnrollAsync(string inviteToken, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(inviteToken);
        if (options.RelayUri is null)
        {
            throw new InvalidOperationException("Set RelayClientOptions.RelayUri or call ConnectAndEnrollAsync(uri, inviteToken, ct).");
        }

        await ConnectInternalAsync(options.RelayUri, inviteToken, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask OpenRendezvousAsync(string rendezvousId, DateTimeOffset expiresAt, CancellationToken cancellationToken)
    {
        EnsureAuthenticated();
        ArgumentException.ThrowIfNullOrWhiteSpace(rendezvousId);

        long exp = expiresAt.ToUnixTimeSeconds();
        byte[] sig = RelayAuthProtocol.SignRendezvous(identity, rendezvousId, exp);
        string json = string.Create(
            CultureInfo.InvariantCulture,
            $"{{\"kind\":\"rendezvous.open\",\"rv\":{JsonSerializer.Serialize(rendezvousId)},\"exp\":{exp},\"sig\":\"{Base64Url.Encode(sig)}\"}}");

        await SendControlRpcAsync(json, expectedOkKind: "rendezvous.ok", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Asks the Relay for a single-use invite for a phone this PC is about to pair (remote access plan 10B). Only devices
    /// enrolled with an operator-issued invite may do this; the Relay caps the lifetime at 5 minutes and the rate at
    /// 10 per hour. The returned token is a secret: put it in the pairing QR only, never in a log.
    /// </summary>
    public async ValueTask<(string Token, DateTimeOffset ExpiresAt)> CreateDeviceInviteAsync(TimeSpan ttl, CancellationToken cancellationToken)
    {
        EnsureAuthenticated();
        int seconds = (int)Math.Clamp(ttl.TotalSeconds, 1, 300);
        string json = string.Create(CultureInfo.InvariantCulture, $"{{\"kind\":\"invite.create\",\"ttl\":{seconds}}}");
        ControlReply reply = await SendControlRpcAsync(json, expectedOkKind: "invite.ok", cancellationToken).ConfigureAwait(false);
        if (reply.Invite is null || reply.ExpiresAtUnixSeconds is null || !Base64Url.TryDecode(reply.Invite, 32, out _))
        {
            throw new ProtocolException(new ProtocolError(ProtocolErrorCode.InvalidMessage, "malformed invite.ok from Relay"));
        }

        return (reply.Invite, DateTimeOffset.FromUnixTimeSeconds(reply.ExpiresAtUnixSeconds.Value));
    }

    /// <summary>Submits a mutually signed <see cref="PairStatement"/> to create a persistent pair grant on the Relay.</summary>
    public async ValueTask CreateGrantAsync(
        SignedPairStatement sigA,
        SignedPairStatement sigB,
        CancellationToken cancellationToken)
    {
        EnsureAuthenticated();
        ArgumentNullException.ThrowIfNull(sigA);
        ArgumentNullException.ThrowIfNull(sigB);

        PairStatement s = sigA.Statement;
        string json = string.Create(
            CultureInfo.InvariantCulture,
            $"{{\"kind\":\"grant.create\",\"statement\":{{\"v\":{s.Version},\"a\":{JsonSerializer.Serialize(s.DeviceA)},\"b\":{JsonSerializer.Serialize(s.DeviceB)},\"hh\":\"{Base64Url.Encode(s.HandshakeHash.Span)}\",\"iat\":{s.IssuedAtUnixSeconds}}},\"sigA\":\"{Base64Url.Encode(sigA.Signature.Span)}\",\"sigB\":\"{Base64Url.Encode(sigB.Signature.Span)}\"}}");

        await SendControlRpcAsync(json, expectedOkKind: "grant.ok", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Revokes the pair grant between this device and <paramref name="peerDeviceId"/> on the Relay.</summary>
    public async ValueTask RevokeGrantAsync(string peerDeviceId, CancellationToken cancellationToken)
    {
        EnsureAuthenticated();
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);

        long ts = options.TimeProvider.GetUtcNow().ToUnixTimeSeconds();
        byte[] sig = RelayAuthProtocol.SignGrantRevoke(identity, peerDeviceId, ts);
        string json = string.Create(
            CultureInfo.InvariantCulture,
            $"{{\"kind\":\"grant.revoke\",\"peer\":{JsonSerializer.Serialize(peerDeviceId)},\"ts\":{ts},\"sig\":\"{Base64Url.Encode(sig)}\"}}");

        await SendControlRpcAsync(json, expectedOkKind: "grant.revoked", cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask SendFrameAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken)
    {
        EnsureAuthenticated();
        await transport!.SendAsync(frame, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<byte[]?> ReceiveFrameAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (await inboundDataFrames.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false) &&
                inboundDataFrames.Reader.TryRead(out byte[]? frame))
            {
                return frame;
            }

            return null;
        }
        catch (ChannelClosedException)
        {
            return null;
        }
    }

    /// <summary>Wraps this client as an <see cref="ITransportConnection"/> for <see cref="NoiseSecureChannel"/> and pairing.</summary>
    public ITransportConnection AsTransportConnection(bool ownsClient = false) =>
        new RelayTransportConnection(this, options.FrameOptions.MaxFrameBytes, ownsClient);

    /// <inheritdoc />
    public async ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken)
    {
        if (transport is not null)
        {
            await transport.CloseAsync(reason, cancellationToken).ConfigureAwait(false);
        }

        if (receiveLoopCts is not null)
        {
            await receiveLoopCts.CancelAsync().ConfigureAwait(false);
        }

        if (receiveLoopTask is not null)
        {
            try
            {
                await receiveLoopTask.ConfigureAwait(false);
            }
            catch
            {
                // Ignore cancellation on shutdown.
            }
        }

        if (state != RelayClientState.GoingAway)
        {
            state = RelayClientState.Disconnected;
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        await CloseAsync(null, CancellationToken.None).ConfigureAwait(false);

        if (transport is not null)
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            transport = null;
        }

        socket?.Dispose();
        socket = null;
        receiveLoopCts?.Dispose();
        receiveLoopCts = null;
        controlRpcLock.Dispose();
    }

    private async ValueTask ConnectInternalAsync(Uri relayUri, string? inviteToken, CancellationToken cancellationToken)
    {
        if (transport is not null)
        {
            throw new InvalidOperationException("RelayClient is already connected. Create a new RelayClient instance to reconnect.");
        }

        using var timeoutCts = new CancellationTokenSource(options.ControlTimeout, options.TimeProvider);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        CancellationToken ct = linkedCts.Token;

        WebSocket ws = options.WebSocketFactory is not null
            ? await options.WebSocketFactory(relayUri, ct).ConfigureAwait(false)
            : await OpenDefaultWebSocketAsync(relayUri, ct).ConfigureAwait(false);

        WebSocketTransportOptions transportOpts = options.TransportOptions ?? new WebSocketTransportOptions
        {
            MaxFrameBytes = options.FrameOptions.MaxFrameBytes,
            TimeProvider = options.TimeProvider,
        };

        socket = ws;
        transport = new WebSocketTransportConnection(EndpointKind.Relay, ws, transportOpts);
        state = RelayClientState.Connected;

        try
        {
            // 1. Expect auth.challenge
            using JsonDocument challengeDoc = await ReadPreAuthControlAsync(ct).ConfigureAwait(false);
            if (!TryGetString(challengeDoc.RootElement, "kind", out string? challengeKind) ||
                !string.Equals(challengeKind, "auth.challenge", StringComparison.Ordinal) ||
                !TryGetString(challengeDoc.RootElement, "nonce", out string? nonceStr) ||
                !TryGetString(challengeDoc.RootElement, "relayOrigin", out string? relayOrigin) ||
                !Base64Url.TryDecode(nonceStr, 32, out byte[]? challengeBytes))
            {
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "invalid auth.challenge from Relay"));
            }

            // 2. Optional enroll step (first-time device registration with one-time invite)
            if (inviteToken is not null)
            {
                string enrollJson = string.Create(
                    CultureInfo.InvariantCulture,
                    $"{{\"kind\":\"enroll\",\"invite\":{JsonSerializer.Serialize(inviteToken)},\"ed25519Pub\":\"{Base64Url.Encode(identity.SigningPublicKey.Span)}\",\"x25519Pub\":\"{Base64Url.Encode(identity.StaticPublicKey.Span)}\"}}");
                await transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(enrollJson, options.FrameOptions), ct).ConfigureAwait(false);

                using JsonDocument enrollResp = await ReadPreAuthControlAsync(ct).ConfigureAwait(false);
                if (!TryGetString(enrollResp.RootElement, "kind", out string? enrollKind) ||
                    !string.Equals(enrollKind, "enroll.ok", StringComparison.Ordinal))
                {
                    ProtocolErrorCode code = ParseErrorCode(enrollResp.RootElement, ProtocolErrorCode.NotAuthorized);
                    lastError = code;
                    throw new ProtocolException(new ProtocolError(code, "Relay enrollment failed"));
                }
            }

            // 3. Sign challenge and send auth.response
            long ts = options.TimeProvider.GetUtcNow().ToUnixTimeSeconds();
            byte[] sig = RelayAuthProtocol.SignAuthChallenge(identity, relayOrigin!, challengeBytes!, ts);
            string authRespJson = string.Create(
                CultureInfo.InvariantCulture,
                $"{{\"kind\":\"auth.response\",\"deviceId\":{JsonSerializer.Serialize(identity.DeviceId)},\"ts\":{ts},\"sig\":\"{Base64Url.Encode(sig)}\"}}");
            await transport.SendAsync(RelayAuthProtocol.EncodeControlFrame(authRespJson, options.FrameOptions), ct).ConfigureAwait(false);

            // 4. Expect auth.ok
            using JsonDocument authResp = await ReadPreAuthControlAsync(ct).ConfigureAwait(false);
            if (!TryGetString(authResp.RootElement, "kind", out string? authKind) ||
                !string.Equals(authKind, "auth.ok", StringComparison.Ordinal))
            {
                ProtocolErrorCode code = ParseErrorCode(authResp.RootElement, ProtocolErrorCode.AuthFailed);
                lastError = code;
                throw new ProtocolException(new ProtocolError(code, "Relay authentication failed"));
            }

            state = RelayClientState.Authenticated;
            receiveLoopCts = new CancellationTokenSource();
            receiveLoopTask = Task.Run(() => RunReceiveLoopAsync(receiveLoopCts.Token), CancellationToken.None);
        }
        catch
        {
            state = RelayClientState.Disconnected;
            await transport.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
            await transport.DisposeAsync().ConfigureAwait(false);
            transport = null;
            socket.Dispose();
            socket = null;
            throw;
        }
    }

    private async ValueTask<JsonDocument> ReadPreAuthControlAsync(CancellationToken ct)
    {
        byte[]? raw = await transport!.ReceiveAsync(ct).ConfigureAwait(false);
        if (raw is null)
        {
            ProtocolErrorCode code = transport.CloseReason ?? ProtocolErrorCode.AuthFailed;
            lastError = code;
            throw new ProtocolException(new ProtocolError(code, "Relay closed connection during authentication"));
        }

        if (!FrameCodec.TryDecode(raw, options.FrameOptions, out Frame frame, out ProtocolError decodeErr) ||
            frame.Header.Type != FrameType.RelayControl)
        {
            throw new ProtocolException(decodeErr.Code != 0 ? decodeErr : new ProtocolError(ProtocolErrorCode.MalformedFrame, "expected control frame"));
        }

        return JsonDocument.Parse(frame.Body.ToArray());
    }

    private async ValueTask<ControlReply> SendControlRpcAsync(string json, string expectedOkKind, CancellationToken cancellationToken)
    {
        await controlRpcLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var tcs = new TaskCompletionSource<ControlReply>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (waiterGate)
            {
                pendingControlReply = tcs;
            }

            try
            {
                await transport!.SendAsync(RelayAuthProtocol.EncodeControlFrame(json, options.FrameOptions), cancellationToken).ConfigureAwait(false);

                using var timeoutCts = new CancellationTokenSource(options.ControlTimeout, options.TimeProvider);
                using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
                ControlReply reply = await tcs.Task.WaitAsync(linkedCts.Token).ConfigureAwait(false);

                if (string.Equals(reply.Kind, expectedOkKind, StringComparison.Ordinal))
                {
                    return reply;
                }

                ProtocolErrorCode code = reply.ErrorCode ?? ProtocolErrorCode.NotAuthorized;
                lastError = code;
                throw new ProtocolException(new ProtocolError(code, $"Relay rejected control request ({reply.Kind})"));
            }
            finally
            {
                lock (waiterGate)
                {
                    if (ReferenceEquals(pendingControlReply, tcs))
                    {
                        pendingControlReply = null;
                    }
                }
            }
        }
        finally
        {
            controlRpcLock.Release();
        }
    }

    private async Task RunReceiveLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                byte[]? raw = await transport!.ReceiveAsync(ct).ConfigureAwait(false);
                if (raw is null)
                {
                    if (socket?.CloseStatus == WebSocketCloseStatus.EndpointUnavailable)
                    {
                        state = RelayClientState.GoingAway;
                    }
                    else
                    {
                        state = RelayClientState.Disconnected;
                    }

                    lastError ??= transport.CloseReason;
                    break;
                }

                if (!FrameCodec.TryDecode(raw, options.FrameOptions, out Frame frame, out _))
                {
                    continue;
                }

                if (frame.Header.Type == FrameType.RelayControl)
                {
                    DispatchControlFrame(frame.Body.Span);
                }
                else if (frame.Header.Type is FrameType.Handshake or FrameType.Data)
                {
                    await inboundDataFrames.Writer.WriteAsync(raw, ct).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        finally
        {
            inboundDataFrames.Writer.TryComplete();
            lock (waiterGate)
            {
                pendingControlReply?.TrySetException(new ProtocolException(
                    new ProtocolError(lastError ?? ProtocolErrorCode.AuthFailed, "Relay connection closed before control reply")));
                pendingControlReply = null;
            }
        }
    }

    private void DispatchControlFrame(ReadOnlySpan<byte> body)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(body.ToArray());
            if (!TryGetString(doc.RootElement, "kind", out string? kind))
            {
                return;
            }

            if (string.Equals(kind, "presence", StringComparison.Ordinal))
            {
                if (TryGetString(doc.RootElement, "peer", out string? peer) &&
                    doc.RootElement.TryGetProperty("online", out JsonElement onlineEl) &&
                    onlineEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    RelayPeerPresence presence = onlineEl.GetBoolean() ? RelayPeerPresence.Online : RelayPeerPresence.Offline;
                    PresenceChanged?.Invoke(this, new RelayPresenceEvent(peer!, presence));
                }

                return;
            }

            ProtocolErrorCode? errCode = string.Equals(kind, "error", StringComparison.Ordinal)
                ? ParseErrorCode(doc.RootElement, ProtocolErrorCode.NotAuthorized)
                : null;

            TaskCompletionSource<ControlReply>? waiter;
            lock (waiterGate)
            {
                waiter = pendingControlReply;
            }

            if (waiter is not null)
            {
                string? invite = TryGetString(doc.RootElement, "invite", out string? inv) ? inv : null;
                long? exp = doc.RootElement.TryGetProperty("exp", out JsonElement expEl) && expEl.TryGetInt64(out long e) ? e : null;
                waiter.TrySetResult(new ControlReply(kind!, errCode, invite, exp));
            }
            else if (errCode.HasValue)
            {
                lastError = errCode.Value;
                ControlErrorReceived?.Invoke(this, errCode.Value);
            }
        }
        catch (JsonException)
        {
            // Ignore malformed control payload.
        }
    }

    private void EnsureAuthenticated()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (state != RelayClientState.Authenticated || transport is null)
        {
            throw new InvalidOperationException("RelayClient is not authenticated.");
        }
    }

    private async ValueTask<WebSocket> OpenDefaultWebSocketAsync(Uri relayUri, CancellationToken ct)
    {
        var ws = new ClientWebSocket();
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(25);
        if (!string.IsNullOrEmpty(options.SpkiPin))
        {
            string pin = options.SpkiPin;
            TimeProvider clock = options.TimeProvider;
            ws.Options.RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                RelayCertificatePinning.IsTrusted(certificate as X509Certificate2 ?? (certificate is null ? null : new X509Certificate2(certificate)), errors, pin, clock.GetUtcNow());
        }

        try
        {
            await ws.ConnectAsync(relayUri, ct).ConfigureAwait(false);
        }
        catch
        {
            ws.Dispose();
            throw;
        }

        return ws;
    }

    private static bool TryGetString(JsonElement root, string name, out string? value)
    {
        if (root.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String)
        {
            value = el.GetString();
            return !string.IsNullOrEmpty(value);
        }

        value = null;
        return false;
    }

    private static ProtocolErrorCode ParseErrorCode(JsonElement root, ProtocolErrorCode fallback)
    {
        if (TryGetString(root, "code", out string? codeStr) &&
            ProtocolErrorCodeWire.TryParse(codeStr!, out ProtocolErrorCode parsed))
        {
            return parsed;
        }

        return fallback;
    }

    private readonly record struct ControlReply(string Kind, ProtocolErrorCode? ErrorCode, string? Invite = null, long? ExpiresAtUnixSeconds = null);

    private sealed class RelayTransportConnection(RelayClient client, int maxFrameBytes, bool ownsClient) : ITransportConnection
    {
        public EndpointKind Kind => EndpointKind.Relay;

        public int MaxFrameBytes => maxFrameBytes;

        public ProtocolErrorCode? CloseReason => client.LastError;

        public ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken) =>
            client.SendFrameAsync(frame, cancellationToken);

        public ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken) =>
            client.ReceiveFrameAsync(cancellationToken);

        public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken) =>
            ownsClient ? client.CloseAsync(reason, cancellationToken) : ValueTask.CompletedTask;

        public ValueTask DisposeAsync() =>
            ownsClient ? client.DisposeAsync() : ValueTask.CompletedTask;
    }
}

/// <summary>
/// Relay TLS trust rule shared with the Android app (remote access plan 10B): a certificate the system trusts is always
/// accepted; otherwise only a leaf whose SubjectPublicKeyInfo SHA-256 matches the pin, and which is inside its validity
/// period, is accepted. Hostname and chain errors are ignored for a pinned leaf, because an IP-mode Relay's self-signed
/// certificate is trusted through the pin alone.
/// </summary>
public static class RelayCertificatePinning
{
    /// <summary>Computes the <c>sha256/&lt;base64&gt;</c> pin of <paramref name="certificate"/>'s public key.</summary>
    public static string ComputePin(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        byte[] spki = certificate.PublicKey.ExportSubjectPublicKeyInfo();
        return "sha256/" + Convert.ToBase64String(SHA256.HashData(spki));
    }

    /// <summary>Applies the trust rule. <paramref name="pin"/> may be <see langword="null"/> (system trust only).</summary>
    public static bool IsTrusted(X509Certificate2? certificate, SslPolicyErrors errors, string? pin, DateTimeOffset now)
    {
        if (errors == SslPolicyErrors.None)
        {
            return true;
        }

        if (certificate is null || string.IsNullOrEmpty(pin) || (errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
        {
            return false;
        }

        if (now.UtcDateTime < certificate.NotBefore.ToUniversalTime() || now.UtcDateTime > certificate.NotAfter.ToUniversalTime())
        {
            return false;
        }

        byte[] expected = System.Text.Encoding.ASCII.GetBytes(pin);
        byte[] actual = System.Text.Encoding.ASCII.GetBytes(ComputePin(certificate));
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }
}

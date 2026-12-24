using System.Collections.Concurrent;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Connectivity.Listener;

/// <summary>
/// PC-side connection and session coordinator for <see cref="KestrelWebSocketListener"/>:
/// dispatches incoming handshakes between QR pairing (XXpsk3) and paired reconnects (KK),
/// enforces pair-store authorization and revocation at handshake and before every message dispatch,
/// enforces duplicate-connection replacement (<see cref="ProtocolErrorCode.Superseded"/>),
/// and calls <see cref="ListenerConnectionContext.CompleteHandshake"/> only after authentication and authorization succeed.
/// </summary>
public sealed class CompanionSessionHost : IAsyncDisposable
{
    private const int HandshakeMessage1Length = NoiseConstants.DhLength + NoiseConstants.TagLength; // 48 bytes for both XXpsk3 and KK msg1
    private static readonly byte[] ProbeDummyPsk = new byte[NoiseConstants.KeyLength];

    private readonly DeviceIdentity localIdentity;
    private readonly IPairStore pairStore;
    private readonly QrPairingService pairingService;
    private readonly IMessageRouter messageRouter;
    private readonly Func<SasConfirmationRequest, CancellationToken, ValueTask<bool>> confirmSasAsync;
    private readonly TimeProvider timeProvider;
    private readonly NoiseMode mode;
    private readonly FrameCodecOptions frameOptions;
    private readonly ConcurrentDictionary<string, ActiveSession> activeSessions = new(StringComparer.Ordinal);
    private readonly Action<NoiseSecureChannel>? onSessionAttached;
    private readonly Action<string>? onSessionDetached;
    private bool disposed;

    /// <summary>Creates a PC-side session host.</summary>
    public CompanionSessionHost(
        DeviceIdentity localIdentity,
        IPairStore pairStore,
        QrPairingService pairingService,
        IMessageRouter messageRouter,
        Func<SasConfirmationRequest, CancellationToken, ValueTask<bool>> confirmSasAsync,
        TimeProvider? timeProvider = null,
        NoiseMode mode = NoiseMode.Direct,
        FrameCodecOptions? frameOptions = null,
        Action<NoiseSecureChannel>? onSessionAttached = null,
        Action<string>? onSessionDetached = null)
    {
        ArgumentNullException.ThrowIfNull(localIdentity);
        ArgumentNullException.ThrowIfNull(pairStore);
        ArgumentNullException.ThrowIfNull(pairingService);
        ArgumentNullException.ThrowIfNull(messageRouter);
        ArgumentNullException.ThrowIfNull(confirmSasAsync);

        this.localIdentity = localIdentity;
        this.pairStore = pairStore;
        this.pairingService = pairingService;
        this.messageRouter = messageRouter;
        this.confirmSasAsync = confirmSasAsync;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.mode = mode;
        this.frameOptions = frameOptions ?? FrameCodecOptions.Default;
        this.onSessionAttached = onSessionAttached;
        this.onSessionDetached = onSessionDetached;
    }

    /// <summary>
    /// Called after a QR pairing completes and before the session starts, with the Noise mode it ran in. The Companion
    /// uses it to create the dual-signed Relay pair grant for a pairing that came through the Relay (remote access plan 10B).
    /// Exceptions are swallowed: the local pairing has already succeeded.
    /// </summary>
    public Func<PairingCompletion, NoiseMode, CancellationToken, ValueTask>? PairingCompleted { get; set; }

    /// <summary>The device IDs that currently have an active authenticated session.</summary>
    public IReadOnlyCollection<string> ActiveDeviceIds => (IReadOnlyCollection<string>)activeSessions.Keys;

    /// <summary>
    /// Marks <paramref name="deviceId"/> as revoked in the pair store and immediately closes any active session
    /// for that device with <see cref="ProtocolErrorCode.DeviceRevoked"/>.
    /// </summary>
    public async ValueTask<bool> RevokeDeviceAsync(string deviceId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(deviceId);
        bool found = await pairStore.RevokeAsync(deviceId, timeProvider.GetUtcNow(), cancellationToken).ConfigureAwait(false);

        if (activeSessions.TryRemove(deviceId, out ActiveSession? live))
        {
            await live.CloseAsync(ProtocolErrorCode.DeviceRevoked, CancellationToken.None).ConfigureAwait(false);
        }

        return found;
    }

    /// <summary>
    /// Connection handler passed to <see cref="KestrelWebSocketListener"/>. Awaits the entire lifetime of the session
    /// so the Kestrel WebSocket remains open until the session ends.
    /// </summary>
    public async Task HandleConnectionAsync(ListenerConnectionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (disposed)
        {
            await context.Connection.CloseAsync(ProtocolErrorCode.NotAuthorized, CancellationToken.None).ConfigureAwait(false);
            return;
        }

        byte[]? firstRaw = await context.Connection.ReceiveAsync(cancellationToken).ConfigureAwait(false);
        if (firstRaw is null)
        {
            return;
        }

        if (!FrameCodec.TryDecode(firstRaw, frameOptions, out Frame firstFrame, out ProtocolError decodeError))
        {
            await context.Connection.CloseAsync(decodeError.Code, CancellationToken.None).ConfigureAwait(false);
            return;
        }

        if (firstFrame.Header.Type != FrameType.Handshake)
        {
            await context.Connection.CloseAsync(ProtocolErrorCode.MalformedFrame, CancellationToken.None).ConfigureAwait(false);
            return;
        }

        NoiseMode connectionMode = context.Mode ?? mode;
        NoiseSecureChannel? channel = null;
        try
        {
            if (firstFrame.Body.Length != HandshakeMessage1Length)
            {
                await context.Connection.CloseAsync(ProtocolErrorCode.MalformedFrame, CancellationToken.None).ConfigureAwait(false);
                return;
            }

            // Both Noise_KK and Noise_XXpsk3 message 1 are 48 bytes (32B ephemeral + 16B Poly1305 tag, because psk-mode
            // XXpsk3 mixes e into ck). They are cryptographically domain-separated by their Noise protocol names.
            IReadOnlyList<PairedDeviceRecord> peers = await pairStore.ListAsync(cancellationToken).ConfigureAwait(false);
            (PairedDeviceRecord? matchedPeer, bool matchedRevoked) = MatchKkInitiator(firstFrame.Body.Span, peers, connectionMode);

            if (matchedPeer is not null)
            {
                if (matchedRevoked)
                {
                    await context.Connection.CloseAsync(ProtocolErrorCode.DeviceRevoked, CancellationToken.None).ConfigureAwait(false);
                    return;
                }

                channel = await AcceptKkReconnectAsync(context, firstFrame, matchedPeer, connectionMode, cancellationToken).ConfigureAwait(false);
            }
            else if (CanDecryptXXpsk3Message1(firstFrame.Body.Span, connectionMode))
            {
                PairingCompletion completion = await pairingService.AcceptPairingAsync(
                    context.Connection,
                    firstFrame,
                    confirmSasAsync,
                    onNoiseHandshakeAuthenticated: context.CompleteHandshake,
                    modeOverride: connectionMode,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                channel = completion.Channel;
                if (PairingCompleted is { } onPaired)
                {
                    try
                    {
                        await onPaired(completion, connectionMode, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        // The pairing itself succeeded locally; a failed follow-up (e.g. Relay grant) must not kill it.
                    }
                }
            }
            else
            {
                await context.Connection.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
                return;
            }

            if (channel is null)
            {
                return;
            }

            await RunAuthenticatedSessionAsync(channel, cancellationToken).ConfigureAwait(false);
        }
        catch (ProtocolException)
        {
            // Transport/channel already closed fail-closed with the protocol error code.
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown or client disconnect.
        }
        finally
        {
            if (channel is not null)
            {
                await channel.DisposeAsync().ConfigureAwait(false);
            }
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
        foreach (string id in activeSessions.Keys.ToArray())
        {
            if (activeSessions.TryRemove(id, out ActiveSession? session))
            {
                await session.CloseAsync(null, CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    private async ValueTask<NoiseSecureChannel?> AcceptKkReconnectAsync(
        ListenerConnectionContext context,
        Frame firstFrame,
        PairedDeviceRecord matched,
        NoiseMode connectionMode,
        CancellationToken cancellationToken)
    {
        var remotePeer = new PeerKeyInfo(matched.StaticPublicKey, matched.SigningPublicKey);
        NoiseSecureChannel channel = await NoiseSecureChannel.EstablishAsync(
            context.Connection,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = false,
                LocalRole = PeerRole.Pc,
                Mode = connectionMode,
                LocalStatic = localIdentity.StaticKeyPair,
                RemotePeer = remotePeer,
                InitialHandshakeFrame = firstFrame,
                FrameOptions = frameOptions,
                TimeProvider = timeProvider,
            },
            cancellationToken).ConfigureAwait(false);

        // Guard against revocation occurring concurrently with the handshake.
        PairedDeviceRecord? current = await pairStore.GetAsync(channel.PeerDeviceId, cancellationToken).ConfigureAwait(false);
        if (current is null || current.IsRevoked)
        {
            await channel.CloseAsync(
                current is null ? ProtocolErrorCode.AuthFailed : ProtocolErrorCode.DeviceRevoked,
                CancellationToken.None).ConfigureAwait(false);
            await channel.DisposeAsync().ConfigureAwait(false);
            return null;
        }

        // Only release the pre-handshake slot AFTER both Noise KK + hello AND pair-store authorization succeed.
        context.CompleteHandshake();
        return channel;
    }

    private (PairedDeviceRecord? Peer, bool IsRevoked) MatchKkInitiator(
        ReadOnlySpan<byte> msg1Bytes,
        IReadOnlyList<PairedDeviceRecord> peers,
        NoiseMode connectionMode)
    {
        byte[] prologue = FreeReinNoise.Prologue(connectionMode);

        // First check active (non-revoked) paired peers.
        foreach (PairedDeviceRecord peer in peers)
        {
            if (peer.IsRevoked)
            {
                continue;
            }

            if (CanDecryptKkMessage1(msg1Bytes, prologue, peer.StaticPublicKey))
            {
                return (peer, false);
            }
        }

        // If no active peer matched, check revoked peers so a genuine revoked device receives DEVICE_REVOKED.
        // Only the holder of the revoked device's private key can produce a valid AEAD tag for KK msg1.
        foreach (PairedDeviceRecord peer in peers)
        {
            if (!peer.IsRevoked)
            {
                continue;
            }

            if (CanDecryptKkMessage1(msg1Bytes, prologue, peer.StaticPublicKey))
            {
                return (peer, true);
            }
        }

        return (null, false);
    }

    private bool CanDecryptXXpsk3Message1(ReadOnlySpan<byte> msg1Bytes, NoiseMode connectionMode)
    {
        try
        {
            using var probe = new NoiseHandshake(new NoiseHandshakeOptions
            {
                Pattern = NoisePattern.XXpsk3,
                Initiator = false,
                Prologue = FreeReinNoise.Prologue(connectionMode),
                LocalStatic = localIdentity.StaticKeyPair,
                Psk = ProbeDummyPsk,
            });
            byte[] payload = probe.ReadMessage(msg1Bytes);
            return payload.Length == 0;
        }
        catch (NoiseException)
        {
            return false;
        }
    }

    private bool CanDecryptKkMessage1(ReadOnlySpan<byte> msg1Bytes, byte[] prologue, ReadOnlyMemory<byte> remoteStatic)
    {
        try
        {
            using var probe = new NoiseHandshake(new NoiseHandshakeOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = false,
                Prologue = prologue,
                LocalStatic = localIdentity.StaticKeyPair,
                RemoteStatic = remoteStatic.ToArray(),
            });
            byte[] payload = probe.ReadMessage(msg1Bytes);
            return payload.Length == 0;
        }
        catch (NoiseException)
        {
            return false;
        }
    }

    private async Task RunAuthenticatedSessionAsync(NoiseSecureChannel channel, CancellationToken cancellationToken)
    {
        string peerId = channel.PeerDeviceId;
        var session = new ActiveSession(channel);

        // Duplicate connections: newest authenticated session wins; older one is closed with SUPERSEDED.
        ActiveSession? previous = null;
        activeSessions.AddOrUpdate(
            peerId,
            session,
            (_, existing) =>
            {
                previous = existing;
                return session;
            });

        if (previous is not null && !ReferenceEquals(previous, session))
        {
            await previous.CloseAsync(ProtocolErrorCode.Superseded, CancellationToken.None).ConfigureAwait(false);
        }

        onSessionAttached?.Invoke(channel);

        try
        {
            while (!cancellationToken.IsCancellationRequested && !session.IsClosed)
            {
                InnerMessage? msg = await channel.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (msg is null)
                {
                    break;
                }

                // Check revocation before dispatching every message (pairing doc section 6).
                PairedDeviceRecord? current = await pairStore.GetAsync(peerId, cancellationToken).ConfigureAwait(false);
                if (current is null || current.IsRevoked)
                {
                    await session.CloseAsync(ProtocolErrorCode.DeviceRevoked, CancellationToken.None).ConfigureAwait(false);
                    break;
                }

                if (string.Equals(msg.Kind, "ping", StringComparison.Ordinal))
                {
                    using var empty = JsonDocument.Parse("{}");
                    await channel.SendAsync("pong", msg.Corr, empty.RootElement, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (string.Equals(msg.Kind, "pong", StringComparison.Ordinal))
                {
                    continue;
                }

                if (messageRouter is MessageRouter concreteRouter)
                {
                    await concreteRouter.RouteAndReplyAsync(channel, msg, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    RouteOutcome outcome = await messageRouter.RouteAsync(peerId, msg, cancellationToken).ConfigureAwait(false);
                    if (outcome == RouteOutcome.UnsupportedKind)
                    {
                        JsonElement errBody = MessageRouter.CreateErrorBody(ProtocolErrorCode.UnsupportedKind, msg.Corr, retryable: false);
                        await channel.SendAsync("error", msg.Corr, errBody, cancellationToken).ConfigureAwait(false);
                    }
                    else if (outcome == RouteOutcome.NotAuthorized)
                    {
                        JsonElement errBody = MessageRouter.CreateErrorBody(ProtocolErrorCode.NotAuthorized, msg.Corr, retryable: false);
                        await channel.SendAsync("error", msg.Corr, errBody, cancellationToken).ConfigureAwait(false);
                    }
                }
            }
        }
        finally
        {
            // Remove only if we are still the registered session (don't remove a newer superseding session).
            if (activeSessions.TryRemove(new KeyValuePair<string, ActiveSession>(peerId, session)))
            {
                onSessionDetached?.Invoke(peerId);
            }

            if (session.IsClosed)
            {
                // Wait for any concurrent Revoke/Supersede CloseAsync to finish flushing the WebSocket Close frame
                // before returning from HandleConnectionAsync (which disposes the Kestrel WebSocket).
                await session.WaitForCloseAsync().ConfigureAwait(false);
            }
        }
    }

    private sealed class ActiveSession
    {
        private readonly NoiseSecureChannel channel;
        private readonly TaskCompletionSource closeFinished = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int closed;

        public ActiveSession(NoiseSecureChannel channel)
        {
            this.channel = channel;
        }

        public bool IsClosed => Volatile.Read(ref closed) != 0;

        public Task WaitForCloseAsync() => closeFinished.Task;

        public async ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken)
        {
            if (Interlocked.Exchange(ref closed, 1) == 0)
            {
                try
                {
                    await channel.CloseAsync(reason, cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    // Ignore close races during superseding or revocation.
                }
                finally
                {
                    closeFinished.TrySetResult();
                }
            }
            else
            {
                await closeFinished.Task.ConfigureAwait(false);
            }
        }
    }
}

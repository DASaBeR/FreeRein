using System.Security.Cryptography;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Transport;

/// <summary>Information shown on both PC and Mobile screens for human SAS confirmation (pairing doc section 3.2).</summary>
public sealed record SasConfirmationRequest(
    string SasCode,
    string PeerDeviceId,
    string PeerFingerprint,
    string PeerDisplayName,
    string PeerPlatform);

/// <summary>Result of a completed pairing exchange.</summary>
public sealed record PairingCompletion(
    PairedDeviceRecord Peer,
    NoiseSecureChannel Channel,
    SignedPairStatement LocalStatement,
    SignedPairStatement RemoteStatement);

/// <summary>An active PC-side pairing window. <see cref="ToString"/> never exposes the QR secret.</summary>
public sealed class ActivePairingSession
{
    internal ActivePairingSession(string sessionId, string qrUri, DateTimeOffset expiresAt, Action cancel)
    {
        SessionId = sessionId;
        QrUri = qrUri;
        ExpiresAt = expiresAt;
        Cancel = cancel;
    }

    /// <summary>Opaque identifier for this pairing window.</summary>
    public string SessionId { get; }

    /// <summary>The <c>freerein://pair?...</c> URI to render as a QR code. Treat as secret; never log.</summary>
    public string QrUri { get; }

    /// <summary>When this pairing window expires.</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>Cancels this pairing window and zeroes its one-time secret.</summary>
    public Action Cancel { get; }

    /// <inheritdoc />
    public override string ToString() => $"ActivePairingSession ({SessionId}, expires={ExpiresAt:O}, qr=[redacted])";
}

/// <summary>
/// PC-side QR pairing service (pairing doc section 3). QR-only (decision of 2026-12-04):
/// at most one active session per PC, lifetime ≤ 120 s, single-use 32-byte PSK kept only in memory and zeroed
/// after success, failure, cancellation, or expiry, at most 5 handshake attempts per session, mandatory SAS confirmation,
/// and mutual Ed25519-signed <see cref="PairStatement"/> exchange.
/// </summary>
public sealed class QrPairingService : IDisposable
{
    /// <summary>Maximum handshake attempts allowed per pairing session (pairing doc section 3.1).</summary>
    public const int MaxAttemptsPerSession = 5;

    private static readonly TimeSpan StatementSkewTolerance = TimeSpan.FromMinutes(5);

    private readonly DeviceIdentity localIdentity;
    private readonly IPairStore pairStore;
    private readonly TimeProvider timeProvider;
    private readonly NoiseMode mode;
    private readonly FrameCodecOptions frameOptions;
    private readonly object gate = new();
    private SessionState? activeSession;
    private bool disposed;

    /// <summary>Creates a PC-side QR pairing service.</summary>
    public QrPairingService(
        DeviceIdentity localIdentity,
        IPairStore pairStore,
        TimeProvider? timeProvider = null,
        NoiseMode mode = NoiseMode.Direct,
        FrameCodecOptions? frameOptions = null)
    {
        ArgumentNullException.ThrowIfNull(localIdentity);
        ArgumentNullException.ThrowIfNull(pairStore);

        this.localIdentity = localIdentity;
        this.pairStore = pairStore;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.mode = mode;
        this.frameOptions = frameOptions ?? FrameCodecOptions.Default;
    }

    /// <summary>Whether an unexpired pairing session is currently open.</summary>
    public bool HasActiveSession
    {
        get
        {
            lock (gate)
            {
                CleanupExpiredLocked();
                return activeSession is not null;
            }
        }
    }

    /// <summary>
    /// Returns the id and expiry of the currently open pairing window, or <see langword="null"/> when none is open
    /// (never opened, expired, cancelled, or consumed by a successful pairing). Never exposes the secret.
    /// </summary>
    public (string SessionId, DateTimeOffset ExpiresAt)? GetActiveSessionInfo()
    {
        lock (gate)
        {
            CleanupExpiredLocked();
            return activeSession is null ? null : (activeSession.SessionId, activeSession.ExpiresAt);
        }
    }

    /// <summary>Opens a new QR pairing window. Throws <see cref="InvalidOperationException"/> if one is already open.</summary>
    public ActivePairingSession BeginSession(
        IReadOnlyList<string>? lanEndpoints = null,
        string? relayUrl = null,
        string? rendezvousId = null,
        TimeSpan? ttl = null,
        string? relaySpkiPin = null,
        string? relayInvite = null)
    {
        ObjectDisposedException.ThrowIf(disposed, this);

        TimeSpan lifetime = ttl ?? PairingUri.MaxLifetime;
        if (lifetime <= TimeSpan.Zero || lifetime > PairingUri.MaxLifetime)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), $"Pairing lifetime must be between 1 ms and {PairingUri.MaxLifetime.TotalSeconds} s.");
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        DateTimeOffset expiresAt = now + lifetime;
        long expUnix = expiresAt.ToUnixTimeSeconds();
        if (expUnix <= now.ToUnixTimeSeconds())
        {
            expUnix = now.ToUnixTimeSeconds() + 1;
            expiresAt = DateTimeOffset.FromUnixTimeSeconds(expUnix);
        }

        byte[] psk = GC.AllocateArray<byte>(32, pinned: true);
        RandomNumberGenerator.Fill(psk);

        string qrUri;
        try
        {
            using var qrPayload = new PairingQrPayload(
                ProtocolConstants.MajorVersion,
                localIdentity.DeviceId,
                localIdentity.StaticPublicKey.Span,
                localIdentity.SigningPublicKey.Span,
                psk,
                expUnix,
                lanEndpoints,
                relayUrl,
                rendezvousId,
                relaySpkiPin,
                relayInvite);
            qrUri = PairingUri.Encode(qrPayload);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(psk);
            throw;
        }

        string sessionId = Base64Url.Encode(RandomNumberGenerator.GetBytes(12));
        var state = new SessionState(sessionId, psk, expiresAt);

        lock (gate)
        {
            CleanupExpiredLocked();
            if (activeSession is not null)
            {
                state.Burn();
                throw new InvalidOperationException("A pairing session is already active on this PC.");
            }

            activeSession = state;
        }

        return new ActivePairingSession(sessionId, qrUri, expiresAt, () => BurnSession(state));
    }

    /// <summary>Cancels any active pairing session and zeroes its secret.</summary>
    public void CancelActiveSession()
    {
        lock (gate)
        {
            if (activeSession is not null)
            {
                activeSession.Burn();
                activeSession = null;
            }
        }
    }

    /// <summary>
    /// Handles an incoming XXpsk3 pairing connection on <paramref name="transport"/>.
    /// </summary>
    public async ValueTask<PairingCompletion> AcceptPairingAsync(
        ITransportConnection transport,
        Frame? initialHandshakeFrame,
        Func<SasConfirmationRequest, CancellationToken, ValueTask<bool>> confirmSasAsync,
        Action? onNoiseHandshakeAuthenticated = null,
        NoiseMode? modeOverride = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(confirmSasAsync);
        NoiseMode effectiveMode = modeOverride ?? mode;

        SessionState? session;
        byte[]? pskCopy = null;
        DateTimeOffset expiresAt;
        ProtocolErrorCode? rejectCode = null;

        lock (gate)
        {
            CleanupExpiredLocked();
            session = activeSession;
            if (session is null)
            {
                rejectCode = ProtocolErrorCode.PairingExpired;
                expiresAt = default;
            }
            else if (session.Attempts >= MaxAttemptsPerSession)
            {
                session.Burn();
                activeSession = null;
                rejectCode = ProtocolErrorCode.PairingExpired;
                expiresAt = default;
            }
            else
            {
                session.Attempts++;
                pskCopy = session.CopyPsk();
                expiresAt = session.ExpiresAt;
            }
        }

        if (rejectCode is not null || session is null || pskCopy is null)
        {
            await transport.CloseAsync(rejectCode ?? ProtocolErrorCode.PairingExpired, CancellationToken.None).ConfigureAwait(false);
            throw new ProtocolException(new ProtocolError(rejectCode ?? ProtocolErrorCode.PairingExpired, "no active pairing session"));
        }

        PairingMessage3Payload? mobileMetadata = null;
        NoiseSecureChannel? channel = null;

        try
        {
            try
            {
                channel = await NoiseSecureChannel.EstablishAsync(
                    transport,
                    new SecureChannelOptions
                    {
                        Pattern = NoisePattern.XXpsk3,
                        Initiator = false,
                        LocalRole = PeerRole.Pc,
                        Mode = effectiveMode,
                        LocalStatic = localIdentity.StaticKeyPair,
                        Psk = pskCopy,
                        InitialHandshakeFrame = initialHandshakeFrame,
                        FrameOptions = frameOptions,
                        TimeProvider = timeProvider,
                        PairingPeerResolver = (remoteStatic, msg3Payload) =>
                        {
                            if (!PairingMessage3Payload.TryDecode(msg3Payload.Span, out PairingMessage3Payload? parsed, out _))
                            {
                                return null;
                            }

                            mobileMetadata = parsed;
                            return new PeerKeyInfo(remoteStatic, parsed!.SigningPublicKey);
                        },
                    },
                    cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // If this was the 5th attempt, burn the session immediately.
                lock (gate)
                {
                    if (ReferenceEquals(activeSession, session) && session.Attempts >= MaxAttemptsPerSession)
                    {
                        session.Burn();
                        activeSession = null;
                    }
                }

                throw;
            }

            // Peer proved knowledge of the 32-byte PSK. Disarm the 10 s pre-handshake timer if caller provided a callback,
            // and bound human SAS confirmation + pair.confirm to the remaining pairing window lifetime.
            onNoiseHandshakeAuthenticated?.Invoke();

            TimeSpan remaining = expiresAt - timeProvider.GetUtcNow();
            if (remaining <= TimeSpan.Zero)
            {
                BurnSession(session);
                await channel.CloseAsync(ProtocolErrorCode.PairingExpired, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.PairingExpired, "pairing session expired"));
            }

            using var confirmTimeoutCts = new CancellationTokenSource(remaining, timeProvider);
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, confirmTimeoutCts.Token);
            CancellationToken confirmToken = linkedCts.Token;

            string sas = FreeReinNoise.ComputeSas(channel.HandshakeHash.Span);
            (_, string peerFingerprint) = DeviceIdentity.ComputeIds(
                channel.RemotePeer.StaticPublicKey.Span,
                channel.RemotePeer.SigningPublicKey.Span);

            var sasRequest = new SasConfirmationRequest(
                sas,
                channel.PeerDeviceId,
                peerFingerprint,
                mobileMetadata!.DeviceName,
                mobileMetadata.Platform);

            bool approved;
            try
            {
                approved = await confirmSasAsync(sasRequest, confirmToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (confirmTimeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                BurnSession(session);
                await channel.CloseAsync(ProtocolErrorCode.PairingExpired, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.PairingExpired, "pairing confirmation timed out"));
            }

            if (!approved)
            {
                BurnSession(session);
                await channel.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "pairing rejected by user"));
            }

            // Verify session was not cancelled or expired while waiting for SAS confirmation.
            if (!IsSessionStillActive(session))
            {
                await channel.CloseAsync(ProtocolErrorCode.PairingExpired, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.PairingExpired, "pairing session is no longer active"));
            }

            DateTimeOffset pairedAt = timeProvider.GetUtcNow();
            var statement = new PairStatement(
                ProtocolConstants.MajorVersion,
                localIdentity.DeviceId,
                channel.PeerDeviceId,
                channel.HandshakeHash,
                pairedAt.ToUnixTimeSeconds());
            SignedPairStatement pcSigned = PairStatementCodec.Sign(localIdentity, statement);

            JsonElement pcConfirmBody = PairStatementCodec.ToConfirmBody(pcSigned);
            await channel.SendAsync("pair.confirm", null, pcConfirmBody, confirmToken).ConfigureAwait(false);

            InnerMessage? remoteConfirmMsg = await channel.ReceiveAsync(confirmToken).ConfigureAwait(false);
            if (remoteConfirmMsg is null || !string.Equals(remoteConfirmMsg.Kind, "pair.confirm", StringComparison.Ordinal))
            {
                BurnSession(session);
                await channel.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "expected pair.confirm from mobile"));
            }

            if (!PairStatementCodec.TryParseConfirmBody(remoteConfirmMsg.Body, out SignedPairStatement? mobileSigned, out ProtocolError parseError))
            {
                BurnSession(session);
                await channel.CloseAsync(parseError.Code, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(parseError);
            }

            if (!VerifyPeerStatement(mobileSigned!, statement, channel.RemotePeer.SigningPublicKey.Span, pairedAt))
            {
                BurnSession(session);
                await channel.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "mobile pair.confirm verification failed"));
            }

            // Atomically consume (burn) the single-use pairing session before storing the peer.
            if (!ConsumeSession(session))
            {
                await channel.CloseAsync(ProtocolErrorCode.PairingExpired, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.PairingExpired, "pairing secret already used or expired"));
            }

            var peerRecord = new PairedDeviceRecord(
                channel.PeerDeviceId,
                channel.RemotePeer.StaticPublicKey,
                channel.RemotePeer.SigningPublicKey,
                mobileMetadata.DeviceName,
                mobileMetadata.Platform,
                pairedAt,
                isRevoked: false);

            await pairStore.UpsertAsync(peerRecord, cancellationToken).ConfigureAwait(false);

            NoiseSecureChannel resultChannel = channel;
            channel = null; // Ownership transferred to caller
            return new PairingCompletion(peerRecord, resultChannel, pcSigned, mobileSigned!);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pskCopy);
            if (channel is not null)
            {
                await channel.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            CancelActiveSession();
        }
    }

    private static bool VerifyPeerStatement(
        SignedPairStatement signed,
        PairStatement expected,
        ReadOnlySpan<byte> peerSigningPublicKey,
        DateTimeOffset now)
    {
        PairStatement s = signed.Statement;
        if (s.Version != expected.Version ||
            !string.Equals(s.DeviceA, expected.DeviceA, StringComparison.Ordinal) ||
            !string.Equals(s.DeviceB, expected.DeviceB, StringComparison.Ordinal) ||
            !CryptographicOperations.FixedTimeEquals(s.HandshakeHash.Span, expected.HandshakeHash.Span))
        {
            return false;
        }

        long skew = Math.Abs(s.IssuedAtUnixSeconds - now.ToUnixTimeSeconds());
        if (skew > (long)StatementSkewTolerance.TotalSeconds)
        {
            return false;
        }

        return PairStatementCodec.Verify(peerSigningPublicKey, signed);
    }

    private void CleanupExpiredLocked()
    {
        if (activeSession is not null && timeProvider.GetUtcNow() >= activeSession.ExpiresAt)
        {
            activeSession.Burn();
            activeSession = null;
        }
    }

    private bool IsSessionStillActive(SessionState session)
    {
        lock (gate)
        {
            CleanupExpiredLocked();
            return ReferenceEquals(activeSession, session);
        }
    }

    private bool ConsumeSession(SessionState session)
    {
        lock (gate)
        {
            CleanupExpiredLocked();
            if (!ReferenceEquals(activeSession, session))
            {
                return false;
            }

            session.Burn();
            activeSession = null;
            return true;
        }
    }

    private void BurnSession(SessionState session)
    {
        lock (gate)
        {
            if (ReferenceEquals(activeSession, session))
            {
                activeSession = null;
            }

            session.Burn();
        }
    }

    private sealed class SessionState
    {
        private readonly byte[] psk;
        private bool burned;

        public SessionState(string sessionId, byte[] pinnedPsk, DateTimeOffset expiresAt)
        {
            SessionId = sessionId;
            psk = pinnedPsk;
            ExpiresAt = expiresAt;
        }

        public string SessionId { get; }

        public DateTimeOffset ExpiresAt { get; }

        public int Attempts { get; set; }

        public byte[] CopyPsk()
        {
            if (burned)
            {
                throw new InvalidOperationException("Pairing secret has been burned.");
            }

            byte[] copy = GC.AllocateArray<byte>(32, pinned: true);
            psk.CopyTo(copy, 0);
            return copy;
        }

        public void Burn()
        {
            if (!burned)
            {
                CryptographicOperations.ZeroMemory(psk);
                burned = true;
            }
        }
    }
}

/// <summary>
/// Mobile-side QR pairing client (used by in-process integration tests and .NET clients).
/// </summary>
public static class PairingClient
{
    private static readonly TimeSpan StatementSkewTolerance = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Executes the Mobile half of QR pairing over <paramref name="transport"/>:
    /// parses the QR URI, pins the PC static key during XXpsk3, confirms SAS, verifies the PC's signed
    /// <see cref="PairStatement"/>, and sends back the Mobile's signed <see cref="PairStatement"/>.
    /// </summary>
    public static async ValueTask<PairingCompletion> PairAsync(
        ITransportConnection transport,
        DeviceIdentity mobileIdentity,
        string deviceName,
        string platform,
        string qrUri,
        Func<SasConfirmationRequest, CancellationToken, ValueTask<bool>> confirmSasAsync,
        NoiseMode mode = NoiseMode.Direct,
        TimeProvider? timeProvider = null,
        FrameCodecOptions? frameOptions = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(mobileIdentity);
        ArgumentNullException.ThrowIfNull(confirmSasAsync);
        timeProvider ??= TimeProvider.System;
        frameOptions ??= FrameCodecOptions.Default;

        if (!PairingUri.TryParse(qrUri, timeProvider, out PairingQrPayload? qr, out ProtocolError parseError))
        {
            await transport.CloseAsync(parseError.Code, CancellationToken.None).ConfigureAwait(false);
            throw new ProtocolException(parseError);
        }

        using PairingQrPayload qrOwned = qr!;
        byte[] psk = qrOwned.CopyPsk();
        NoiseSecureChannel? channel = null;

        try
        {
            var msg3Payload = new PairingMessage3Payload(deviceName, mobileIdentity.SigningPublicKey, platform);
            var pcPeer = new PeerKeyInfo(qrOwned.PcStaticPublicKey, qrOwned.PcSigningPublicKey);

            channel = await NoiseSecureChannel.EstablishAsync(
                transport,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.XXpsk3,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    Mode = mode,
                    LocalStatic = mobileIdentity.StaticKeyPair,
                    RemotePeer = pcPeer,
                    Psk = psk,
                    XXpsk3Message3Payload = msg3Payload.Encode(),
                    DestinationId = mode == NoiseMode.Relay ? qrOwned.RendezvousId : null,
                    FrameOptions = frameOptions,
                    TimeProvider = timeProvider,
                },
                cancellationToken).ConfigureAwait(false);

            string sas = FreeReinNoise.ComputeSas(channel.HandshakeHash.Span);
            (_, string pcFingerprint) = DeviceIdentity.ComputeIds(
                qrOwned.PcStaticPublicKey.Span,
                qrOwned.PcSigningPublicKey.Span);

            bool approved = await confirmSasAsync(
                new SasConfirmationRequest(sas, qrOwned.PcDeviceId, pcFingerprint, "PC", "windows"),
                cancellationToken).ConfigureAwait(false);

            if (!approved)
            {
                await channel.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "pairing rejected by mobile user"));
            }

            InnerMessage? pcConfirmMsg = await channel.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (pcConfirmMsg is null || !string.Equals(pcConfirmMsg.Kind, "pair.confirm", StringComparison.Ordinal))
            {
                await channel.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "expected pair.confirm from PC"));
            }

            if (!PairStatementCodec.TryParseConfirmBody(pcConfirmMsg.Body, out SignedPairStatement? pcSigned, out ProtocolError bodyError))
            {
                await channel.CloseAsync(bodyError.Code, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(bodyError);
            }

            DateTimeOffset now = timeProvider.GetUtcNow();
            PairStatement s = pcSigned!.Statement;
            bool validStatement =
                s.Version == ProtocolConstants.MajorVersion &&
                string.Equals(s.DeviceA, qrOwned.PcDeviceId, StringComparison.Ordinal) &&
                string.Equals(s.DeviceB, mobileIdentity.DeviceId, StringComparison.Ordinal) &&
                CryptographicOperations.FixedTimeEquals(s.HandshakeHash.Span, channel.HandshakeHash.Span) &&
                Math.Abs(s.IssuedAtUnixSeconds - now.ToUnixTimeSeconds()) <= (long)StatementSkewTolerance.TotalSeconds &&
                PairStatementCodec.Verify(qrOwned.PcSigningPublicKey.Span, pcSigned);

            if (!validStatement)
            {
                await channel.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "PC pair.confirm verification failed"));
            }

            SignedPairStatement mobileSigned = PairStatementCodec.Sign(mobileIdentity, s);
            await channel.SendAsync("pair.confirm", null, PairStatementCodec.ToConfirmBody(mobileSigned), cancellationToken).ConfigureAwait(false);

            var pcRecord = new PairedDeviceRecord(
                qrOwned.PcDeviceId,
                qrOwned.PcStaticPublicKey,
                qrOwned.PcSigningPublicKey,
                "PC",
                "windows",
                now,
                isRevoked: false);

            NoiseSecureChannel resultChannel = channel;
            channel = null;
            return new PairingCompletion(pcRecord, resultChannel, mobileSigned, pcSigned);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
            if (channel is not null)
            {
                await channel.DisposeAsync().ConfigureAwait(false);
            }
        }
    }
}


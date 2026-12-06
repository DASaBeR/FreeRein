using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Transport;

/// <summary>Public keys of a known peer, used to authenticate a Noise session and derive its device ID.</summary>
public sealed record PeerKeyInfo
{
    /// <summary>Creates a peer key record, validating 32-byte X25519 and Ed25519 public keys.</summary>
    public PeerKeyInfo(ReadOnlyMemory<byte> staticPublicKey, ReadOnlyMemory<byte> signingPublicKey)
    {
        if (staticPublicKey.Length != NoiseConstants.DhLength)
        {
            throw new ArgumentException("X25519 static public key must be 32 bytes", nameof(staticPublicKey));
        }

        if (signingPublicKey.Length != 32)
        {
            throw new ArgumentException("Ed25519 signing public key must be 32 bytes", nameof(signingPublicKey));
        }

        StaticPublicKey = staticPublicKey.ToArray();
        SigningPublicKey = signingPublicKey.ToArray();
    }

    /// <summary>The peer's 32-byte X25519 static public key.</summary>
    public ReadOnlyMemory<byte> StaticPublicKey { get; }

    /// <summary>The peer's 32-byte Ed25519 signing public key.</summary>
    public ReadOnlyMemory<byte> SigningPublicKey { get; }

    /// <inheritdoc />
    public override string ToString() => $"PeerKeyInfo ({DeviceIdentity.ComputeIds(StaticPublicKey.Span, SigningPublicKey.Span).DeviceId})";
}

/// <summary>Configuration for establishing a <see cref="NoiseSecureChannel"/>.</summary>
public sealed class SecureChannelOptions
{
    /// <summary>Handshake pattern (<see cref="NoisePattern.KK"/> for paired reconnects, <see cref="NoisePattern.XXpsk3"/> for pairing).</summary>
    public required NoisePattern Pattern { get; init; }

    /// <summary><see langword="true"/> for the Noise initiator.</summary>
    public required bool Initiator { get; init; }

    /// <summary>Protocol role of this endpoint (<see cref="PeerRole.Mobile"/> or <see cref="PeerRole.Pc"/>).</summary>
    public required PeerRole LocalRole { get; init; }

    /// <summary>Connection mode bound into the Noise prologue. Default <see cref="NoiseMode.Direct"/>.</summary>
    public NoiseMode Mode { get; init; } = NoiseMode.Direct;

    /// <summary>This device's X25519 static key pair (not disposed by the channel).</summary>
    public required NoiseKeyPair LocalStatic { get; init; }

    /// <summary>Expected peer public keys (required for <see cref="NoisePattern.KK"/> and for pinned <see cref="NoisePattern.XXpsk3"/>).</summary>
    public PeerKeyInfo? RemotePeer { get; init; }

    /// <summary>Optional resolver for XXpsk3 responder to look up the peer's signing key by authenticated X25519 static key.</summary>
    public Func<ReadOnlyMemory<byte>, PeerKeyInfo?>? PeerResolver { get; init; }

    /// <summary>
    /// Optional resolver for XXpsk3 responder that receives both the authenticated X25519 static key and the decrypted
    /// message 3 payload (Mobile pairing data). Takes precedence over <see cref="PeerResolver"/> when set.
    /// </summary>
    public Func<ReadOnlyMemory<byte>, ReadOnlyMemory<byte>, PeerKeyInfo?>? PairingPeerResolver { get; init; }

    /// <summary>
    /// Optional pre-read first <c>hs</c> frame for responders that inspect the first frame before selecting XXpsk3 vs KK.
    /// </summary>
    public Frame? InitialHandshakeFrame { get; init; }

    /// <summary>32-byte pre-shared key (required for <see cref="NoisePattern.XXpsk3"/>, null for <see cref="NoisePattern.KK"/>).</summary>
    public byte[]? Psk { get; init; }

    /// <summary>Optional XXpsk3 message 3 payload (Mobile pairing data). Must be empty for all other messages.</summary>
    public ReadOnlyMemory<byte> XXpsk3Message3Payload { get; init; }

    /// <summary>Optional destination ID placed in outer headers (Mode C Relay).</summary>
    public string? DestinationId { get; init; }

    /// <summary>Highest minor protocol version spoken locally. Default <see cref="ProtocolConstants.MinorVersion"/>.</summary>
    public int LocalMinorVersion { get; init; } = ProtocolConstants.MinorVersion;

    /// <summary>Lowest peer minor protocol version accepted locally. Default 0.</summary>
    public int MinimumMinorVersion { get; init; }

    /// <summary>Initial outbound sequence number (must be >= 0). Default 1.</summary>
    public ulong InitialSendSeq { get; init; } = 1;

    /// <summary>Handshake timeout (includes Noise handshake and <c>hello</c>/<c>hello.ack</c>). Default 10 s (protocol doc section 3).</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Rekey policy for the transport session. Default 10,000 messages or 30 minutes.</summary>
    public RekeyPolicy RekeyPolicy { get; init; } = RekeyPolicy.Default;

    /// <summary>Frame codec options (controls <see cref="FrameCodecOptions.MaxFrameBytes"/>).</summary>
    public FrameCodecOptions FrameOptions { get; init; } = FrameCodecOptions.Default;

    /// <summary>Time provider for handshake timeout, timestamps, and rekey age.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Whether disposing/closing the channel also closes the underlying <see cref="ITransportConnection"/>. Default <see langword="true"/>.</summary>
    public bool OwnsTransport { get; init; } = true;
}

/// <summary>
/// Authenticated, encrypted <see cref="ISecureChannel"/> over an <see cref="ITransportConnection"/>.
/// Frames handshake (<c>hs</c>) and data (<c>d</c>) messages via <see cref="FrameCodec"/>, binds associated data via
/// <see cref="FrameCodec.EncodeAssociatedData"/>, enforces empty handshake payloads (except XXpsk3 message 3), negotiates
/// minor version via <c>hello</c>/<c>hello.ack</c>, handles automatic rekeying, and fails closed on any cryptographic or
/// structural error.
/// </summary>
public sealed class NoiseSecureChannel : ISecureChannel
{
    private readonly ITransportConnection transport;
    private readonly SecureChannelOptions options;
    private readonly NoiseTransportSession session;
    private readonly string channelId;
    private readonly string? destinationId;
    private readonly SemaphoreSlim sendLock = new(1, 1);
    private readonly SemaphoreSlim receiveLock = new(1, 1);
    private readonly object closeGate = new();
    private ulong nextSendSeq;
    private ulong? lastReceivedSeq;
    private ChannelCloseReason? closeReason;
    private bool closed;
    private bool disposed;

    private NoiseSecureChannel(
        ITransportConnection transport,
        SecureChannelOptions options,
        NoiseTransportSession session,
        string channelId,
        string? destinationId,
        string peerDeviceId,
        PeerKeyInfo remotePeer,
        byte[] handshakeHash,
        byte[] receivedMessage3Payload,
        int? negotiatedMinorVersion)
    {
        this.transport = transport;
        this.options = options;
        this.session = session;
        this.channelId = channelId;
        this.destinationId = destinationId;
        PeerDeviceId = peerDeviceId;
        RemotePeer = remotePeer;
        HandshakeHash = handshakeHash;
        ReceivedXXpsk3Message3Payload = receivedMessage3Payload;
        NegotiatedMinorVersion = negotiatedMinorVersion;
        nextSendSeq = options.InitialSendSeq;
    }

    /// <inheritdoc />
    public string PeerDeviceId { get; }

    /// <summary>The authenticated peer's public keys.</summary>
    public PeerKeyInfo RemotePeer { get; }

    /// <summary>The 32-byte Noise handshake hash (used for SAS and PairStatement binding).</summary>
    public ReadOnlyMemory<byte> HandshakeHash { get; }

    /// <summary>The decrypted XXpsk3 message 3 payload received by the responder (empty for KK or initiator).</summary>
    public ReadOnlyMemory<byte> ReceivedXXpsk3Message3Payload { get; }

    /// <inheritdoc />
    public int? NegotiatedMinorVersion { get; private set; }

    /// <inheritdoc />
    public ChannelCloseReason? CloseReason
    {
        get
        {
            lock (closeGate)
            {
                return closeReason;
            }
        }
    }

    /// <summary>
    /// Performs the Noise handshake and <c>hello</c>/<c>hello.ack</c> exchange over <paramref name="transport"/> within
    /// <see cref="SecureChannelOptions.HandshakeTimeout"/> and returns an established <see cref="NoiseSecureChannel"/>.
    /// </summary>
    public static async ValueTask<NoiseSecureChannel> EstablishAsync(
        ITransportConnection transport,
        SecureChannelOptions options,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.LocalStatic);

        if (options.HandshakeTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "HandshakeTimeout must be positive");
        }

        if (options.Pattern == NoisePattern.KK && options.RemotePeer is null)
        {
            throw new ArgumentException("KK requires RemotePeer public keys", nameof(options));
        }

        if (!options.XXpsk3Message3Payload.IsEmpty && (options.Pattern != NoisePattern.XXpsk3 || !options.Initiator))
        {
            throw new ArgumentException("Only the XXpsk3 initiator may send a handshake payload (in message 3)", nameof(options));
        }

        using var handshakeTimeoutCts = new CancellationTokenSource(options.HandshakeTimeout, options.TimeProvider);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, handshakeTimeoutCts.Token);
        CancellationToken hsToken = linkedCts.Token;

        byte[] prologue = FreeReinNoise.Prologue(options.Mode);
        using var handshake = new NoiseHandshake(new NoiseHandshakeOptions
        {
            Pattern = options.Pattern,
            Initiator = options.Initiator,
            Prologue = prologue,
            LocalStatic = options.LocalStatic,
            RemoteStatic = options.RemotePeer?.StaticPublicKey.ToArray(),
            Psk = options.Psk,
        });

        string? channelId = options.Initiator ? GenerateIdentifier16() : null;
        string? destinationId = options.DestinationId;
        int messageIndex = 0;
        Frame? pendingInitialFrame = options.InitialHandshakeFrame;
        byte[] receivedMessage3Payload = [];

        try
        {
            while (!handshake.IsFinished)
            {
                if (handshake.IsMyTurn)
                {
                    bool allowPayload = options.Pattern == NoisePattern.XXpsk3 && messageIndex == 2;
                    ReadOnlySpan<byte> payload = allowPayload ? options.XXpsk3Message3Payload.Span : ReadOnlySpan<byte>.Empty;
                    byte[] msgBytes = handshake.WriteMessage(payload);
                    messageIndex++;

                    var header = new OuterHeader
                    {
                        Type = FrameType.Handshake,
                        Dst = destinationId,
                        Channel = channelId!,
                        Id = GenerateIdentifier16(),
                    };

                    if (!FrameCodec.TryEncode(header, msgBytes, options.FrameOptions, out byte[]? encoded, out ProtocolError encodeError))
                    {
                        await CloseTransportAsync(transport, encodeError.Code, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
                        throw new ProtocolException(encodeError);
                    }

                    await transport.SendAsync(encoded, hsToken).ConfigureAwait(false);
                }
                else
                {
                    Frame frame;
                    if (pendingInitialFrame is { } initial)
                    {
                        frame = initial;
                        pendingInitialFrame = null;
                    }
                    else
                    {
                        byte[]? raw = await transport.ReceiveAsync(hsToken).ConfigureAwait(false);
                        if (raw is null)
                        {
                            ProtocolErrorCode code = GetTransportCloseError(transport) ?? ProtocolErrorCode.AuthFailed;
                            await CloseTransportAsync(transport, code, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
                            throw new ProtocolException(new ProtocolError(code, "transport closed during handshake"));
                        }

                        if (!FrameCodec.TryDecode(raw, options.FrameOptions, out frame, out ProtocolError decodeError))
                        {
                            await CloseTransportAsync(transport, decodeError.Code, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
                            throw new ProtocolException(decodeError);
                        }
                    }

                    if (frame.Header.Type != FrameType.Handshake)
                    {
                        await CloseTransportAsync(transport, ProtocolErrorCode.MalformedFrame, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
                        throw new ProtocolException(new ProtocolError(ProtocolErrorCode.MalformedFrame, "expected handshake frame"));
                    }

                    if (channelId is null)
                    {
                        channelId = frame.Header.Channel!;
                    }
                    else if (!string.Equals(channelId, frame.Header.Channel, StringComparison.Ordinal))
                    {
                        await CloseTransportAsync(transport, ProtocolErrorCode.MalformedFrame, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
                        throw new ProtocolException(new ProtocolError(ProtocolErrorCode.MalformedFrame, "mismatched channel id during handshake"));
                    }

                    if (destinationId is null && options.Mode == NoiseMode.Relay && !string.IsNullOrEmpty(frame.Header.Src))
                    {
                        destinationId = frame.Header.Src;
                    }

                    bool isXXpsk3Msg3 = options.Pattern == NoisePattern.XXpsk3 && messageIndex == 2;
                    byte[] payload = handshake.ReadMessage(frame.Body.Span);
                    messageIndex++;

                    if (!isXXpsk3Msg3 && payload.Length != 0)
                    {
                        await CloseTransportAsync(transport, ProtocolErrorCode.AuthFailed, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
                        throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "unexpected non-empty handshake payload"));
                    }

                    if (isXXpsk3Msg3)
                    {
                        receivedMessage3Payload = payload;
                    }
                }
            }

            NoiseHandshakeResult result = handshake.Complete();
            PeerKeyInfo? peerInfo;
            try
            {
                peerInfo = options.RemotePeer
                    ?? (options.PairingPeerResolver is not null
                        ? options.PairingPeerResolver(result.RemoteStatic, receivedMessage3Payload)
                        : options.PeerResolver?.Invoke(result.RemoteStatic));
            }
            catch (Exception)
            {
                result.Dispose();
                await CloseTransportAsync(transport, ProtocolErrorCode.AuthFailed, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "peer authorization failed"));
            }

            if (peerInfo is null || !CryptographicOperations.FixedTimeEquals(result.RemoteStatic.Span, peerInfo.StaticPublicKey.Span))
            {
                result.Dispose();
                await CloseTransportAsync(transport, ProtocolErrorCode.AuthFailed, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "peer static key could not be verified"));
            }

            byte[] handshakeHash = result.HandshakeHash.ToArray();
            (string peerDeviceId, _) = DeviceIdentity.ComputeIds(result.RemoteStatic.Span, peerInfo.SigningPublicKey.Span);
            var session = new NoiseTransportSession(result, options.RekeyPolicy, options.TimeProvider);
            var channel = new NoiseSecureChannel(
                transport,
                options,
                session,
                channelId!,
                destinationId,
                peerDeviceId,
                peerInfo,
                handshakeHash,
                receivedMessage3Payload,
                negotiatedMinorVersion: null);
            try
            {
                int agreedMinor = await channel.NegotiateHelloAsync(hsToken).ConfigureAwait(false);
                channel.NegotiatedMinorVersion = agreedMinor;
                return channel;
            }
            catch
            {
                await channel.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        catch (OperationCanceledException) when (handshakeTimeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            await CloseTransportAsync(transport, ProtocolErrorCode.AuthFailed, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
            throw new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "handshake timed out"));
        }
        catch (NoiseException ex)
        {
            ProtocolErrorCode mapped = MapHandshakeFailure(ex.Failure);
            await CloseTransportAsync(transport, mapped, options.OwnsTransport, CancellationToken.None).ConfigureAwait(false);
            throw new ProtocolException(new ProtocolError(mapped, ex.Message));
        }
    }

    /// <inheritdoc />
    public async ValueTask<ulong> SendAsync(string kind, string? corr, JsonElement body, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);

        await sendLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureOpen();

            if (session.IsSendRekeyDue && !string.Equals(kind, "rekey", StringComparison.Ordinal))
            {
                await SendRekeyLockedAsync(cancellationToken).ConfigureAwait(false);
            }

            return await SendInnerLockedAsync(kind, corr, body, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            sendLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<InnerMessage?> ReceiveAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);

        await receiveLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (true)
            {
                if (IsClosed)
                {
                    return null;
                }

                byte[]? raw = await transport.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (raw is null)
                {
                    ProtocolErrorCode? peerCode = GetTransportCloseError(transport);
                    await CloseInternalAsync(peerCode, byPeer: true, notifyPeer: false, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                if (!FrameCodec.TryDecode(raw, options.FrameOptions, out Frame frame, out ProtocolError decodeError))
                {
                    await CloseInternalAsync(decodeError.Code, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                if (frame.Header.Type != FrameType.Data || !string.Equals(frame.Header.Channel, channelId, StringComparison.Ordinal))
                {
                    await CloseInternalAsync(ProtocolErrorCode.MalformedFrame, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                byte[] ad = FrameCodec.EncodeAssociatedData(frame.Header);
                byte[] plaintext;
                try
                {
                    plaintext = session.Decrypt(ad, frame.Body.Span);
                }
                catch (NoiseException ex)
                {
                    ProtocolErrorCode mapped = MapTransportFailure(ex.Failure);
                    await CloseInternalAsync(mapped, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                if (!InnerMessageCodec.TryDecode(plaintext, options.LocalRole, out InnerMessage? msg, out ProtocolError innerError))
                {
                    if (innerError.Code is ProtocolErrorCode.UnsupportedKind or ProtocolErrorCode.InvalidMessage)
                    {
                        await TrySendProtocolErrorAsync(innerError.Code, corr: null, retryable: false, cancellationToken).ConfigureAwait(false);
                        continue;
                    }

                    await CloseInternalAsync(innerError.Code, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                if (lastReceivedSeq.HasValue && msg.Seq <= lastReceivedSeq.Value)
                {
                    await CloseInternalAsync(ProtocolErrorCode.InvalidMessage, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                lastReceivedSeq = msg.Seq;

                if (string.Equals(msg.Kind, "rekey", StringComparison.Ordinal))
                {
                    session.RekeyReceive();
                    continue;
                }

                return msg;
            }
        }
        finally
        {
            receiveLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask RekeyAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);

        await sendLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureOpen();
            await SendRekeyLockedAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            sendLock.Release();
        }
    }

    /// <inheritdoc />
    public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken) =>
        CloseInternalAsync(reason, byPeer: false, notifyPeer: true, cancellationToken);

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        await CloseInternalAsync(null, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
        if (options.OwnsTransport)
        {
            await transport.DisposeAsync().ConfigureAwait(false);
        }

        sendLock.Dispose();
        receiveLock.Dispose();
    }

    private async ValueTask<int> NegotiateHelloAsync(CancellationToken cancellationToken)
    {
        using JsonDocument emptyHelloBody = JsonDocument.Parse(
            $"{{\"minor\":{options.LocalMinorVersion}}}");

        if (options.Initiator)
        {
            await SendAsync("hello", null, emptyHelloBody.RootElement, cancellationToken).ConfigureAwait(false);
            InnerMessage? ack = await ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (ack is null)
            {
                ProtocolErrorCode code = CloseReason?.Code ?? ProtocolErrorCode.MalformedFrame;
                await CloseInternalAsync(code, byPeer: true, notifyPeer: false, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(code, "channel closed before hello.ack"));
            }

            if (!string.Equals(ack.Kind, "hello.ack", StringComparison.Ordinal))
            {
                await CloseInternalAsync(ProtocolErrorCode.MalformedFrame, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.MalformedFrame, "expected hello.ack"));
            }

            int remoteMinor = ReadMinor(ack.Body);
            if (!VersionNegotiator.TryNegotiate(options.LocalMinorVersion, options.MinimumMinorVersion, remoteMinor, out int agreed, out ProtocolError error))
            {
                await CloseInternalAsync(error.Code, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(error);
            }

            return agreed;
        }
        else
        {
            InnerMessage? hello = await ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (hello is null)
            {
                ProtocolErrorCode code = CloseReason?.Code ?? ProtocolErrorCode.MalformedFrame;
                await CloseInternalAsync(code, byPeer: true, notifyPeer: false, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(code, "channel closed before hello"));
            }

            if (!string.Equals(hello.Kind, "hello", StringComparison.Ordinal))
            {
                await CloseInternalAsync(ProtocolErrorCode.MalformedFrame, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.MalformedFrame, "expected hello"));
            }

            int remoteMinor = ReadMinor(hello.Body);
            if (!VersionNegotiator.TryNegotiate(options.LocalMinorVersion, options.MinimumMinorVersion, remoteMinor, out int agreed, out ProtocolError error))
            {
                await CloseInternalAsync(error.Code, byPeer: false, notifyPeer: true, CancellationToken.None).ConfigureAwait(false);
                throw new ProtocolException(error);
            }

            using JsonDocument ackBody = JsonDocument.Parse($"{{\"minor\":{agreed}}}");
            await SendAsync("hello.ack", hello.Corr, ackBody.RootElement, cancellationToken).ConfigureAwait(false);
            return agreed;
        }
    }

    /// <summary>
    /// Reads <c>minor</c> from a validated <c>hello</c> or <c>hello.ack</c>. The schema allows any unsigned integer, so a value
    /// above <see cref="int.MaxValue"/> must not throw (<c>GetInt32</c> would raise <see cref="FormatException"/> and bypass the
    /// protocol error path): it just means a newer peer, so it is clamped, and negotiation then picks the local minor.
    /// </summary>
    internal static int ReadMinor(JsonElement body) =>
        body.GetProperty("minor").TryGetInt32(out int minor) ? minor : int.MaxValue;

    private async ValueTask SendRekeyLockedAsync(CancellationToken cancellationToken)
    {
        using JsonDocument emptyBody = JsonDocument.Parse("{}");
        await SendInnerLockedAsync("rekey", null, emptyBody.RootElement, cancellationToken).ConfigureAwait(false);
        session.RekeySend();
    }

    private async ValueTask<ulong> SendInnerLockedAsync(string kind, string? corr, JsonElement body, CancellationToken cancellationToken)
    {
        ulong seq = nextSendSeq;
        long ts = options.TimeProvider.GetUtcNow().ToUnixTimeMilliseconds();
        var message = new InnerMessage(seq, ts, kind, corr, body);

        if (!InnerMessageCodec.TryEncode(message, options.LocalRole, out byte[]? plaintext, out ProtocolError innerError))
        {
            throw new ProtocolException(innerError);
        }

        var header = new OuterHeader
        {
            Type = FrameType.Data,
            Dst = destinationId,
            Channel = channelId,
            Id = GenerateIdentifier16(),
        };

        byte[] ad = FrameCodec.EncodeAssociatedData(header);
        if (plaintext.Length > NoiseConstants.MaxPlaintextLength ||
            ad.Length + ProtocolConstants.LengthPrefixBytes + plaintext.Length + NoiseConstants.TagLength > options.FrameOptions.MaxFrameBytes)
        {
            throw new ProtocolException(new ProtocolError(ProtocolErrorCode.FrameTooLarge, "message exceeds the frame size limit"));
        }

        byte[] ciphertext = session.Encrypt(ad, plaintext);
        if (!FrameCodec.TryEncode(header, ciphertext, options.FrameOptions, out byte[]? frameBytes, out ProtocolError frameError))
        {
            throw new ProtocolException(frameError);
        }

        await transport.SendAsync(frameBytes, cancellationToken).ConfigureAwait(false);
        nextSendSeq = seq + 1;
        return seq;
    }

    private async ValueTask TrySendProtocolErrorAsync(ProtocolErrorCode code, string? corr, bool retryable, CancellationToken cancellationToken)
    {
        string? wireCode = ProtocolErrorCodeWire.ToWire(code);
        if (wireCode is null)
        {
            return;
        }

        try
        {
            using JsonDocument errorBody = JsonDocument.Parse(
                $"{{\"code\":\"{wireCode}\",\"retryable\":{(retryable ? "true" : "false")}}}");
            await SendAsync("error", corr, errorBody.RootElement, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            // Ignore send failure when reporting an error.
        }
    }

    private bool IsClosed
    {
        get
        {
            lock (closeGate)
            {
                return closed;
            }
        }
    }

    private void EnsureOpen()
    {
        if (IsClosed || session.IsFailed)
        {
            throw new ProtocolException(new ProtocolError(CloseReason?.Code ?? ProtocolErrorCode.DecryptFailed, "secure channel is closed"));
        }
    }

    private async ValueTask CloseInternalAsync(ProtocolErrorCode? reason, bool byPeer, bool notifyPeer, CancellationToken cancellationToken)
    {
        lock (closeGate)
        {
            if (closed)
            {
                return;
            }

            closed = true;
            closeReason = new ChannelCloseReason(reason, byPeer);
        }

        session.Dispose();
        if (options.OwnsTransport)
        {
            await transport.CloseAsync(notifyPeer ? reason : null, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async ValueTask CloseTransportAsync(ITransportConnection transport, ProtocolErrorCode? reason, bool ownsTransport, CancellationToken ct)
    {
        if (ownsTransport)
        {
            await transport.CloseAsync(reason, ct).ConfigureAwait(false);
        }
    }

    private static ProtocolErrorCode? GetTransportCloseError(ITransportConnection transport) =>
        transport.CloseReason;

    private static ProtocolErrorCode MapHandshakeFailure(NoiseFailure failure) => failure switch
    {
        NoiseFailure.MalformedMessage => ProtocolErrorCode.MalformedFrame,
        _ => ProtocolErrorCode.AuthFailed,
    };

    private static ProtocolErrorCode MapTransportFailure(NoiseFailure failure) => failure switch
    {
        NoiseFailure.MalformedMessage => ProtocolErrorCode.MalformedFrame,
        _ => ProtocolErrorCode.DecryptFailed,
    };

    private static string GenerateIdentifier16()
    {
        Span<byte> random = stackalloc byte[12]; // 96 bits -> 16 unpadded base64url characters
        RandomNumberGenerator.Fill(random);
        return Convert.ToBase64String(random).Replace('+', '-').Replace('/', '_');
    }
}

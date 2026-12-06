using System.Security.Cryptography;

namespace FreeRein.Connectivity.Security.Noise;

/// <summary>The two handshake patterns FreeRein uses (protocol doc section 3). Nothing else is implemented.</summary>
public enum NoisePattern
{
    /// <summary><c>Noise_XXpsk3_25519_ChaChaPoly_SHA256</c>: first pairing, PSK from the QR code.</summary>
    XXpsk3 = 1,

    /// <summary><c>Noise_KK_25519_ChaChaPoly_SHA256</c>: reconnect between paired devices, both static keys known.</summary>
    KK,
}

/// <summary>Everything needed to start one side of a handshake.</summary>
public sealed class NoiseHandshakeOptions
{
    /// <summary>The pattern.</summary>
    public required NoisePattern Pattern { get; init; }

    /// <summary><see langword="true"/> for the initiator.</summary>
    public required bool Initiator { get; init; }

    /// <summary>The prologue. Both sides must use the same bytes, or the handshake fails.</summary>
    public required ReadOnlyMemory<byte> Prologue { get; init; }

    /// <summary>This side's static key pair. Not owned: the caller disposes it.</summary>
    public required NoiseKeyPair LocalStatic { get; init; }

    /// <summary>
    /// The peer's static public key. Required for KK (pre-message). For XXpsk3 it is optional and, when set, pins the key the
    /// peer must send: the Mobile sets it to the PC key from the QR code, and the handshake fails at once if the PC presents
    /// another key (constant-time comparison).
    /// </summary>
    public byte[]? RemoteStatic { get; init; }

    /// <summary>The 32-byte PSK. Required for XXpsk3, not allowed for KK. Copied; the caller zeroes its own copy.</summary>
    /// <remarks>
    /// <see cref="RemoteStatic"/> and <see cref="Psk"/> are arrays, not <c>ReadOnlyMemory&lt;byte&gt;?</c>, on purpose: with a
    /// nullable memory, <c>cond ? key : null</c> silently becomes an empty, non-null value (null converts to <c>byte[]</c> first).
    /// </remarks>
    public byte[]? Psk { get; init; }

    /// <summary>Test hook for the official vectors: a fixed ephemeral key instead of a random one. Never set in production.</summary>
    internal NoiseKeyPair? FixedEphemeral { get; init; }
}

/// <summary>The result of a completed handshake: the transport keys and what the handshake proved.</summary>
public sealed class NoiseHandshakeResult : IDisposable
{
    internal NoiseHandshakeResult(CipherState send, CipherState receive, byte[] handshakeHash, byte[] remoteStatic, bool initiator)
    {
        Send = send;
        Receive = receive;
        HandshakeHash = handshakeHash;
        RemoteStatic = remoteStatic;
        Initiator = initiator;
    }

    /// <summary>The final handshake hash <c>h</c>. Not secret; unique per session; the SAS and channel binding derive from it.</summary>
    public ReadOnlyMemory<byte> HandshakeHash { get; }

    /// <summary>The peer's static public key, proven by the handshake.</summary>
    public ReadOnlyMemory<byte> RemoteStatic { get; }

    /// <summary><see langword="true"/> when this side was the initiator.</summary>
    public bool Initiator { get; }

    internal CipherState Send { get; }

    internal CipherState Receive { get; }

    /// <inheritdoc />
    public void Dispose()
    {
        Send.Dispose();
        Receive.Dispose();
    }

    /// <inheritdoc />
    public override string ToString() => "NoiseHandshakeResult (transport keys hidden)";
}

/// <summary>
/// Noise HandshakeState (spec section 5.3) for XXpsk3 and KK. Any failure poisons the object: every later call throws, and all
/// key material is zeroed. A handshake is never retried on the same state.
/// </summary>
public sealed class NoiseHandshake : IDisposable
{
    private enum Token { E, S, EE, ES, SE, SS, Psk }

    private static readonly Token[][] XXpsk3Messages = [[Token.E], [Token.E, Token.EE, Token.S, Token.ES], [Token.S, Token.SE, Token.Psk]];
    private static readonly Token[][] KKMessages = [[Token.E, Token.ES, Token.SS], [Token.E, Token.EE, Token.SE]];

    private readonly SymmetricState symmetric;
    private readonly Token[][] messages;
    private readonly bool initiator;
    private readonly bool pskMode;
    private readonly NoiseKeyPair localStatic;
    private readonly byte[]? pinnedRemoteStatic;
    private readonly byte[]? psk;
    private NoiseKeyPair? localEphemeral;
    private readonly bool ownsEphemeral;
    private byte[]? remoteStatic;
    private byte[]? remoteEphemeral;
    private int messageIndex;
    private bool failed;
    private bool finished;

    /// <summary>Starts a handshake. Throws <see cref="ArgumentException"/> when the options do not fit the pattern.</summary>
    public NoiseHandshake(NoiseHandshakeOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.LocalStatic);

        initiator = options.Initiator;
        localStatic = options.LocalStatic;
        localEphemeral = options.FixedEphemeral;
        ownsEphemeral = options.FixedEphemeral is null; // a generated ephemeral is this object's to zero; a test key is not

        switch (options.Pattern)
        {
            case NoisePattern.XXpsk3:
                messages = XXpsk3Messages;
                pskMode = true;
                if (options.Psk is not { Length: NoiseConstants.KeyLength } pskValue)
                {
                    throw new ArgumentException("XXpsk3 needs a 32-byte PSK", nameof(options));
                }

                psk = GC.AllocateArray<byte>(NoiseConstants.KeyLength, pinned: true);
                pskValue.CopyTo(psk, 0);
                if (options.RemoteStatic is { } pin)
                {
                    pinnedRemoteStatic = CheckedKey(pin, nameof(options));
                }

                break;
            case NoisePattern.KK:
                messages = KKMessages;
                if (options.Psk is not null)
                {
                    throw new ArgumentException("KK takes no PSK", nameof(options));
                }

                if (options.RemoteStatic is not { } rs)
                {
                    throw new ArgumentException("KK needs the remote static key", nameof(options));
                }

                remoteStatic = CheckedKey(rs, nameof(options));
                break;
            default:
                throw new ArgumentException("unknown pattern", nameof(options));
        }

        symmetric = new SymmetricState(ProtocolName(options.Pattern));
        symmetric.MixHash(options.Prologue.Span);

        if (options.Pattern == NoisePattern.KK)
        {
            // Pre-messages "-> s" then "<- s": the initiator's static key is hashed first on both sides.
            ReadOnlySpan<byte> initiatorStatic = initiator ? localStatic.PublicKey.Span : remoteStatic;
            ReadOnlySpan<byte> responderStatic = initiator ? remoteStatic : localStatic.PublicKey.Span;
            symmetric.MixHash(initiatorStatic);
            symmetric.MixHash(responderStatic);
        }
    }

    /// <summary>The full Noise protocol name of a pattern.</summary>
    public static string ProtocolName(NoisePattern pattern) => pattern switch
    {
        NoisePattern.XXpsk3 => "Noise_XXpsk3_25519_ChaChaPoly_SHA256",
        NoisePattern.KK => "Noise_KK_25519_ChaChaPoly_SHA256",
        _ => throw new ArgumentOutOfRangeException(nameof(pattern)),
    };

    /// <summary><see langword="true"/> when it is this side's turn to write.</summary>
    public bool IsMyTurn => !finished && !failed && (messageIndex % 2 == 0) == initiator;

    /// <summary><see langword="true"/> once the last handshake message was written or read.</summary>
    public bool IsFinished => finished;

    /// <summary>The current handshake hash (useful for tests and channel binding). Final after <see cref="IsFinished"/>.</summary>
    public ReadOnlySpan<byte> HandshakeHash => symmetric.HandshakeHash;

    /// <summary>Writes the next handshake message with <paramref name="payload"/>.</summary>
    public byte[] WriteMessage(ReadOnlySpan<byte> payload)
    {
        EnsureUsable();
        if (!IsMyTurn)
        {
            throw Fail(NoiseFailure.InvalidState, "not this side's turn to write");
        }

        try
        {
            using var output = new MemoryStream();
            foreach (Token token in messages[messageIndex])
            {
                switch (token)
                {
                    case Token.E:
                        if (ownsEphemeral)
                        {
                            localEphemeral?.Dispose();
                            localEphemeral = NoiseKeyPair.Generate();
                        }

                        ReadOnlySpan<byte> ePub = localEphemeral!.PublicKey.Span;
                        output.Write(ePub);
                        symmetric.MixHash(ePub);
                        if (pskMode)
                        {
                            symmetric.MixKey(ePub);
                        }

                        break;
                    case Token.S:
                        output.Write(symmetric.EncryptAndHash(localStatic.PublicKey.Span));
                        break;
                    case Token.Psk:
                        symmetric.MixKeyAndHash(psk);
                        break;
                    default:
                        MixDh(token);
                        break;
                }
            }

            output.Write(symmetric.EncryptAndHash(payload));
            if (output.Length > NoiseConstants.MaxMessageLength)
            {
                throw Fail(NoiseFailure.MalformedMessage, "handshake message too long");
            }

            Advance();
            return output.ToArray();
        }
        catch (Exception ex) when (ex is not NoiseException)
        {
            throw Fail(NoiseFailure.InvalidState, "handshake write failed");
        }
        catch (NoiseException ex)
        {
            throw Fail(ex.Failure, ex.Message);
        }
    }

    /// <summary>Reads the peer's next handshake message and returns its payload.</summary>
    public byte[] ReadMessage(ReadOnlySpan<byte> message)
    {
        EnsureUsable();
        if (IsMyTurn || finished)
        {
            throw Fail(NoiseFailure.InvalidState, "not this side's turn to read");
        }

        if (message.Length > NoiseConstants.MaxMessageLength)
        {
            throw Fail(NoiseFailure.MalformedMessage, "handshake message too long");
        }

        try
        {
            int offset = 0;
            foreach (Token token in messages[messageIndex])
            {
                switch (token)
                {
                    case Token.E:
                        remoteEphemeral = Take(message, ref offset, NoiseConstants.DhLength).ToArray();
                        symmetric.MixHash(remoteEphemeral);
                        if (pskMode)
                        {
                            symmetric.MixKey(remoteEphemeral);
                        }

                        break;
                    case Token.S:
                        int length = NoiseConstants.DhLength + (symmetric.HasKey ? NoiseConstants.TagLength : 0);
                        byte[] rs = symmetric.DecryptAndHash(Take(message, ref offset, length));
                        if (pinnedRemoteStatic is not null && !CryptographicOperations.FixedTimeEquals(rs, pinnedRemoteStatic))
                        {
                            throw new NoiseException(NoiseFailure.UnexpectedRemoteStatic, "remote static key is not the expected key");
                        }

                        remoteStatic = rs;
                        break;
                    case Token.Psk:
                        symmetric.MixKeyAndHash(psk);
                        break;
                    default:
                        MixDh(token);
                        break;
                }
            }

            byte[] payload = symmetric.DecryptAndHash(message[offset..]);
            Advance();
            return payload;
        }
        catch (NoiseException ex)
        {
            throw Fail(ex.Failure, ex.Message);
        }
        catch (Exception ex) when (ex is not NoiseException)
        {
            throw Fail(NoiseFailure.InvalidState, "handshake read failed");
        }
    }

    /// <summary>
    /// Completes the handshake: returns the transport keys and zeroes the handshake state. Call once, after
    /// <see cref="IsFinished"/>. The initiator sends with the first Split key, the responder with the second.
    /// </summary>
    public NoiseHandshakeResult Complete()
    {
        EnsureUsable();
        if (!finished || remoteStatic is null)
        {
            throw Fail(NoiseFailure.InvalidState, "handshake not finished");
        }

        (CipherState c1, CipherState c2) = symmetric.Split();
        byte[] hash = symmetric.HandshakeHash.ToArray();
        var result = initiator
            ? new NoiseHandshakeResult(c1, c2, hash, remoteStatic, initiator: true)
            : new NoiseHandshakeResult(c2, c1, hash, remoteStatic, initiator: false);
        failed = true; // the state is spent: no further use
        WipeHandshakeSecrets();
        return result;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        failed = true;
        WipeHandshakeSecrets();
    }

    /// <inheritdoc />
    public override string ToString() => $"NoiseHandshake (message {messageIndex}, {(finished ? "finished" : failed ? "failed" : "in progress")}, keys hidden)";

    private static ReadOnlySpan<byte> Take(ReadOnlySpan<byte> message, ref int offset, int length)
    {
        if (message.Length - offset < length)
        {
            throw new NoiseException(NoiseFailure.MalformedMessage, "handshake message too short");
        }

        ReadOnlySpan<byte> slice = message.Slice(offset, length);
        offset += length;
        return slice;
    }

    private static byte[] CheckedKey(byte[] key, string paramName)
    {
        if (key.Length != NoiseConstants.DhLength)
        {
            throw new ArgumentException("a public key is 32 bytes", paramName);
        }

        return (byte[])key.Clone();
    }

    private void MixDh(Token token)
    {
        // es: initiator uses (e, rs), responder (s, re). se: initiator uses (s, re), responder (e, rs).
        (NoiseKeyPair? local, byte[]? remote) = token switch
        {
            Token.EE => (localEphemeral, remoteEphemeral),
            Token.ES => initiator ? (localEphemeral, remoteStatic) : (localStatic, remoteEphemeral),
            Token.SE => initiator ? (localStatic, remoteEphemeral) : (localEphemeral, remoteStatic),
            Token.SS => (localStatic, remoteStatic),
            _ => throw new NoiseException(NoiseFailure.InvalidState, "unexpected token"),
        };

        if (local is null || remote is null)
        {
            throw new NoiseException(NoiseFailure.InvalidState, "missing key for Diffie-Hellman");
        }

        Span<byte> shared = stackalloc byte[NoiseConstants.DhLength];
        try
        {
            local.Agree(remote, shared);
            symmetric.MixKey(shared);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
        }
    }

    private void Advance()
    {
        messageIndex++;
        if (messageIndex == messages.Length)
        {
            finished = true;
        }
    }

    private void EnsureUsable()
    {
        if (failed)
        {
            throw new NoiseException(NoiseFailure.InvalidState, "handshake state is no longer usable");
        }
    }

    private NoiseException Fail(NoiseFailure failure, string message)
    {
        failed = true;
        WipeHandshakeSecrets();
        return new NoiseException(failure, message);
    }

    private void WipeHandshakeSecrets()
    {
        if (ownsEphemeral)
        {
            localEphemeral?.Dispose();
        }

        if (psk is not null)
        {
            CryptographicOperations.ZeroMemory(psk);
        }

        symmetric.Dispose(); // zeroes ck, h and the handshake CipherState; Split keys are separate objects
    }
}

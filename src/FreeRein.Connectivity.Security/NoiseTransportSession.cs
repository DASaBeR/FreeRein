using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Security;

/// <summary>When the send key is rekeyed (protocol doc section 4).</summary>
/// <param name="MaxMessages">Messages sent on one key before a rekey is due. Default 10,000.</param>
/// <param name="MaxAge">Time on one key before a rekey is due. Default 30 minutes.</param>
public sealed record RekeyPolicy(long MaxMessages, TimeSpan MaxAge)
{
    /// <summary>10,000 messages or 30 minutes, whichever comes first.</summary>
    public static RekeyPolicy Default { get; } = new(10_000, TimeSpan.FromMinutes(30));
}

/// <summary>
/// The transport phase of one Noise session (protocol doc section 4). Each call encrypts or decrypts exactly one Noise transport
/// message, bound to associated data (the canonical outer header without <c>src</c>).
/// <para>
/// <b>Fail closed.</b> The first decryption failure (tampering, a replayed or reordered message, a wrong key or wrong AD) zeroes
/// both keys and makes every later call throw. The caller then closes the channel with <c>DECRYPT_FAILED</c>; there is no
/// retry on the same keys. Replay protection comes from the implicit nonce: a replayed ciphertext is checked against the
/// wrong nonce and fails.
/// </para>
/// <para>
/// <b>Rekey.</b> When <see cref="IsSendRekeyDue"/> is true, the sender sends an inner <c>rekey</c> message (encrypted with the old
/// key) and then calls <see cref="RekeySend"/>. The receiver, after decrypting a <c>rekey</c> message, calls
/// <see cref="RekeyReceive"/>. Both sides apply Noise <c>Rekey()</c> at the same message boundary, so the order is unambiguous.
/// </para>
/// </summary>
public sealed class NoiseTransportSession : IDisposable
{
    private readonly NoiseHandshakeResult keys;
    private readonly RekeyPolicy policy;
    private readonly TimeProvider time;
    private long sentSinceRekey;
    private long sendKeySince;
    private bool failed;

    /// <summary>Takes ownership of the handshake result; disposing the session zeroes its keys.</summary>
    public NoiseTransportSession(NoiseHandshakeResult handshake, RekeyPolicy? policy = null, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(handshake);
        keys = handshake;
        this.policy = policy ?? RekeyPolicy.Default;
        time = timeProvider ?? TimeProvider.System;
        sendKeySince = time.GetTimestamp();
    }

    /// <summary>The final handshake hash of this session.</summary>
    public ReadOnlyMemory<byte> HandshakeHash => keys.HandshakeHash;

    /// <summary>The peer's authenticated static public key.</summary>
    public ReadOnlyMemory<byte> RemoteStatic => keys.RemoteStatic;

    /// <summary><see langword="true"/> after a decryption failure or disposal. The session can no longer be used.</summary>
    public bool IsFailed => failed;

    /// <summary><see langword="true"/> when the send key has carried the policy's maximum messages or reached its maximum age.</summary>
    public bool IsSendRekeyDue => !failed && (sentSinceRekey >= policy.MaxMessages || time.GetElapsedTime(sendKeySince) >= policy.MaxAge);

    /// <summary>Encrypts one transport message. The plaintext is at most <see cref="NoiseConstants.MaxPlaintextLength"/> bytes.</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> plaintext)
    {
        EnsureUsable();
        if (plaintext.Length > NoiseConstants.MaxPlaintextLength)
        {
            throw new ArgumentException("plaintext exceeds the Noise message limit", nameof(plaintext));
        }

        byte[] ciphertext = keys.Send.EncryptWithAd(associatedData, plaintext);
        sentSinceRekey++;
        return ciphertext;
    }

    /// <summary>Decrypts one transport message, or throws <see cref="NoiseException"/> and fails the session.</summary>
    public byte[] Decrypt(ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> ciphertext)
    {
        EnsureUsable();
        try
        {
            if (ciphertext.Length > NoiseConstants.MaxMessageLength)
            {
                throw new NoiseException(NoiseFailure.MalformedMessage, "transport message exceeds the Noise message limit");
            }

            return keys.Receive.DecryptWithAd(associatedData, ciphertext);
        }
        catch (NoiseException ex)
        {
            FailClosed();
            throw new NoiseException(ex.Failure == NoiseFailure.MalformedMessage ? NoiseFailure.MalformedMessage : NoiseFailure.DecryptFailed, ex.Message);
        }
    }

    /// <summary>Applies Noise <c>Rekey()</c> to the send key. Call right after sending the inner <c>rekey</c> message.</summary>
    public void RekeySend()
    {
        EnsureUsable();
        keys.Send.Rekey();
        sentSinceRekey = 0;
        sendKeySince = time.GetTimestamp();
    }

    /// <summary>Applies Noise <c>Rekey()</c> to the receive key. Call right after receiving an inner <c>rekey</c> message.</summary>
    public void RekeyReceive()
    {
        EnsureUsable();
        keys.Receive.Rekey();
    }

    /// <inheritdoc />
    public void Dispose() => FailClosed();

    /// <inheritdoc />
    public override string ToString() => $"NoiseTransportSession ({(failed ? "closed" : "open")}, keys hidden)";

    private void EnsureUsable()
    {
        if (failed)
        {
            throw new NoiseException(NoiseFailure.InvalidState, "session is closed");
        }
    }

    private void FailClosed()
    {
        failed = true;
        keys.Dispose();
    }
}

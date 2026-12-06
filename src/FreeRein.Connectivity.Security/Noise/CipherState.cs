using System.Buffers.Binary;
using System.Security.Cryptography;

namespace FreeRein.Connectivity.Security.Noise;

/// <summary>
/// Noise CipherState (spec section 5.1) for ChaChaPoly: key <c>k</c>, nonce counter <c>n</c>. The 96-bit nonce is 32 zero bits
/// followed by <c>n</c> little-endian. The key is pinned and zeroed on <see cref="Dispose"/>.
/// </summary>
internal sealed class CipherState : IDisposable
{
    private const ulong ReservedNonce = ulong.MaxValue;
    private readonly byte[] key = GC.AllocateArray<byte>(NoiseConstants.KeyLength, pinned: true);
    private bool hasKey;
    private bool disposed;

    static CipherState()
    {
        if (!ChaCha20Poly1305.IsSupported)
        {
            throw new PlatformNotSupportedException("ChaCha20-Poly1305 is not supported on this platform");
        }
    }

    public bool HasKey => hasKey;

    public ulong Nonce { get; private set; }

    public void InitializeKey(ReadOnlySpan<byte> newKey)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        newKey[..NoiseConstants.KeyLength].CopyTo(key);
        hasKey = true;
        Nonce = 0;
    }

    /// <summary>ENCRYPT when a key is set, otherwise returns the plaintext. Output length is plaintext length plus 16 when keyed.</summary>
    public byte[] EncryptWithAd(ReadOnlySpan<byte> ad, ReadOnlySpan<byte> plaintext)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!hasKey)
        {
            return plaintext.ToArray();
        }

        if (Nonce == ReservedNonce)
        {
            throw new NoiseException(NoiseFailure.InvalidState, "nonce exhausted");
        }

        byte[] output = new byte[plaintext.Length + NoiseConstants.TagLength];
        Span<byte> nonce = stackalloc byte[12];
        WriteNonce(nonce, Nonce);
        using (var aead = new ChaCha20Poly1305(key))
        {
            aead.Encrypt(nonce, plaintext, output.AsSpan(0, plaintext.Length), output.AsSpan(plaintext.Length), ad);
        }

        Nonce++;
        return output;
    }

    /// <summary>DECRYPT when a key is set, otherwise returns the input. On failure the nonce is not advanced (spec 5.1).</summary>
    public byte[] DecryptWithAd(ReadOnlySpan<byte> ad, ReadOnlySpan<byte> ciphertext)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!hasKey)
        {
            return ciphertext.ToArray();
        }

        if (Nonce == ReservedNonce)
        {
            throw new NoiseException(NoiseFailure.InvalidState, "nonce exhausted");
        }

        if (ciphertext.Length < NoiseConstants.TagLength)
        {
            throw new NoiseException(NoiseFailure.MalformedMessage, "ciphertext shorter than the tag");
        }

        int plainLength = ciphertext.Length - NoiseConstants.TagLength;
        byte[] output = new byte[plainLength];
        Span<byte> nonce = stackalloc byte[12];
        WriteNonce(nonce, Nonce);
        try
        {
            using var aead = new ChaCha20Poly1305(key);
            aead.Decrypt(nonce, ciphertext[..plainLength], ciphertext[plainLength..], output, ad);
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new NoiseException(NoiseFailure.DecryptFailed, "decryption failed");
        }

        Nonce++;
        return output;
    }

    /// <summary>Rekey (spec 11.3): <c>k = ENCRYPT(k, 2^64-1, empty, zeros(32))</c>, first 32 bytes. The nonce is unchanged.</summary>
    public void Rekey()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!hasKey)
        {
            throw new NoiseException(NoiseFailure.InvalidState, "rekey without a key");
        }

        Span<byte> nonce = stackalloc byte[12];
        WriteNonce(nonce, ReservedNonce);
        Span<byte> zeros = stackalloc byte[NoiseConstants.KeyLength];
        zeros.Clear();
        Span<byte> newKey = stackalloc byte[NoiseConstants.KeyLength];
        Span<byte> tag = stackalloc byte[NoiseConstants.TagLength];
        using (var aead = new ChaCha20Poly1305(key))
        {
            aead.Encrypt(nonce, zeros, newKey, tag);
        }

        newKey.CopyTo(key);
        CryptographicOperations.ZeroMemory(newKey);
    }

    public void Dispose()
    {
        if (!disposed)
        {
            CryptographicOperations.ZeroMemory(key);
            hasKey = false;
            disposed = true;
        }
    }

    public override string ToString() => $"CipherState (n = {Nonce}, key {(hasKey ? "set, hidden" : "not set")})";

    private static void WriteNonce(Span<byte> nonce, ulong n)
    {
        nonce[..4].Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], n);
    }
}

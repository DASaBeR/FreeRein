using System.Security.Cryptography;
using System.Text;

namespace FreeRein.Connectivity.Security.Noise;

/// <summary>Noise SymmetricState (spec section 5.2) with SHA-256 and the Noise HKDF (section 4.3).</summary>
internal sealed class SymmetricState : IDisposable
{
    private readonly byte[] ck = GC.AllocateArray<byte>(NoiseConstants.HashLength, pinned: true);
    private readonly byte[] h = new byte[NoiseConstants.HashLength];
    private readonly CipherState cipher = new();

    public SymmetricState(string protocolName)
    {
        byte[] name = Encoding.ASCII.GetBytes(protocolName);
        if (name.Length <= NoiseConstants.HashLength)
        {
            name.CopyTo(h, 0); // zero padded
        }
        else
        {
            SHA256.HashData(name, h);
        }

        h.CopyTo(ck, 0);
    }

    public ReadOnlySpan<byte> HandshakeHash => h;

    public bool HasKey => cipher.HasKey;

    public void MixKey(ReadOnlySpan<byte> inputKeyMaterial)
    {
        Span<byte> tempK = stackalloc byte[NoiseConstants.HashLength];
        Hkdf2(ck, inputKeyMaterial, ck, tempK);
        cipher.InitializeKey(tempK);
        CryptographicOperations.ZeroMemory(tempK);
    }

    public void MixHash(ReadOnlySpan<byte> data)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(h);
        hash.AppendData(data);
        hash.GetHashAndReset(h);
    }

    public void MixKeyAndHash(ReadOnlySpan<byte> inputKeyMaterial)
    {
        Span<byte> tempH = stackalloc byte[NoiseConstants.HashLength];
        Span<byte> tempK = stackalloc byte[NoiseConstants.HashLength];
        Hkdf3(ck, inputKeyMaterial, ck, tempH, tempK);
        MixHash(tempH);
        cipher.InitializeKey(tempK);
        CryptographicOperations.ZeroMemory(tempH);
        CryptographicOperations.ZeroMemory(tempK);
    }

    public byte[] EncryptAndHash(ReadOnlySpan<byte> plaintext)
    {
        byte[] ciphertext = cipher.EncryptWithAd(h, plaintext);
        MixHash(ciphertext);
        return ciphertext;
    }

    public byte[] DecryptAndHash(ReadOnlySpan<byte> ciphertext)
    {
        byte[] plaintext = cipher.DecryptWithAd(h, ciphertext);
        MixHash(ciphertext);
        return plaintext;
    }

    /// <summary>Split (spec 5.2): two CipherStates, the first for initiator-to-responder traffic.</summary>
    public (CipherState First, CipherState Second) Split()
    {
        Span<byte> k1 = stackalloc byte[NoiseConstants.HashLength];
        Span<byte> k2 = stackalloc byte[NoiseConstants.HashLength];
        Hkdf2(ck, [], k1, k2);
        var c1 = new CipherState();
        var c2 = new CipherState();
        c1.InitializeKey(k1);
        c2.InitializeKey(k2);
        CryptographicOperations.ZeroMemory(k1);
        CryptographicOperations.ZeroMemory(k2);
        return (c1, c2);
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(ck);
        CryptographicOperations.ZeroMemory(h);
        cipher.Dispose();
    }

    public override string ToString() => "SymmetricState (keys hidden)";

    // Noise HKDF (spec 4.3): temp = HMAC(ck, ikm); o1 = HMAC(temp, 0x01); o2 = HMAC(temp, o1 || 0x02); o3 = HMAC(temp, o2 || 0x03).
    // Outputs may alias the chaining key input, so ck is copied first.
    private static void Hkdf2(ReadOnlySpan<byte> chainingKey, ReadOnlySpan<byte> ikm, Span<byte> out1, Span<byte> out2) =>
        Hkdf(chainingKey, ikm, out1, out2, []);

    private static void Hkdf3(ReadOnlySpan<byte> chainingKey, ReadOnlySpan<byte> ikm, Span<byte> out1, Span<byte> out2, Span<byte> out3) =>
        Hkdf(chainingKey, ikm, out1, out2, out3);

    private static void Hkdf(ReadOnlySpan<byte> chainingKey, ReadOnlySpan<byte> ikm, Span<byte> out1, Span<byte> out2, Span<byte> out3)
    {
        const int L = NoiseConstants.HashLength;
        Span<byte> temp = stackalloc byte[L];
        Span<byte> buffer = stackalloc byte[L + 1];
        Span<byte> o1 = stackalloc byte[L];
        Span<byte> o2 = stackalloc byte[L];

        HMACSHA256.HashData(chainingKey, ikm, temp);

        buffer[0] = 0x01;
        HMACSHA256.HashData(temp, buffer[..1], o1);

        o1.CopyTo(buffer);
        buffer[L] = 0x02;
        HMACSHA256.HashData(temp, buffer, o2);

        if (!out3.IsEmpty)
        {
            o2.CopyTo(buffer);
            buffer[L] = 0x03;
            HMACSHA256.HashData(temp, buffer, out3);
        }

        o1.CopyTo(out1);
        o2.CopyTo(out2);
        CryptographicOperations.ZeroMemory(temp);
        CryptographicOperations.ZeroMemory(buffer);
        CryptographicOperations.ZeroMemory(o1);
        CryptographicOperations.ZeroMemory(o2);
    }
}

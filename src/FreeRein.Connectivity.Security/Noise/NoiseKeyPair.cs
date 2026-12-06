using System.Security.Cryptography;
using NSec.Cryptography;

namespace FreeRein.Connectivity.Security.Noise;

/// <summary>
/// An X25519 key pair. The private key lives in a pinned array (so zeroing really erases it) and is zeroed on
/// <see cref="Dispose"/>. <see cref="ToString"/> never shows the private key.
/// </summary>
public sealed class NoiseKeyPair : IDisposable
{
    private readonly byte[] privateKey;
    private bool disposed;

    private NoiseKeyPair(byte[] pinnedPrivateKey, byte[] publicKey)
    {
        privateKey = pinnedPrivateKey;
        PublicKey = publicKey;
    }

    /// <summary>The 32-byte public key.</summary>
    public ReadOnlyMemory<byte> PublicKey { get; }

    /// <summary>Generates a key pair from the OS random number generator.</summary>
    public static NoiseKeyPair Generate()
    {
        byte[] priv = GC.AllocateArray<byte>(NoiseConstants.DhLength, pinned: true);
        RandomNumberGenerator.Fill(priv);
        return FromPinnedPrivateKey(priv);
    }

    /// <summary>Creates a key pair from a 32-byte private key. The input is copied; the caller should zero its own copy.</summary>
    public static NoiseKeyPair FromPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != NoiseConstants.DhLength)
        {
            throw new ArgumentException("an X25519 private key is 32 bytes", nameof(privateKey));
        }

        byte[] priv = GC.AllocateArray<byte>(NoiseConstants.DhLength, pinned: true);
        privateKey.CopyTo(priv);
        return FromPinnedPrivateKey(priv);
    }

    /// <summary>Diffie-Hellman with a peer public key. Throws <see cref="NoiseException"/> when the result is all zeros.</summary>
    internal void Agree(ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (peerPublicKey.Length != NoiseConstants.DhLength)
        {
            throw new NoiseException(NoiseFailure.MalformedMessage, "public key has the wrong length");
        }

        X25519.Agree(privateKey, peerPublicKey, sharedSecret);
    }

    /// <summary>Copies the private key out, for the key store only.</summary>
    internal void ExportPrivateKey(Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        privateKey.CopyTo(destination);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            CryptographicOperations.ZeroMemory(privateKey);
            disposed = true;
        }
    }

    /// <inheritdoc />
    public override string ToString() => $"X25519 key pair (public {Convert.ToHexStringLower(PublicKey.Span)}, private key hidden)";

    private static NoiseKeyPair FromPinnedPrivateKey(byte[] priv)
    {
        byte[] pub = new byte[NoiseConstants.DhLength];
        X25519.PublicFromPrivate(priv, pub);
        return new NoiseKeyPair(priv, pub);
    }
}

/// <summary>X25519 on NSec (libsodium). Key objects are short-lived and disposed, which zeroes libsodium's copy.</summary>
internal static class X25519
{
    private static readonly KeyAgreementAlgorithm Algorithm = KeyAgreementAlgorithm.X25519;

    public static void PublicFromPrivate(ReadOnlySpan<byte> privateKey, Span<byte> publicKey)
    {
        using Key key = Key.Import(Algorithm, privateKey, KeyBlobFormat.RawPrivateKey, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.None });
        if (!key.PublicKey.TryExport(KeyBlobFormat.RawPublicKey, publicKey, out int written) || written != NoiseConstants.DhLength)
        {
            throw new CryptographicException("X25519 public key export failed");
        }
    }

    public static void Agree(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
    {
        using Key key = Key.Import(Algorithm, privateKey, KeyBlobFormat.RawPrivateKey, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.None });
        if (!NSec.Cryptography.PublicKey.TryImport(Algorithm, peerPublicKey, KeyBlobFormat.RawPublicKey, out NSec.Cryptography.PublicKey? peer) || peer is null)
        {
            throw new NoiseException(NoiseFailure.InvalidPublicKey, "invalid public key");
        }

        // NSec returns null when libsodium reports an all-zero shared secret (a low-order point). That is a failure, never a key.
        using SharedSecret? secret = Algorithm.Agree(key, peer, new SharedSecretCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        if (secret is null)
        {
            throw new NoiseException(NoiseFailure.InvalidPublicKey, "Diffie-Hellman result is invalid");
        }

        if (!secret.TryExport(SharedSecretBlobFormat.RawSharedSecret, sharedSecret, out int written) || written != NoiseConstants.DhLength)
        {
            throw new CryptographicException("X25519 shared secret export failed");
        }

        // Belt and braces: the Noise spec allows either behaviour for an all-zero output; FreeRein always rejects it.
        if (IsAllZero(sharedSecret))
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            throw new NoiseException(NoiseFailure.InvalidPublicKey, "Diffie-Hellman result is invalid");
        }
    }

    private static bool IsAllZero(ReadOnlySpan<byte> value)
    {
        int acc = 0;
        foreach (byte b in value)
        {
            acc |= b;
        }

        return acc == 0;
    }
}

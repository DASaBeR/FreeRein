namespace FreeRein.Connectivity.Security.Noise;

/// <summary>Sizes of the FreeRein Noise suite (25519, ChaChaPoly, SHA256) and the Noise message limit.</summary>
public static class NoiseConstants
{
    /// <summary>X25519 key and shared-secret length (DHLEN).</summary>
    public const int DhLength = 32;

    /// <summary>SHA-256 output length (HASHLEN).</summary>
    public const int HashLength = 32;

    /// <summary>Cipher key length.</summary>
    public const int KeyLength = 32;

    /// <summary>Poly1305 tag length.</summary>
    public const int TagLength = 16;

    /// <summary>Largest Noise message, handshake or transport (Noise spec section 3).</summary>
    public const int MaxMessageLength = 65535;

    /// <summary>Largest transport plaintext: one Noise message minus the tag.</summary>
    public const int MaxPlaintextLength = MaxMessageLength - TagLength;
}

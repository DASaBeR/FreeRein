using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Security;

/// <summary>How the two devices reach each other. Bound into the prologue, so a handshake cannot be moved between modes.</summary>
public enum NoiseMode
{
    /// <summary>A direct connection: LAN or a private network (Modes A and B).</summary>
    Direct = 1,

    /// <summary>Through the Relay (Mode C).</summary>
    Relay,
}

/// <summary>
/// FreeRein's use of Noise (protocol doc section 3): prologue, payload rules, and the SAS.
/// <list type="bullet">
/// <item>Prologue: <c>ASCII("FreeRein/1") || 0x00 || ASCII(mode)</c>, mode <c>direct</c> or <c>relay</c>. The pattern and hash are
/// already bound by the Noise protocol name; the minor version is negotiated in the authenticated <c>hello</c>.</item>
/// <item>Handshake payloads are empty, except the XXpsk3 message 3 payload, which carries the Mobile's pairing data (it is the
/// first message that is both encrypted and authenticated to the PC). Message 1 payloads would be readable or replayable.</item>
/// </list>
/// </summary>
public static class FreeReinNoise
{
    /// <summary>The SAS shown on both screens during pairing has this many decimal digits.</summary>
    public const int SasDigits = 6;

    private static readonly byte[] SasInfo = Encoding.ASCII.GetBytes("FreeRein-SAS/1");

    /// <summary>The prologue for a mode.</summary>
    public static byte[] Prologue(NoiseMode mode)
    {
        string modeName = mode switch
        {
            NoiseMode.Direct => "direct",
            NoiseMode.Relay => "relay",
            _ => throw new ArgumentOutOfRangeException(nameof(mode)),
        };

        byte[] prefix = Encoding.ASCII.GetBytes("FreeRein/1");
        byte[] name = Encoding.ASCII.GetBytes(modeName);
        byte[] prologue = new byte[prefix.Length + 1 + name.Length];
        prefix.CopyTo(prologue, 0);
        prologue[prefix.Length] = 0x00;
        name.CopyTo(prologue, prefix.Length + 1);
        return prologue;
    }

    /// <summary>
    /// The short authentication string: <c>HKDF-SHA256(IKM = h, salt = empty, info = "FreeRein-SAS/1", L = 8)</c>, read as a
    /// big-endian unsigned 64-bit integer, modulo 10^6, written as 6 digits with leading zeros. <c>h</c> is the final handshake
    /// hash, which both sides share only if no one is in the middle. The modulo bias (2^64 mod 10^6) is negligible.
    /// </summary>
    public static string ComputeSas(ReadOnlySpan<byte> handshakeHash)
    {
        if (handshakeHash.Length != NoiseConstants.HashLength)
        {
            throw new ArgumentException("the handshake hash is 32 bytes", nameof(handshakeHash));
        }

        Span<byte> okm = stackalloc byte[8];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, handshakeHash, okm, salt: [], info: SasInfo);
        ulong value = BinaryPrimitives.ReadUInt64BigEndian(okm) % 1_000_000UL;
        return value.ToString("D6", CultureInfo.InvariantCulture);
    }
}

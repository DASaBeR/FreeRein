using System.Security.Cryptography;
using System.Text;
using FreeRein.Connectivity.Security.Noise;
using NSec.Cryptography;

namespace FreeRein.Connectivity.Security;

/// <summary>The public side of a device identity (pairing doc section 1). Nothing here is secret.</summary>
public interface IDeviceIdentity
{
    /// <summary>The device ID: 26 base32 characters, the routing ID.</summary>
    string DeviceId { get; }

    /// <summary>The fingerprint shown to users: <c>XXXX-XXXX-XXXX-XXXX-XXXX</c>, uppercase hex.</summary>
    string Fingerprint { get; }

    /// <summary>The X25519 static public key used in Noise.</summary>
    ReadOnlyMemory<byte> StaticPublicKey { get; }

    /// <summary>The Ed25519 public key that verifies this device's signatures.</summary>
    ReadOnlyMemory<byte> SigningPublicKey { get; }

    /// <summary>Signs data with the device's Ed25519 key (for example the PairStatement).</summary>
    byte[] Sign(ReadOnlySpan<byte> data);
}

/// <summary>
/// A device's long-term keys: X25519 for Noise and Ed25519 for signatures. Private keys stay inside this object (pinned arrays,
/// zeroed on <see cref="Dispose"/>) and are never part of <see cref="ToString"/>.
/// </summary>
public sealed class DeviceIdentity : IDeviceIdentity, IDisposable
{
    /// <summary>Length of the serialized secret form: magic "FRK1", X25519 private key, Ed25519 seed.</summary>
    internal const int SecretBlobLength = 4 + 32 + 32;

    private static readonly byte[] Magic = "FRK1"u8.ToArray();
    private static readonly byte[] DeviceIdLabel = Encoding.ASCII.GetBytes("FreeRein-DeviceId/1");
    private static readonly SignatureAlgorithm Ed25519 = SignatureAlgorithm.Ed25519;

    private readonly NoiseKeyPair staticKey;
    private readonly byte[] signingSeed;
    private bool disposed;

    private DeviceIdentity(NoiseKeyPair staticKey, byte[] pinnedSigningSeed)
    {
        this.staticKey = staticKey;
        signingSeed = pinnedSigningSeed;

        using Key key = ImportSigningKey(signingSeed);
        SigningPublicKey = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        StaticPublicKey = staticKey.PublicKey;
        (DeviceId, Fingerprint) = ComputeIds(StaticPublicKey.Span, SigningPublicKey.Span);
    }

    /// <inheritdoc />
    public string DeviceId { get; }

    /// <inheritdoc />
    public string Fingerprint { get; }

    /// <inheritdoc />
    public ReadOnlyMemory<byte> StaticPublicKey { get; }

    /// <inheritdoc />
    public ReadOnlyMemory<byte> SigningPublicKey { get; }

    /// <summary>The X25519 key pair for <see cref="NoiseHandshakeOptions.LocalStatic"/>. Owned by this identity.</summary>
    public NoiseKeyPair StaticKeyPair
    {
        get
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return staticKey;
        }
    }

    /// <summary>Creates a new identity from the OS random number generator.</summary>
    public static DeviceIdentity Generate()
    {
        byte[] seed = GC.AllocateArray<byte>(32, pinned: true);
        RandomNumberGenerator.Fill(seed);
        return new DeviceIdentity(NoiseKeyPair.Generate(), seed);
    }

    /// <summary>
    /// Device ID and fingerprint for a pair of public keys. Device ID = the first 26 characters of
    /// <c>base32(SHA-256("FreeRein-DeviceId/1" || X25519_pub || Ed25519_pub))</c> (RFC 4648 alphabet, uppercase, no padding);
    /// fingerprint = the first 20 hex characters of the same hash, uppercase, in groups of four.
    /// </summary>
    public static (string DeviceId, string Fingerprint) ComputeIds(ReadOnlySpan<byte> staticPublicKey, ReadOnlySpan<byte> signingPublicKey)
    {
        if (staticPublicKey.Length != 32 || signingPublicKey.Length != 32)
        {
            throw new ArgumentException("public keys are 32 bytes");
        }

        using var hash = System.Security.Cryptography.IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(DeviceIdLabel);
        hash.AppendData(staticPublicKey);
        hash.AppendData(signingPublicKey);
        byte[] digest = hash.GetHashAndReset();

        string id = Base32.Encode(digest)[..26];
        string hex = Convert.ToHexString(digest, 0, 10); // 20 hex characters
        string fingerprint = string.Join('-', hex[..4], hex[4..8], hex[8..12], hex[12..16], hex[16..20]);
        return (id, fingerprint);
    }

    /// <summary>Verifies an Ed25519 signature made by <see cref="Sign"/>.</summary>
    public static bool Verify(ReadOnlySpan<byte> signingPublicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (!NSec.Cryptography.PublicKey.TryImport(Ed25519, signingPublicKey, KeyBlobFormat.RawPublicKey, out NSec.Cryptography.PublicKey? key) || key is null)
        {
            return false;
        }

        return Ed25519.Verify(key, data, signature);
    }

    /// <inheritdoc />
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using Key key = ImportSigningKey(signingSeed);
        return Ed25519.Sign(key, data);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            staticKey.Dispose();
            CryptographicOperations.ZeroMemory(signingSeed);
            disposed = true;
        }
    }

    /// <inheritdoc />
    public override string ToString() => $"DeviceIdentity {DeviceId} ({Fingerprint}, private keys hidden)";

    /// <summary>Writes the secret form (for key stores only). The destination must be zeroed by the caller after use.</summary>
    internal void ExportSecret(Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (destination.Length != SecretBlobLength)
        {
            throw new ArgumentException("wrong destination length", nameof(destination));
        }

        Magic.CopyTo(destination);
        staticKey.ExportPrivateKey(destination.Slice(4, 32));
        signingSeed.CopyTo(destination.Slice(36, 32));
    }

    /// <summary>Restores an identity from its secret form. Returns <see langword="null"/> when the blob is not valid.</summary>
    internal static DeviceIdentity? ImportSecret(ReadOnlySpan<byte> blob)
    {
        if (blob.Length != SecretBlobLength || !blob[..4].SequenceEqual(Magic))
        {
            return null;
        }

        byte[] seed = GC.AllocateArray<byte>(32, pinned: true);
        blob.Slice(36, 32).CopyTo(seed);
        return new DeviceIdentity(NoiseKeyPair.FromPrivateKey(blob.Slice(4, 32)), seed);
    }

    private static Key ImportSigningKey(byte[] seed) =>
        Key.Import(Ed25519, seed, KeyBlobFormat.RawPrivateKey, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.None });
}

/// <summary>RFC 4648 base32, uppercase, no padding.</summary>
internal static class Base32
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string Encode(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (byte b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                sb.Append(Alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }

        if (bits > 0)
        {
            sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
        }

        return sb.ToString();
    }
}

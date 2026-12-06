using System.Security.Cryptography;

namespace FreeRein.Connectivity.Security;

/// <summary>
/// Persistent record of one paired peer (pairing doc section 4).
/// Public keys are not secret, but the record is integrity-protected by the store.
/// </summary>
public sealed record PairedDeviceRecord
{
    /// <summary>Creates a validated paired device record, verifying that <paramref name="deviceId"/> matches the public keys.</summary>
    public PairedDeviceRecord(
        string deviceId,
        ReadOnlyMemory<byte> staticPublicKey,
        ReadOnlyMemory<byte> signingPublicKey,
        string displayName,
        string platform,
        DateTimeOffset pairedAt,
        bool isRevoked = false,
        DateTimeOffset? revokedAt = null)
    {
        if (staticPublicKey.Length != 32)
        {
            throw new ArgumentException("X25519 static public key must be 32 bytes.", nameof(staticPublicKey));
        }

        if (signingPublicKey.Length != 32)
        {
            throw new ArgumentException("Ed25519 signing public key must be 32 bytes.", nameof(signingPublicKey));
        }

        (string expectedId, string fingerprint) = DeviceIdentity.ComputeIds(staticPublicKey.Span, signingPublicKey.Span);
        if (!string.Equals(deviceId, expectedId, StringComparison.Ordinal))
        {
            throw new ArgumentException("DeviceId does not match the provided public keys.", nameof(deviceId));
        }

        if (string.IsNullOrWhiteSpace(displayName))
        {
            throw new ArgumentException("DisplayName is required.", nameof(displayName));
        }

        if (string.IsNullOrWhiteSpace(platform))
        {
            throw new ArgumentException("Platform is required.", nameof(platform));
        }

        DeviceId = deviceId;
        Fingerprint = fingerprint;
        StaticPublicKey = staticPublicKey.ToArray();
        SigningPublicKey = signingPublicKey.ToArray();
        DisplayName = displayName;
        Platform = platform;
        PairedAt = pairedAt;
        IsRevoked = isRevoked;
        RevokedAt = isRevoked ? (revokedAt ?? pairedAt) : null;
    }

    /// <summary>The peer's 26-character base32 device ID.</summary>
    public string DeviceId { get; }

    /// <summary>The peer's formatted fingerprint (<c>XXXX-XXXX-XXXX-XXXX-XXXX</c>).</summary>
    public string Fingerprint { get; }

    /// <summary>The peer's 32-byte X25519 static public key.</summary>
    public ReadOnlyMemory<byte> StaticPublicKey { get; }

    /// <summary>The peer's 32-byte Ed25519 signing public key.</summary>
    public ReadOnlyMemory<byte> SigningPublicKey { get; }

    /// <summary>Human-readable display name of the paired device.</summary>
    public string DisplayName { get; }

    /// <summary>Platform label (for example <c>android</c> or <c>windows</c>).</summary>
    public string Platform { get; }

    /// <summary>UTC timestamp when the pair was established.</summary>
    public DateTimeOffset PairedAt { get; }

    /// <summary>Whether this device's access has been revoked.</summary>
    public bool IsRevoked { get; }

    /// <summary>UTC timestamp when the device was revoked, if <see cref="IsRevoked"/> is <see langword="true"/>.</summary>
    public DateTimeOffset? RevokedAt { get; }

    /// <inheritdoc />
    public override string ToString() =>
        $"PairedDevice ({DeviceId}, {DisplayName}, revoked={IsRevoked})";
}

/// <summary>
/// Integrity-protected store of paired devices and revocation state (pairing doc sections 4 and 6).
/// </summary>
public interface IPairStore
{
    /// <summary>Lists all paired device records (including revoked ones).</summary>
    ValueTask<IReadOnlyList<PairedDeviceRecord>> ListAsync(CancellationToken cancellationToken);

    /// <summary>Looks up a paired device by its device ID, or <see langword="null"/> if not found.</summary>
    ValueTask<PairedDeviceRecord?> GetAsync(string deviceId, CancellationToken cancellationToken);

    /// <summary>Looks up a paired device by its 32-byte X25519 static public key, or <see langword="null"/> if not found.</summary>
    ValueTask<PairedDeviceRecord?> FindByStaticKeyAsync(ReadOnlyMemory<byte> staticPublicKey, CancellationToken cancellationToken);

    /// <summary>Adds or updates a paired device record.</summary>
    ValueTask UpsertAsync(PairedDeviceRecord record, CancellationToken cancellationToken);

    /// <summary>Marks <paramref name="deviceId"/> as revoked. Returns <see langword="true"/> if found and updated (or already revoked).</summary>
    ValueTask<bool> RevokeAsync(string deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken);
}

/// <summary>Thread-safe in-memory <see cref="IPairStore"/> for tests and ephemeral hosts.</summary>
public sealed class InMemoryPairStore : IPairStore
{
    private readonly object gate = new();
    private readonly Dictionary<string, PairedDeviceRecord> records = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<PairedDeviceRecord>> ListAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            return ValueTask.FromResult<IReadOnlyList<PairedDeviceRecord>>(records.Values.ToArray());
        }
    }

    /// <inheritdoc />
    public ValueTask<PairedDeviceRecord?> GetAsync(string deviceId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(deviceId);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            return ValueTask.FromResult(records.TryGetValue(deviceId, out PairedDeviceRecord? rec) ? rec : null);
        }
    }

    /// <inheritdoc />
    public ValueTask<PairedDeviceRecord?> FindByStaticKeyAsync(ReadOnlyMemory<byte> staticPublicKey, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (staticPublicKey.Length != 32)
        {
            return ValueTask.FromResult<PairedDeviceRecord?>(null);
        }

        lock (gate)
        {
            foreach (PairedDeviceRecord rec in records.Values)
            {
                if (CryptographicOperations.FixedTimeEquals(rec.StaticPublicKey.Span, staticPublicKey.Span))
                {
                    return ValueTask.FromResult<PairedDeviceRecord?>(rec);
                }
            }

            return ValueTask.FromResult<PairedDeviceRecord?>(null);
        }
    }

    /// <inheritdoc />
    public ValueTask UpsertAsync(PairedDeviceRecord record, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(record);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            records[record.DeviceId] = record;
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<bool> RevokeAsync(string deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(deviceId);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!records.TryGetValue(deviceId, out PairedDeviceRecord? existing))
            {
                return ValueTask.FromResult(false);
            }

            if (!existing.IsRevoked)
            {
                records[deviceId] = new PairedDeviceRecord(
                    existing.DeviceId,
                    existing.StaticPublicKey,
                    existing.SigningPublicKey,
                    existing.DisplayName,
                    existing.Platform,
                    existing.PairedAt,
                    isRevoked: true,
                    revokedAt: revokedAt);
            }

            return ValueTask.FromResult(true);
        }
    }
}


using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

namespace FreeRein.Connectivity.Security.Windows;

/// <summary>
/// Windows DPAPI-protected <see cref="IPairStore"/> stored in <c>%LOCALAPPDATA%\FreeRein\keys\pairs.dat</c>
/// (pairing doc section 4). Public keys are not secret, but DPAPI with app entropy provides integrity protection
/// against offline tampering; a corrupted or tampered file throws <see cref="InvalidDataException"/> and is never
/// silently reset.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiPairStore : IPairStore, IDisposable
{
    private static readonly byte[] Magic = "FRP1"u8.ToArray();
    private static readonly byte[] Entropy = "FreeRein-PairStore/1"u8.ToArray();

    private readonly string directory;
    private readonly string path;
    private readonly SemaphoreSlim ioLock = new(1, 1);

    /// <summary>Uses the default location under <c>%LOCALAPPDATA%\FreeRein\keys</c>.</summary>
    public DpapiPairStore()
        : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FreeRein", "keys"))
    {
    }

    /// <summary>Uses a specific directory (for tests).</summary>
    public DpapiPairStore(string storeDirectory)
    {
        ArgumentException.ThrowIfNullOrEmpty(storeDirectory);
        directory = storeDirectory;
        path = Path.Combine(storeDirectory, "pairs.dat");
    }

    /// <summary>The pair store file path.</summary>
    public string FilePath => path;

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<PairedDeviceRecord>> ListAsync(CancellationToken cancellationToken)
    {
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, PairedDeviceRecord> map = await ReadAllLockedAsync(cancellationToken).ConfigureAwait(false);
            return map.Values.ToArray();
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<PairedDeviceRecord?> GetAsync(string deviceId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(deviceId);
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, PairedDeviceRecord> map = await ReadAllLockedAsync(cancellationToken).ConfigureAwait(false);
            return map.TryGetValue(deviceId, out PairedDeviceRecord? rec) ? rec : null;
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<PairedDeviceRecord?> FindByStaticKeyAsync(ReadOnlyMemory<byte> staticPublicKey, CancellationToken cancellationToken)
    {
        if (staticPublicKey.Length != 32)
        {
            return null;
        }

        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, PairedDeviceRecord> map = await ReadAllLockedAsync(cancellationToken).ConfigureAwait(false);
            foreach (PairedDeviceRecord rec in map.Values)
            {
                if (CryptographicOperations.FixedTimeEquals(rec.StaticPublicKey.Span, staticPublicKey.Span))
                {
                    return rec;
                }
            }

            return null;
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask UpsertAsync(PairedDeviceRecord record, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(record);
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, PairedDeviceRecord> map = await ReadAllLockedAsync(cancellationToken).ConfigureAwait(false);
            map[record.DeviceId] = record;
            await WriteAllLockedAsync(map.Values, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<bool> RevokeAsync(string deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(deviceId);
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, PairedDeviceRecord> map = await ReadAllLockedAsync(cancellationToken).ConfigureAwait(false);
            if (!map.TryGetValue(deviceId, out PairedDeviceRecord? existing))
            {
                return false;
            }

            if (!existing.IsRevoked)
            {
                map[deviceId] = new PairedDeviceRecord(
                    existing.DeviceId,
                    existing.StaticPublicKey,
                    existing.SigningPublicKey,
                    existing.DisplayName,
                    existing.Platform,
                    existing.PairedAt,
                    isRevoked: true,
                    revokedAt: revokedAt);
                await WriteAllLockedAsync(map.Values, cancellationToken).ConfigureAwait(false);
            }

            return true;
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose() => ioLock.Dispose();

    /// <inheritdoc />
    public override string ToString() => $"DpapiPairStore ({path})";

    private async ValueTask<Dictionary<string, PairedDeviceRecord>> ReadAllLockedAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            return new Dictionary<string, PairedDeviceRecord>(StringComparer.Ordinal);
        }

        byte[] protectedBytes = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        byte[] plain;
        try
        {
            plain = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidDataException("the stored pair list cannot be unprotected", ex);
        }

        if (plain.Length < Magic.Length || !plain.AsSpan(0, Magic.Length).SequenceEqual(Magic))
        {
            throw new InvalidDataException("the stored pair list has an invalid header");
        }

        try
        {
            List<StoredPairDto>? items = JsonSerializer.Deserialize<List<StoredPairDto>>(plain.AsSpan(Magic.Length));
            if (items is null)
            {
                throw new InvalidDataException("the stored pair list is corrupt");
            }

            var result = new Dictionary<string, PairedDeviceRecord>(StringComparer.Ordinal);
            foreach (StoredPairDto dto in items)
            {
                if (!Base64Url.TryDecode(dto.StaticPub, 32, out byte[]? staticPub) ||
                    !Base64Url.TryDecode(dto.SigningPub, 32, out byte[]? signingPub))
                {
                    throw new InvalidDataException("the stored pair list contains invalid keys");
                }

                var rec = new PairedDeviceRecord(
                    dto.DeviceId,
                    staticPub,
                    signingPub,
                    dto.DisplayName,
                    dto.Platform,
                    DateTimeOffset.FromUnixTimeSeconds(dto.PairedAtUnix),
                    dto.IsRevoked,
                    dto.RevokedAtUnix.HasValue ? DateTimeOffset.FromUnixTimeSeconds(dto.RevokedAtUnix.Value) : null);
                result[rec.DeviceId] = rec;
            }

            return result;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException)
        {
            throw new InvalidDataException("the stored pair list is corrupt", ex);
        }
    }

    private async ValueTask WriteAllLockedAsync(IEnumerable<PairedDeviceRecord> records, CancellationToken cancellationToken)
    {
        EnsureDirectory();

        var dtos = records.Select(r => new StoredPairDto(
            r.DeviceId,
            Base64Url.Encode(r.StaticPublicKey.Span),
            Base64Url.Encode(r.SigningPublicKey.Span),
            r.DisplayName,
            r.Platform,
            r.PairedAt.ToUnixTimeSeconds(),
            r.IsRevoked,
            r.RevokedAt?.ToUnixTimeSeconds())).ToList();

        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(dtos);
        byte[] plain = new byte[Magic.Length + jsonBytes.Length];
        Magic.CopyTo(plain, 0);
        jsonBytes.CopyTo(plain, Magic.Length);

        byte[] protectedBytes = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
        string temp = path + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        await using (var stream = new FileStream(temp, options))
        {
            await stream.WriteAsync(protectedBytes, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        RestrictToCurrentUser(new FileInfo(temp));
        File.Move(temp, path, overwrite: true);
    }

    private static SecurityIdentifier CurrentUser()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw new InvalidOperationException("no current user SID");
    }

    private static void RestrictToCurrentUser(FileInfo file)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(CurrentUser());
        security.AddAccessRule(new FileSystemAccessRule(CurrentUser(), FileSystemRights.FullControl, AccessControlType.Allow));
        file.SetAccessControl(security);
    }

    private void EnsureDirectory()
    {
        var info = new DirectoryInfo(directory);
        if (!info.Exists)
        {
            info.Create();
        }

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(CurrentUser());
        security.AddAccessRule(new FileSystemAccessRule(
            CurrentUser(),
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        info.SetAccessControl(security);
    }

    private sealed record StoredPairDto(
        string DeviceId,
        string StaticPub,
        string SigningPub,
        string DisplayName,
        string Platform,
        long PairedAtUnix,
        bool IsRevoked,
        long? RevokedAtUnix);
}

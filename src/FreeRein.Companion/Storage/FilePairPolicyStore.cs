using System.Text.Json;
using FreeRein.Connectivity;

namespace FreeRein.Companion.Storage;

/// <summary>
/// File-backed <see cref="IPairPolicyStore"/> persisting per-pair authorization policies to <c>policies.json</c>
/// with atomic temp-file replacement so policies survive Companion restarts (roadmap 7A).
/// </summary>
public sealed class FilePairPolicyStore : IPairPolicyStore, IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string directory;
    private readonly string filePath;
    private readonly SemaphoreSlim ioLock = new(1, 1);

    /// <summary>Creates a file-backed policy store in <paramref name="storeDirectory"/>.</summary>
    public FilePairPolicyStore(string storeDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeDirectory);
        directory = storeDirectory;
        filePath = Path.Combine(storeDirectory, "policies.json");
        Directory.CreateDirectory(directory);
    }

    /// <summary>Full path to <c>policies.json</c>.</summary>
    public string FilePath => filePath;

    /// <inheritdoc />
    public async ValueTask<PairPolicy?> GetPolicyAsync(string peerDeviceId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, StoredPolicy> map = await LoadMapLockedAsync(cancellationToken).ConfigureAwait(false);
            return map.TryGetValue(peerDeviceId, out StoredPolicy? stored) ? stored.ToDomain() : null;
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask SetPolicyAsync(PairPolicy policy, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentException.ThrowIfNullOrWhiteSpace(policy.PeerDeviceId);

        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, StoredPolicy> map = await LoadMapLockedAsync(cancellationToken).ConfigureAwait(false);
            map[policy.PeerDeviceId] = StoredPolicy.FromDomain(policy);
            await SaveMapLockedAsync(map, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<bool> RemovePolicyAsync(string peerDeviceId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, StoredPolicy> map = await LoadMapLockedAsync(cancellationToken).ConfigureAwait(false);
            if (!map.Remove(peerDeviceId))
            {
                return false;
            }

            await SaveMapLockedAsync(map, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<PairPolicy>> ListPoliciesAsync(CancellationToken cancellationToken = default)
    {
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, StoredPolicy> map = await LoadMapLockedAsync(cancellationToken).ConfigureAwait(false);
            return map.Values.Select(v => v.ToDomain()).ToArray();
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose() => ioLock.Dispose();

    private async ValueTask<Dictionary<string, StoredPolicy>> LoadMapLockedAsync(CancellationToken ct)
    {
        if (!File.Exists(filePath))
        {
            return new Dictionary<string, StoredPolicy>(StringComparer.Ordinal);
        }

        string json = await File.ReadAllTextAsync(filePath, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(json))
        {
            return new Dictionary<string, StoredPolicy>(StringComparer.Ordinal);
        }

        List<StoredPolicy>? list = JsonSerializer.Deserialize<List<StoredPolicy>>(json, JsonOptions);
        var map = new Dictionary<string, StoredPolicy>(StringComparer.Ordinal);
        if (list is not null)
        {
            foreach (StoredPolicy item in list)
            {
                if (!string.IsNullOrWhiteSpace(item.PeerDeviceId))
                {
                    map[item.PeerDeviceId] = item;
                }
            }
        }

        return map;
    }

    private async ValueTask SaveMapLockedAsync(Dictionary<string, StoredPolicy> map, CancellationToken ct)
    {
        Directory.CreateDirectory(directory);
        string tmp = Path.Combine(directory, $"policies.{Guid.NewGuid():N}.tmp");
        string json = JsonSerializer.Serialize(map.Values.OrderBy(p => p.PeerDeviceId, StringComparer.Ordinal).ToList(), JsonOptions);
        await File.WriteAllTextAsync(tmp, json, ct).ConfigureAwait(false);
        File.Move(tmp, filePath, overwrite: true);
    }

    private sealed class StoredPolicy
    {
        public string PeerDeviceId { get; set; } = string.Empty;
        public string[] AllowedProjects { get; set; } = [];
        public bool MayStartAgents { get; set; }
        public bool MayStopAgents { get; set; }
        public bool MaySendPrompts { get; set; }
        public bool MayApprovePermissions { get; set; }
        public bool MayReadSessions { get; set; } = true;
        public string[]? AllowedMessageKinds { get; set; }

        public PairPolicy ToDomain() => new()
        {
            PeerDeviceId = PeerDeviceId,
            AllowedProjects = new HashSet<string>(AllowedProjects ?? [], StringComparer.Ordinal),
            MayStartAgents = MayStartAgents,
            MayStopAgents = MayStopAgents,
            MaySendPrompts = MaySendPrompts,
            MayApprovePermissions = MayApprovePermissions,
            MayReadSessions = MayReadSessions,
            AllowedMessageKinds = AllowedMessageKinds is null
                ? null
                : new HashSet<string>(AllowedMessageKinds, StringComparer.Ordinal),
        };

        public static StoredPolicy FromDomain(PairPolicy policy) => new()
        {
            PeerDeviceId = policy.PeerDeviceId,
            AllowedProjects = policy.AllowedProjects.OrderBy(x => x, StringComparer.Ordinal).ToArray(),
            MayStartAgents = policy.MayStartAgents,
            MayStopAgents = policy.MayStopAgents,
            MaySendPrompts = policy.MaySendPrompts,
            MayApprovePermissions = policy.MayApprovePermissions,
            MayReadSessions = policy.MayReadSessions,
            AllowedMessageKinds = policy.AllowedMessageKinds?.OrderBy(x => x, StringComparer.Ordinal).ToArray(),
        };
    }
}


using System.Text.Json;

namespace FreeRein.Companion.Bridge;

/// <summary>Persisted metadata-only link between an external native session ID and an approved <c>projectId</c>.</summary>
public sealed record BridgedSessionLink(
    string SessionId,
    string ProviderId,
    string ProjectId,
    string Source,
    DateTimeOffset CreatedAtUtc,
    string? CustomTitle = null);

/// <summary>
/// Atomic JSON metadata store (<c>bridged-sessions.json</c>) recording session-to-project associations.
/// Stores strictly operational metadata — NEVER prompt text or transcript contents.
/// </summary>
public sealed class BridgedSessionMetadataStore : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string directory;
    private readonly string filePath;
    private readonly SemaphoreSlim ioLock = new(1, 1);
    private readonly Dictionary<string, BridgedSessionLink> cache = new(StringComparer.Ordinal);
    private bool loaded;

    /// <summary>Creates a metadata store inside <paramref name="storeDirectory"/>.</summary>
    public BridgedSessionMetadataStore(string storeDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeDirectory);
        directory = storeDirectory;
        filePath = Path.Combine(storeDirectory, "bridged-sessions.json");
        Directory.CreateDirectory(directory);
        LoadSyncInitial();
    }

    /// <summary>Fast synchronous lookup of a persisted link for policy authorization.</summary>
    public BridgedSessionLink? TryGetCached(string sessionId)
    {
        lock (cache)
        {
            return cache.TryGetValue(sessionId, out BridgedSessionLink? link) ? link : null;
        }
    }

    /// <summary>Persists or updates a session-to-project link atomically.</summary>
    public async ValueTask UpsertAsync(BridgedSessionLink link, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(link);
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (cache)
            {
                cache[link.SessionId] = link;
            }

            await SaveLockedAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <summary>Lists all persisted session links.</summary>
    public IReadOnlyList<BridgedSessionLink> ListCached()
    {
        lock (cache)
        {
            return cache.Values.ToArray();
        }
    }

    /// <inheritdoc />
    public void Dispose() => ioLock.Dispose();

    private void LoadSyncInitial()
    {
        if (loaded)
        {
            return;
        }

        loaded = true;
        if (!File.Exists(filePath))
        {
            return;
        }

        try
        {
            string json = File.ReadAllText(filePath);
            if (string.IsNullOrWhiteSpace(json))
            {
                return;
            }

            List<BridgedSessionLink>? items = JsonSerializer.Deserialize<List<BridgedSessionLink>>(json, JsonOptions);
            if (items is not null)
            {
                lock (cache)
                {
                    foreach (BridgedSessionLink item in items)
                    {
                        if (!string.IsNullOrWhiteSpace(item.SessionId))
                        {
                            cache[item.SessionId] = item;
                        }
                    }
                }
            }
        }
        catch
        {
            // Resilient against corrupt/partial metadata files; rebuilt dynamically on discovery.
        }
    }

    private async ValueTask SaveLockedAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(directory);
        List<BridgedSessionLink> snapshot;
        lock (cache)
        {
            snapshot = cache.Values
                .OrderByDescending(x => x.CreatedAtUtc)
                .Take(500)
                .ToList();
        }

        string tmp = Path.Combine(directory, $"bridged-sessions.{Guid.NewGuid():N}.tmp");
        string json = JsonSerializer.Serialize(snapshot, JsonOptions);
        await File.WriteAllTextAsync(tmp, json, ct).ConfigureAwait(false);
        File.Move(tmp, filePath, overwrite: true);
    }
}


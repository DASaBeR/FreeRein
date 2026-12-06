using System.Text.Json;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Storage;

/// <summary>One registered local project mapping a safe <see cref="ProjectId"/> to a PC directory (roadmap 7B).</summary>
public sealed record RegisteredProject(string ProjectId, string WorkingDirectory, string? DisplayName = null);

/// <summary>
/// Persistent atomic <c>projects.json</c> registry mapping safe <c>projectId</c> identifiers to local PC directories.
/// Ensures Mobile devices NEVER supply raw filesystem paths to the PC Companion (ADR-010).
/// </summary>
public sealed class ProjectRegistry : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string directory;
    private readonly string filePath;
    private readonly SemaphoreSlim ioLock = new(1, 1);

    /// <summary>Creates a persistent project registry in <paramref name="storeDirectory"/>.</summary>
    public ProjectRegistry(string storeDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeDirectory);
        directory = storeDirectory;
        filePath = Path.Combine(storeDirectory, "projects.json");
        Directory.CreateDirectory(directory);
    }

    /// <summary>Full path to <c>projects.json</c>.</summary>
    public string FilePath => filePath;

    /// <summary>Registers or updates a project mapping. Validates <paramref name="projectId"/> against shell-safe rules.</summary>
    public async ValueTask<RegisteredProject> UpsertAsync(
        string projectId,
        string workingDirectory,
        string? displayName = null,
        CancellationToken cancellationToken = default)
    {
        if (!SafeAgentArgumentBuilder.IsSafeIdentifier(projectId, maxLength: 128))
        {
            throw new ArgumentException("ProjectId contains disallowed characters.", nameof(projectId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(workingDirectory);
        string fullPath = Path.GetFullPath(workingDirectory);

        var entry = new RegisteredProject(projectId, fullPath, string.IsNullOrWhiteSpace(displayName) ? projectId : displayName.Trim());
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, RegisteredProject> map = await LoadLockedAsync(cancellationToken).ConfigureAwait(false);
            map[projectId] = entry;
            await SaveLockedAsync(map, cancellationToken).ConfigureAwait(false);
            return entry;
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <summary>Looks up a registered project by <paramref name="projectId"/>.</summary>
    public async ValueTask<RegisteredProject?> GetAsync(string projectId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(projectId);
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, RegisteredProject> map = await LoadLockedAsync(cancellationToken).ConfigureAwait(false);
            return map.TryGetValue(projectId, out RegisteredProject? p) ? p : null;
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <summary>Removes a registered project.</summary>
    public async ValueTask<bool> RemoveAsync(string projectId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(projectId);
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, RegisteredProject> map = await LoadLockedAsync(cancellationToken).ConfigureAwait(false);
            if (!map.Remove(projectId))
            {
                return false;
            }

            await SaveLockedAsync(map, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <summary>Lists all registered projects.</summary>
    public async ValueTask<IReadOnlyList<RegisteredProject>> ListAsync(CancellationToken cancellationToken = default)
    {
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, RegisteredProject> map = await LoadLockedAsync(cancellationToken).ConfigureAwait(false);
            return map.Values.OrderBy(p => p.ProjectId, StringComparer.Ordinal).ToArray();
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose() => ioLock.Dispose();

    private async ValueTask<Dictionary<string, RegisteredProject>> LoadLockedAsync(CancellationToken ct)
    {
        if (!File.Exists(filePath))
        {
            return new Dictionary<string, RegisteredProject>(StringComparer.Ordinal);
        }

        string json = await File.ReadAllTextAsync(filePath, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(json))
        {
            return new Dictionary<string, RegisteredProject>(StringComparer.Ordinal);
        }

        List<RegisteredProject>? items = JsonSerializer.Deserialize<List<RegisteredProject>>(json, JsonOptions);
        var map = new Dictionary<string, RegisteredProject>(StringComparer.Ordinal);
        if (items is not null)
        {
            foreach (RegisteredProject item in items)
            {
                if (!string.IsNullOrWhiteSpace(item.ProjectId))
                {
                    map[item.ProjectId] = item;
                }
            }
        }

        return map;
    }

    private async ValueTask SaveLockedAsync(Dictionary<string, RegisteredProject> map, CancellationToken ct)
    {
        Directory.CreateDirectory(directory);
        string tmp = Path.Combine(directory, $"projects.{Guid.NewGuid():N}.tmp");
        string json = JsonSerializer.Serialize(map.Values.OrderBy(p => p.ProjectId, StringComparer.Ordinal).ToList(), JsonOptions);
        await File.WriteAllTextAsync(tmp, json, ct).ConfigureAwait(false);
        File.Move(tmp, filePath, overwrite: true);
    }
}


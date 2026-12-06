using System.Text.Json;
using FreeRein.Companion.Models;

namespace FreeRein.Companion.Storage;

/// <summary>
/// Persists user notification preferences to <c>notifications.json</c> via atomic temp-file replacement.
/// </summary>
public sealed class NotificationPreferencesStore : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string directory;
    private readonly string filePath;
    private readonly SemaphoreSlim ioLock = new(1, 1);

    /// <summary>Creates a preferences store in <paramref name="storeDirectory"/>.</summary>
    public NotificationPreferencesStore(string storeDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeDirectory);
        directory = storeDirectory;
        filePath = Path.Combine(storeDirectory, "notifications.json");
        Directory.CreateDirectory(directory);
    }

    /// <summary>Loads current notification preferences (or sensible privacy-preserving defaults).</summary>
    public async ValueTask<NotificationPreferences> GetAsync(CancellationToken cancellationToken = default)
    {
        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(filePath))
            {
                return new NotificationPreferences();
            }

            string json = await File.ReadAllTextAsync(filePath, cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json))
            {
                return new NotificationPreferences();
            }

            return JsonSerializer.Deserialize<NotificationPreferences>(json, JsonOptions) ?? new NotificationPreferences();
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <summary>Saves updated notification preferences.</summary>
    public async ValueTask<NotificationPreferences> SaveAsync(NotificationPreferences preferences, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(preferences);
        NotificationPreferences clamped = preferences with
        {
            UnansweredReminderSeconds = Math.Clamp(preferences.UnansweredReminderSeconds, 0, 3600),
        };

        await ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Directory.CreateDirectory(directory);
            string tmp = Path.Combine(directory, $"notifications.{Guid.NewGuid():N}.tmp");
            string json = JsonSerializer.Serialize(clamped, JsonOptions);
            await File.WriteAllTextAsync(tmp, json, cancellationToken).ConfigureAwait(false);
            File.Move(tmp, filePath, overwrite: true);
            return clamped;
        }
        finally
        {
            ioLock.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose() => ioLock.Dispose();
}


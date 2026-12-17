using System.Text.Json;
using System.Text.Json.Serialization;

namespace FreeRein.Companion.Connectivity;

/// <summary>The self-hosted Relay this PC is enrolled with (remote access plan 10B).</summary>
/// <param name="RelayUrl">Public <c>wss://</c> URL of the Relay.</param>
/// <param name="SpkiPin">Leaf SPKI pin for a self-signed (IP-mode) Relay, or <see langword="null"/> for a trusted certificate.</param>
/// <param name="EnrolledAt">When this PC enrolled.</param>
public sealed record RelayConfig(
    [property: JsonPropertyName("relayUrl")] string RelayUrl,
    [property: JsonPropertyName("spkiPin")] string? SpkiPin,
    [property: JsonPropertyName("enrolledAt")] DateTimeOffset EnrolledAt);

/// <summary>
/// Persists <see cref="RelayConfig"/> as <c>relay.json</c> in the Companion data directory. Nothing in it is secret:
/// the Relay authenticates this PC with its DPAPI-protected device key, and the one-time enrollment invite is used once
/// and never stored.
/// </summary>
public sealed class RelayConfigStore
{
    private readonly string path;
    private readonly object gate = new();

    /// <summary>Creates a store at <paramref name="dataDir"/>/relay.json.</summary>
    public RelayConfigStore(string dataDir)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDir);
        path = Path.Combine(dataDir, "relay.json");
    }

    /// <summary>Loads the saved configuration, or <see langword="null"/> when none is saved or the file is unreadable.</summary>
    public RelayConfig? Load()
    {
        lock (gate)
        {
            try
            {
                if (!File.Exists(path))
                {
                    return null;
                }

                RelayConfig? config = JsonSerializer.Deserialize<RelayConfig>(File.ReadAllText(path));
                return config is { RelayUrl.Length: > 0 } ? config : null;
            }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
            {
                return null;
            }
        }
    }

    /// <summary>Saves the configuration atomically (write to a temporary file, then replace).</summary>
    public void Save(RelayConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        lock (gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(config));
            File.Move(tmp, path, overwrite: true);
        }
    }

    /// <summary>Removes the saved configuration.</summary>
    public void Delete()
    {
        lock (gate)
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
    }
}

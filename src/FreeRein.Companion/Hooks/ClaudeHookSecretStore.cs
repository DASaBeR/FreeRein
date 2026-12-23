using System.Security.Cryptography;

namespace FreeRein.Companion.Hooks;

/// <summary>
/// The per-install secret that Claude Code's hooks send to the Companion (Phase 11C-1). Without it, no other local
/// program can post questions to the user's devices or read their answers through the hook endpoints.
/// </summary>
/// <remarks>
/// The secret also has to sit in plain text in <c>~/.claude/settings.json</c>, where Claude Code reads it, so encrypting
/// this copy would add nothing: both files are readable only by the current Windows user. Processes running as that
/// user are outside the threat model, since they can already drive Claude Code directly.
/// </remarks>
public sealed class ClaudeHookSecretStore
{
    private readonly string path;
    private readonly object gate = new();
    private string? cached;

    /// <summary>Creates a store at <paramref name="dataDir"/>/hooks/claude-hook-secret.</summary>
    public ClaudeHookSecretStore(string dataDir)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDir);
        path = Path.Combine(dataDir, "hooks", "claude-hook-secret");
    }

    /// <summary>Where the secret is kept (the Codex forwarder reads it from here at run time).</summary>
    public string FilePath => path;

    /// <summary>Returns the secret, creating it (32 random bytes, base64url) on first use.</summary>
    public string GetOrCreate()
    {
        lock (gate)
        {
            if (cached is not null)
            {
                return cached;
            }

            if (File.Exists(path))
            {
                string existing = File.ReadAllText(path).Trim();
                if (existing.Length >= 32)
                {
                    return cached = existing;
                }
            }

            string secret = Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, secret);
            File.Move(tmp, path, overwrite: true);
            return cached = secret;
        }
    }

    /// <summary>Compares a presented token with the secret in constant time.</summary>
    public bool Matches(string? presented)
    {
        if (string.IsNullOrEmpty(presented))
        {
            return false;
        }

        byte[] expected = System.Text.Encoding.UTF8.GetBytes(GetOrCreate());
        byte[] actual = System.Text.Encoding.UTF8.GetBytes(presented);
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

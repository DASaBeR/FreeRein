using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FreeRein.Companion.Hooks;

/// <summary>Whether FreeRein's Claude Code hooks are in the settings file.</summary>
public enum ClaudeHookState
{
    /// <summary>No FreeRein hook entry is present.</summary>
    NotInstalled = 0,

    /// <summary>Both entries are present with the current address, secret and timeout.</summary>
    Installed,

    /// <summary>Some FreeRein entries are present but differ from what this Companion would write (port, secret, missing one).</summary>
    Outdated,

    /// <summary>The settings file exists but is not strict JSON with an object at the top, so FreeRein leaves it alone.</summary>
    Unreadable,
}

/// <summary>Status of FreeRein's hooks in a Claude Code settings file.</summary>
public sealed record ClaudeHookStatus(ClaudeHookState State, string SettingsPath, string? Error);

/// <summary>Outcome of an install or uninstall.</summary>
public sealed record ClaudeHookChangeResult(bool Ok, ClaudeHookStatus Status, string? BackupPath, string? Error);

/// <summary>
/// Adds and removes FreeRein's two Claude Code hooks in a settings file (Phase 11C-1, decision D11C-5: the user's
/// <c>~/.claude/settings.json</c>): a <c>PreToolUse</c> hook for <c>AskUserQuestion</c> and a <c>PermissionRequest</c>
/// hook for every tool. Both are <c>http</c> hooks to the Companion on loopback.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>FreeRein's entries are recognised by the <see cref="TokenHeader"/> header, so changing the port or the secret
/// replaces them instead of adding duplicates, and other hooks are never touched.</item>
/// <item>The file is parsed as strict JSON. A file with comments or other non-standard content is refused rather than
/// rewritten, so nothing the user wrote is lost.</item>
/// <item>Before every change the current file is copied next to it, and the new file replaces it atomically.</item>
/// </list>
/// </remarks>
public sealed class ClaudeHookInstaller
{
    /// <summary>Header that carries the hook secret, and marks an entry as FreeRein's.</summary>
    public const string TokenHeader = "X-FreeRein-Hook-Token";

    /// <summary>Path of the question hook endpoint.</summary>
    public const string PreToolUsePath = "/hooks/claude/pre-tool-use";

    /// <summary>Path of the approval hook endpoint.</summary>
    public const string PermissionRequestPath = "/hooks/claude/permission-request";

    private const string QuestionStatusMessage = "FreeRein: answer on your phone or in the FreeRein dashboard";
    private const string ApprovalStatusMessage = "FreeRein: decide on your phone or in the FreeRein dashboard";

    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };

    private readonly string settingsPath;
    private readonly int port;
    private readonly ClaudeHookSecretStore secretStore;
    private readonly Func<int> timeoutSeconds;
    private readonly TimeProvider timeProvider;
    private readonly object gate = new();

    /// <summary>Creates an installer for <paramref name="settingsPath"/>.</summary>
    /// <param name="settingsPath">The Claude Code settings file, normally <c>~/.claude/settings.json</c>.</param>
    /// <param name="port">The Companion's loopback dashboard port that serves the hook endpoints.</param>
    /// <param name="secretStore">Source of the hook secret.</param>
    /// <param name="timeoutSeconds">How long Claude Code waits for an answer before it continues without one.</param>
    /// <param name="timeProvider">Clock for backup names.</param>
    public ClaudeHookInstaller(
        string settingsPath,
        int port,
        ClaudeHookSecretStore secretStore,
        int timeoutSeconds = 3600,
        TimeProvider? timeProvider = null)
        : this(settingsPath, port, secretStore, ConstantTimeout(timeoutSeconds), timeProvider)
    {
    }

    /// <summary>Creates an installer whose timeout follows the user's chosen wait.</summary>
    /// <param name="settingsPath">The Claude Code settings file, normally <c>~/.claude/settings.json</c>.</param>
    /// <param name="port">The Companion's loopback dashboard port that serves the hook endpoints.</param>
    /// <param name="secretStore">Source of the hook secret.</param>
    /// <param name="timeoutSeconds">Reads the current timeout; a change marks installed hooks as outdated.</param>
    /// <param name="timeProvider">Clock for backup names.</param>
    public ClaudeHookInstaller(
        string settingsPath,
        int port,
        ClaudeHookSecretStore secretStore,
        Func<int> timeoutSeconds,
        TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(settingsPath);
        ArgumentNullException.ThrowIfNull(secretStore);
        ArgumentNullException.ThrowIfNull(timeoutSeconds);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        this.settingsPath = settingsPath;
        this.port = port;
        this.secretStore = secretStore;
        this.timeoutSeconds = timeoutSeconds;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    private static Func<int> ConstantTimeout(int seconds)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(seconds, 1);
        return () => seconds;
    }

    /// <summary>The default settings file: <c>%USERPROFILE%\.claude\settings.json</c>.</summary>
    public static string DefaultSettingsPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude", "settings.json");

    /// <summary>Reads the current state.</summary>
    public ClaudeHookStatus GetStatus()
    {
        lock (gate)
        {
            if (!TryRead(out JsonObject? root, out string? error))
            {
                return new ClaudeHookStatus(ClaudeHookState.Unreadable, settingsPath, error);
            }

            return new ClaudeHookStatus(Classify(root!), settingsPath, null);
        }
    }

    /// <summary>Adds (or refreshes) FreeRein's hooks. Idempotent.</summary>
    public ClaudeHookChangeResult Install()
    {
        lock (gate)
        {
            if (!TryRead(out JsonObject? root, out string? error))
            {
                return Refused(error!);
            }

            if (Classify(root!) == ClaudeHookState.Installed)
            {
                return new ClaudeHookChangeResult(true, new ClaudeHookStatus(ClaudeHookState.Installed, settingsPath, null), null, null);
            }

            RemoveOurs(root!);
            JsonObject hooks = root!["hooks"] as JsonObject ?? new JsonObject();
            root["hooks"] = hooks;
            Append(hooks, "PreToolUse", BuildGroup("AskUserQuestion", PreToolUsePath, QuestionStatusMessage));
            Append(hooks, "PermissionRequest", BuildGroup(matcher: null, PermissionRequestPath, ApprovalStatusMessage));
            return Write(root);
        }
    }

    /// <summary>Removes FreeRein's hooks and leaves everything else as it was. Idempotent.</summary>
    public ClaudeHookChangeResult Uninstall()
    {
        lock (gate)
        {
            if (!TryRead(out JsonObject? root, out string? error))
            {
                return Refused(error!);
            }

            if (!RemoveOurs(root!))
            {
                return new ClaudeHookChangeResult(true, new ClaudeHookStatus(ClaudeHookState.NotInstalled, settingsPath, null), null, null);
            }

            return Write(root!);
        }
    }

    private ClaudeHookChangeResult Refused(string error) =>
        new(false, new ClaudeHookStatus(ClaudeHookState.Unreadable, settingsPath, error), null, error);

    private bool TryRead(out JsonObject? root, out string? error)
    {
        root = null;
        error = null;
        string text;
        try
        {
            if (!File.Exists(settingsPath))
            {
                root = new JsonObject();
                return true;
            }

            text = File.ReadAllText(settingsPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = $"Could not read {settingsPath}: {ex.Message}";
            return false;
        }

        if (string.IsNullOrWhiteSpace(text))
        {
            root = new JsonObject();
            return true;
        }

        try
        {
            // Strict: no comments, no trailing commas. Rewriting a lenient parse would silently drop the user's comments.
            JsonNode? node = JsonNode.Parse(text, documentOptions: new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false,
            });
            if (node is JsonObject obj)
            {
                root = obj;
                return true;
            }

            error = $"{settingsPath} does not hold a JSON object, so FreeRein left it unchanged.";
            return false;
        }
        catch (JsonException ex)
        {
            error = $"{settingsPath} is not plain JSON (line {ex.LineNumber + 1}), so FreeRein left it unchanged. "
                + "Remove comments or trailing commas, or add the hooks by hand.";
            return false;
        }
    }

    private ClaudeHookChangeResult Write(JsonObject root)
    {
        string? backup = null;
        try
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(settingsPath))!;
            Directory.CreateDirectory(dir);
            if (File.Exists(settingsPath))
            {
                string stamp = timeProvider.GetUtcNow().ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
                backup = $"{settingsPath}.freerein-{stamp}.bak";
                File.Copy(settingsPath, backup, overwrite: true);
            }

            string tmp = settingsPath + ".freerein.tmp";
            File.WriteAllText(tmp, root.ToJsonString(WriteOptions) + Environment.NewLine);
            File.Move(tmp, settingsPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            string error = $"Could not write {settingsPath}: {ex.Message}";
            return new ClaudeHookChangeResult(false, GetStatusUnlocked(), backup, error);
        }

        return new ClaudeHookChangeResult(true, GetStatusUnlocked(), backup, null);
    }

    private ClaudeHookStatus GetStatusUnlocked() =>
        TryRead(out JsonObject? root, out string? error)
            ? new ClaudeHookStatus(Classify(root!), settingsPath, null)
            : new ClaudeHookStatus(ClaudeHookState.Unreadable, settingsPath, error);

    private ClaudeHookState Classify(JsonObject root)
    {
        if (root["hooks"] is not JsonObject hooks)
        {
            return ClaudeHookState.NotInstalled;
        }

        int ours = 0;
        bool questionOk = false;
        bool approvalOk = false;
        foreach ((string eventName, JsonNode? groups) in hooks)
        {
            foreach ((JsonObject group, JsonObject hook) in EnumerateHooks(groups))
            {
                if (!IsOurs(hook))
                {
                    continue;
                }

                ours++;
                string? matcher = ReadString(group, "matcher");
                if (eventName == "PreToolUse" && matcher == "AskUserQuestion" && IsCurrent(hook, PreToolUsePath))
                {
                    questionOk = true;
                }
                else if (eventName == "PermissionRequest" && string.IsNullOrEmpty(matcher) && IsCurrent(hook, PermissionRequestPath))
                {
                    approvalOk = true;
                }
            }
        }

        if (ours == 0)
        {
            return ClaudeHookState.NotInstalled;
        }

        return questionOk && approvalOk && ours == 2 ? ClaudeHookState.Installed : ClaudeHookState.Outdated;
    }

    private bool IsCurrent(JsonObject hook, string path) =>
        ReadString(hook, "type") == "http"
        && ReadString(hook, "url") == Url(path)
        && hook["headers"] is JsonObject headers
        && ReadString(headers, TokenHeader) == secretStore.GetOrCreate()
        && (hook["timeout"] as JsonValue)?.TryGetValue(out int t) == true && t == timeoutSeconds();

    // Removes every FreeRein hook, then any group, event list or hooks object that became empty because of it.
    private static bool RemoveOurs(JsonObject root)
    {
        if (root["hooks"] is not JsonObject hooks)
        {
            return false;
        }

        bool removed = false;
        foreach (string eventName in hooks.Select(kv => kv.Key).ToList())
        {
            if (hooks[eventName] is not JsonArray groups)
            {
                continue;
            }

            bool removedHere = false;
            for (int g = groups.Count - 1; g >= 0; g--)
            {
                if (groups[g] is not JsonObject group || group["hooks"] is not JsonArray list)
                {
                    continue;
                }

                int before = list.Count;
                for (int h = list.Count - 1; h >= 0; h--)
                {
                    if (list[h] is JsonObject hook && IsOurs(hook))
                    {
                        list.RemoveAt(h);
                    }
                }

                if (list.Count != before)
                {
                    removedHere = true;
                    if (list.Count == 0)
                    {
                        groups.RemoveAt(g);
                    }
                }
            }

            if (removedHere)
            {
                removed = true;
                if (groups.Count == 0)
                {
                    hooks.Remove(eventName);
                }
            }
        }

        if (removed && hooks.Count == 0)
        {
            root.Remove("hooks");
        }

        return removed;
    }

    private static IEnumerable<(JsonObject Group, JsonObject Hook)> EnumerateHooks(JsonNode? groups)
    {
        if (groups is not JsonArray array)
        {
            yield break;
        }

        foreach (JsonNode? g in array)
        {
            if (g is JsonObject group && group["hooks"] is JsonArray list)
            {
                foreach (JsonNode? h in list)
                {
                    if (h is JsonObject hook)
                    {
                        yield return (group, hook);
                    }
                }
            }
        }
    }

    private static bool IsOurs(JsonObject hook) =>
        hook["headers"] is JsonObject headers && headers.ContainsKey(TokenHeader);

    private static void Append(JsonObject hooks, string eventName, JsonObject group)
    {
        if (hooks[eventName] is not JsonArray groups)
        {
            groups = new JsonArray();
            hooks[eventName] = groups;
        }

        groups.Add(group);
    }

    private JsonObject BuildGroup(string? matcher, string path, string statusMessage)
    {
        var group = new JsonObject();
        if (matcher is not null)
        {
            group["matcher"] = matcher;
        }

        group["hooks"] = new JsonArray(new JsonObject
        {
            ["type"] = "http",
            ["url"] = Url(path),
            ["headers"] = new JsonObject { [TokenHeader] = secretStore.GetOrCreate() },
            ["timeout"] = timeoutSeconds(),
            ["statusMessage"] = statusMessage,
        });
        return group;
    }

    private string Url(string path) => $"http://127.0.0.1:{port.ToString(CultureInfo.InvariantCulture)}{path}";

    private static string? ReadString(JsonObject obj, string name) =>
        (obj[name] as JsonValue)?.TryGetValue(out string? s) == true ? s : null;
}

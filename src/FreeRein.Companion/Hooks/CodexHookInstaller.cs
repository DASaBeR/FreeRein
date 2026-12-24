using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace FreeRein.Companion.Hooks;

/// <summary>
/// Adds and removes FreeRein's Codex hook (Phase 11C-6): one <c>PermissionRequest</c> hook in the user's Codex
/// <c>hooks.json</c>, so Codex's approval prompts can be decided from the user's devices while Away is on.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Codex runs only <c>command</c> hooks (no <c>http</c> hooks), so FreeRein writes a small PowerShell forwarder to
/// its data folder. The forwarder reads the hook secret at run time, so the secret is never in <c>hooks.json</c>.</item>
/// <item>The forwarder posts the hook input to the Companion on loopback and prints the answer. On any error (Companion
/// not running, refused, timed out) it prints nothing and exits 0, so Codex asks as usual: nothing is ever allowed
/// without a decision.</item>
/// <item>Codex runs a non-managed hook only after the user trusts it (<c>/hooks</c> in the CLI, Settings &gt; Hooks in the
/// app), and trust is tied to the hook's content. The entry is therefore kept stable: its timeout is the longest wait the
/// user can choose, and the broker ends the wait earlier when the user's own wait runs out.</item>
/// <item>FreeRein's entry is recognised by the forwarder's file name in the command, so other hooks are never touched.
/// The file is strict JSON, backed up before every change and replaced atomically (<see cref="HookSettingsFile"/>).</item>
/// </list>
/// </remarks>
public sealed class CodexHookInstaller
{
    /// <summary>Path of the Codex approval hook endpoint.</summary>
    public const string PermissionRequestPath = "/hooks/codex/permission-request";

    /// <summary>File name of the forwarder in <c>&lt;DataDir&gt;/hooks</c>; also marks an entry as FreeRein's.</summary>
    public const string ScriptFileName = "freerein-codex-permission-request.ps1";

    /// <summary>Codex's hook timeout: the longest wait plus the margin, so changing the wait never changes the entry.</summary>
    public const int TimeoutSeconds = (ClaudeForwardingSwitch.MaxWaitMinutes * 60) + ClaudeForwardingSwitch.HookTimeoutMarginSeconds;

    private const string StatusMessage = "FreeRein: decide on your phone or in the FreeRein dashboard";

    private readonly string hooksPath;
    private readonly string scriptPath;
    private readonly int port;
    private readonly ClaudeHookSecretStore secretStore;
    private readonly TimeProvider timeProvider;
    private readonly object gate = new();

    /// <summary>Creates an installer.</summary>
    /// <param name="hooksPath">Codex's user hooks file, normally <c>~/.codex/hooks.json</c>.</param>
    /// <param name="dataDir">The Companion data folder; the forwarder is written to its <c>hooks</c> folder.</param>
    /// <param name="port">The Companion's loopback dashboard port that serves the hook endpoint.</param>
    /// <param name="secretStore">Source of the hook secret, read by the forwarder from its file.</param>
    /// <param name="timeProvider">Clock for backup names.</param>
    public CodexHookInstaller(string hooksPath, string dataDir, int port, ClaudeHookSecretStore secretStore, TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hooksPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDir);
        ArgumentNullException.ThrowIfNull(secretStore);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        this.hooksPath = hooksPath;
        scriptPath = Path.GetFullPath(Path.Combine(dataDir, "hooks", ScriptFileName));
        this.port = port;
        this.secretStore = secretStore;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>The default hooks file: <c>$CODEX_HOME/hooks.json</c>, else <c>%USERPROFILE%\.codex\hooks.json</c>.</summary>
    public static string DefaultHooksPath
    {
        get
        {
            string? codexHome = Environment.GetEnvironmentVariable("CODEX_HOME");
            string dir = string.IsNullOrWhiteSpace(codexHome)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".codex")
                : codexHome;
            return Path.Combine(dir, "hooks.json");
        }
    }

    /// <summary>Where the forwarder is written.</summary>
    public string ScriptPath => scriptPath;

    /// <summary>The command Codex runs.</summary>
    public string Command => $"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{scriptPath}\"";

    /// <summary>Reads the current state.</summary>
    public ClaudeHookStatus GetStatus()
    {
        lock (gate)
        {
            return GetStatusUnlocked();
        }
    }

    /// <summary>Writes the forwarder and adds (or refreshes) the hook entry. Idempotent.</summary>
    public ClaudeHookChangeResult Install()
    {
        lock (gate)
        {
            if (!HookSettingsFile.TryRead(hooksPath, out JsonObject? root, out string? error))
            {
                return Refused(error!);
            }

            try
            {
                WriteScriptIfChanged();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return Refused($"Could not write {scriptPath}: {ex.Message}");
            }

            if (Classify(root!) == ClaudeHookState.Installed)
            {
                return new ClaudeHookChangeResult(true, new ClaudeHookStatus(ClaudeHookState.Installed, hooksPath, null), null, null);
            }

            HookSettingsFile.RemoveHooks(root!, IsOurs);
            JsonObject hooks = root!["hooks"] as JsonObject ?? new JsonObject();
            root["hooks"] = hooks;
            HookSettingsFile.Append(hooks, "PermissionRequest", new JsonObject
            {
                ["hooks"] = new JsonArray(new JsonObject
                {
                    ["type"] = "command",
                    ["command"] = Command,
                    ["timeout"] = TimeoutSeconds,
                    ["statusMessage"] = StatusMessage,
                }),
            });
            return Write(root);
        }
    }

    /// <summary>Removes the hook entry and the forwarder; everything else stays as it was. Idempotent.</summary>
    public ClaudeHookChangeResult Uninstall()
    {
        lock (gate)
        {
            if (!HookSettingsFile.TryRead(hooksPath, out JsonObject? root, out string? error))
            {
                return Refused(error!);
            }

            TryDeleteScript();
            if (!HookSettingsFile.RemoveHooks(root!, IsOurs))
            {
                return new ClaudeHookChangeResult(true, new ClaudeHookStatus(ClaudeHookState.NotInstalled, hooksPath, null), null, null);
            }

            return Write(root!);
        }
    }

    /// <summary>The forwarder's content for this Companion.</summary>
    public string BuildScript()
    {
        string url = $"http://127.0.0.1:{port.ToString(CultureInfo.InvariantCulture)}{PermissionRequestPath}";
        string secretPath = Path.GetFullPath(secretStore.FilePath);

        // Windows PowerShell 5.1. Any failure prints nothing and exits 0: Codex then asks as usual.
        var sb = new StringBuilder();
        sb.Append("# Written by FreeRein: forwards Codex approval prompts to the FreeRein Companion.\n");
        sb.Append("# FreeRein rewrites or removes this file; disconnect Codex in the FreeRein dashboard instead of editing it.\n");
        sb.Append("$ErrorActionPreference = 'Stop'\n");
        sb.Append("try {\n");
        sb.Append("    $utf8 = New-Object System.Text.UTF8Encoding($false)\n");
        sb.Append("    [Console]::InputEncoding = $utf8\n");
        sb.Append("    [Console]::OutputEncoding = $utf8\n");
        sb.Append("    $body = [Console]::In.ReadToEnd()\n");
        sb.Append("    $token = (Get-Content -LiteralPath ").Append(PsQuote(secretPath)).Append(" -Raw).Trim()\n");
        sb.Append("    $response = Invoke-WebRequest -UseBasicParsing -Method Post -Uri ").Append(PsQuote(url))
            .Append(" -Headers @{ 'X-FreeRein-Hook-Token' = $token } -ContentType 'application/json; charset=utf-8'")
            .Append(" -Body $utf8.GetBytes($body) -TimeoutSec 0\n");
        sb.Append("    $text = $utf8.GetString($response.RawContentStream.ToArray()).Trim()\n");
        sb.Append("    if ($response.StatusCode -eq 200 -and $text.Length -gt 2) { [Console]::Out.Write($text) }\n");
        sb.Append("} catch {\n");
        sb.Append("}\n");
        sb.Append("exit 0\n");
        return sb.ToString();
    }

    private ClaudeHookChangeResult Refused(string error) =>
        new(false, new ClaudeHookStatus(ClaudeHookState.Unreadable, hooksPath, error), null, error);

    private ClaudeHookChangeResult Write(JsonObject root) =>
        HookSettingsFile.TryWrite(hooksPath, root, timeProvider, out string? backup, out string? error)
            ? new ClaudeHookChangeResult(true, GetStatusUnlocked(), backup, null)
            : new ClaudeHookChangeResult(false, GetStatusUnlocked(), backup, error);

    private ClaudeHookStatus GetStatusUnlocked() =>
        HookSettingsFile.TryRead(hooksPath, out JsonObject? root, out string? error)
            ? new ClaudeHookStatus(Classify(root!), hooksPath, null)
            : new ClaudeHookStatus(ClaudeHookState.Unreadable, hooksPath, error);

    private ClaudeHookState Classify(JsonObject root)
    {
        if (root["hooks"] is not JsonObject hooks)
        {
            return ClaudeHookState.NotInstalled;
        }

        int ours = 0;
        bool current = false;
        foreach ((string eventName, JsonNode? groups) in hooks)
        {
            foreach ((JsonObject group, JsonObject hook) in HookSettingsFile.EnumerateHooks(groups))
            {
                if (!IsOurs(hook))
                {
                    continue;
                }

                ours++;
                string? matcher = HookSettingsFile.ReadString(group, "matcher");
                current |= eventName == "PermissionRequest"
                    && (string.IsNullOrEmpty(matcher) || matcher == "*")
                    && HookSettingsFile.ReadString(hook, "type") == "command"
                    && HookSettingsFile.ReadString(hook, "command") == Command
                    && (hook["timeout"] as JsonValue)?.TryGetValue(out int t) == true && t == TimeoutSeconds;
            }
        }

        if (ours == 0)
        {
            return ClaudeHookState.NotInstalled;
        }

        return current && ours == 1 && ScriptIsCurrent() ? ClaudeHookState.Installed : ClaudeHookState.Outdated;
    }

    private bool ScriptIsCurrent()
    {
        try
        {
            return File.Exists(scriptPath) && File.ReadAllText(scriptPath) == BuildScript();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private void WriteScriptIfChanged()
    {
        if (ScriptIsCurrent())
        {
            return;
        }

        secretStore.GetOrCreate();
        Directory.CreateDirectory(Path.GetDirectoryName(scriptPath)!);
        string tmp = scriptPath + ".tmp";
        // With a BOM: Windows PowerShell 5.1 reads a script without one in the ANSI code page (non-ASCII paths).
        File.WriteAllText(tmp, BuildScript(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        File.Move(tmp, scriptPath, overwrite: true);
    }

    private void TryDeleteScript()
    {
        try
        {
            File.Delete(scriptPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Harmless: without the hook entry nothing runs it.
        }
    }

    private static bool IsOurs(JsonObject hook) =>
        (HookSettingsFile.ReadString(hook, "command") ?? string.Empty).Contains(ScriptFileName, StringComparison.OrdinalIgnoreCase)
        || (HookSettingsFile.ReadString(hook, "commandWindows") ?? string.Empty).Contains(ScriptFileName, StringComparison.OrdinalIgnoreCase);

    private static string PsQuote(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
}

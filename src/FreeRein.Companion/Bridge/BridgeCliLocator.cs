using FreeRein.Companion.Adapters;

namespace FreeRein.Companion.Bridge;

/// <summary>Resolved executable and optional fixed prefix arguments for shell-free <c>UseShellExecute = false</c> launches.</summary>
public sealed record ResolvedCliCommand(bool Found, string FileName, IReadOnlyList<string> PrefixArgs, string? DisplayPath);

/// <summary>
/// Resolves local AI agent CLI binaries (Claude Code, OpenAI Codex) safely on Windows and POSIX
/// without ever invoking <c>cmd.exe</c> or a shell (ADR-010).
/// </summary>
public static class BridgeCliLocator
{
    /// <summary>Resolves the native Claude Code executable (<c>claude.exe</c> / <c>claude</c>).</summary>
    public static ResolvedCliCommand ResolveClaude(string? overridePath = null)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            (bool found, string? path) = CliExecutableLocator.Probe(overridePath);
            return new ResolvedCliCommand(found, path ?? overridePath, [], path);
        }

        if (OperatingSystem.IsWindows())
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string[] candidates =
            [
                Path.Combine(appData, "npm", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"),
                Path.Combine(userProfile, ".local", "bin", "claude.exe"),
                Path.Combine(userProfile, ".claude", "local", "claude.exe"),
            ];
            foreach (string c in candidates)
            {
                if (File.Exists(c))
                {
                    return new ResolvedCliCommand(true, c, [], c);
                }
            }

            string npmCliJs = Path.Combine(appData, "npm", "node_modules", "@anthropic-ai", "claude-code", "cli.js");
            if (File.Exists(npmCliJs))
            {
                (bool nodeFound, string? nodePath) = CliExecutableLocator.Probe("node.exe");
                if (nodeFound && nodePath is not null)
                {
                    return new ResolvedCliCommand(true, nodePath, [npmCliJs], npmCliJs);
                }
            }

            (bool exeFound, string? exePath) = CliExecutableLocator.Probe("claude.exe");
            if (exeFound && exePath is not null)
            {
                return new ResolvedCliCommand(true, exePath, [], exePath);
            }
        }
        else
        {
            (bool found, string? path) = CliExecutableLocator.Probe("claude");
            if (found && path is not null)
            {
                return new ResolvedCliCommand(true, path, [], path);
            }
        }

        return new ResolvedCliCommand(false, OperatingSystem.IsWindows() ? "claude.exe" : "claude", [], null);
    }

    /// <summary>Resolves OpenAI Codex CLI directly (<c>node.exe + codex.js</c> or native <c>codex.exe</c> / <c>codex</c>).</summary>
    public static ResolvedCliCommand ResolveCodex(string? overridePath = null)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            (bool found, string? path) = CliExecutableLocator.Probe(overridePath);
            return new ResolvedCliCommand(found, path ?? overridePath, [], path);
        }

        if (OperatingSystem.IsWindows())
        {
            (bool exeFound, string? exePath) = CliExecutableLocator.Probe("codex.exe");
            if (exeFound && exePath is not null)
            {
                return new ResolvedCliCommand(true, exePath, [], exePath);
            }

            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string codexJs = Path.Combine(appData, "npm", "node_modules", "@openai", "codex", "bin", "codex.js");
            if (File.Exists(codexJs))
            {
                (bool nodeFound, string? nodePath) = CliExecutableLocator.Probe("node.exe");
                if (nodeFound && nodePath is not null)
                {
                    return new ResolvedCliCommand(true, nodePath, [codexJs], codexJs);
                }
            }
        }
        else
        {
            (bool found, string? path) = CliExecutableLocator.Probe("codex");
            if (found && path is not null)
            {
                return new ResolvedCliCommand(true, path, [], path);
            }
        }

        return new ResolvedCliCommand(false, OperatingSystem.IsWindows() ? "codex.exe" : "codex", [], null);
    }
}


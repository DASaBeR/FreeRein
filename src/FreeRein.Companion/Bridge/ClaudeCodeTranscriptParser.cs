using System.Globalization;
using System.Text;
using System.Text.Json;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;

namespace FreeRein.Companion.Bridge;

/// <summary>Parsed snapshot of a Claude Code <c>&lt;session-id&gt;.jsonl</c> transcript file.</summary>
public sealed record ParsedClaudeTranscript(
    string SessionId,
    IReadOnlyList<ChatTranscriptItem> Items,
    string RunState,
    string? InferredTitle,
    string? MatchedProjectId,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset LastActivityUtc,
    string? LastPreview);

/// <summary>
/// Deterministic parser for Claude Code (Desktop &amp; CLI) JSONL transcripts
/// (<c>~/.claude/projects/&lt;encoded-cwd&gt;/&lt;session-id&gt;.jsonl</c>).
/// Translates <c>user</c> prompts, <c>assistant</c> thinking / <c>tool_use</c> / Markdown text blocks,
/// <c>tool_result</c> outputs (correlated by <c>tool_use_id</c>), <c>ai-title</c> metadata, and exact
/// <c>workingDirectory</c> / encoded-folder project mapping into normalized <see cref="ChatTranscriptItem"/> entries.
/// </summary>
public static class ClaudeCodeTranscriptParser
{
    /// <summary>Parses a Claude Code JSONL transcript file safely using shared read access.</summary>
    public static ParsedClaudeTranscript ParseFile(
        string sessionId,
        string transcriptPath,
        string? encodedProjectDirName,
        IReadOnlyList<RegisteredProject> projects)
    {
        List<string> lines = ReadLinesShared(transcriptPath);
        DateTimeOffset fallbackTime = File.Exists(transcriptPath)
            ? new DateTimeOffset(File.GetLastWriteTimeUtc(transcriptPath), TimeSpan.Zero)
            : DateTimeOffset.UtcNow;
        return ParseLines(sessionId, lines, encodedProjectDirName, projects, fallbackTime);
    }

    /// <summary>Parses an ordered sequence of Claude Code JSONL lines into normalized chat items and metadata.</summary>
    public static ParsedClaudeTranscript ParseLines(
        string sessionId,
        IEnumerable<string> lines,
        string? encodedProjectDirName,
        IReadOnlyList<RegisteredProject> projects,
        DateTimeOffset? fallbackTimestampUtc = null)
    {
        DateTimeOffset fallback = fallbackTimestampUtc ?? DateTimeOffset.UtcNow;
        List<ChatTranscriptItem> items = [];
        Dictionary<string, int> toolIndexById = new(StringComparer.Ordinal);
        HashSet<string> unresolvedTools = new(StringComparer.Ordinal);

        DateTimeOffset? firstTs = null;
        DateTimeOffset? lastTs = null;
        string? aiTitle = null;
        string? firstUserTitle = null;
        string? observedWorkingDir = null;
        string? lastMeaningfulKind = null;
        string? lastStopReason = null;
        long lineIdx = 0;

        foreach (string rawLine in lines)
        {
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            lineIdx++;
            try
            {
                using JsonDocument doc = JsonDocument.Parse(rawLine);
                JsonElement root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                // Skip subagent sidechain noise so the primary conversation stays clean.
                if (root.TryGetProperty("isSidechain", out JsonElement sc) && sc.ValueKind == JsonValueKind.True)
                {
                    continue;
                }

                DateTimeOffset ts = ParseTimestamp(ReadString(root, "timestamp"), fallback);
                string type = ReadString(root, "type") ?? string.Empty;

                // Capture working directory from top-level cwd or environment attachment snapshot.
                if (observedWorkingDir is null)
                {
                    string? cwd = ReadString(root, "cwd");
                    if (!string.IsNullOrWhiteSpace(cwd))
                    {
                        observedWorkingDir = cwd;
                    }
                    else if (root.TryGetProperty("attachment", out JsonElement att) &&
                             att.ValueKind == JsonValueKind.Object &&
                             string.Equals(ReadString(att, "type"), "environment", StringComparison.OrdinalIgnoreCase) &&
                             att.TryGetProperty("snapshot", out JsonElement snap) &&
                             snap.ValueKind == JsonValueKind.Object)
                    {
                        string? wd = ReadString(snap, "workingDirectory");
                        if (!string.IsNullOrWhiteSpace(wd))
                        {
                            observedWorkingDir = wd;
                        }
                    }
                }

                if (string.Equals(type, "ai-title", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(type, "custom-title", StringComparison.OrdinalIgnoreCase))
                {
                    string? t = ReadString(root, "aiTitle")
                        ?? ReadString(root, "customTitle")
                        ?? ReadString(root, "title")
                        ?? ReadString(root, "content");
                    if (!string.IsNullOrWhiteSpace(t))
                    {
                        aiTitle = t.Trim();
                    }

                    continue;
                }

                if (string.Equals(type, "user", StringComparison.OrdinalIgnoreCase))
                {
                    if (!root.TryGetProperty("message", out JsonElement msg) || msg.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    firstTs ??= ts;
                    lastTs = ts;

                    if (msg.TryGetProperty("content", out JsonElement contentEl))
                    {
                        if (contentEl.ValueKind == JsonValueKind.String)
                        {
                            string clean = CleanUserText(contentEl.GetString() ?? string.Empty);
                            if (!string.IsNullOrWhiteSpace(clean))
                            {
                                ResolveDanglingTools(unresolvedTools, toolIndexById, items);
                                firstUserTitle ??= DeriveTitle(clean);
                                items.Add(new ChatTranscriptItem(
                                    Id: $"{sessionId}:l{lineIdx}:user",
                                    SessionId: sessionId,
                                    Sequence: lineIdx * 100L,
                                    TimestampUtc: ts,
                                    Kind: ChatItemKind.User,
                                    Role: "user",
                                    Markdown: clean,
                                    Status: "done"));
                                lastMeaningfulKind = "user";
                            }
                        }
                        else if (contentEl.ValueKind == JsonValueKind.Array)
                        {
                            List<string> userTextParts = [];
                            foreach (JsonElement block in contentEl.EnumerateArray())
                            {
                                if (block.ValueKind != JsonValueKind.Object)
                                {
                                    continue;
                                }

                                string bType = ReadString(block, "type") ?? string.Empty;
                                if (string.Equals(bType, "text", StringComparison.OrdinalIgnoreCase))
                                {
                                    string t = CleanUserText(ReadString(block, "text") ?? string.Empty);
                                    if (!string.IsNullOrWhiteSpace(t))
                                    {
                                        userTextParts.Add(t);
                                    }
                                }
                                else if (string.Equals(bType, "tool_result", StringComparison.OrdinalIgnoreCase))
                                {
                                    string? toolUseId = ReadString(block, "tool_use_id");
                                    bool isError = block.TryGetProperty("is_error", out JsonElement errEl) && errEl.ValueKind == JsonValueKind.True;
                                    string output = ExtractToolResultText(block);
                                    if (!string.IsNullOrWhiteSpace(toolUseId) &&
                                        toolIndexById.TryGetValue(toolUseId, out int idx) &&
                                        idx >= 0 && idx < items.Count)
                                    {
                                        unresolvedTools.Remove(toolUseId);
                                        items[idx] = items[idx] with
                                        {
                                            ToolOutput = Truncate(output, 6000),
                                            Status = isError ? "error" : "done",
                                        };
                                        lastMeaningfulKind = "tool_result";
                                    }
                                }
                            }

                            if (userTextParts.Count > 0)
                            {
                                ResolveDanglingTools(unresolvedTools, toolIndexById, items);
                                string combined = string.Join("\n\n", userTextParts);
                                firstUserTitle ??= DeriveTitle(combined);
                                items.Add(new ChatTranscriptItem(
                                    Id: $"{sessionId}:l{lineIdx}:user",
                                    SessionId: sessionId,
                                    Sequence: lineIdx * 100L,
                                    TimestampUtc: ts,
                                    Kind: ChatItemKind.User,
                                    Role: "user",
                                    Markdown: combined,
                                    Status: "done"));
                                lastMeaningfulKind = "user";
                            }
                        }
                    }

                    continue;
                }

                if (string.Equals(type, "assistant", StringComparison.OrdinalIgnoreCase))
                {
                    if (!root.TryGetProperty("message", out JsonElement msg) || msg.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    firstTs ??= ts;
                    lastTs = ts;
                    string? model = ReadString(msg, "model");
                    string? stopReason = ReadString(msg, "stop_reason");
                    if (!string.IsNullOrWhiteSpace(stopReason))
                    {
                        lastStopReason = stopReason;
                    }

                    if (!msg.TryGetProperty("content", out JsonElement contentEl) || contentEl.ValueKind != JsonValueKind.Array)
                    {
                        continue;
                    }

                    int subIdx = 0;
                    foreach (JsonElement block in contentEl.EnumerateArray())
                    {
                        if (block.ValueKind != JsonValueKind.Object)
                        {
                            continue;
                        }

                        string bType = ReadString(block, "type") ?? string.Empty;
                        if (string.Equals(bType, "thinking", StringComparison.OrdinalIgnoreCase))
                        {
                            string? thinking = ReadString(block, "thinking");
                            if (!string.IsNullOrWhiteSpace(thinking))
                            {
                                items.Add(new ChatTranscriptItem(
                                    Id: $"{sessionId}:l{lineIdx}:t{subIdx}",
                                    SessionId: sessionId,
                                    Sequence: lineIdx * 100L + subIdx,
                                    TimestampUtc: ts,
                                    Kind: ChatItemKind.Thinking,
                                    Role: "assistant",
                                    Markdown: thinking.Trim(),
                                    Status: "done",
                                    Model: model));
                                lastMeaningfulKind = "thinking";
                            }
                        }
                        else if (string.Equals(bType, "tool_use", StringComparison.OrdinalIgnoreCase))
                        {
                            string toolId = ReadString(block, "id") ?? $"l{lineIdx}-tool-{subIdx}";
                            string toolName = ReadString(block, "name") ?? "tool";
                            (string summary, string? formattedInput) = FormatClaudeToolUse(toolName, block);
                            int idx = items.Count;
                            items.Add(new ChatTranscriptItem(
                                Id: $"{sessionId}:tool:{toolId}",
                                SessionId: sessionId,
                                Sequence: lineIdx * 100L + 10 + subIdx,
                                TimestampUtc: ts,
                                Kind: ChatItemKind.ToolCall,
                                Role: "assistant",
                                Markdown: summary,
                                ToolName: toolName,
                                ToolSummary: summary,
                                ToolInput: formattedInput,
                                Status: "running",
                                Model: model));
                            toolIndexById[toolId] = idx;
                            unresolvedTools.Add(toolId);
                            lastMeaningfulKind = "tool_use";
                        }
                        else if (string.Equals(bType, "text", StringComparison.OrdinalIgnoreCase))
                        {
                            string? text = ReadString(block, "text");
                            if (!string.IsNullOrWhiteSpace(text))
                            {
                                items.Add(new ChatTranscriptItem(
                                    Id: $"{sessionId}:l{lineIdx}:a{subIdx}",
                                    SessionId: sessionId,
                                    Sequence: lineIdx * 100L + 80 + subIdx,
                                    TimestampUtc: ts,
                                    Kind: ChatItemKind.Assistant,
                                    Role: "assistant",
                                    Markdown: text.Trim(),
                                    Status: "done",
                                    Model: model));
                                lastMeaningfulKind = "assistant";
                            }
                        }

                        subIdx++;
                    }

                    if (string.Equals(stopReason, "end_turn", StringComparison.OrdinalIgnoreCase))
                    {
                        ResolveDanglingTools(unresolvedTools, toolIndexById, items);
                    }
                }
            }
            catch (JsonException)
            {
                // Ignore partially flushed trailing lines while Claude Code is mid-write.
            }
        }

        string runState = DetermineRunState(unresolvedTools.Count, lastMeaningfulKind, lastStopReason);
        string? matchedProject = MatchProject(observedWorkingDir, encodedProjectDirName, projects);
        string? lastPreview = ExtractLastPreview(items);

        return new ParsedClaudeTranscript(
            SessionId: sessionId,
            Items: items,
            RunState: runState,
            InferredTitle: aiTitle ?? firstUserTitle,
            MatchedProjectId: matchedProject,
            CreatedAtUtc: firstTs ?? fallback,
            LastActivityUtc: lastTs ?? fallback,
            LastPreview: lastPreview);
    }

    /// <summary>Encodes a local folder path using Claude Code's project directory naming convention.</summary>
    public static string EncodeProjectDirectoryName(string workingDirectory)
    {
        var sb = new StringBuilder(workingDirectory.Length);
        foreach (char c in workingDirectory.TrimEnd('\\', '/'))
        {
            sb.Append(char.IsLetterOrDigit(c) || c == '-' ? c : '-');
        }

        return sb.ToString();
    }

    private static string? MatchProject(
        string? observedWorkingDir,
        string? encodedProjectDirName,
        IReadOnlyList<RegisteredProject> projects)
    {
        if (projects.Count == 0)
        {
            return null;
        }

        StringComparison cmp = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        // 1. Exact or prefix match on workingDirectory captured inside the transcript.
        if (!string.IsNullOrWhiteSpace(observedWorkingDir))
        {
            string normObserved = observedWorkingDir.Replace('\\', '/').TrimEnd('/');
            RegisteredProject? best = null;
            int bestLen = -1;
            foreach (RegisteredProject p in projects)
            {
                string normRoot = p.WorkingDirectory.Replace('\\', '/').TrimEnd('/');
                if (normObserved.Equals(normRoot, cmp) ||
                    (normObserved.StartsWith(normRoot + "/", cmp)))
                {
                    if (normRoot.Length > bestLen)
                    {
                        best = p;
                        bestLen = normRoot.Length;
                    }
                }
            }

            if (best is not null)
            {
                return best.ProjectId;
            }
        }

        // 2. Fallback match on Claude's encoded project directory name (e.g. d--Programming-ASP-Net-Core-FreeRein).
        if (!string.IsNullOrWhiteSpace(encodedProjectDirName))
        {
            foreach (RegisteredProject p in projects)
            {
                string encoded = EncodeProjectDirectoryName(p.WorkingDirectory);
                if (string.Equals(encoded, encodedProjectDirName, cmp))
                {
                    return p.ProjectId;
                }
            }
        }

        return null;
    }

    private static string DetermineRunState(int unresolvedTools, string? lastKind, string? lastStopReason)
    {
        if (unresolvedTools > 0)
        {
            return BridgedRunState.Running;
        }

        if (lastKind is "user" or "tool_result" or "thinking")
        {
            return BridgedRunState.Running;
        }

        if (string.Equals(lastStopReason, "tool_use", StringComparison.OrdinalIgnoreCase))
        {
            return BridgedRunState.Running;
        }

        return BridgedRunState.Idle;
    }

    private static void ResolveDanglingTools(
        HashSet<string> unresolved,
        Dictionary<string, int> indexById,
        List<ChatTranscriptItem> items)
    {
        foreach (string id in unresolved)
        {
            if (indexById.TryGetValue(id, out int idx) &&
                idx >= 0 && idx < items.Count &&
                string.Equals(items[idx].Status, "running", StringComparison.Ordinal))
            {
                items[idx] = items[idx] with { Status = "done" };
            }
        }

        unresolved.Clear();
    }

    private static (string Summary, string? Input) FormatClaudeToolUse(string toolName, JsonElement block)
    {
        if (!block.TryGetProperty("input", out JsonElement inputEl) || inputEl.ValueKind != JsonValueKind.Object)
        {
            return ($"Tool: {toolName}", null);
        }

        if (string.Equals(toolName, "AskUserQuestion", StringComparison.Ordinal))
        {
            return FormatAskUserQuestion(inputEl);
        }

        string? description = ReadString(inputEl, "description");
        string? command = ReadString(inputEl, "command");
        string? filePath = ReadString(inputEl, "file_path") ?? ReadString(inputEl, "path");
        string? pattern = ReadString(inputEl, "pattern");

        string summary;
        if (!string.IsNullOrWhiteSpace(description))
        {
            summary = $"{toolName}: {Truncate(description.Trim(), 64)}";
        }
        else if (!string.IsNullOrWhiteSpace(filePath))
        {
            string fileName = Path.GetFileName(filePath.Replace('\\', '/'));
            summary = $"{toolName} {(string.IsNullOrWhiteSpace(fileName) ? filePath : fileName)}";
        }
        else if (!string.IsNullOrWhiteSpace(command))
        {
            string single = command.Replace('\r', ' ').Replace('\n', ' ').Trim();
            summary = $"Bash: {Truncate(single, 64)}";
        }
        else if (!string.IsNullOrWhiteSpace(pattern))
        {
            summary = $"{toolName}: {Truncate(pattern, 56)}";
        }
        else
        {
            summary = $"Tool: {toolName}";
        }

        var sb = new StringBuilder();
        foreach (JsonProperty prop in inputEl.EnumerateObject())
        {
            if (sb.Length > 0)
            {
                sb.Append('\n');
            }

            string val = prop.Value.ValueKind == JsonValueKind.String
                ? prop.Value.GetString() ?? string.Empty
                : prop.Value.GetRawText();
            sb.Append(prop.Name).Append(": ").Append(Truncate(val, 1200));
        }

        return (summary, sb.Length > 0 ? sb.ToString() : null);
    }

    // A question Claude asks in VS Code, shown read-only on the user's devices while the dialog is open (Phase 11C-5):
    // "Claude asks: <first question>", and each question with its options (○ single choice, ☐ multiple choice).
    private static (string Summary, string? Input) FormatAskUserQuestion(JsonElement inputEl)
    {
        if (!inputEl.TryGetProperty("questions", out JsonElement questions) || questions.ValueKind != JsonValueKind.Array || questions.GetArrayLength() == 0)
        {
            return ("Claude asks a question", null);
        }

        var sb = new StringBuilder();
        string? first = null;
        foreach (JsonElement q in questions.EnumerateArray())
        {
            string text = ReadString(q, "question") ?? string.Empty;
            first ??= text;
            string? header = ReadString(q, "header");
            bool multi = q.TryGetProperty("multiSelect", out JsonElement m) && m.ValueKind == JsonValueKind.True;
            if (sb.Length > 0)
            {
                sb.Append("\n\n");
            }

            sb.Append(string.IsNullOrWhiteSpace(header) ? string.Empty : $"[{Truncate(header, 60)}] ").Append(Truncate(text, 600));
            if (multi)
            {
                sb.Append(" (choose one or more)");
            }

            if (q.TryGetProperty("options", out JsonElement options) && options.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement o in options.EnumerateArray())
                {
                    sb.Append("\n  ").Append(multi ? "☐ " : "○ ").Append(Truncate(ReadString(o, "label") ?? string.Empty, 200));
                    string? desc = ReadString(o, "description");
                    if (!string.IsNullOrWhiteSpace(desc))
                    {
                        sb.Append(" — ").Append(Truncate(desc, 300));
                    }
                }
            }
        }

        int count = questions.GetArrayLength();
        string summary = $"Claude asks: {Truncate(first ?? string.Empty, 80)}" + (count > 1 ? $" (+{count - 1} more)" : string.Empty);
        return (summary, sb.ToString());
    }

    private static string ExtractToolResultText(JsonElement block)
    {
        if (!block.TryGetProperty("content", out JsonElement contentEl))
        {
            return string.Empty;
        }

        if (contentEl.ValueKind == JsonValueKind.String)
        {
            return contentEl.GetString() ?? string.Empty;
        }

        if (contentEl.ValueKind == JsonValueKind.Array)
        {
            List<string> parts = [];
            foreach (JsonElement item in contentEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object &&
                    ReadString(item, "text") is { } t &&
                    !string.IsNullOrWhiteSpace(t))
                {
                    parts.Add(t);
                }
            }

            return string.Join("\n", parts);
        }

        return contentEl.GetRawText();
    }

    private static string CleanUserText(string raw)
    {
        string trimmed = raw.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return string.Empty;
        }

        // Skip internal command wrappers injected by Claude Code.
        if (trimmed.StartsWith("<system-reminder>", StringComparison.Ordinal) ||
            trimmed.StartsWith("<local-command-caveat>", StringComparison.Ordinal) ||
            trimmed.StartsWith("<command-name>", StringComparison.Ordinal))
        {
            return string.Empty;
        }

        return trimmed;
    }

    private static List<string> ReadLinesShared(string path)
    {
        List<string> lines = [];
        if (!File.Exists(path))
        {
            return lines;
        }

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        while (reader.ReadLine() is { } line)
        {
            lines.Add(line);
        }

        return lines;
    }

    private static string DeriveTitle(string prompt)
    {
        string single = prompt.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return single.Length <= 80 ? single : string.Concat(single.AsSpan(0, 77), "...");
    }

    private static string? ExtractLastPreview(List<ChatTranscriptItem> items)
    {
        for (int i = items.Count - 1; i >= 0; i--)
        {
            if (items[i].Kind is ChatItemKind.Assistant or ChatItemKind.User &&
                !string.IsNullOrWhiteSpace(items[i].Markdown))
            {
                return Truncate(items[i].Markdown.Replace('\r', ' ').Replace('\n', ' ').Trim(), 120);
            }
        }

        return items.Count > 0 ? Truncate(items[^1].Markdown, 120) : null;
    }

    private static DateTimeOffset ParseTimestamp(string? raw, DateTimeOffset fallback) =>
        !string.IsNullOrWhiteSpace(raw) &&
        DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset parsed)
            ? parsed.ToUniversalTime()
            : fallback;

    private static string? ReadString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    private static string Truncate(string s, int maxChars) =>
        s.Length <= maxChars ? s : string.Concat(s.AsSpan(0, maxChars), "...");
}


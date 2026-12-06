using System.Globalization;
using System.Text;
using System.Text.Json;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;

namespace FreeRein.Companion.Bridge;

/// <summary>Parsed snapshot of an Antigravity <c>transcript.jsonl</c> conversation file.</summary>
public sealed record ParsedAntigravityTranscript(
    string SessionId,
    IReadOnlyList<ChatTranscriptItem> Items,
    string RunState,
    string? InferredTitle,
    string? MatchedProjectId,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset LastActivityUtc,
    string? LastPreview);

/// <summary>
/// Deterministic, pure parser for Google Antigravity <c>transcript.jsonl</c> files
/// (<c>&lt;appDataDir&gt;\brain\&lt;conversation-id&gt;\.system_generated\logs\transcript.jsonl</c>).
/// Translates <c>USER_INPUT</c>, <c>PLANNER_RESPONSE</c> (thinking, tool_calls, Markdown content),
/// and <c>GENERIC</c> tool result steps into normalized <see cref="ChatTranscriptItem"/> entries,
/// correlates tool outputs back to their originating tool calls, detects live run state, and maps
/// conversations to approved <see cref="RegisteredProject"/> folders.
/// </summary>
public static class AntigravityTranscriptParser
{
    private const string UserRequestOpen = "<USER_REQUEST>";
    private const string UserRequestClose = "</USER_REQUEST>";

    /// <summary>Parses a <c>transcript.jsonl</c> file safely using shared read access so active writes never lock.</summary>
    public static ParsedAntigravityTranscript ParseFile(
        string sessionId,
        string transcriptPath,
        IReadOnlyList<RegisteredProject> projects)
    {
        List<string> lines = ReadLinesShared(transcriptPath);
        DateTimeOffset fallbackTime = File.Exists(transcriptPath)
            ? new DateTimeOffset(File.GetLastWriteTimeUtc(transcriptPath), TimeSpan.Zero)
            : DateTimeOffset.UtcNow;
        return ParseLines(sessionId, lines, projects, fallbackTime);
    }

    /// <summary>Parses an ordered sequence of NDJSON transcript lines into normalized chat items and metadata.</summary>
    public static ParsedAntigravityTranscript ParseLines(
        string sessionId,
        IEnumerable<string> lines,
        IReadOnlyList<RegisteredProject> projects,
        DateTimeOffset? fallbackTimestampUtc = null)
    {
        DateTimeOffset fallback = fallbackTimestampUtc ?? DateTimeOffset.UtcNow;
        List<ChatTranscriptItem> items = [];
        Queue<(int ItemIndex, string ToolName)> pendingTools = new();
        Dictionary<string, int> projectHits = new(StringComparer.Ordinal);
        List<(RegisteredProject Project, string NormalizedRoot)> normalizedProjects = PrepareProjectMatchers(projects);

        DateTimeOffset? firstTs = null;
        DateTimeOffset? lastTs = null;
        string? inferredTitle = null;
        bool sawIncompleteStep = false;
        string? lastStepType = null;
        bool lastPlannerHadContent = false;
        int lineCounter = 0;

        foreach (string rawLine in lines)
        {
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            lineCounter++;
            RecordProjectHits(rawLine, normalizedProjects, projectHits);

            try
            {
                using JsonDocument doc = JsonDocument.Parse(rawLine);
                JsonElement root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                long stepIndex = root.TryGetProperty("step_index", out JsonElement siEl) && siEl.TryGetInt64(out long si)
                    ? si
                    : lineCounter;
                string type = ReadString(root, "type") ?? string.Empty;
                string status = ReadString(root, "status") ?? "DONE";
                DateTimeOffset ts = ParseTimestamp(ReadString(root, "created_at"), fallback);
                firstTs ??= ts;
                lastTs = ts;

                if (!string.Equals(status, "DONE", StringComparison.OrdinalIgnoreCase))
                {
                    sawIncompleteStep = true;
                }

                lastStepType = type;

                if (string.Equals(type, "USER_INPUT", StringComparison.OrdinalIgnoreCase))
                {
                    // Any earlier unmatched tool calls from a previous turn are no longer pending.
                    ResolveDanglingPendingTools(pendingTools, items);
                    string rawContent = ReadString(root, "content") ?? string.Empty;
                    string cleanUser = ExtractCleanUserPrompt(rawContent);
                    if (!string.IsNullOrWhiteSpace(cleanUser))
                    {
                        inferredTitle ??= DeriveTitle(cleanUser);
                        items.Add(new ChatTranscriptItem(
                            Id: $"{sessionId}:s{stepIndex}:user",
                            SessionId: sessionId,
                            Sequence: stepIndex * 100L,
                            TimestampUtc: ts,
                            Kind: ChatItemKind.User,
                            Role: "user",
                            Markdown: cleanUser,
                            Status: "done"));
                    }

                    lastPlannerHadContent = false;
                    continue;
                }

                if (string.Equals(type, "PLANNER_RESPONSE", StringComparison.OrdinalIgnoreCase))
                {
                    string? model = ReadString(root, "model");
                    string? thinking = ReadString(root, "thinking");
                    string? content = ReadString(root, "content");
                    bool stepDone = string.Equals(status, "DONE", StringComparison.OrdinalIgnoreCase);

                    if (!string.IsNullOrWhiteSpace(thinking))
                    {
                        items.Add(new ChatTranscriptItem(
                            Id: $"{sessionId}:s{stepIndex}:thinking",
                            SessionId: sessionId,
                            Sequence: stepIndex * 100L + 1,
                            TimestampUtc: ts,
                            Kind: ChatItemKind.Thinking,
                            Role: "assistant",
                            Markdown: thinking.Trim(),
                            Status: stepDone ? "done" : "running",
                            Model: model));
                    }

                    int toolCount = 0;
                    if (root.TryGetProperty("tool_calls", out JsonElement tcEl) && tcEl.ValueKind == JsonValueKind.Array)
                    {
                        int toolIdx = 0;
                        foreach (JsonElement call in tcEl.EnumerateArray())
                        {
                            if (call.ValueKind != JsonValueKind.Object)
                            {
                                continue;
                            }

                            string toolName = ReadString(call, "name") ?? "tool";
                            Dictionary<string, string> argsMap = ParseToolArgs(call);

                            if (string.Equals(toolName, "update_focus", StringComparison.OrdinalIgnoreCase))
                            {
                                string focus = argsMap.TryGetValue("focus", out string? f) && !string.IsNullOrWhiteSpace(f)
                                    ? f
                                    : "Working…";
                                items.Add(new ChatTranscriptItem(
                                    Id: $"{sessionId}:s{stepIndex}:status:{toolIdx}",
                                    SessionId: sessionId,
                                    Sequence: stepIndex * 100L + 10 + toolIdx,
                                    TimestampUtc: ts,
                                    Kind: ChatItemKind.Status,
                                    Role: "system",
                                    Markdown: focus,
                                    ToolName: toolName,
                                    ToolSummary: focus,
                                    Status: "done",
                                    Model: model));
                                pendingTools.Enqueue((-1, toolName));
                            }
                            else
                            {
                                string toolSummary = BuildToolSummary(toolName, argsMap);
                                string? toolInput = FormatToolArgs(argsMap);
                                int itemIndex = items.Count;
                                items.Add(new ChatTranscriptItem(
                                    Id: $"{sessionId}:s{stepIndex}:tool:{toolIdx}",
                                    SessionId: sessionId,
                                    Sequence: stepIndex * 100L + 10 + toolIdx,
                                    TimestampUtc: ts,
                                    Kind: ChatItemKind.ToolCall,
                                    Role: "assistant",
                                    Markdown: toolSummary,
                                    ToolName: toolName,
                                    ToolSummary: toolSummary,
                                    ToolInput: toolInput,
                                    Status: "running",
                                    Model: model));
                                pendingTools.Enqueue((itemIndex, toolName));
                            }

                            toolIdx++;
                            toolCount++;
                        }
                    }

                    bool hasContent = !string.IsNullOrWhiteSpace(content);
                    if (hasContent)
                    {
                        if (toolCount == 0)
                        {
                            ResolveDanglingPendingTools(pendingTools, items);
                        }

                        items.Add(new ChatTranscriptItem(
                            Id: $"{sessionId}:s{stepIndex}:assistant",
                            SessionId: sessionId,
                            Sequence: stepIndex * 100L + 90,
                            TimestampUtc: ts,
                            Kind: ChatItemKind.Assistant,
                            Role: "assistant",
                            Markdown: content!.Trim(),
                            Status: stepDone ? "done" : "running",
                            Model: model));
                    }

                    lastPlannerHadContent = hasContent && toolCount == 0;
                    continue;
                }

                if (string.Equals(type, "GENERIC", StringComparison.OrdinalIgnoreCase))
                {
                    string rawResult = ReadString(root, "content") ?? string.Empty;
                    string cleaned = CleanToolResultOutput(rawResult);
                    bool isError = DetectToolError(cleaned);

                    if (pendingTools.Count > 0)
                    {
                        (int itemIndex, _) = pendingTools.Dequeue();
                        if (itemIndex >= 0 && itemIndex < items.Count)
                        {
                            ChatTranscriptItem prev = items[itemIndex];
                            items[itemIndex] = prev with
                            {
                                ToolOutput = cleaned,
                                Status = isError ? "error" : "done",
                            };
                        }
                    }

                    lastPlannerHadContent = false;
                }
            }
            catch (JsonException)
            {
                // Ignore a partially flushed trailing line while Antigravity is mid-write.
                sawIncompleteStep = true;
            }
        }

        string runState = DetermineRunState(sawIncompleteStep, pendingTools.Count, lastStepType, lastPlannerHadContent);
        string? matchedProject = SelectBestProject(normalizedProjects, projectHits);
        string? lastPreview = ExtractLastPreview(items);

        return new ParsedAntigravityTranscript(
            SessionId: sessionId,
            Items: items,
            RunState: runState,
            InferredTitle: inferredTitle,
            MatchedProjectId: matchedProject,
            CreatedAtUtc: firstTs ?? fallback,
            LastActivityUtc: lastTs ?? fallback,
            LastPreview: lastPreview);
    }

    /// <summary>Extracts the clean user prompt from Antigravity's XML-wrapped <c>USER_INPUT</c> content.</summary>
    public static string ExtractCleanUserPrompt(string rawContent)
    {
        if (string.IsNullOrWhiteSpace(rawContent))
        {
            return string.Empty;
        }

        int openIdx = rawContent.IndexOf(UserRequestOpen, StringComparison.Ordinal);
        if (openIdx >= 0)
        {
            int start = openIdx + UserRequestOpen.Length;
            int closeIdx = rawContent.IndexOf(UserRequestClose, start, StringComparison.Ordinal);
            if (closeIdx > start)
            {
                return rawContent[start..closeIdx].Trim();
            }
        }

        // Strip trailing metadata tags if USER_REQUEST markers weren't present.
        int metaIdx = rawContent.IndexOf("<ADDITIONAL_METADATA>", StringComparison.Ordinal);
        string stripped = metaIdx >= 0 ? rawContent[..metaIdx] : rawContent;
        return stripped.Trim();
    }

    private static string DetermineRunState(
        bool sawIncompleteStep,
        int pendingToolCount,
        string? lastStepType,
        bool lastPlannerHadContent)
    {
        if (sawIncompleteStep || pendingToolCount > 0)
        {
            return BridgedRunState.Running;
        }

        if (string.Equals(lastStepType, "USER_INPUT", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(lastStepType, "GENERIC", StringComparison.OrdinalIgnoreCase))
        {
            return BridgedRunState.Running;
        }

        if (string.Equals(lastStepType, "PLANNER_RESPONSE", StringComparison.OrdinalIgnoreCase) && !lastPlannerHadContent)
        {
            return BridgedRunState.Running;
        }

        return BridgedRunState.Idle;
    }

    private static void ResolveDanglingPendingTools(
        Queue<(int ItemIndex, string ToolName)> pendingTools,
        List<ChatTranscriptItem> items)
    {
        while (pendingTools.Count > 0)
        {
            (int idx, _) = pendingTools.Dequeue();
            if (idx >= 0 && idx < items.Count && string.Equals(items[idx].Status, "running", StringComparison.Ordinal))
            {
                items[idx] = items[idx] with { Status = "done" };
            }
        }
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

    private static List<(RegisteredProject Project, string NormalizedRoot)> PrepareProjectMatchers(
        IReadOnlyList<RegisteredProject> projects)
    {
        List<(RegisteredProject, string)> list = [];
        foreach (RegisteredProject p in projects)
        {
            if (string.IsNullOrWhiteSpace(p.WorkingDirectory))
            {
                continue;
            }

            string normalized = NormalizePathForMatching(p.WorkingDirectory).TrimEnd('/');
            if (normalized.Length > 0)
            {
                list.Add((p, normalized));
            }
        }

        // Longest root first so nested folders match the most specific project.
        list.Sort((a, b) => b.Item2.Length.CompareTo(a.Item2.Length));
        return list;
    }

    private static void RecordProjectHits(
        string rawLine,
        List<(RegisteredProject Project, string NormalizedRoot)> matchers,
        Dictionary<string, int> hits)
    {
        if (matchers.Count == 0 || string.IsNullOrEmpty(rawLine))
        {
            return;
        }

        string normalizedLine = NormalizeLinePaths(rawLine);
        StringComparison cmp = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        foreach ((RegisteredProject project, string root) in matchers)
        {
            int idx = normalizedLine.IndexOf(root, cmp);
            if (idx < 0)
            {
                continue;
            }

            // Verify boundary character after the root path so C:/App doesn't match C:/App2.
            int afterIdx = idx + root.Length;
            if (afterIdx < normalizedLine.Length)
            {
                char next = normalizedLine[afterIdx];
                if (char.IsLetterOrDigit(next) || next is '_' or '-')
                {
                    continue;
                }
            }

            hits[project.ProjectId] = hits.TryGetValue(project.ProjectId, out int count) ? count + 1 : 1;
        }
    }

    private static string? SelectBestProject(
        List<(RegisteredProject Project, string NormalizedRoot)> matchers,
        Dictionary<string, int> hits)
    {
        if (hits.Count == 0)
        {
            return null;
        }

        Dictionary<string, int> rootLengths = matchers.ToDictionary(m => m.Project.ProjectId, m => m.NormalizedRoot.Length, StringComparer.Ordinal);
        return hits
            .OrderByDescending(kvp => rootLengths.TryGetValue(kvp.Key, out int len) ? len : 0)
            .ThenByDescending(kvp => kvp.Value)
            .First()
            .Key;
    }

    private static string NormalizePathForMatching(string path) =>
        path.Replace('\\', '/');

    private static string NormalizeLinePaths(string rawLine)
    {
        // Collapse JSON-escaped backslashes (\\ and \\\\) into single forward slashes for fast substring matching.
        var sb = new StringBuilder(rawLine.Length);
        for (int i = 0; i < rawLine.Length; i++)
        {
            char c = rawLine[i];
            if (c == '\\')
            {
                while (i + 1 < rawLine.Length && rawLine[i + 1] == '\\')
                {
                    i++;
                }

                sb.Append('/');
            }
            else
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }

    private static Dictionary<string, string> ParseToolArgs(JsonElement call)
    {
        Dictionary<string, string> map = new(StringComparer.Ordinal);
        if (!call.TryGetProperty("args", out JsonElement argsEl) || argsEl.ValueKind != JsonValueKind.Object)
        {
            return map;
        }

        foreach (JsonProperty prop in argsEl.EnumerateObject())
        {
            string val = prop.Value.ValueKind == JsonValueKind.String
                ? UnquoteNestedJsonString(prop.Value.GetString() ?? string.Empty)
                : prop.Value.GetRawText();
            map[prop.Name] = val;
        }

        return map;
    }

    private static string UnquoteNestedJsonString(string value)
    {
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
        {
            try
            {
                string? unquoted = JsonSerializer.Deserialize<string>(value);
                if (unquoted is not null)
                {
                    return unquoted;
                }
            }
            catch (JsonException)
            {
                // Keep original value if not valid JSON string literal.
            }
        }

        return value;
    }

    private static string BuildToolSummary(string toolName, Dictionary<string, string> args)
    {
        if (args.TryGetValue("toolSummary", out string? summary) && !string.IsNullOrWhiteSpace(summary))
        {
            return summary.Trim();
        }

        if (args.TryGetValue("Path", out string? path) && !string.IsNullOrWhiteSpace(path))
        {
            string fileName = Path.GetFileName(path.Replace('\\', '/'));
            string verb = toolName switch
            {
                "read_file" => "Read",
                "edit_file" => "Edit",
                "write_file" => "Write",
                _ => toolName,
            };
            return string.IsNullOrWhiteSpace(fileName) ? $"{verb} {path}" : $"{verb} {fileName}";
        }

        if (args.TryGetValue("CommandLine", out string? cmd) && !string.IsNullOrWhiteSpace(cmd))
        {
            string firstLine = cmd.Replace('\r', ' ').Replace('\n', ' ').Trim();
            return $"Run: {Truncate(firstLine, 64)}";
        }

        if (string.Equals(toolName, "ask_question", StringComparison.OrdinalIgnoreCase))
        {
            return "Asked clarifying question";
        }

        if (string.Equals(toolName, "update_steps", StringComparison.OrdinalIgnoreCase))
        {
            return "Updated checklist";
        }

        return $"Tool: {toolName}";
    }

    private static string? FormatToolArgs(Dictionary<string, string> args)
    {
        if (args.Count == 0)
        {
            return null;
        }

        var sb = new StringBuilder();
        foreach (KeyValuePair<string, string> kvp in args)
        {
            if (sb.Length > 0)
            {
                sb.Append('\n');
            }

            sb.Append(kvp.Key).Append(": ").Append(Truncate(kvp.Value, 1000));
        }

        return sb.ToString();
    }

    private static string CleanToolResultOutput(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string[] lines = raw.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        int start = 0;
        while (start < lines.Length &&
               (lines[start].StartsWith("Created At:", StringComparison.Ordinal) ||
                lines[start].StartsWith("Completed At:", StringComparison.Ordinal)))
        {
            start++;
        }

        string body = string.Join('\n', lines.Skip(start)).Trim();
        return Truncate(body, 6000);
    }

    private static bool DetectToolError(string output) =>
        output.Contains("Command exited with code ", StringComparison.Ordinal) &&
        !output.Contains("Command exited with code 0", StringComparison.Ordinal);

    private static string DeriveTitle(string prompt)
    {
        string singleLine = prompt.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return singleLine.Length <= 80 ? singleLine : string.Concat(singleLine.AsSpan(0, 77), "...");
    }

    private static string? ExtractLastPreview(List<ChatTranscriptItem> items)
    {
        for (int i = items.Count - 1; i >= 0; i--)
        {
            ChatTranscriptItem item = items[i];
            if (item.Kind is ChatItemKind.Assistant or ChatItemKind.User && !string.IsNullOrWhiteSpace(item.Markdown))
            {
                string single = item.Markdown.Replace('\r', ' ').Replace('\n', ' ').Trim();
                return Truncate(single, 120);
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


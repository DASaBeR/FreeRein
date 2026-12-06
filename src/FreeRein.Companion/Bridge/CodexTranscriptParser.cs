using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;

namespace FreeRein.Companion.Bridge;

/// <summary>Parsed snapshot of an OpenAI Codex rollout <c>.jsonl</c> transcript file.</summary>
public sealed record ParsedCodexTranscript(
    string SessionId,
    IReadOnlyList<ChatTranscriptItem> Items,
    string RunState,
    string? InferredTitle,
    string? MatchedProjectId,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset LastActivityUtc,
    string? LastPreview);

/// <summary>
/// Deterministic parser for OpenAI Codex CLI rollout JSONL transcripts
/// (<c>~/.codex/sessions/YYYY/MM/DD/rollout-&lt;timestamp&gt;-&lt;uuid&gt;.jsonl</c>).
/// Extracts <c>session_meta</c> (<c>id</c>, <c>cwd</c>), user/assistant messages, reasoning summaries,
/// <c>function_call</c>/<c>custom_tool_call</c> cards correlated by <c>call_id</c>, and <c>task_started</c>/<c>task_complete</c> states.
/// </summary>
public static partial class CodexTranscriptParser
{
    /// <summary>Extracts the trailing session UUID from a Codex rollout filename, or falls back to the filename stem.</summary>
    public static string ExtractSessionIdFromFileName(string filePath)
    {
        string stem = Path.GetFileNameWithoutExtension(filePath);
        Match m = TrailingUuidRegex().Match(stem);
        return m.Success ? m.Value : stem;
    }

    /// <summary>Parses a Codex rollout JSONL file safely using shared read access.</summary>
    public static ParsedCodexTranscript ParseFile(
        string fallbackSessionId,
        string transcriptPath,
        IReadOnlyList<RegisteredProject> projects)
    {
        List<string> lines = ReadLinesShared(transcriptPath);
        DateTimeOffset fallbackTime = File.Exists(transcriptPath)
            ? new DateTimeOffset(File.GetLastWriteTimeUtc(transcriptPath), TimeSpan.Zero)
            : DateTimeOffset.UtcNow;
        return ParseLines(fallbackSessionId, lines, projects, fallbackTime);
    }

    /// <summary>Parses an ordered sequence of Codex rollout JSONL lines into normalized chat items and metadata.</summary>
    public static ParsedCodexTranscript ParseLines(
        string fallbackSessionId,
        IEnumerable<string> lines,
        IReadOnlyList<RegisteredProject> projects,
        DateTimeOffset? fallbackTimestampUtc = null)
    {
        DateTimeOffset fallback = fallbackTimestampUtc ?? DateTimeOffset.UtcNow;
        string sessionId = fallbackSessionId;
        string? observedCwd = null;
        string? currentModel = null;
        string? inferredTitle = null;
        DateTimeOffset? firstTs = null;
        DateTimeOffset? lastTs = null;

        List<ChatTranscriptItem> items = [];
        Dictionary<string, int> toolIndexByCallId = new(StringComparer.Ordinal);
        HashSet<string> unresolvedCalls = new(StringComparer.Ordinal);
        bool taskRunning = false;
        bool sawAssistantAfterUser = false;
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

                DateTimeOffset ts = ParseTimestamp(ReadString(root, "timestamp"), fallback);
                string type = ReadString(root, "type") ?? string.Empty;
                long seqBase = root.TryGetProperty("ordinal", out JsonElement ordEl) && ordEl.TryGetInt64(out long ord)
                    ? ord * 100L
                    : lineIdx * 100L;

                if (!root.TryGetProperty("payload", out JsonElement payload) || payload.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                if (string.Equals(type, "session_meta", StringComparison.OrdinalIgnoreCase))
                {
                    string? metaId = ReadString(payload, "id");
                    if (!string.IsNullOrWhiteSpace(metaId))
                    {
                        sessionId = metaId;
                    }

                    string? cwd = ReadString(payload, "cwd");
                    if (!string.IsNullOrWhiteSpace(cwd))
                    {
                        observedCwd = cwd;
                    }

                    DateTimeOffset metaTs = ParseTimestamp(ReadString(payload, "timestamp"), ts);
                    firstTs ??= metaTs;
                    lastTs ??= metaTs;
                    continue;
                }

                if (string.Equals(type, "turn_context", StringComparison.OrdinalIgnoreCase))
                {
                    string? cwd = ReadString(payload, "cwd");
                    if (observedCwd is null && !string.IsNullOrWhiteSpace(cwd))
                    {
                        observedCwd = cwd;
                    }

                    string? model = ReadString(payload, "model");
                    if (!string.IsNullOrWhiteSpace(model))
                    {
                        currentModel = model;
                    }

                    continue;
                }

                if (string.Equals(type, "event_msg", StringComparison.OrdinalIgnoreCase))
                {
                    string evType = ReadString(payload, "type") ?? string.Empty;
                    if (string.Equals(evType, "thread_settings_applied", StringComparison.OrdinalIgnoreCase) &&
                        payload.TryGetProperty("thread_settings", out JsonElement tsEl) &&
                        tsEl.ValueKind == JsonValueKind.Object)
                    {
                        string? m = ReadString(tsEl, "model");
                        if (!string.IsNullOrWhiteSpace(m))
                        {
                            currentModel = m;
                        }
                    }
                    else if (string.Equals(evType, "task_started", StringComparison.OrdinalIgnoreCase))
                    {
                        taskRunning = true;
                        lastTs = ts;
                    }
                    else if (string.Equals(evType, "task_complete", StringComparison.OrdinalIgnoreCase))
                    {
                        taskRunning = false;
                        lastTs = ts;
                        ResolveDanglingCalls(unresolvedCalls, toolIndexByCallId, items);

                        if (payload.TryGetProperty("error", out JsonElement errEl) &&
                            errEl.ValueKind == JsonValueKind.Object &&
                            ReadString(errEl, "message") is { } errMsg &&
                            !string.IsNullOrWhiteSpace(errMsg))
                        {
                            items.Add(new ChatTranscriptItem(
                                Id: $"{sessionId}:e{lineIdx}:err",
                                SessionId: sessionId,
                                Sequence: seqBase + 95,
                                TimestampUtc: ts,
                                Kind: ChatItemKind.Status,
                                Role: "system",
                                Markdown: $"Error: {errMsg.Trim()}",
                                Status: "error",
                                Model: currentModel));
                        }
                    }
                    else if (string.Equals(evType, "agent_reasoning", StringComparison.OrdinalIgnoreCase))
                    {
                        string? text = ReadString(payload, "text");
                        if (!string.IsNullOrWhiteSpace(text))
                        {
                            firstTs ??= ts;
                            lastTs = ts;
                            items.Add(new ChatTranscriptItem(
                                Id: $"{sessionId}:e{lineIdx}:think",
                                SessionId: sessionId,
                                Sequence: seqBase + 1,
                                TimestampUtc: ts,
                                Kind: ChatItemKind.Thinking,
                                Role: "assistant",
                                Markdown: text.Trim(),
                                Status: "done",
                                Model: currentModel));
                        }
                    }

                    continue;
                }

                if (!string.Equals(type, "response_item", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string itemType = ReadString(payload, "type") ?? string.Empty;
                if (string.Equals(itemType, "message", StringComparison.OrdinalIgnoreCase))
                {
                    string role = ReadString(payload, "role") ?? string.Empty;
                    if (string.Equals(role, "user", StringComparison.OrdinalIgnoreCase))
                    {
                        string userText = ExtractMessageText(payload, filterBoilerplate: true);
                        if (!string.IsNullOrWhiteSpace(userText))
                        {
                            ResolveDanglingCalls(unresolvedCalls, toolIndexByCallId, items);
                            firstTs ??= ts;
                            lastTs = ts;
                            inferredTitle ??= DeriveTitle(userText);
                            string itemId = ReadString(payload, "id") ?? $"l{lineIdx}";
                            items.Add(new ChatTranscriptItem(
                                Id: $"{sessionId}:u:{itemId}",
                                SessionId: sessionId,
                                Sequence: seqBase,
                                TimestampUtc: ts,
                                Kind: ChatItemKind.User,
                                Role: "user",
                                Markdown: userText,
                                Status: "done"));
                            sawAssistantAfterUser = false;
                        }
                    }
                    else if (string.Equals(role, "assistant", StringComparison.OrdinalIgnoreCase))
                    {
                        string assistantText = ExtractMessageText(payload, filterBoilerplate: false);
                        if (!string.IsNullOrWhiteSpace(assistantText))
                        {
                            firstTs ??= ts;
                            lastTs = ts;
                            string itemId = ReadString(payload, "id") ?? $"l{lineIdx}";
                            items.Add(new ChatTranscriptItem(
                                Id: $"{sessionId}:a:{itemId}",
                                SessionId: sessionId,
                                Sequence: seqBase + 80,
                                TimestampUtc: ts,
                                Kind: ChatItemKind.Assistant,
                                Role: "assistant",
                                Markdown: assistantText,
                                Status: "done",
                                Model: currentModel));
                            sawAssistantAfterUser = true;
                        }
                    }

                    continue;
                }

                if (string.Equals(itemType, "reasoning", StringComparison.OrdinalIgnoreCase))
                {
                    string summaryText = ExtractReasoningSummary(payload);
                    if (!string.IsNullOrWhiteSpace(summaryText))
                    {
                        firstTs ??= ts;
                        lastTs = ts;
                        string itemId = ReadString(payload, "id") ?? $"r{lineIdx}";
                        items.Add(new ChatTranscriptItem(
                            Id: $"{sessionId}:r:{itemId}",
                            SessionId: sessionId,
                            Sequence: seqBase + 2,
                            TimestampUtc: ts,
                            Kind: ChatItemKind.Thinking,
                            Role: "assistant",
                            Markdown: summaryText,
                            Status: "done",
                            Model: currentModel));
                    }

                    continue;
                }

                if (string.Equals(itemType, "function_call", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(itemType, "custom_tool_call", StringComparison.OrdinalIgnoreCase))
                {
                    firstTs ??= ts;
                    lastTs = ts;
                    string toolName = ReadString(payload, "name") ?? "tool";
                    string callId = ReadString(payload, "call_id") ?? ReadString(payload, "id") ?? $"c{lineIdx}";
                    string? rawInput = ReadString(payload, "arguments") ?? ReadString(payload, "input");
                    string summary = BuildToolSummary(toolName, rawInput);
                    int idx = items.Count;
                    items.Add(new ChatTranscriptItem(
                        Id: $"{sessionId}:call:{callId}",
                        SessionId: sessionId,
                        Sequence: seqBase + 10,
                        TimestampUtc: ts,
                        Kind: ChatItemKind.ToolCall,
                        Role: "assistant",
                        Markdown: summary,
                        ToolName: toolName,
                        ToolSummary: summary,
                        ToolInput: rawInput is null ? null : Truncate(rawInput, 3000),
                        Status: "running",
                        Model: currentModel));
                    toolIndexByCallId[callId] = idx;
                    unresolvedCalls.Add(callId);
                    sawAssistantAfterUser = false;
                    continue;
                }

                if (string.Equals(itemType, "function_call_output", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(itemType, "custom_tool_call_output", StringComparison.OrdinalIgnoreCase))
                {
                    lastTs = ts;
                    string? callId = ReadString(payload, "call_id");
                    string output = ExtractToolOutput(payload);
                    if (!string.IsNullOrWhiteSpace(callId) &&
                        toolIndexByCallId.TryGetValue(callId, out int idx) &&
                        idx >= 0 && idx < items.Count)
                    {
                        unresolvedCalls.Remove(callId);
                        bool isErr = output.Contains("Exit code: ", StringComparison.OrdinalIgnoreCase) &&
                                     !output.Contains("Exit code: 0", StringComparison.OrdinalIgnoreCase);
                        items[idx] = items[idx] with
                        {
                            ToolOutput = Truncate(output, 6000),
                            Status = isErr ? "error" : "done",
                        };
                    }
                }
            }
            catch (JsonException)
            {
                // Ignore partially flushed trailing lines while Codex is mid-write.
            }
        }

        string runState = (taskRunning || unresolvedCalls.Count > 0 || (items.Count > 0 && !sawAssistantAfterUser && items[^1].Kind == ChatItemKind.User))
            ? BridgedRunState.Running
            : BridgedRunState.Idle;
        string? matchedProject = MatchProject(observedCwd, projects);
        string? lastPreview = ExtractLastPreview(items);

        return new ParsedCodexTranscript(
            SessionId: sessionId,
            Items: items,
            RunState: runState,
            InferredTitle: inferredTitle,
            MatchedProjectId: matchedProject,
            CreatedAtUtc: firstTs ?? fallback,
            LastActivityUtc: lastTs ?? fallback,
            LastPreview: lastPreview);
    }

    private static string? MatchProject(string? observedCwd, IReadOnlyList<RegisteredProject> projects)
    {
        if (string.IsNullOrWhiteSpace(observedCwd) || projects.Count == 0)
        {
            return null;
        }

        StringComparison cmp = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        string normCwd = observedCwd.Replace('\\', '/').TrimEnd('/');

        RegisteredProject? best = null;
        int bestLen = -1;
        foreach (RegisteredProject p in projects)
        {
            string normRoot = p.WorkingDirectory.Replace('\\', '/').TrimEnd('/');
            if (normCwd.Equals(normRoot, cmp) || normCwd.StartsWith(normRoot + "/", cmp))
            {
                if (normRoot.Length > bestLen)
                {
                    best = p;
                    bestLen = normRoot.Length;
                }
            }
        }

        return best?.ProjectId;
    }

    private static string ExtractMessageText(JsonElement payload, bool filterBoilerplate)
    {
        if (!payload.TryGetProperty("content", out JsonElement contentEl) || contentEl.ValueKind != JsonValueKind.Array)
        {
            return string.Empty;
        }

        List<string> parts = [];
        foreach (JsonElement block in contentEl.EnumerateArray())
        {
            if (block.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            string? text = ReadString(block, "text");
            if (string.IsNullOrWhiteSpace(text))
            {
                continue;
            }

            string trimmed = text.Trim();
            if (filterBoilerplate && IsCodexInjectedBoilerplate(trimmed))
            {
                continue;
            }

            parts.Add(trimmed);
        }

        return string.Join("\n\n", parts);
    }

    private static bool IsCodexInjectedBoilerplate(string text) =>
        text.StartsWith("<recommended_plugins>", StringComparison.OrdinalIgnoreCase) ||
        text.StartsWith("<environment_context>", StringComparison.OrdinalIgnoreCase) ||
        text.StartsWith("<permissions instructions>", StringComparison.OrdinalIgnoreCase) ||
        text.StartsWith("<INSTRUCTIONS>", StringComparison.OrdinalIgnoreCase) ||
        text.StartsWith("# AGENTS.md instructions for ", StringComparison.OrdinalIgnoreCase);

    private static string ExtractReasoningSummary(JsonElement payload)
    {
        if (!payload.TryGetProperty("summary", out JsonElement sumEl) || sumEl.ValueKind != JsonValueKind.Array)
        {
            return string.Empty;
        }

        List<string> parts = [];
        foreach (JsonElement s in sumEl.EnumerateArray())
        {
            if (s.ValueKind == JsonValueKind.String && s.GetString() is { } str && !string.IsNullOrWhiteSpace(str))
            {
                parts.Add(str.Trim());
            }
            else if (s.ValueKind == JsonValueKind.Object && ReadString(s, "text") is { } txt && !string.IsNullOrWhiteSpace(txt))
            {
                parts.Add(txt.Trim());
            }
        }

        return string.Join("\n\n", parts);
    }

    private static string ExtractToolOutput(JsonElement payload)
    {
        if (!payload.TryGetProperty("output", out JsonElement outEl))
        {
            return string.Empty;
        }

        if (outEl.ValueKind == JsonValueKind.String)
        {
            return outEl.GetString() ?? string.Empty;
        }

        if (outEl.ValueKind == JsonValueKind.Array)
        {
            List<string> parts = [];
            foreach (JsonElement item in outEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object && ReadString(item, "text") is { } txt && !string.IsNullOrWhiteSpace(txt))
                {
                    parts.Add(txt);
                }
                else if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                {
                    parts.Add(s);
                }
            }

            return string.Join("\n", parts).Trim();
        }

        return outEl.GetRawText();
    }

    private static string BuildToolSummary(string toolName, string? rawInput)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
        {
            return $"Tool: {toolName}";
        }

        string single = rawInput.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return $"{toolName}: {Truncate(single, 64)}";
    }

    private static void ResolveDanglingCalls(
        HashSet<string> unresolved,
        Dictionary<string, int> indexByCallId,
        List<ChatTranscriptItem> items)
    {
        foreach (string id in unresolved)
        {
            if (indexByCallId.TryGetValue(id, out int idx) &&
                idx >= 0 && idx < items.Count &&
                string.Equals(items[idx].Status, "running", StringComparison.Ordinal))
            {
                items[idx] = items[idx] with { Status = "done" };
            }
        }

        unresolved.Clear();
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

    [GeneratedRegex(@"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", RegexOptions.Compiled)]
    private static partial Regex TrailingUuidRegex();
}


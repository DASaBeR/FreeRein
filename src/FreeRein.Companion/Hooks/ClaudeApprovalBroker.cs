using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Security;

namespace FreeRein.Companion.Hooks;

/// <summary>Turns a <c>PermissionRequest</c> hook's <c>tool_input</c> into the short text an approval card shows.</summary>
public static class ClaudeApprovalMapper
{
    /// <summary>Longest summary sent to a device.</summary>
    public const int MaxSummaryChars = 2000;

    private const int MaxSnippetChars = 600;

    /// <summary>Builds the approval summary: the command, the file and a short diff, the address, or compact JSON.</summary>
    public static string Summarize(string toolName, JsonElement toolInput)
    {
        string text = toolName switch
        {
            "Bash" or "PowerShell" => Join($"$ {Str(toolInput, "command")}", Str(toolInput, "description")),
            "Edit" => Join(
                Str(toolInput, "file_path"),
                Diff(Str(toolInput, "old_string"), Str(toolInput, "new_string"))),
            "MultiEdit" => Join(
                Str(toolInput, "file_path"),
                toolInput.TryGetProperty("edits", out JsonElement edits) && edits.ValueKind == JsonValueKind.Array
                    ? $"{edits.GetArrayLength()} edits"
                    : null),
            "Write" => Join(Str(toolInput, "file_path"), Snippet(Str(toolInput, "content"))),
            "NotebookEdit" => Join(Str(toolInput, "notebook_path"), Snippet(Str(toolInput, "new_source"))),
            "WebFetch" => Join(Str(toolInput, "url"), Str(toolInput, "prompt")),
            "WebSearch" => Str(toolInput, "query") ?? string.Empty,

            // Codex (11C-6): a patch is sent as tool_input.command.
            "apply_patch" => Str(toolInput, "command") ?? string.Empty,
            _ => toolInput.ValueKind == JsonValueKind.Undefined ? string.Empty : toolInput.GetRawText(),
        };

        if (string.IsNullOrWhiteSpace(text))
        {
            text = toolInput.ValueKind == JsonValueKind.Undefined ? toolName : toolInput.GetRawText();
        }

        return text.Length > MaxSummaryChars ? string.Concat(text.AsSpan(0, MaxSummaryChars), "…") : text;
    }

    private static string? Diff(string? oldText, string? newText)
    {
        if (oldText is null && newText is null)
        {
            return null;
        }

        var sb = new StringBuilder();
        foreach (string line in (Snippet(oldText) ?? string.Empty).Split('\n'))
        {
            sb.Append("- ").Append(line).Append('\n');
        }

        foreach (string line in (Snippet(newText) ?? string.Empty).Split('\n'))
        {
            sb.Append("+ ").Append(line).Append('\n');
        }

        return sb.ToString().TrimEnd('\n');
    }

    private static string? Snippet(string? text) =>
        text is null ? null : text.Length > MaxSnippetChars ? string.Concat(text.AsSpan(0, MaxSnippetChars), "…") : text;

    private static string Join(params string?[] parts) =>
        string.Join("\n", parts.Where(p => !string.IsNullOrWhiteSpace(p)));

    private static string? Str(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;
}

/// <summary>
/// Hands Claude Code's tool approvals (<c>PermissionRequest</c> hook) to the user's devices and the dashboard, and waits
/// for an explicit Allow or Deny (Phase 11C-4).
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Only while Away is on, only for sessions in an approved workspace, and only to paired, unrevoked devices whose
/// policy allows approvals there. Otherwise VS Code asks as usual.</item>
/// <item><c>AskUserQuestion</c> is never shown as an approval: it is a question (see <see cref="ClaudeQuestionBroker"/>).</item>
/// <item>Never allowed without a decision. When the wait runs out, the call is denied with a message (decision D11C-3).
/// A dropped hook request, "Decide in VS Code instead" or turning Away off returns no decision, so VS Code asks.</item>
/// <item>The first decision counts; every device closes the card. Each outcome is written to the audit log.</item>
/// </list>
/// </remarks>
public sealed class ClaudeApprovalBroker : IDisposable
{
    /// <summary>Request-id prefix of approvals from Claude Code hooks.</summary>
    public const string RequestIdPrefix = "cp-";

    /// <summary>The peer recorded for decisions made in the local dashboard.</summary>
    public const string LocalPeer = "LOCAL_COMPANION";

    /// <summary>Message given to Claude when nobody decided in time.</summary>
    public const string UnansweredMessage =
        "The user has not approved this yet, so it was not run. End your turn and ask again when the user next writes.";

    /// <summary>Agent label of Claude Code approvals.</summary>
    public const string ClaudeAgent = "Claude Code";

    /// <summary>Agent label of Codex approvals (11C-6).</summary>
    public const string CodexAgent = "Codex";

    /// <summary>Message given to Claude when the user denied the call.</summary>
    public const string DeniedMessage = "The user denied this in FreeRein.";

    private readonly ClaudeHookScope scope;
    private readonly IClaudeQuestionNotifier notifier;
    private readonly ClaudeForwardingSwitch forwarding;
    private readonly IAuditLog? audit;
    private readonly TimeSpan? maxWait;
    private readonly TimeProvider timeProvider;
    private readonly IClaudeDesktopAlert desktopAlert;
    private readonly ConcurrentDictionary<string, PendingApproval> pending = new(StringComparer.Ordinal);

    /// <summary>Creates the broker.</summary>
    public ClaudeApprovalBroker(
        ProjectRegistry projects,
        IPairStore pairs,
        IPairPolicyStore policies,
        IClaudeQuestionNotifier notifier,
        ClaudeForwardingSwitch forwarding,
        IAuditLog? audit = null,
        TimeSpan? maxWait = null,
        TimeProvider? timeProvider = null,
        IClaudeDesktopAlert? desktopAlert = null)
    {
        ArgumentNullException.ThrowIfNull(projects);
        ArgumentNullException.ThrowIfNull(pairs);
        ArgumentNullException.ThrowIfNull(policies);
        ArgumentNullException.ThrowIfNull(notifier);
        ArgumentNullException.ThrowIfNull(forwarding);
        if (maxWait is { } fixedWait)
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(fixedWait, TimeSpan.Zero);
        }

        scope = new ClaudeHookScope(projects, pairs, policies);
        this.notifier = notifier;
        this.forwarding = forwarding;
        this.audit = audit;
        this.maxWait = maxWait;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.desktopAlert = desktopAlert ?? new NoDesktopAlert();
        forwarding.Changed += OnForwardingChanged;
    }

    /// <summary>True when <paramref name="requestId"/> is an approval this broker is waiting on.</summary>
    public bool Owns(string requestId) => pending.ContainsKey(requestId);

    /// <summary>The workspace of a waiting approval, for the per-device check.</summary>
    public string? ProjectIdFor(string requestId) => pending.TryGetValue(requestId, out PendingApproval? p) ? p.ProjectId : null;

    /// <summary>The approvals that are waiting, oldest first, for the dashboard.</summary>
    public IReadOnlyList<ClaudeOpenApproval> ListOpen() =>
        pending.Values
            .OrderBy(p => p.AskedAt)
            .Select(p => new ClaudeOpenApproval(p.RequestId, p.SessionId, p.ProjectId, p.Tool, p.Summary, p.AskedAt, p.WaitsUntil, p.Agent))
            .ToList();

    /// <summary>
    /// Records an explicit decision. Returns false when the approval is not waiting (unknown, or already decided) or the
    /// decision is not <c>allow</c> or <c>deny</c>. The caller checks the device's rights first.
    /// </summary>
    public bool Decide(string requestId, string decision, string peerDeviceId)
    {
        if (decision is not ("allow" or "deny") || !pending.TryGetValue(requestId, out PendingApproval? p))
        {
            return false;
        }

        return p.Outcome.TrySetResult(new Outcome(decision, peerDeviceId));
    }

    /// <summary>True when the session is waiting on an approval in a hook.</summary>
    public bool HasPending(string sessionId) => pending.Values.Any(p => p.SessionId == sessionId && !p.Outcome.Task.IsCompleted);

    /// <summary>
    /// Stop from a device (11C-7b): every approval the session waits on is denied and the turn ends. Returns how many
    /// ended. The caller checks the device's rights.
    /// </summary>
    public int StopSession(string sessionId) =>
        pending.Values.Count(p => p.SessionId == sessionId && p.Outcome.TrySetResult(new Outcome("stop", LocalPeer)));

    /// <summary>"Decide in VS Code instead": the hook returns no decision and VS Code asks. False when not waiting.</summary>
    public bool Release(string requestId) =>
        pending.TryGetValue(requestId, out PendingApproval? p) && p.Outcome.TrySetResult(new Outcome("release", LocalPeer));

    /// <summary>Sends waiting approvals again to a device that has just connected, if it may decide them.</summary>
    public async Task RedeliverAsync(string peerDeviceId, CancellationToken cancellationToken = default)
    {
        foreach (PendingApproval p in pending.Values.OrderBy(p => p.AskedAt).ToList())
        {
            IReadOnlyList<string> allowed = await scope.ApprovalDevicesAsync(p.ProjectId, cancellationToken).ConfigureAwait(false);
            if (!allowed.Contains(peerDeviceId, StringComparer.Ordinal) || p.Outcome.Task.IsCompleted)
            {
                continue;
            }

            p.AddRecipient(peerDeviceId);
            await notifier.PushApprovalAsync(peerDeviceId, p.RequestId, p.SessionId, p.DeviceTool, p.Summary, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Handles a <c>PermissionRequest</c> hook call from Claude Code or Codex (same input fields and response shape).
    /// Returns the hook response JSON, or <see langword="null"/> for "no decision" (the agent asks as usual).
    /// </summary>
    /// <param name="hookInput">The hook's JSON input.</param>
    /// <param name="cancellationToken">Cancelled when the agent drops the hook request.</param>
    /// <param name="agent"><see cref="ClaudeAgent"/> or <see cref="CodexAgent"/>; shown with the tool and audited.</param>
    public async Task<string?> HandlePermissionRequestAsync(JsonElement hookInput, CancellationToken cancellationToken, string agent = ClaudeAgent)
    {
        string? tool = ReadString(hookInput, "tool_name");
        string? sessionId = ReadString(hookInput, "session_id");
        string? cwd = ReadString(hookInput, "cwd");
        if (!forwarding.IsAway ||
            string.IsNullOrWhiteSpace(tool) ||
            tool == "AskUserQuestion" ||
            string.IsNullOrWhiteSpace(sessionId) ||
            string.IsNullOrWhiteSpace(cwd))
        {
            return null;
        }

        RegisteredProject? project = await scope.MatchProjectAsync(cwd, cancellationToken).ConfigureAwait(false);
        if (project is null)
        {
            return null;
        }

        IReadOnlyList<string> recipients = await scope.ApprovalDevicesAsync(project.ProjectId, cancellationToken).ConfigureAwait(false);
        if (recipients.Count == 0)
        {
            return null;
        }

        JsonElement toolInput = hookInput.TryGetProperty("tool_input", out JsonElement ti) ? ti : default;
        string summary = ClaudeApprovalMapper.Summarize(tool, toolInput);
        TimeSpan wait = maxWait ?? forwarding.Wait;
        DateTimeOffset askedAt = timeProvider.GetUtcNow();
        string requestId = RequestIdPrefix + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12));
        var p = new PendingApproval(requestId, sessionId, project.ProjectId, tool, summary, askedAt, askedAt + wait, recipients, agent);
        pending[requestId] = p;
        try
        {
            foreach (string peer in recipients)
            {
                await notifier.PushApprovalAsync(peer, requestId, sessionId, p.DeviceTool, summary, CancellationToken.None).ConfigureAwait(false);
            }

            if (forwarding.PcNotifications)
            {
                desktopAlert.ShowQuestion($"approval for {p.DeviceTool}", summary.Split('\n')[0]);
            }

            Task timeout = Task.Delay(wait, timeProvider, cancellationToken);
            await Task.WhenAny(p.Outcome.Task, timeout).ConfigureAwait(false);

            // Whatever lands first counts: a decision, a release, or the end of the wait (the hook request dropped or timed out).
            var ended = new Outcome(cancellationToken.IsCancellationRequested ? "dropped" : "expired", LocalPeer);
            Outcome outcome = p.Outcome.TrySetResult(ended) ? ended : await p.Outcome.Task.ConfigureAwait(false);
            switch (outcome.Decision)
            {
                case "allow":
                    await EndAsync(p, "allowed", "Allowed.", "allow", outcome.Peer, null).ConfigureAwait(false);
                    return BuildDecision(allow: true, message: null);
                case "deny":
                    await EndAsync(p, "denied", "Denied.", "deny", outcome.Peer, null).ConfigureAwait(false);
                    return BuildDecision(allow: false, DeniedMessage);
                case "stop":
                    await EndAsync(p, "cancelled", "Stopped from FreeRein.", "deny", outcome.Peer, "stopped by user").ConfigureAwait(false);
                    return ClaudeStopOutput.PermissionRequest();
                case "release":
                    await EndAsync(p, "cancelled", "Moved to VS Code.", null, outcome.Peer, "moved to VS Code").ConfigureAwait(false);
                    return null;
                case "dropped":
                    await EndAsync(p, "cancelled", "Claude Code stopped waiting for this decision.", null, LocalPeer, "hook request dropped").ConfigureAwait(false);
                    return null;
                default:
                    await EndAsync(p, "expired", "Nobody decided in time; it was not run.", "deny", LocalPeer, "no decision in time").ConfigureAwait(false);
                    return BuildDecision(allow: false, UnansweredMessage);
            }
        }
        finally
        {
            pending.TryRemove(requestId, out _);
        }
    }

    /// <inheritdoc />
    public void Dispose() => forwarding.Changed -= OnForwardingChanged;

    // Away off: the user is back at the PC, so waiting approvals move to VS Code (decision D11C-4).
    private void OnForwardingChanged(bool away)
    {
        if (away)
        {
            return;
        }

        foreach (PendingApproval p in pending.Values)
        {
            p.Outcome.TrySetResult(new Outcome("release", LocalPeer));
        }
    }

    private async Task EndAsync(PendingApproval p, string status, string message, string? decision, string peer, string? reason)
    {
        foreach (string recipient in p.RecipientsSnapshot())
        {
            await notifier.PushApprovalStateAsync(recipient, p.RequestId, p.SessionId, status, message, CancellationToken.None).ConfigureAwait(false);
        }

        if (audit is not null)
        {
            // Metadata only: the tool name stands in for the agent; the command or file is never logged.
            // The kind tells Claude Code and Codex apart.
            await audit.AppendAsync(
                new AuditEntry(
                    timeProvider.GetUtcNow(),
                    peer,
                    p.Agent == CodexAgent ? "codex.approval" : "claude.approval",
                    0,
                    null,
                    RouteOutcome.Handled,
                    ProjectId: p.ProjectId,
                    SessionId: p.SessionId,
                    Agent: p.Tool,
                    RequestId: p.RequestId,
                    Decision: decision,
                    Reason: reason),
                CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static string BuildDecision(bool allow, string? message)
    {
        var decision = new JsonObject { ["behavior"] = allow ? "allow" : "deny" };
        if (message is not null)
        {
            decision["message"] = message;
        }

        return new JsonObject
        {
            ["hookSpecificOutput"] = new JsonObject
            {
                ["hookEventName"] = "PermissionRequest",
                ["decision"] = decision,
            },
        }.ToJsonString();
    }

    private static string? ReadString(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    private sealed record Outcome(string Decision, string Peer);

    private sealed class PendingApproval(
        string requestId,
        string sessionId,
        string projectId,
        string tool,
        string summary,
        DateTimeOffset askedAt,
        DateTimeOffset waitsUntil,
        IReadOnlyList<string> recipients,
        string agent)
    {
        private readonly object gate = new();
        private readonly HashSet<string> recipients = new(recipients, StringComparer.Ordinal);

        public string RequestId { get; } = requestId;

        public string SessionId { get; } = sessionId;

        public string ProjectId { get; } = projectId;

        public string Tool { get; } = tool;

        public string Summary { get; } = summary;

        public string Agent { get; } = agent;

        // What a device card shows as the tool: Codex approvals say so, Claude Code's keep the plain tool name.
        public string DeviceTool => Agent == ClaudeAgent ? Tool : $"{Agent}: {Tool}";

        public DateTimeOffset AskedAt { get; } = askedAt;

        public DateTimeOffset WaitsUntil { get; } = waitsUntil;

        public TaskCompletionSource<Outcome> Outcome { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void AddRecipient(string peerDeviceId)
        {
            lock (gate)
            {
                recipients.Add(peerDeviceId);
            }
        }

        public IReadOnlyList<string> RecipientsSnapshot()
        {
            lock (gate)
            {
                return [.. recipients];
            }
        }
    }
}

/// <summary>A tool approval that is waiting for a decision, as the dashboard shows it.</summary>
/// <param name="RequestId">The approval id (<c>cp-…</c>).</param>
/// <param name="SessionId">The Claude Code session.</param>
/// <param name="ProjectId">The approved workspace.</param>
/// <param name="Tool">The tool Claude wants to run.</param>
/// <param name="Summary">The command, file or address.</param>
/// <param name="AskedAt">When Claude asked.</param>
/// <param name="WaitsUntil">When the call is denied for lack of a decision.</param>
/// <param name="Agent">Which agent asks: Claude Code or Codex.</param>
public sealed record ClaudeOpenApproval(
    string RequestId,
    string SessionId,
    string ProjectId,
    string Tool,
    string Summary,
    DateTimeOffset AskedAt,
    DateTimeOffset WaitsUntil,
    string Agent = ClaudeApprovalBroker.ClaudeAgent);

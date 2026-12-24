using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Security;

namespace FreeRein.Companion.Hooks;

/// <summary>Sends question cards and their state changes to one paired device.</summary>
public interface IClaudeQuestionNotifier
{
    /// <summary>Sends a question card.</summary>
    ValueTask PushQuestionAsync(string peerDeviceId, AgentQuestion question, CancellationToken cancellationToken);

    /// <summary>Sends a state change (<c>answered</c>, <c>cancelled</c>, <c>expired</c>).</summary>
    ValueTask PushStateAsync(string peerDeviceId, string questionId, string sessionId, string status, string? message, CancellationToken cancellationToken);

    /// <summary>Sends a tool approval card (<c>permission.request</c>).</summary>
    ValueTask PushApprovalAsync(string peerDeviceId, string requestId, string sessionId, string tool, string summary, CancellationToken cancellationToken);

    /// <summary>Sends the end of an approval (<c>allowed</c>, <c>denied</c>, <c>expired</c>, <c>cancelled</c>).</summary>
    ValueTask PushApprovalStateAsync(string peerDeviceId, string requestId, string sessionId, string status, string? message, CancellationToken cancellationToken);

    /// <summary>Sends the Away switch state.</summary>
    ValueTask PushAwayStateAsync(string peerDeviceId, bool away, int waitMinutes, CancellationToken cancellationToken);

    /// <summary>Sends how a Stop of a session went (<c>requested</c>, <c>stopped</c>, <c>expired</c>; 11C-7b).</summary>
    ValueTask PushStopStateAsync(string peerDeviceId, string sessionId, string status, string? message, CancellationToken cancellationToken) =>
        ValueTask.CompletedTask;
}

/// <summary><see cref="IClaudeQuestionNotifier"/> over the encrypted device channels.</summary>
public sealed class PeerStreamQuestionNotifier(PeerStreamBridge streamBridge) : IClaudeQuestionNotifier
{
    /// <inheritdoc />
    public ValueTask PushQuestionAsync(string peerDeviceId, AgentQuestion question, CancellationToken cancellationToken) =>
        streamBridge.EnqueueAgentQuestionAsync(peerDeviceId, question, cancellationToken);

    /// <inheritdoc />
    public ValueTask PushStateAsync(string peerDeviceId, string questionId, string sessionId, string status, string? message, CancellationToken cancellationToken) =>
        streamBridge.EnqueueQuestionStateAsync(peerDeviceId, questionId, sessionId, status, message, cancellationToken);

    /// <inheritdoc />
    public ValueTask PushApprovalAsync(string peerDeviceId, string requestId, string sessionId, string tool, string summary, CancellationToken cancellationToken) =>
        streamBridge.EnqueuePermissionRequestAsync(peerDeviceId, sessionId, requestId, tool, summary, cancellationToken);

    /// <inheritdoc />
    public ValueTask PushApprovalStateAsync(string peerDeviceId, string requestId, string sessionId, string status, string? message, CancellationToken cancellationToken) =>
        streamBridge.EnqueuePermissionStateAsync(peerDeviceId, requestId, sessionId, status, message, cancellationToken);

    /// <inheritdoc />
    public ValueTask PushAwayStateAsync(string peerDeviceId, bool away, int waitMinutes, CancellationToken cancellationToken) =>
        streamBridge.EnqueueClaudeAwayStateAsync(peerDeviceId, away, waitMinutes, cancellationToken);

    /// <inheritdoc />
    public ValueTask PushStopStateAsync(string peerDeviceId, string sessionId, string status, string? message, CancellationToken cancellationToken) =>
        streamBridge.EnqueueClaudeStopStateAsync(peerDeviceId, sessionId, status, message, cancellationToken);
}

/// <summary>
/// Hands Claude Code's <c>AskUserQuestion</c> calls to the user's devices and waits for the answers (Phase 11C-2).
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Only while <see cref="ClaudeForwardingSwitch.IsAway"/> is on; otherwise VS Code asks as usual.</item>
/// <item>Only for sessions whose folder is inside an approved workspace, and only to paired, unrevoked devices whose
/// policy allows reading sessions in that workspace. Without such a device, VS Code asks as usual.</item>
/// <item>The hook call returns once every question of the call has an answer. If the hook request is dropped
/// (for example the turn is interrupted), the cards are cancelled. When the wait runs out, Claude is told the
/// question is still open and should be asked again (decision D11C-3).</item>
/// <item>Open cards are sent again when a device reconnects, and are shown in the dashboard (11C-3). "Answer in VS Code
/// instead", or turning Away off, releases them: the hook returns no decision and VS Code shows its own dialog.</item>
/// </list>
/// </remarks>
public sealed class ClaudeQuestionBroker : IDisposable
{
    /// <summary>Owner recorded in <see cref="QuestionRequestTracker"/>; authorization is checked by the broker per device.</summary>
    public const string TrackerOwner = "LOCAL_COMPANION";

    /// <summary>Reason given to Claude when nobody answered in time.</summary>
    public const string UnansweredReason =
        "The user has not answered yet; the question is still open. End your turn and ask it again when the user next writes.";

    private readonly QuestionRequestTracker tracker;
    private readonly ClaudeHookScope scope;
    private readonly IClaudeQuestionNotifier notifier;
    private readonly ClaudeForwardingSwitch forwarding;
    private readonly TimeSpan? maxWait;
    private readonly TimeProvider timeProvider;
    private readonly IClaudeDesktopAlert desktopAlert;
    private readonly ConcurrentDictionary<string, PendingSet> byQuestionId = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, PendingSet> bySetId = new(StringComparer.Ordinal);

    /// <summary>Creates the broker.</summary>
    public ClaudeQuestionBroker(
        QuestionRequestTracker tracker,
        ProjectRegistry projects,
        IPairStore pairs,
        IPairPolicyStore policies,
        IClaudeQuestionNotifier notifier,
        ClaudeForwardingSwitch forwarding,
        TimeSpan? maxWait = null,
        TimeProvider? timeProvider = null,
        IClaudeDesktopAlert? desktopAlert = null)
    {
        ArgumentNullException.ThrowIfNull(tracker);
        ArgumentNullException.ThrowIfNull(projects);
        ArgumentNullException.ThrowIfNull(pairs);
        ArgumentNullException.ThrowIfNull(policies);
        ArgumentNullException.ThrowIfNull(notifier);
        ArgumentNullException.ThrowIfNull(forwarding);
        if (maxWait is { } fixedWait)
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(fixedWait, TimeSpan.Zero);
        }

        this.tracker = tracker;
        scope = new ClaudeHookScope(projects, pairs, policies);
        this.notifier = notifier;
        this.forwarding = forwarding;
        this.maxWait = maxWait;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.desktopAlert = desktopAlert ?? new NoDesktopAlert();
        tracker.Answered += OnAnswered;
        forwarding.Changed += OnForwardingChanged;
    }

    /// <summary>The Away switch this broker follows; devices change it with <c>claude.away</c>.</summary>
    public ClaudeForwardingSwitch Forwarding => forwarding;

    /// <summary>Sends the Away state to <paramref name="peerDeviceId"/> if it may see it (on connect, and on request).</summary>
    public async Task SendAwayStateAsync(string peerDeviceId, CancellationToken cancellationToken = default)
    {
        if ((await scope.AwayDevicesAsync(cancellationToken).ConfigureAwait(false)).Contains(peerDeviceId, StringComparer.Ordinal))
        {
            await notifier.PushAwayStateAsync(peerDeviceId, forwarding.IsAway, forwarding.WaitMinutes, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>True when <paramref name="questionId"/> is a card this broker is waiting on.</summary>
    public bool Owns(string questionId) => byQuestionId.ContainsKey(questionId);

    /// <summary>The workspace of a card this broker is waiting on, for the per-device check.</summary>
    public string? ProjectIdFor(string questionId) =>
        byQuestionId.TryGetValue(questionId, out PendingSet? set) ? set.ProjectId : null;

    /// <summary>The question sets that are waiting for an answer, oldest first, for the dashboard.</summary>
    public IReadOnlyList<ClaudeOpenQuestionSet> ListOpen() =>
        bySetId.Values
            .OrderBy(s => s.AskedAt)
            .Select(s => new ClaudeOpenQuestionSet(
                s.Mapped.SetId,
                s.SessionId,
                s.ProjectId,
                s.AskedAt,
                s.WaitsUntil,
                s.Mapped.Questions.Select(q => tracker.Get(q.Question.QuestionId) ?? q.Question).ToList()))
            .ToList();

    /// <summary>True when the session is waiting on a question in a hook.</summary>
    public bool HasPending(string sessionId) => bySetId.Values.Any(s => s.SessionId == sessionId);

    /// <summary>
    /// Stop from a device (11C-7b): every question the session waits on ends, and the hook answers with a stop.
    /// Returns how many question calls ended. The caller checks the device's rights.
    /// </summary>
    public int StopSession(string sessionId) =>
        bySetId.Values.Count(s => s.SessionId == sessionId && s.Stopped.TrySetResult());

    /// <summary>
    /// "Answer in VS Code instead": stops waiting on <paramref name="setId"/>, so the hook returns no decision and
    /// VS Code shows its own dialog. Returns false when the set is not open.
    /// </summary>
    public bool Release(string setId)
    {
        if (!bySetId.TryGetValue(setId, out PendingSet? set))
        {
            return false;
        }

        return set.Released.TrySetResult();
    }

    /// <summary>
    /// Sends the open cards again to a device that has just connected, if it may answer them. A device paired after the
    /// question was asked gets it too.
    /// </summary>
    public async Task RedeliverAsync(string peerDeviceId, CancellationToken cancellationToken = default)
    {
        foreach (PendingSet set in bySetId.Values.OrderBy(s => s.AskedAt).ToList())
        {
            IReadOnlyList<string> allowed = await AuthorizedDevicesAsync(set.ProjectId, cancellationToken).ConfigureAwait(false);
            if (!allowed.Contains(peerDeviceId, StringComparer.Ordinal))
            {
                continue;
            }

            set.AddRecipient(peerDeviceId);
            foreach (ClaudeMappedQuestion q in set.Mapped.Questions)
            {
                AgentQuestion? card = tracker.Get(q.Question.QuestionId);
                if (card is { Status: "pending" })
                {
                    await notifier.PushQuestionAsync(peerDeviceId, card, cancellationToken).ConfigureAwait(false);
                }
            }
        }
    }

    /// <summary>
    /// Handles a <c>PreToolUse</c> hook call for <c>AskUserQuestion</c>. Returns the hook response JSON, or
    /// <see langword="null"/> for "no decision" (VS Code asks as usual).
    /// </summary>
    /// <param name="hookInput">The hook's JSON input.</param>
    /// <param name="cancellationToken">Cancelled when Claude Code drops the hook request.</param>
    public async Task<string?> HandlePreToolUseAsync(JsonElement hookInput, CancellationToken cancellationToken)
    {
        if (!forwarding.IsAway ||
            hookInput.ValueKind != JsonValueKind.Object ||
            ReadString(hookInput, "tool_name") != "AskUserQuestion" ||
            !hookInput.TryGetProperty("tool_input", out JsonElement toolInput) ||
            toolInput.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        string? sessionId = ReadString(hookInput, "session_id");
        string? cwd = ReadString(hookInput, "cwd");
        if (string.IsNullOrWhiteSpace(sessionId) || string.IsNullOrWhiteSpace(cwd))
        {
            return null;
        }

        RegisteredProject? project = await MatchProjectAsync(cwd, cancellationToken).ConfigureAwait(false);
        if (project is null)
        {
            return null;
        }

        ClaudeQuestionSet? mapped = ClaudeQuestionMapper.TryMap(toolInput, sessionId, timeProvider.GetUtcNow());
        if (mapped is null)
        {
            return null;
        }

        IReadOnlyList<string> recipients = await AuthorizedDevicesAsync(project.ProjectId, cancellationToken).ConfigureAwait(false);
        if (recipients.Count == 0)
        {
            return null;
        }

        TimeSpan wait = maxWait ?? forwarding.Wait;
        DateTimeOffset askedAt = timeProvider.GetUtcNow();
        var set = new PendingSet(mapped, project.ProjectId, sessionId, recipients, toolInput.Clone(), askedAt, askedAt + wait);
        foreach (ClaudeMappedQuestion q in mapped.Questions)
        {
            tracker.TryRegister(q.Question, TrackerOwner);
            byQuestionId[q.Question.QuestionId] = set;
        }

        bySetId[mapped.SetId] = set;

        try
        {
            foreach (string peer in recipients)
            {
                foreach (ClaudeMappedQuestion q in mapped.Questions)
                {
                    await notifier.PushQuestionAsync(peer, q.Question, CancellationToken.None).ConfigureAwait(false);
                }
            }

            if (forwarding.PcNotifications)
            {
                AgentQuestion first = mapped.Questions[0].Question;
                desktopAlert.ShowQuestion(first.TabLabel, first.Prompt);
            }

            Task timeout = Task.Delay(wait, timeProvider, cancellationToken);
            Task finished = await Task.WhenAny(set.Completion.Task, set.Released.Task, set.Stopped.Task, timeout).ConfigureAwait(false);
            if (finished == set.Completion.Task)
            {
                return BuildAllow(set);
            }

            if (finished == set.Stopped.Task)
            {
                await EndAllAsync(set, "cancelled", "Stopped from FreeRein.").ConfigureAwait(false);
                return ClaudeStopOutput.PreToolUse();
            }

            if (finished == set.Released.Task)
            {
                await EndAllAsync(set, "cancelled", "Moved to VS Code.").ConfigureAwait(false);
                return null;
            }

            if (cancellationToken.IsCancellationRequested)
            {
                await EndAllAsync(set, "cancelled", "Claude Code stopped waiting for this answer.").ConfigureAwait(false);
                return null;
            }

            await EndAllAsync(set, "expired", "Nobody answered in time. Claude will ask again on your next message.").ConfigureAwait(false);
            return BuildDeny(UnansweredReason);
        }
        finally
        {
            bySetId.TryRemove(mapped.SetId, out _);
            foreach (ClaudeMappedQuestion q in mapped.Questions)
            {
                byQuestionId.TryRemove(q.Question.QuestionId, out _);
            }
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        tracker.Answered -= OnAnswered;
        forwarding.Changed -= OnForwardingChanged;
    }

    // Away off: the user is back at the PC, so every open question moves to VS Code (decision D11C-4).
    private void OnForwardingChanged(bool away)
    {
        // Every device that may change the switch sees the new state, so two browsers never disagree.
        _ = BroadcastAwayStateAsync();
        if (away)
        {
            return;
        }

        foreach (PendingSet set in bySetId.Values)
        {
            set.Released.TrySetResult();
        }
    }

    private void OnAnswered(AgentQuestion question, QuestionAnswerPayload payload)
    {
        if (!byQuestionId.TryGetValue(question.QuestionId, out PendingSet? set))
        {
            return;
        }

        ClaudeMappedQuestion? mapped = set.Mapped.Questions.FirstOrDefault(q => q.Question.QuestionId == question.QuestionId);
        if (mapped is null)
        {
            return;
        }

        bool complete;
        lock (set.Gate)
        {
            set.Answers[mapped.QuestionText] = ClaudeQuestionMapper.FormatAnswer(mapped, payload);
            complete = set.Answers.Count == set.Mapped.Questions.Count;
        }

        // Every device that showed the card closes it.
        foreach (string peer in set.RecipientsSnapshot())
        {
            _ = notifier.PushStateAsync(peer, question.QuestionId, set.SessionId, "answered", question.AnsweredSummary, CancellationToken.None).AsTask();
        }

        if (complete)
        {
            set.Completion.TrySetResult();
        }
    }

    private async Task BroadcastAwayStateAsync()
    {
        try
        {
            foreach (string peer in await scope.AwayDevicesAsync(CancellationToken.None).ConfigureAwait(false))
            {
                await notifier.PushAwayStateAsync(peer, forwarding.IsAway, forwarding.WaitMinutes, CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException)
        {
            // Best effort: each device also gets the state when it next connects.
        }
    }

    private async Task EndAllAsync(PendingSet set, string status, string message)
    {
        foreach (ClaudeMappedQuestion q in set.Mapped.Questions)
        {
            if (tracker.TryEnd(q.Question.QuestionId, status) is null)
            {
                continue;
            }

            foreach (string peer in set.RecipientsSnapshot())
            {
                await notifier.PushStateAsync(peer, q.Question.QuestionId, set.SessionId, status, message, CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    private Task<RegisteredProject?> MatchProjectAsync(string cwd, CancellationToken ct) => scope.MatchProjectAsync(cwd, ct);

    private Task<IReadOnlyList<string>> AuthorizedDevicesAsync(string projectId, CancellationToken ct) =>
        scope.QuestionDevicesAsync(projectId, ct);

    private static string BuildAllow(PendingSet set)
    {
        JsonObject updated = JsonNode.Parse(set.ToolInput.GetRawText())!.AsObject();
        var answers = new JsonObject();
        lock (set.Gate)
        {
            foreach ((string question, string answer) in set.Answers)
            {
                answers[question] = answer;
            }
        }

        updated["answers"] = answers;
        var output = new JsonObject
        {
            ["hookSpecificOutput"] = new JsonObject
            {
                ["hookEventName"] = "PreToolUse",
                ["permissionDecision"] = "allow",
                ["permissionDecisionReason"] = "Answered in FreeRein",
                ["updatedInput"] = updated,
            },
        };
        return output.ToJsonString();
    }

    private static string BuildDeny(string reason) => new JsonObject
    {
        ["hookSpecificOutput"] = new JsonObject
        {
            ["hookEventName"] = "PreToolUse",
            ["permissionDecision"] = "deny",
            ["permissionDecisionReason"] = reason,
        },
    }.ToJsonString();

    private static string? ReadString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    private sealed class PendingSet(
        ClaudeQuestionSet mapped,
        string projectId,
        string sessionId,
        IReadOnlyList<string> recipients,
        JsonElement toolInput,
        DateTimeOffset askedAt,
        DateTimeOffset waitsUntil)
    {
        private readonly HashSet<string> recipients = new(recipients, StringComparer.Ordinal);

        public ClaudeQuestionSet Mapped { get; } = mapped;

        public string ProjectId { get; } = projectId;

        public string SessionId { get; } = sessionId;

        public DateTimeOffset AskedAt { get; } = askedAt;

        public DateTimeOffset WaitsUntil { get; } = waitsUntil;

        public TaskCompletionSource Released { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Stopped { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public JsonElement ToolInput { get; } = toolInput;

        public object Gate { get; } = new();

        public Dictionary<string, string> Answers { get; } = new(StringComparer.Ordinal);

        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void AddRecipient(string peerDeviceId)
        {
            lock (Gate)
            {
                recipients.Add(peerDeviceId);
            }
        }

        public IReadOnlyList<string> RecipientsSnapshot()
        {
            lock (Gate)
            {
                return [.. recipients];
            }
        }
    }
}

/// <summary>A question set that is waiting for an answer, as the dashboard shows it.</summary>
/// <param name="SetId">The set id (<c>cq-…</c>), used by "Answer in VS Code instead".</param>
/// <param name="SessionId">The Claude Code session.</param>
/// <param name="ProjectId">The approved workspace.</param>
/// <param name="AskedAt">When Claude asked.</param>
/// <param name="WaitsUntil">When Claude is told the question is still open.</param>
/// <param name="Questions">The cards, with their current status.</param>
public sealed record ClaudeOpenQuestionSet(
    string SetId,
    string SessionId,
    string ProjectId,
    DateTimeOffset AskedAt,
    DateTimeOffset WaitsUntil,
    IReadOnlyList<AgentQuestion> Questions);

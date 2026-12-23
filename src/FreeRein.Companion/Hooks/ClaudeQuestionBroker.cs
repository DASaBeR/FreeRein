using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Security;

namespace FreeRein.Companion.Hooks;

/// <summary>
/// Whether Claude Code's questions go to the user's devices (Phase 11C, decision D11C-4 "Away"). Off by default.
/// 11C-2 keeps it in memory behind a local API; 11C-3 adds the switch to the browser and the dashboard and remembers it.
/// </summary>
public sealed class ClaudeForwardingSwitch
{
    private volatile bool away;

    /// <summary>True while the user is away: questions go to their devices instead of VS Code.</summary>
    public bool IsAway => away;

    /// <summary>Turns forwarding on or off.</summary>
    public void Set(bool value) => away = value;
}

/// <summary>Sends question cards and their state changes to one paired device.</summary>
public interface IClaudeQuestionNotifier
{
    /// <summary>Sends a question card.</summary>
    ValueTask PushQuestionAsync(string peerDeviceId, AgentQuestion question, CancellationToken cancellationToken);

    /// <summary>Sends a state change (<c>answered</c>, <c>cancelled</c>, <c>expired</c>).</summary>
    ValueTask PushStateAsync(string peerDeviceId, string questionId, string sessionId, string status, string? message, CancellationToken cancellationToken);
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
/// (for example the turn is interrupted), the cards are cancelled. When <c>maxWait</c> runs out, Claude is told the
/// question is still open and should be asked again (decision D11C-3).</item>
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
    private readonly ProjectRegistry projects;
    private readonly IPairStore pairs;
    private readonly IPairPolicyStore policies;
    private readonly IClaudeQuestionNotifier notifier;
    private readonly ClaudeForwardingSwitch forwarding;
    private readonly TimeSpan maxWait;
    private readonly TimeProvider timeProvider;
    private readonly ConcurrentDictionary<string, PendingSet> byQuestionId = new(StringComparer.Ordinal);

    /// <summary>Creates the broker.</summary>
    public ClaudeQuestionBroker(
        QuestionRequestTracker tracker,
        ProjectRegistry projects,
        IPairStore pairs,
        IPairPolicyStore policies,
        IClaudeQuestionNotifier notifier,
        ClaudeForwardingSwitch forwarding,
        TimeSpan maxWait,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(tracker);
        ArgumentNullException.ThrowIfNull(projects);
        ArgumentNullException.ThrowIfNull(pairs);
        ArgumentNullException.ThrowIfNull(policies);
        ArgumentNullException.ThrowIfNull(notifier);
        ArgumentNullException.ThrowIfNull(forwarding);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxWait, TimeSpan.Zero);
        this.tracker = tracker;
        this.projects = projects;
        this.pairs = pairs;
        this.policies = policies;
        this.notifier = notifier;
        this.forwarding = forwarding;
        this.maxWait = maxWait;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        tracker.Answered += OnAnswered;
    }

    /// <summary>True when <paramref name="questionId"/> is a card this broker is waiting on.</summary>
    public bool Owns(string questionId) => byQuestionId.ContainsKey(questionId);

    /// <summary>The workspace of a card this broker is waiting on, for the per-device check.</summary>
    public string? ProjectIdFor(string questionId) =>
        byQuestionId.TryGetValue(questionId, out PendingSet? set) ? set.ProjectId : null;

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

        var set = new PendingSet(mapped, project.ProjectId, sessionId, recipients, toolInput.Clone());
        foreach (ClaudeMappedQuestion q in mapped.Questions)
        {
            tracker.TryRegister(q.Question, TrackerOwner);
            byQuestionId[q.Question.QuestionId] = set;
        }

        try
        {
            foreach (string peer in recipients)
            {
                foreach (ClaudeMappedQuestion q in mapped.Questions)
                {
                    await notifier.PushQuestionAsync(peer, q.Question, CancellationToken.None).ConfigureAwait(false);
                }
            }

            Task timeout = Task.Delay(maxWait, timeProvider, cancellationToken);
            Task finished = await Task.WhenAny(set.Completion.Task, timeout).ConfigureAwait(false);
            if (finished == set.Completion.Task)
            {
                return BuildAllow(set);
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
            foreach (ClaudeMappedQuestion q in mapped.Questions)
            {
                byQuestionId.TryRemove(q.Question.QuestionId, out _);
            }
        }
    }

    /// <inheritdoc />
    public void Dispose() => tracker.Answered -= OnAnswered;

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
        foreach (string peer in set.Recipients)
        {
            _ = notifier.PushStateAsync(peer, question.QuestionId, set.SessionId, "answered", question.AnsweredSummary, CancellationToken.None).AsTask();
        }

        if (complete)
        {
            set.Completion.TrySetResult();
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

            foreach (string peer in set.Recipients)
            {
                await notifier.PushStateAsync(peer, q.Question.QuestionId, set.SessionId, status, message, CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    private async Task<RegisteredProject?> MatchProjectAsync(string cwd, CancellationToken ct)
    {
        StringComparison cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string normCwd = Normalize(cwd);
        RegisteredProject? best = null;
        foreach (RegisteredProject p in await projects.ListAsync(ct).ConfigureAwait(false))
        {
            string root = Normalize(p.WorkingDirectory);
            if (root.Length == 0)
            {
                continue;
            }

            bool inside = normCwd.Equals(root, cmp) || normCwd.StartsWith(root + "/", cmp);
            if (inside && (best is null || root.Length > Normalize(best.WorkingDirectory).Length))
            {
                best = p;
            }
        }

        return best;
    }

    private async Task<IReadOnlyList<string>> AuthorizedDevicesAsync(string projectId, CancellationToken ct)
    {
        var result = new List<string>();
        foreach (PairedDeviceRecord device in await pairs.ListAsync(ct).ConfigureAwait(false))
        {
            if (device.IsRevoked)
            {
                continue;
            }

            PairPolicy? policy = await policies.GetPolicyAsync(device.DeviceId, ct).ConfigureAwait(false);
            if (policy is { MayReadSessions: true, MaySendPrompts: true } && policy.AllowedProjects.Contains(projectId))
            {
                result.Add(device.DeviceId);
            }
        }

        return result;
    }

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

    private static string Normalize(string path) => path.Replace('\\', '/').TrimEnd('/');

    private static string? ReadString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    private sealed class PendingSet(
        ClaudeQuestionSet mapped,
        string projectId,
        string sessionId,
        IReadOnlyList<string> recipients,
        JsonElement toolInput)
    {
        public ClaudeQuestionSet Mapped { get; } = mapped;

        public string ProjectId { get; } = projectId;

        public string SessionId { get; } = sessionId;

        public IReadOnlyList<string> Recipients { get; } = recipients;

        public JsonElement ToolInput { get; } = toolInput;

        public object Gate { get; } = new();

        public Dictionary<string, string> Answers { get; } = new(StringComparer.Ordinal);

        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}

using System.Collections.Concurrent;

namespace FreeRein.Companion.Models;

/// <summary>
/// Truthful capability profile for a registered <see cref="Adapters.IAgentAdapter"/>.
/// Reports only features actually supported by the underlying integration.
/// </summary>
public sealed record AgentCapabilityProfile(
    string AgentId,
    string DisplayName,
    string IntegrationType,
    bool IsAvailable,
    string? DetectedPath,
    bool StreamingOutput,
    bool StructuredQuestions,
    bool MultipleChoice,
    bool RecommendedOptions,
    bool CustomResponses,
    bool ToolEvents,
    bool ApprovalRequests,
    bool TerminalOutput,
    bool Cancellation,
    bool SessionResume,
    bool IsDemo = false,
    string? LimitationsNote = null);

/// <summary>Normalized agent activity event displayed in the FreeRein activity and terminal workspace.</summary>
public sealed record NormalizedActivityEvent(
    string Id,
    string SessionId,
    long Sequence,
    DateTimeOffset TimestampUtc,
    string Kind,
    string Title,
    string Summary,
    string? Detail = null,
    string? ToolName = null,
    string? Command = null,
    string? FilePath = null,
    string? Status = null,
    string? RawText = null);

/// <summary>Selectable option for an agent-posed interactive question.</summary>
public sealed record AgentQuestionOption(
    string Id,
    string Label,
    string? Description = null,
    bool IsRecommended = false);

/// <summary>
/// Normalized interactive question posed by an agent, rendered in its own dedicated tab in FreeRein.
/// </summary>
public sealed record AgentQuestion(
    string QuestionId,
    string SessionId,
    string TabLabel,
    string Prompt,
    string InputMode,
    IReadOnlyList<AgentQuestionOption> Options,
    bool AllowOther,
    string? Description = null,
    string? OtherLabel = null,
    string? OtherPlaceholder = null,
    bool Required = true,
    string Status = "pending",
    DateTimeOffset CreatedAtUtc = default,
    DateTimeOffset? ExpiresAtUtc = null,
    string? AnsweredSummary = null);

/// <summary>Structured answer submitted by the user for a specific <see cref="AgentQuestion"/>.</summary>
public sealed record QuestionAnswerPayload(
    string QuestionId,
    string SessionId,
    string? SubmissionId,
    IReadOnlyList<string> SelectedOptionIds,
    bool OtherSelected,
    string? CustomText);

/// <summary>Outcome of attempting to resolve a pending <see cref="AgentQuestion"/>.</summary>
public enum QuestionResolutionStatus
{
    /// <summary>Answer passed validation and was accepted.</summary>
    Accepted = 0,

    /// <summary>Same submission identifier was already processed (idempotent duplicate).</summary>
    DuplicateSubmission,

    /// <summary>Question was already answered or cancelled.</summary>
    AlreadyResolved,

    /// <summary>Question expired before an answer was received.</summary>
    Expired,

    /// <summary>Question identifier does not exist.</summary>
    NotFound,

    /// <summary>Submitting peer is not authorized for this question.</summary>
    UnauthorizedPeer,

    /// <summary>Answer violated input mode, option, or custom text constraints.</summary>
    InvalidAnswer,
}

/// <summary>Result of validating and recording a question answer submission.</summary>
public sealed record QuestionResolutionResult(
    QuestionResolutionStatus Status,
    AgentQuestion? Question,
    string? ErrorMessage,
    string? FormattedAnswerText);

/// <summary>Pending permission request snapshot for UI recovery and session status sync.</summary>
public sealed record PendingPermissionInfo(
    string RequestId,
    string SessionId,
    string PeerDeviceId,
    string Tool,
    string Summary,
    DateTimeOffset CreatedAtUtc,
    string Status = "pending");

/// <summary>User-configurable notification preferences for the Companion and Mobile app.</summary>
public sealed record NotificationPreferences(
    bool NotifyOnQuestion = true,
    bool NotifyOnApproval = true,
    bool NotifyOnCompletion = true,
    bool NotifyOnError = true,
    bool NotifyOnDisconnect = true,
    bool HideSensitiveContent = true,
    int UnansweredReminderSeconds = 120);

/// <summary>
/// Tracks agent-posed interactive questions with ownership verification, expiration,
/// idempotent duplicate-submission protection, and answer validation.
/// </summary>
public sealed class QuestionRequestTracker
{
    private readonly ConcurrentDictionary<string, TrackedQuestion> questions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> processedSubmissions = new(StringComparer.Ordinal);
    private readonly TimeProvider timeProvider;

    /// <summary>Creates a question tracker.</summary>
    public QuestionRequestTracker(TimeProvider? timeProvider = null)
    {
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Raised after an answer is accepted, outside the tracker's locks, with the resolved question and the payload.
    /// The Claude Code hook broker (Phase 11C-2) completes waiting hook calls from it.
    /// </summary>
    public event Action<AgentQuestion, QuestionAnswerPayload>? Answered;

    /// <summary>
    /// Ends a still-pending question with <paramref name="status"/> (<c>cancelled</c> or <c>expired</c>).
    /// Returns the updated question, or <see langword="null"/> when it was unknown or no longer pending.
    /// </summary>
    public AgentQuestion? TryEnd(string questionId, string status)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(status);
        if (!questions.TryGetValue(questionId, out TrackedQuestion? tracked))
        {
            return null;
        }

        lock (tracked.Gate)
        {
            if (!string.Equals(tracked.Question.Status, "pending", StringComparison.Ordinal))
            {
                return null;
            }

            tracked.Question = tracked.Question with { Status = status };
            return tracked.Question;
        }
    }

    /// <summary>Registers a new pending question for a session and peer.</summary>
    public bool TryRegister(AgentQuestion question, string peerDeviceId)
    {
        ArgumentNullException.ThrowIfNull(question);
        ArgumentException.ThrowIfNullOrWhiteSpace(question.QuestionId);
        ArgumentException.ThrowIfNullOrWhiteSpace(question.SessionId);
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);

        DateTimeOffset now = timeProvider.GetUtcNow();
        AgentQuestion normalized = question with
        {
            CreatedAtUtc = question.CreatedAtUtc == default ? now : question.CreatedAtUtc,
            Status = string.IsNullOrWhiteSpace(question.Status) ? "pending" : question.Status,
        };

        return questions.TryAdd(normalized.QuestionId, new TrackedQuestion(normalized, peerDeviceId));
    }

    /// <summary>Lists all questions (optionally filtered by session), refreshing expired states automatically.</summary>
    public IReadOnlyList<AgentQuestion> List(string? sessionId = null, string? peerDeviceId = null)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        List<AgentQuestion> list = [];
        foreach (TrackedQuestion tracked in questions.Values)
        {
            lock (tracked.Gate)
            {
                RefreshExpiryLocked(tracked, now);
                if (sessionId is not null && !string.Equals(tracked.Question.SessionId, sessionId, StringComparison.Ordinal))
                {
                    continue;
                }

                if (peerDeviceId is not null &&
                    !string.Equals(tracked.PeerDeviceId, peerDeviceId, StringComparison.Ordinal) &&
                    !string.Equals(tracked.PeerDeviceId, "LOCAL_COMPANION", StringComparison.Ordinal))
                {
                    continue;
                }

                list.Add(tracked.Question);
            }
        }

        return list.OrderBy(q => q.CreatedAtUtc).ThenBy(q => q.QuestionId, StringComparer.Ordinal).ToArray();
    }

    /// <summary>Gets a single question snapshot by ID.</summary>
    public AgentQuestion? Get(string questionId)
    {
        if (!questions.TryGetValue(questionId, out TrackedQuestion? tracked))
        {
            return null;
        }

        lock (tracked.Gate)
        {
            RefreshExpiryLocked(tracked, timeProvider.GetUtcNow());
            return tracked.Question;
        }
    }

    /// <summary>Cancels all still-pending questions belonging to <paramref name="sessionId"/>.</summary>
    public IReadOnlyList<AgentQuestion> CancelSessionQuestions(string sessionId)
    {
        List<AgentQuestion> cancelled = [];
        foreach (TrackedQuestion tracked in questions.Values)
        {
            lock (tracked.Gate)
            {
                if (string.Equals(tracked.Question.SessionId, sessionId, StringComparison.Ordinal) &&
                    string.Equals(tracked.Question.Status, "pending", StringComparison.Ordinal))
                {
                    tracked.Question = tracked.Question with { Status = "cancelled" };
                    cancelled.Add(tracked.Question);
                }
            }
        }

        return cancelled;
    }

    /// <summary>
    /// Validates and resolves a pending question. Prevents duplicate submissions, verifies peer ownership,
    /// checks expiration, and enforces single-choice / multiple-choice / free-text / Other rules.
    /// </summary>
    public QuestionResolutionResult TrySubmitAnswer(QuestionAnswerPayload payload, string peerDeviceId)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);

        if (!string.IsNullOrWhiteSpace(payload.SubmissionId) &&
            processedSubmissions.ContainsKey(payload.SubmissionId))
        {
            AgentQuestion? existing = Get(payload.QuestionId);
            return new QuestionResolutionResult(
                QuestionResolutionStatus.DuplicateSubmission,
                existing,
                "This answer was already submitted.",
                existing?.AnsweredSummary);
        }

        if (!questions.TryGetValue(payload.QuestionId, out TrackedQuestion? tracked))
        {
            return new QuestionResolutionResult(
                QuestionResolutionStatus.NotFound,
                null,
                "This question could not be found.",
                null);
        }

        QuestionResolutionResult accepted;
        lock (tracked.Gate)
        {
            DateTimeOffset now = timeProvider.GetUtcNow();
            RefreshExpiryLocked(tracked, now);

            bool isOwner = string.Equals(tracked.PeerDeviceId, peerDeviceId, StringComparison.Ordinal) ||
                           string.Equals(peerDeviceId, "LOCAL_COMPANION", StringComparison.Ordinal) ||
                           string.Equals(tracked.PeerDeviceId, "LOCAL_COMPANION", StringComparison.Ordinal);
            if (!isOwner)
            {
                return new QuestionResolutionResult(
                    QuestionResolutionStatus.UnauthorizedPeer,
                    tracked.Question,
                    "You are not authorized to answer this question.",
                    null);
            }

            if (string.Equals(tracked.Question.Status, "expired", StringComparison.Ordinal))
            {
                return new QuestionResolutionResult(
                    QuestionResolutionStatus.Expired,
                    tracked.Question,
                    "This question expired before an answer was received.",
                    null);
            }

            if (!string.Equals(tracked.Question.Status, "pending", StringComparison.Ordinal))
            {
                return new QuestionResolutionResult(
                    QuestionResolutionStatus.AlreadyResolved,
                    tracked.Question,
                    $"This question is already {tracked.Question.Status}.",
                    tracked.Question.AnsweredSummary);
            }

            (bool valid, string? validationError, string? formatted) = ValidateAndFormat(tracked.Question, payload);
            if (!valid)
            {
                return new QuestionResolutionResult(
                    QuestionResolutionStatus.InvalidAnswer,
                    tracked.Question,
                    validationError,
                    null);
            }

            if (!string.IsNullOrWhiteSpace(payload.SubmissionId))
            {
                processedSubmissions.TryAdd(payload.SubmissionId, payload.QuestionId);
            }

            tracked.Question = tracked.Question with
            {
                Status = "answered",
                AnsweredSummary = formatted,
            };

            accepted = new QuestionResolutionResult(
                QuestionResolutionStatus.Accepted,
                tracked.Question,
                null,
                formatted);
        }

        Answered?.Invoke(accepted.Question!, payload);
        return accepted;
    }

    private static (bool Valid, string? Error, string? Formatted) ValidateAndFormat(
        AgentQuestion q,
        QuestionAnswerPayload payload)
    {
        string custom = (payload.CustomText ?? string.Empty).Trim();
        IReadOnlyList<string> selectedIds = payload.SelectedOptionIds ?? [];
        var optionMap = q.Options.ToDictionary(o => o.Id, StringComparer.Ordinal);

        foreach (string id in selectedIds)
        {
            if (!optionMap.ContainsKey(id))
            {
                return (false, "One of the selected options is no longer valid.", null);
            }
        }

        if (payload.OtherSelected && !q.AllowOther)
        {
            return (false, "Custom 'Other' responses are not enabled for this question.", null);
        }

        if (payload.OtherSelected && string.IsNullOrEmpty(custom))
        {
            return (false, "Please enter your custom answer before submitting.", null);
        }

        switch (q.InputMode)
        {
            case "text":
                if (q.Required && string.IsNullOrEmpty(custom))
                {
                    return (false, "Please enter an answer before submitting.", null);
                }

                return (true, null, custom);

            case "single":
                int totalChoices = selectedIds.Count + (payload.OtherSelected ? 1 : 0);
                if (totalChoices == 0)
                {
                    return (false, "Please select an option before submitting.", null);
                }

                if (totalChoices > 1)
                {
                    return (false, "Only one option can be selected for this question.", null);
                }

                if (payload.OtherSelected)
                {
                    return (true, null, custom);
                }

                return (true, null, optionMap[selectedIds[0]].Label);

            case "multiple":
                if (selectedIds.Count == 0 && !payload.OtherSelected)
                {
                    return (false, "Please select at least one option before submitting.", null);
                }

                List<string> labels = selectedIds.Select(id => optionMap[id].Label).ToList();
                if (payload.OtherSelected)
                {
                    labels.Add($"Other: {custom}");
                }

                return (true, null, string.Join(", ", labels));

            default:
                return (false, "Unsupported question input mode.", null);
        }
    }

    private static void RefreshExpiryLocked(TrackedQuestion tracked, DateTimeOffset now)
    {
        if (string.Equals(tracked.Question.Status, "pending", StringComparison.Ordinal) &&
            tracked.Question.ExpiresAtUtc is DateTimeOffset exp &&
            now >= exp)
        {
            tracked.Question = tracked.Question with { Status = "expired" };
        }
    }

    private sealed class TrackedQuestion(AgentQuestion question, string peerDeviceId)
    {
        public object Gate { get; } = new();
        public AgentQuestion Question { get; set; } = question;
        public string PeerDeviceId { get; } = peerDeviceId;
    }
}

/// <summary>
/// In-memory bounded activity, permission, and session metadata store for live workspace sync and reconnect recovery.
/// </summary>
public sealed class SessionActivityStore
{
    private const int MaxEventsPerSession = 500;
    private const int MaxRawCharsPerSession = 128 * 1024;

    private readonly ConcurrentDictionary<string, SessionBucket> buckets = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, PendingPermissionInfo> permissions = new(StringComparer.Ordinal);
    private readonly TimeProvider timeProvider;

    /// <summary>Creates a session activity store.</summary>
    public SessionActivityStore(TimeProvider? timeProvider = null)
    {
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Registers or updates session metadata (preserving user-assigned titles).</summary>
    public void UpsertSession(string sessionId, string agent, string projectId, string state, DateTimeOffset startedAtUtc, string? title = null)
    {
        SessionBucket bucket = buckets.GetOrAdd(sessionId, _ => new SessionBucket(sessionId, agent, projectId, state, startedAtUtc));
        lock (bucket.Gate)
        {
            bucket.State = state;
            bucket.LastActivityUtc = timeProvider.GetUtcNow();
            if (!string.IsNullOrWhiteSpace(title))
            {
                bucket.CustomTitle = title.Trim();
            }
        }
    }

    /// <summary>Renames a tracked session.</summary>
    public bool RenameSession(string sessionId, string newTitle)
    {
        if (string.IsNullOrWhiteSpace(newTitle) || !buckets.TryGetValue(sessionId, out SessionBucket? bucket))
        {
            return false;
        }

        string trimmed = newTitle.Trim();
        if (trimmed.Length > 80)
        {
            trimmed = trimmed[..80];
        }

        lock (bucket.Gate)
        {
            bucket.CustomTitle = trimmed;
            return true;
        }
    }

    /// <summary>Appends a normalized activity event with monotonic per-session sequence and deduplication.</summary>
    public NormalizedActivityEvent AppendEvent(
        string sessionId,
        string kind,
        string title,
        string summary,
        string? detail = null,
        string? toolName = null,
        string? command = null,
        string? filePath = null,
        string? status = null,
        string? rawText = null,
        string? eventId = null)
    {
        SessionBucket bucket = buckets.GetOrAdd(sessionId, _ => new SessionBucket(sessionId, "agent", "workspace", "running", timeProvider.GetUtcNow()));
        lock (bucket.Gate)
        {
            if (!string.IsNullOrWhiteSpace(eventId) && bucket.SeenIds.Contains(eventId))
            {
                NormalizedActivityEvent? dup = bucket.Events.FirstOrDefault(e => string.Equals(e.Id, eventId, StringComparison.Ordinal));
                if (dup is not null)
                {
                    return dup;
                }
            }

            // Coalesce consecutive streaming text deltas from the same active Agent message into one readable card.
            if (string.Equals(kind, "message", StringComparison.Ordinal) &&
                string.Equals(title, "Agent", StringComparison.Ordinal) &&
                string.Equals(status, "running", StringComparison.Ordinal) &&
                bucket.Events.Count > 0)
            {
                NormalizedActivityEvent last = bucket.Events[^1];
                if (string.Equals(last.Kind, "message", StringComparison.Ordinal) &&
                    string.Equals(last.Title, "Agent", StringComparison.Ordinal) &&
                    string.Equals(last.Status, "running", StringComparison.Ordinal))
                {
                    DateTimeOffset nowCoalesced = timeProvider.GetUtcNow();
                    NormalizedActivityEvent merged = last with
                    {
                        Summary = last.Summary + summary,
                        RawText = (last.RawText ?? string.Empty) + (rawText ?? string.Empty),
                        TimestampUtc = nowCoalesced,
                    };
                    bucket.Events[^1] = merged;
                    bucket.LastActivityUtc = nowCoalesced;
                    if (!string.IsNullOrEmpty(rawText))
                    {
                        bucket.AppendRawLocked(rawText);
                    }

                    return merged;
                }
            }

            long seq = ++bucket.LastSequence;
            string id = string.IsNullOrWhiteSpace(eventId) ? $"{sessionId}-ev-{seq}" : eventId;
            DateTimeOffset now = timeProvider.GetUtcNow();
            var ev = new NormalizedActivityEvent(
                id,
                sessionId,
                seq,
                now,
                kind,
                title,
                summary,
                detail,
                toolName,
                command,
                filePath,
                status,
                rawText);

            bucket.Events.Add(ev);
            bucket.SeenIds.Add(id);
            bucket.LastActivityUtc = now;

            if (bucket.Events.Count > MaxEventsPerSession)
            {
                NormalizedActivityEvent removed = bucket.Events[0];
                bucket.Events.RemoveAt(0);
                bucket.SeenIds.Remove(removed.Id);
            }

            if (!string.IsNullOrEmpty(rawText))
            {
                bucket.AppendRawLocked(rawText);
            }

            return ev;
        }
    }

    /// <summary>Appends raw terminal output without creating duplicate structured cards when raw logging is needed.</summary>
    public void AppendRawOutput(string sessionId, string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        SessionBucket bucket = buckets.GetOrAdd(sessionId, _ => new SessionBucket(sessionId, "agent", "workspace", "running", timeProvider.GetUtcNow()));
        lock (bucket.Gate)
        {
            bucket.AppendRawLocked(text);
            bucket.LastActivityUtc = timeProvider.GetUtcNow();
        }
    }

    /// <summary>Returns recent normalized activity events for a session.</summary>
    public IReadOnlyList<NormalizedActivityEvent> GetEvents(string sessionId, long afterSequence = 0)
    {
        if (!buckets.TryGetValue(sessionId, out SessionBucket? bucket))
        {
            return [];
        }

        lock (bucket.Gate)
        {
            return bucket.Events.Where(e => e.Sequence > afterSequence).ToArray();
        }
    }

    /// <summary>Returns the bounded raw output buffer for debugging.</summary>
    public string GetRawOutput(string sessionId)
    {
        if (!buckets.TryGetValue(sessionId, out SessionBucket? bucket))
        {
            return string.Empty;
        }

        lock (bucket.Gate)
        {
            return bucket.RawBuffer.ToString();
        }
    }

    /// <summary>Returns custom metadata for a session if known.</summary>
    public (string? Title, DateTimeOffset? LastActivityUtc, int EventCount, string? LastSummary) GetSessionMeta(string sessionId)
    {
        if (!buckets.TryGetValue(sessionId, out SessionBucket? bucket))
        {
            return (null, null, 0, null);
        }

        lock (bucket.Gate)
        {
            string? lastSummary = bucket.Events.Count > 0 ? bucket.Events[^1].Summary : null;
            return (bucket.CustomTitle, bucket.LastActivityUtc, bucket.Events.Count, lastSummary);
        }
    }

    /// <summary>Records a pending permission request for workspace visibility.</summary>
    public void RecordPermissionRequest(string requestId, string sessionId, string peerDeviceId, string tool, string summary)
    {
        permissions[requestId] = new PendingPermissionInfo(
            requestId,
            sessionId,
            peerDeviceId,
            tool,
            summary,
            timeProvider.GetUtcNow(),
            "pending");
    }

    /// <summary>Marks a permission request resolved.</summary>
    public void MarkPermissionResolved(string requestId, string decision)
    {
        if (permissions.TryGetValue(requestId, out PendingPermissionInfo? existing))
        {
            permissions[requestId] = existing with { Status = decision };
        }
    }

    /// <summary>Lists pending (or all) permission requests.</summary>
    public IReadOnlyList<PendingPermissionInfo> ListPermissions(bool pendingOnly = true, string? sessionId = null)
    {
        return permissions.Values
            .Where(p => (!pendingOnly || string.Equals(p.Status, "pending", StringComparison.Ordinal)) &&
                        (sessionId is null || string.Equals(p.SessionId, sessionId, StringComparison.Ordinal)))
            .OrderBy(p => p.CreatedAtUtc)
            .ToArray();
    }

    private sealed class SessionBucket(string sessionId, string agent, string projectId, string state, DateTimeOffset startedAtUtc)
    {
        public object Gate { get; } = new();
        public string SessionId { get; } = sessionId;
        public string Agent { get; } = agent;
        public string ProjectId { get; } = projectId;
        public string State { get; set; } = state;
        public DateTimeOffset StartedAtUtc { get; } = startedAtUtc;
        public DateTimeOffset LastActivityUtc { get; set; } = startedAtUtc;
        public string? CustomTitle { get; set; }
        public long LastSequence { get; set; }
        public List<NormalizedActivityEvent> Events { get; } = [];
        public HashSet<string> SeenIds { get; } = new(StringComparer.Ordinal);
        public System.Text.StringBuilder RawBuffer { get; } = new();

        public void AppendRawLocked(string text)
        {
            RawBuffer.Append(text);
            if (RawBuffer.Length > MaxRawCharsPerSession)
            {
                int trim = RawBuffer.Length - MaxRawCharsPerSession;
                RawBuffer.Remove(0, trim);
            }
        }
    }
}

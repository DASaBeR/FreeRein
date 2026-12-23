using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using FreeRein.Companion.Bridge;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Adapters;

/// <summary>Snapshot of one running or exited local agent session.</summary>
public sealed record AgentSessionInfo(
    string SessionId,
    string Agent,
    string ProjectId,
    string State,
    DateTimeOffset StartedAtUtc);

/// <summary>
/// Boundary between FreeRein connectivity and a local AI coding agent (Claude Code, Codex, OpenCode, etc.).
/// All AI-provider requests originate strictly from the local agent process started by this adapter.
/// </summary>
public interface IAgentAdapter
{
    /// <summary>Stable adapter identifier (for example <c>claude-code</c>, <c>codex</c>, <c>opencode</c>).</summary>
    string AgentId { get; }

    /// <summary>Human-readable adapter display name.</summary>
    string DisplayName { get; }

    /// <summary>Starts a local agent session for <paramref name="projectId"/> using validated arguments (never a shell).</summary>
    ValueTask<AgentSessionInfo> StartSessionAsync(
        string projectId,
        IReadOnlyDictionary<string, string>? options,
        CancellationToken cancellationToken);

    /// <summary>Stops a running local agent session.</summary>
    ValueTask<bool> StopSessionAsync(string sessionId, CancellationToken cancellationToken);

    /// <summary>Delivers a user prompt to an active local agent session.</summary>
    ValueTask<bool> SendPromptAsync(string sessionId, string text, CancellationToken cancellationToken);

    /// <summary>Applies an explicit user permission decision (<c>allow</c> or <c>deny</c>) to a pending agent request.</summary>
    ValueTask<bool> ApplyPermissionDecisionAsync(string requestId, string decision, string scope, CancellationToken cancellationToken);

    /// <summary>Lists sessions owned by this adapter.</summary>
    ValueTask<IReadOnlyList<AgentSessionInfo>> ListSessionsAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Optional extension of <see cref="IAgentAdapter"/> for peer-scoped live child processes
/// whose stdout/stderr and permission prompts stream back to an authenticated peer via <see cref="Connectivity.PeerStreamBridge"/>.
/// </summary>
public interface IPeerAwareAgentAdapter : IAgentAdapter
{
    /// <summary>Starts a local agent session bound to <paramref name="peerDeviceId"/> and a registered <paramref name="projectId"/>.</summary>
    ValueTask<AgentSessionInfo> StartSessionForPeerAsync(
        string peerDeviceId,
        string projectId,
        IReadOnlyDictionary<string, string>? options,
        CancellationToken cancellationToken);
}

/// <summary>
/// Optional extension of <see cref="IPeerAwareAgentAdapter"/> for adapters that declare truthful
/// compatibility profiles and accept structured answers to interactive questions.
/// </summary>
public interface IInteractiveAgentAdapter : IPeerAwareAgentAdapter
{
    /// <summary>Truthful capability matrix entry for this adapter.</summary>
    AgentCapabilityProfile Capabilities { get; }

    /// <summary>Routes a validated user answer back to the active session for a specific question.</summary>
    ValueTask<bool> SubmitQuestionAnswerAsync(
        AgentQuestion question,
        QuestionAnswerPayload answer,
        string formattedAnswer,
        CancellationToken cancellationToken);
}

/// <summary>Helper for locating local CLI executables on PATH without invoking a shell.</summary>
public static class CliExecutableLocator
{
    /// <summary>Checks whether <paramref name="executable"/> exists as a file or on the current PATH.</summary>
    public static (bool Found, string? ResolvedPath) Probe(string executable)
    {
        if (string.IsNullOrWhiteSpace(executable))
        {
            return (false, null);
        }

        if (Path.IsPathRooted(executable))
        {
            return File.Exists(executable) ? (true, executable) : (false, null);
        }

        string? pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv))
        {
            return (false, null);
        }

        string[] extensions = OperatingSystem.IsWindows()
            ? ["", ".exe", ".cmd", ".bat"]
            : [""];

        foreach (string dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            foreach (string ext in extensions)
            {
                string candidate = executable.EndsWith(ext, StringComparison.OrdinalIgnoreCase)
                    ? Path.Combine(dir, executable)
                    : Path.Combine(dir, executable + ext);
                try
                {
                    if (File.Exists(candidate))
                    {
                        return (true, candidate);
                    }
                }
                catch
                {
                    // Ignore inaccessible PATH entries.
                }
            }
        }

        return (false, null);
    }
}

/// <summary>
/// Registry of local <see cref="IAgentAdapter"/> instances plus session-to-project/adapter tracking.
/// </summary>
public sealed class AgentAdapterRegistry
{
    private readonly ConcurrentDictionary<string, IAgentAdapter> adapters = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, IAgentAdapter> aliases = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, (string AgentId, string ProjectId)> sessions = new(StringComparer.Ordinal);

    /// <summary>Registers a local agent adapter.</summary>
    public void Register(IAgentAdapter adapter)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        if (!SafeAgentArgumentBuilder.IsSafeIdentifier(adapter.AgentId))
        {
            throw new ArgumentException($"Invalid adapter identifier '{adapter.AgentId}'.", nameof(adapter));
        }

        adapters[adapter.AgentId] = adapter;
    }

    /// <summary>Registers a secondary alias identifier (for example <c>antigravity</c> -> <c>agy</c>) without duplicating diagnostic listings.</summary>
    public void RegisterAlias(string alias, IAgentAdapter adapter)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        if (!SafeAgentArgumentBuilder.IsSafeIdentifier(alias))
        {
            throw new ArgumentException($"Invalid adapter alias '{alias}'.", nameof(alias));
        }

        aliases[alias] = adapter;
    }

    /// <summary>Returns all primary registered adapters.</summary>
    public IReadOnlyList<IAgentAdapter> ListAdapters() => adapters.Values.ToArray();

    /// <summary>Returns truthful capability profiles for all registered adapters.</summary>
    public IReadOnlyList<AgentCapabilityProfile> ListCapabilities() =>
        adapters.Values
            .Select(GetCapabilityProfile)
            .OrderBy(c => c.IsDemo)
            .ThenBy(c => c.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToArray();

    /// <summary>Returns a truthful capability profile for <paramref name="adapter"/>.</summary>
    public static AgentCapabilityProfile GetCapabilityProfile(IAgentAdapter adapter)
    {
        if (adapter is IInteractiveAgentAdapter interactive)
        {
            return interactive.Capabilities;
        }

        if (adapter is LocalProcessAgentAdapter local)
        {
            (bool found, string? path) = CliExecutableLocator.Probe(local.ExecutablePath);
            return new AgentCapabilityProfile(
                AgentId: local.AgentId,
                DisplayName: local.DisplayName,
                IntegrationType: "CLI process adapter",
                IsAvailable: found,
                DetectedPath: path,
                StreamingOutput: true,
                StructuredQuestions: false,
                MultipleChoice: false,
                RecommendedOptions: false,
                CustomResponses: true,
                ToolEvents: false,
                ApprovalRequests: true,
                TerminalOutput: true,
                Cancellation: true,
                SessionResume: false,
                IsDemo: false,
                LimitationsNote: found
                    ? "Streams CLI text output and supports prompts/cancellation. Structured multi-choice question tabs require agent-emitted structured events."
                    : $"Executable '{local.ExecutablePath}' was not found on PATH. Install it on this PC to start live sessions.");
        }

        return new AgentCapabilityProfile(
            AgentId: adapter.AgentId,
            DisplayName: adapter.DisplayName,
            IntegrationType: "Live process adapter",
            IsAvailable: true,
            DetectedPath: null,
            StreamingOutput: true,
            StructuredQuestions: true,
            MultipleChoice: true,
            RecommendedOptions: true,
            CustomResponses: true,
            ToolEvents: true,
            ApprovalRequests: true,
            TerminalOutput: true,
            Cancellation: true,
            SessionResume: false);
    }

    /// <summary>Looks up a registered adapter by primary ID or alias.</summary>
    public bool TryGetAdapter(string agentId, out IAgentAdapter? adapter) =>
        adapters.TryGetValue(agentId, out adapter) || aliases.TryGetValue(agentId, out adapter);

    /// <summary>Records a started session for routing prompts/stops and policy project checks.</summary>
    public void TrackSession(AgentSessionInfo session)
    {
        ArgumentNullException.ThrowIfNull(session);
        sessions[session.SessionId] = (session.Agent, session.ProjectId);
    }

    /// <summary>Returns the project ID associated with <paramref name="sessionId"/>, or <see langword="null"/> if unknown.</summary>
    public string? ResolveProjectId(string sessionId) =>
        sessions.TryGetValue(sessionId, out (string AgentId, string ProjectId) info) ? info.ProjectId : null;

    /// <summary>Returns the adapter owning <paramref name="sessionId"/>, or <see langword="null"/> if unknown.</summary>
    public IAgentAdapter? ResolveAdapterForSession(string sessionId) =>
        sessions.TryGetValue(sessionId, out (string AgentId, string ProjectId) info) &&
        adapters.TryGetValue(info.AgentId, out IAgentAdapter? adapter)
            ? adapter
            : null;
}

/// <summary>
/// Wires protocol v1 <see cref="MessageRouter"/> kinds to <see cref="AgentAdapterRegistry"/> and
/// <see cref="PermissionRequestTracker"/> (roadmap 6B). Always wrap the resulting <see cref="MessageRouter"/>
/// in <see cref="AuthorizedMessageRouter"/> so ADR-010 pair policy and audit logging are enforced before dispatch.
/// </summary>
public static class AgentAdapterMessageWiring
{
    /// <summary>Registers typed handlers for <c>agent.*</c>, <c>permission.decision</c>, <c>project.list</c>, <c>session.read</c>, and reliability messages (<c>credit</c>, <c>ack</c>, <c>resume</c>).</summary>
    public static void RegisterHandlers(
        MessageRouter router,
        AgentAdapterRegistry registry,
        PermissionRequestTracker permissionTracker,
        PeerStreamBridge? streamBridge = null,
        ProjectRegistry? projectRegistry = null,
        IPairPolicyStore? policyStore = null,
        QuestionRequestTracker? questionTracker = null,
        SessionActivityStore? activityStore = null,
        SessionBridgeCoordinator? sessionBridge = null,
        FreeRein.Companion.Hooks.ClaudeQuestionBroker? claudeQuestions = null,
        FreeRein.Companion.Hooks.ClaudeApprovalBroker? claudeApprovals = null,
        FreeRein.Companion.Hooks.ClaudeSessionStopper? claudeStopper = null)
    {
        ArgumentNullException.ThrowIfNull(router);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(permissionTracker);

        router.Register("agent.list", async (peerDeviceId, message, ct) =>
        {
            if (streamBridge is not null)
            {
                IReadOnlyList<AgentCapabilityProfile> caps = registry.ListCapabilities();
                IReadOnlyList<BridgeProviderInfo> bridgeProviders = sessionBridge?.ListProviders() ?? [];
                await streamBridge.EnqueueAgentListResultAsync(
                    peerDeviceId,
                    message.Corr,
                    new { adapters = caps, providers = bridgeProviders },
                    ct).ConfigureAwait(false);
            }

            return RouteOutcome.Handled;
        });

        router.Register("project.list", async (peerDeviceId, message, ct) =>
        {
            if (streamBridge is not null && projectRegistry is not null)
            {
                IReadOnlyList<RegisteredProject> allProjects = await projectRegistry.ListAsync(ct).ConfigureAwait(false);
                PairPolicy? policy = policyStore is not null
                    ? await policyStore.GetPolicyAsync(peerDeviceId, ct).ConfigureAwait(false)
                    : null;

                var filtered = policy is null
                    ? allProjects
                    : allProjects.Where(p => policy.AllowedProjects.Contains(p.ProjectId)).ToArray();

                await streamBridge.EnqueueSessionStatusAsync(
                    peerDeviceId,
                    message.Corr,
                    new
                    {
                        type = "project_list",
                        projects = filtered.Select(p => new
                        {
                            projectId = p.ProjectId,
                            displayName = p.DisplayName ?? p.ProjectId,
                        }),
                    },
                    ct).ConfigureAwait(false);
            }

            return RouteOutcome.Handled;
        });

        router.Register("session.read", async (peerDeviceId, message, ct) =>
        {
            string? action = TryReadOptionalString(message.Body, "action");
            if (sessionBridge is not null && !string.IsNullOrWhiteSpace(action))
            {
                return await HandleBridgeSessionReadAsync(
                    action,
                    peerDeviceId,
                    message,
                    sessionBridge,
                    streamBridge,
                    policyStore,
                    ct).ConfigureAwait(false);
            }

            if (streamBridge is not null)
            {
                List<object> sessionItems = [];
                foreach (IAgentAdapter adapter in registry.ListAdapters())
                {
                    IReadOnlyList<AgentSessionInfo> list = await adapter.ListSessionsAsync(ct).ConfigureAwait(false);
                    foreach (AgentSessionInfo s in list)
                    {
                        (string? title, DateTimeOffset? lastAct, int count, string? lastSummary) =
                            activityStore?.GetSessionMeta(s.SessionId) ?? (null, null, 0, null);
                        int pendingQ = questionTracker?.List(s.SessionId, peerDeviceId).Count(q => q.Status == "pending") ?? 0;
                        sessionItems.Add(new
                        {
                            s.SessionId,
                            s.Agent,
                            agentDisplayName = adapter.DisplayName,
                            s.ProjectId,
                            s.State,
                            s.StartedAtUtc,
                            title = title ?? $"{adapter.DisplayName} · {s.ProjectId}",
                            lastActivityUtc = lastAct ?? s.StartedAtUtc,
                            eventCount = count,
                            lastSummary,
                            pendingQuestionCount = pendingQ,
                        });
                    }
                }

                string? requestedSessionId = TryReadOptionalString(message.Body, "sessionId");

                IReadOnlyList<AgentQuestion> questions = questionTracker?.List(requestedSessionId, peerDeviceId) ?? [];
                IReadOnlyList<PendingPermissionInfo> perms = activityStore?.ListPermissions(pendingOnly: true, requestedSessionId) ?? [];
                IReadOnlyList<NormalizedActivityEvent> events = requestedSessionId is not null && activityStore is not null
                    ? activityStore.GetEvents(requestedSessionId).TakeLast(60).ToArray()
                    : [];

                await streamBridge.EnqueueSessionStatusAsync(
                    peerDeviceId,
                    message.Corr,
                    new
                    {
                        type = "session_snapshot",
                        sessions = sessionItems,
                        questions,
                        permissions = perms,
                        events,
                    },
                    ct).ConfigureAwait(false);
            }

            return RouteOutcome.Handled;
        });

        router.Register("credit", async (peerDeviceId, message, ct) =>
        {
            if (streamBridge is not null &&
                message.Body.TryGetProperty("stream", out JsonElement sEl) && sEl.ValueKind == JsonValueKind.String &&
                message.Body.TryGetProperty("bytes", out JsonElement bEl) && bEl.TryGetInt64(out long bytes) &&
                bytes > 0)
            {
                await streamBridge.HandleCreditAsync(peerDeviceId, sEl.GetString()!, bytes, ct).ConfigureAwait(false);
            }

            return RouteOutcome.Handled;
        });

        router.Register("ack", (peerDeviceId, message, _) =>
        {
            if (streamBridge is not null &&
                message.Body.TryGetProperty("upTo", out JsonElement uEl) && uEl.TryGetUInt64(out ulong upTo))
            {
                streamBridge.HandleAck(peerDeviceId, upTo);
            }

            return ValueTask.FromResult(RouteOutcome.Handled);
        });

        router.Register("resume", async (peerDeviceId, message, ct) =>
        {
            if (streamBridge is not null &&
                message.Body.TryGetProperty("lastSeqReceived", out JsonElement lEl) && lEl.TryGetUInt64(out ulong lastSeq))
            {
                await streamBridge.HandleResumeAsync(peerDeviceId, lastSeq, message.Corr, ct).ConfigureAwait(false);
            }

            return RouteOutcome.Handled;
        });

        router.Register("agent.start", async (peerDeviceId, message, ct) =>
        {
            string agent = message.Body.GetProperty("agent").GetString()!;
            string projectId = message.Body.GetProperty("projectId").GetString()!;

            Dictionary<string, string>? opts = null;
            if (message.Body.TryGetProperty("options", out JsonElement optEl) && optEl.ValueKind == JsonValueKind.Object)
            {
                opts = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (JsonProperty p in optEl.EnumerateObject())
                {
                    if (p.Value.ValueKind == JsonValueKind.String)
                    {
                        opts[p.Name] = p.Value.GetString()!;
                    }
                }
            }

            if (sessionBridge is not null &&
                opts is not null &&
                opts.TryGetValue("sessionMode", out string? modeVal) &&
                string.Equals(modeVal, "bridge", StringComparison.OrdinalIgnoreCase) &&
                sessionBridge.TryGetProvider(agent, out _))
            {
                opts.TryGetValue("prompt", out string? initPrompt);
                opts.TryGetValue("title", out string? customTitle);
                opts.TryGetValue("model", out string? model);
                opts.TryGetValue("mode", out string? execMode);

                BridgedSessionSummary created = await sessionBridge.CreateSessionAsync(
                    new CreateBridgedSessionRequest(agent, projectId, peerDeviceId, initPrompt, customTitle, model, execMode),
                    ct).ConfigureAwait(false);

                if (streamBridge is not null)
                {
                    await streamBridge.EnqueueLifecycleAsync(
                        peerDeviceId,
                        created.SessionId,
                        "started",
                        created.ProviderId,
                        created.ProjectId,
                        created.Title,
                        ct).ConfigureAwait(false);
                }

                return RouteOutcome.Handled;
            }

            if (!registry.TryGetAdapter(agent, out IAgentAdapter? adapter) || adapter is null)
            {
                return RouteOutcome.UnsupportedKind;
            }

            AgentSessionInfo started = adapter is IPeerAwareAgentAdapter liveAdapter
                ? await liveAdapter.StartSessionForPeerAsync(peerDeviceId, projectId, opts, ct).ConfigureAwait(false)
                : await adapter.StartSessionAsync(projectId, opts, ct).ConfigureAwait(false);
            registry.TrackSession(started);
            activityStore?.UpsertSession(started.SessionId, started.Agent, started.ProjectId, started.State, started.StartedAtUtc);
            if (streamBridge is not null && adapter is IPeerAwareAgentAdapter and not GuidedDemoAgentAdapter)
            {
                await streamBridge.EnqueueLifecycleAsync(peerDeviceId, started.SessionId, "started", started.Agent, started.ProjectId, null, ct).ConfigureAwait(false);
            }

            return RouteOutcome.Handled;
        });

        router.Register("agent.stop", async (peerDeviceId, message, ct) =>
        {
            string sessionId = message.Body.GetProperty("sessionId").GetString()!;
            IAgentAdapter? adapter = registry.ResolveAdapterForSession(sessionId);
            if (adapter is null)
            {
                if (sessionBridge is not null)
                {
                    (ISessionBridgeProvider _, BridgedSessionSummary Summary)? resolved =
                        await sessionBridge.ResolveSessionAsync(sessionId, ct).ConfigureAwait(false);
                    if (resolved is not null)
                    {
                        if (!await IsPeerAuthorizedForProjectAsync(policyStore, peerDeviceId, resolved.Value.Summary.ProjectId, ct).ConfigureAwait(false))
                        {
                            return RouteOutcome.NotAuthorized;
                        }

                        bool bridgeStopped = await sessionBridge.StopActiveRunAsync(sessionId, ct).ConfigureAwait(false);
                        if (bridgeStopped)
                        {
                            return RouteOutcome.Handled;
                        }

                        // A Claude Code session running in VS Code (11C-7b): stopped through the hooks at its next step.
                        if (claudeStopper is not null &&
                            string.Equals(resolved.Value.Summary.ProviderId, "claude-code", StringComparison.Ordinal) &&
                            await claudeStopper.RequestStopAsync(sessionId, peerDeviceId, ct).ConfigureAwait(false))
                        {
                            return RouteOutcome.Handled;
                        }

                        return RouteOutcome.Failed;
                    }
                }

                return RouteOutcome.Failed;
            }

            bool stopped = await adapter.StopSessionAsync(sessionId, ct).ConfigureAwait(false);
            if (stopped)
            {
                IReadOnlyList<AgentQuestion> cancelled = questionTracker?.CancelSessionQuestions(sessionId) ?? [];
                if (streamBridge is not null)
                {
                    foreach (AgentQuestion q in cancelled)
                    {
                        await streamBridge.EnqueueQuestionStateAsync(peerDeviceId, q.QuestionId, sessionId, "cancelled", "Session stopped.", ct).ConfigureAwait(false);
                    }

                    if (adapter is IPeerAwareAgentAdapter and not GuidedDemoAgentAdapter)
                    {
                        await streamBridge.EnqueueLifecycleAsync(peerDeviceId, sessionId, "exited", adapter.AgentId, registry.ResolveProjectId(sessionId), null, ct).ConfigureAwait(false);
                    }
                }
            }

            return stopped ? RouteOutcome.Handled : RouteOutcome.Failed;
        });

        router.Register("agent.prompt", async (peerDeviceId, message, ct) =>
        {
            string sessionId = message.Body.GetProperty("sessionId").GetString()!;
            string text = message.Body.GetProperty("text").GetString()!;

            // Answer to a Claude Code question waiting in a hook (Phase 11C-2): goes to the broker, never to the agent as a prompt.
            if (claudeQuestions is not null && questionTracker is not null &&
                TryParseQuestionAnswer(message.Body, sessionId, message.Corr, out QuestionAnswerPayload? hookAnswer) &&
                claudeQuestions.Owns(hookAnswer.QuestionId))
            {
                if (!await IsPeerAllowedForClaudeHookAsync(policyStore, peerDeviceId, claudeQuestions.ProjectIdFor(hookAnswer.QuestionId), p => p is { MayReadSessions: true, MaySendPrompts: true }, ct).ConfigureAwait(false))
                {
                    return RouteOutcome.NotAuthorized;
                }

                AgentQuestion? target = questionTracker.Get(hookAnswer.QuestionId);
                if (target is null || !string.Equals(target.SessionId, sessionId, StringComparison.Ordinal))
                {
                    return RouteOutcome.Failed;
                }

                QuestionResolutionResult hookRes = questionTracker.TrySubmitAnswer(hookAnswer, peerDeviceId);
                if (hookRes.Status != QuestionResolutionStatus.Accepted && streamBridge is not null)
                {
                    string statusName = hookRes.Status switch
                    {
                        QuestionResolutionStatus.Expired => "expired",
                        QuestionResolutionStatus.DuplicateSubmission => "answered",
                        QuestionResolutionStatus.AlreadyResolved => hookRes.Question?.Status ?? "answered",
                        _ => "error",
                    };
                    await streamBridge.EnqueueQuestionStateAsync(peerDeviceId, hookAnswer.QuestionId, sessionId, statusName, hookRes.ErrorMessage, ct).ConfigureAwait(false);
                }

                // On success the broker closes the card on every device and completes the hook call.
                return RouteOutcome.Handled;
            }
            IAgentAdapter? adapter = registry.ResolveAdapterForSession(sessionId);
            if (adapter is null)
            {
                if (sessionBridge is not null)
                {
                    (ISessionBridgeProvider _, BridgedSessionSummary Summary)? resolved =
                        await sessionBridge.ResolveSessionAsync(sessionId, ct).ConfigureAwait(false);
                    if (resolved is not null)
                    {
                        if (!await IsPeerAuthorizedForProjectAsync(policyStore, peerDeviceId, resolved.Value.Summary.ProjectId, ct).ConfigureAwait(false))
                        {
                            return RouteOutcome.NotAuthorized;
                        }

                        PromptDispatchResult dispatched = await sessionBridge.SubmitPromptAsync(peerDeviceId, sessionId, text, ct).ConfigureAwait(false);
                        return dispatched.Accepted ? RouteOutcome.Handled : RouteOutcome.Failed;
                    }
                }

                return RouteOutcome.Failed;
            }

            // Optional structured question answer carried inside v1 agent.prompt (ADR-005).
            if (questionTracker is not null &&
                message.Body.TryGetProperty("questionAnswer", out JsonElement qaEl) &&
                qaEl.ValueKind == JsonValueKind.Object &&
                qaEl.TryGetProperty("questionId", out JsonElement qidEl) &&
                qidEl.ValueKind == JsonValueKind.String)
            {
                string questionId = qidEl.GetString()!;
                string? submissionId = qaEl.TryGetProperty("submissionId", out JsonElement subEl) && subEl.ValueKind == JsonValueKind.String
                    ? subEl.GetString()
                    : message.Corr;
                bool otherSelected = qaEl.TryGetProperty("otherSelected", out JsonElement oEl) && oEl.ValueKind == JsonValueKind.True;
                string? customText = qaEl.TryGetProperty("customText", out JsonElement cEl) && cEl.ValueKind == JsonValueKind.String
                    ? cEl.GetString()
                    : null;
                List<string> selectedIds = [];
                if (qaEl.TryGetProperty("selectedOptionIds", out JsonElement selEl) && selEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement item in selEl.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                        {
                            selectedIds.Add(s);
                        }
                    }
                }

                var payload = new QuestionAnswerPayload(questionId, sessionId, submissionId, selectedIds, otherSelected, customText);
                QuestionResolutionResult res = questionTracker.TrySubmitAnswer(payload, peerDeviceId);
                if (res.Status != QuestionResolutionStatus.Accepted)
                {
                    if (streamBridge is not null)
                    {
                        string statusName = res.Status switch
                        {
                            QuestionResolutionStatus.Expired => "expired",
                            QuestionResolutionStatus.DuplicateSubmission => "answered",
                            QuestionResolutionStatus.AlreadyResolved => res.Question?.Status ?? "answered",
                            _ => "error",
                        };
                        await streamBridge.EnqueueQuestionStateAsync(peerDeviceId, questionId, sessionId, statusName, res.ErrorMessage, ct).ConfigureAwait(false);
                    }

                    return res.Status == QuestionResolutionStatus.UnauthorizedPeer
                        ? RouteOutcome.NotAuthorized
                        : RouteOutcome.Handled;
                }

                bool delivered = adapter is IInteractiveAgentAdapter interactive
                    ? await interactive.SubmitQuestionAnswerAsync(res.Question!, payload, res.FormattedAnswerText!, ct).ConfigureAwait(false)
                    : await adapter.SendPromptAsync(sessionId, $"[Answer to {res.Question!.TabLabel}] {res.FormattedAnswerText}", ct).ConfigureAwait(false);

                if (streamBridge is not null)
                {
                    await streamBridge.EnqueueQuestionStateAsync(
                        peerDeviceId,
                        questionId,
                        sessionId,
                        delivered ? "answered" : "error",
                        delivered ? res.FormattedAnswerText : "The agent session could not accept the answer.",
                        ct).ConfigureAwait(false);
                }

                return delivered ? RouteOutcome.Handled : RouteOutcome.Failed;
            }

            bool sent = await adapter.SendPromptAsync(sessionId, text, ct).ConfigureAwait(false);
            if (sent && activityStore is not null && adapter is not GuidedDemoAgentAdapter)
            {
                activityStore.AppendEvent(sessionId, "message", "You", text, status: "sent");
            }

            return sent ? RouteOutcome.Handled : RouteOutcome.Failed;
        });

        // Away switch from a device (Phase 11C-5): needs maySendPrompts; the reply (and a broadcast on change) carry the state.
        if (claudeQuestions is not null)
        {
            router.Register("claude.away", async (peerDeviceId, message, ct) =>
            {
                PairPolicy? policy = policyStore is null ? null : await policyStore.GetPolicyAsync(peerDeviceId, ct).ConfigureAwait(false);
                if (policy is not { MaySendPrompts: true })
                {
                    return RouteOutcome.NotAuthorized;
                }

                if (message.Body.ValueKind == JsonValueKind.Object &&
                    message.Body.TryGetProperty("away", out JsonElement awayEl) &&
                    awayEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    claudeQuestions.Forwarding.Set(awayEl.GetBoolean());
                }

                await claudeQuestions.SendAwayStateAsync(peerDeviceId, ct).ConfigureAwait(false);
                return RouteOutcome.Handled;
            });
        }

        router.Register("permission.decision", async (peerDeviceId, message, ct) =>
        {
            string requestId = message.Body.GetProperty("requestId").GetString()!;
            string decision = message.Body.GetProperty("decision").GetString()!;
            string scope = message.Body.GetProperty("scope").GetString()!;

            // Approval waiting in a Claude Code hook (Phase 11C-4): checked against the approval's workspace, first
            // decision counts. A late or second decision gets the final state back instead.
            if (claudeApprovals is not null && requestId.StartsWith(FreeRein.Companion.Hooks.ClaudeApprovalBroker.RequestIdPrefix, StringComparison.Ordinal))
            {
                string? approvalProject = claudeApprovals.ProjectIdFor(requestId);
                if (approvalProject is null)
                {
                    return RouteOutcome.Failed;
                }

                if (!await IsPeerAllowedForClaudeHookAsync(policyStore, peerDeviceId, approvalProject, p => p.MayApprovePermissions, ct).ConfigureAwait(false))
                {
                    return RouteOutcome.NotAuthorized;
                }

                // "always" is treated as "once" until updatedPermissions is supported.
                return claudeApprovals.Decide(requestId, decision, peerDeviceId) ? RouteOutcome.Handled : RouteOutcome.Failed;
            }

            // Never auto-approve: must match an active pending request for this authenticated peer.
            if (!permissionTracker.TryResolveDecision(requestId, peerDeviceId, decision))
            {
                return RouteOutcome.NotAuthorized;
            }

            activityStore?.MarkPermissionResolved(requestId, decision);
            foreach (IAgentAdapter adapter in registry.ListAdapters())
            {
                if (await adapter.ApplyPermissionDecisionAsync(requestId, decision, scope, ct).ConfigureAwait(false))
                {
                    return RouteOutcome.Handled;
                }
            }

            return RouteOutcome.Handled;
        });
    }

    private static async ValueTask<RouteOutcome> HandleBridgeSessionReadAsync(
        string action,
        string peerDeviceId,
        InnerMessage message,
        SessionBridgeCoordinator sessionBridge,
        PeerStreamBridge? streamBridge,
        IPairPolicyStore? policyStore,
        CancellationToken ct)
    {
        PairPolicy? policy = policyStore is not null
            ? await policyStore.GetPolicyAsync(peerDeviceId, ct).ConfigureAwait(false)
            : null;
        IReadOnlySet<string>? allowedProjects = policy?.AllowedProjects;

        switch (action)
        {
            case "list_sessions":
            {
                string? projectId = TryReadOptionalString(message.Body, "projectId");
                string? providerId = TryReadOptionalString(message.Body, "providerId");
                if (!string.IsNullOrWhiteSpace(projectId) &&
                    allowedProjects is not null &&
                    !allowedProjects.Contains(projectId))
                {
                    return RouteOutcome.NotAuthorized;
                }

                IReadOnlyList<BridgedSessionSummary> sessions = await sessionBridge.DiscoverSessionsAsync(
                    projectIdFilter: projectId,
                    providerIdFilter: providerId,
                    allowedProjects: allowedProjects,
                    cancellationToken: ct).ConfigureAwait(false);

                if (streamBridge is not null)
                {
                    await streamBridge.EnqueueBridgedSessionsAsync(
                        peerDeviceId,
                        message.Corr,
                        projectId,
                        sessions,
                        sessionBridge.ListProviders(),
                        ct).ConfigureAwait(false);
                }

                return RouteOutcome.Handled;
            }

            case "subscribe":
            {
                string? sessionId = TryReadOptionalString(message.Body, "sessionId");
                if (string.IsNullOrWhiteSpace(sessionId))
                {
                    return RouteOutcome.Failed;
                }

                (ISessionBridgeProvider _, BridgedSessionSummary Summary)? resolved =
                    await sessionBridge.ResolveSessionAsync(sessionId, ct).ConfigureAwait(false);
                if (resolved is null)
                {
                    return RouteOutcome.Failed;
                }

                if (allowedProjects is not null &&
                    (string.IsNullOrWhiteSpace(resolved.Value.Summary.ProjectId) ||
                     !allowedProjects.Contains(resolved.Value.Summary.ProjectId)))
                {
                    return RouteOutcome.NotAuthorized;
                }

                long? afterSeq = TryReadOptionalInt64(message.Body, "afterSequence");
                int limit = TryReadOptionalInt32(message.Body, "limit") ?? 80;
                BridgedSessionHistoryPage? page = await sessionBridge.SubscribePeerAsync(
                    peerDeviceId,
                    sessionId,
                    afterSeq,
                    limit,
                    ct).ConfigureAwait(false);
                if (page is null)
                {
                    return RouteOutcome.Failed;
                }

                if (streamBridge is not null)
                {
                    await streamBridge.EnqueueChatHistoryAsync(peerDeviceId, message.Corr, page, ct).ConfigureAwait(false);
                }

                return RouteOutcome.Handled;
            }

            case "unsubscribe":
            {
                string? sessionId = TryReadOptionalString(message.Body, "sessionId");
                if (!string.IsNullOrWhiteSpace(sessionId))
                {
                    await sessionBridge.UnsubscribePeerAsync(peerDeviceId, sessionId, ct).ConfigureAwait(false);
                }

                return RouteOutcome.Handled;
            }

            case "history":
            {
                string? sessionId = TryReadOptionalString(message.Body, "sessionId");
                if (string.IsNullOrWhiteSpace(sessionId))
                {
                    return RouteOutcome.Failed;
                }

                (ISessionBridgeProvider _, BridgedSessionSummary Summary)? resolved =
                    await sessionBridge.ResolveSessionAsync(sessionId, ct).ConfigureAwait(false);
                if (resolved is null)
                {
                    return RouteOutcome.Failed;
                }

                if (allowedProjects is not null &&
                    (string.IsNullOrWhiteSpace(resolved.Value.Summary.ProjectId) ||
                     !allowedProjects.Contains(resolved.Value.Summary.ProjectId)))
                {
                    return RouteOutcome.NotAuthorized;
                }

                long? beforeSeq = TryReadOptionalInt64(message.Body, "beforeSequence");
                long? afterSeq = TryReadOptionalInt64(message.Body, "afterSequence");
                int limit = TryReadOptionalInt32(message.Body, "limit") ?? 80;
                BridgedSessionHistoryPage? page = await sessionBridge.ReadHistoryAsync(
                    sessionId,
                    beforeSeq,
                    afterSeq,
                    limit,
                    ct).ConfigureAwait(false);
                if (page is null)
                {
                    return RouteOutcome.Failed;
                }

                if (streamBridge is not null)
                {
                    await streamBridge.EnqueueChatHistoryAsync(peerDeviceId, message.Corr, page, ct).ConfigureAwait(false);
                }

                return RouteOutcome.Handled;
            }

            case "cancel_queued":
            {
                string? sessionId = TryReadOptionalString(message.Body, "sessionId");
                string? queueId = TryReadOptionalString(message.Body, "queueId");
                if (string.IsNullOrWhiteSpace(sessionId) || string.IsNullOrWhiteSpace(queueId))
                {
                    return RouteOutcome.Failed;
                }

                (ISessionBridgeProvider _, BridgedSessionSummary Summary)? resolved =
                    await sessionBridge.ResolveSessionAsync(sessionId, ct).ConfigureAwait(false);
                if (resolved is null)
                {
                    return RouteOutcome.Failed;
                }

                if (allowedProjects is not null &&
                    (string.IsNullOrWhiteSpace(resolved.Value.Summary.ProjectId) ||
                     !allowedProjects.Contains(resolved.Value.Summary.ProjectId)))
                {
                    return RouteOutcome.NotAuthorized;
                }

                bool cancelled = await sessionBridge.CancelQueuedPromptAsync(peerDeviceId, sessionId, queueId, ct).ConfigureAwait(false);
                return cancelled ? RouteOutcome.Handled : RouteOutcome.Failed;
            }

            default:
                return RouteOutcome.Failed;
        }
    }

    private static bool TryParseQuestionAnswer(
        JsonElement body,
        string sessionId,
        string? corr,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out QuestionAnswerPayload? payload)
    {
        payload = null;
        if (!body.TryGetProperty("questionAnswer", out JsonElement qaEl) ||
            qaEl.ValueKind != JsonValueKind.Object ||
            !qaEl.TryGetProperty("questionId", out JsonElement qidEl) ||
            qidEl.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(qidEl.GetString()))
        {
            return false;
        }

        string? submissionId = qaEl.TryGetProperty("submissionId", out JsonElement subEl) && subEl.ValueKind == JsonValueKind.String
            ? subEl.GetString()
            : corr;
        bool otherSelected = qaEl.TryGetProperty("otherSelected", out JsonElement oEl) && oEl.ValueKind == JsonValueKind.True;
        string? customText = qaEl.TryGetProperty("customText", out JsonElement cEl) && cEl.ValueKind == JsonValueKind.String
            ? cEl.GetString()
            : null;
        List<string> selectedIds = [];
        if (qaEl.TryGetProperty("selectedOptionIds", out JsonElement selEl) && selEl.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in selEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String && item.GetString() is { } id)
                {
                    selectedIds.Add(id);
                }
            }
        }

        payload = new QuestionAnswerPayload(qidEl.GetString()!, sessionId, submissionId, selectedIds, otherSelected, customText);
        return true;
    }

    // Claude Code hook cards (Phase 11C): fail closed without a policy store, and check the right as well as the workspace.
    private static async ValueTask<bool> IsPeerAllowedForClaudeHookAsync(
        IPairPolicyStore? policyStore,
        string peerDeviceId,
        string? projectId,
        Func<PairPolicy, bool> right,
        CancellationToken ct)
    {
        if (policyStore is null || string.IsNullOrWhiteSpace(projectId))
        {
            return false;
        }

        PairPolicy? policy = await policyStore.GetPolicyAsync(peerDeviceId, ct).ConfigureAwait(false);
        return policy is not null && right(policy) && policy.AllowedProjects.Contains(projectId);
    }

    private static async ValueTask<bool> IsPeerAuthorizedForProjectAsync(
        IPairPolicyStore? policyStore,
        string peerDeviceId,
        string? projectId,
        CancellationToken ct)
    {
        if (policyStore is null)
        {
            return true;
        }

        PairPolicy? policy = await policyStore.GetPolicyAsync(peerDeviceId, ct).ConfigureAwait(false);
        return policy is not null &&
               !string.IsNullOrWhiteSpace(projectId) &&
               policy.AllowedProjects.Contains(projectId);
    }

    private static string? TryReadOptionalString(JsonElement body, string propertyName) =>
        body.ValueKind == JsonValueKind.Object &&
        body.TryGetProperty(propertyName, out JsonElement el) &&
        el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    private static long? TryReadOptionalInt64(JsonElement body, string propertyName) =>
        body.ValueKind == JsonValueKind.Object &&
        body.TryGetProperty(propertyName, out JsonElement el) &&
        el.TryGetInt64(out long v)
            ? v
            : null;

    private static int? TryReadOptionalInt32(JsonElement body, string propertyName) =>
        body.ValueKind == JsonValueKind.Object &&
        body.TryGetProperty(propertyName, out JsonElement el) &&
        el.TryGetInt32(out int v)
            ? v
            : null;
}

/// <summary>
/// Built-in local process adapter template (uses <see cref="SafeAgentArgumentBuilder"/> and
/// <see cref="ProcessStartInfo.UseShellExecute"/> = <see langword="false"/> so no shell is ever invoked).
/// </summary>
public sealed class LocalProcessAgentAdapter : IAgentAdapter
{
    private readonly string executablePath;
    private readonly ConcurrentDictionary<string, AgentSessionInfo> sessions = new(StringComparer.Ordinal);
    private readonly TimeProvider timeProvider;

    /// <summary>Creates a local process adapter for a specific agent CLI executable.</summary>
    public LocalProcessAgentAdapter(string agentId, string displayName, string executablePath, TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(agentId);
        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);

        AgentId = agentId;
        DisplayName = displayName;
        this.executablePath = executablePath;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public string AgentId { get; }

    /// <inheritdoc />
    public string DisplayName { get; }

    /// <summary>Configured local executable name or path.</summary>
    public string ExecutablePath => executablePath;

    /// <summary>Builds a safe <see cref="ProcessStartInfo"/> (never <c>UseShellExecute = true</c>).</summary>
    public ProcessStartInfo BuildStartInfo(string projectId, IReadOnlyDictionary<string, string>? options = null)
    {
        IReadOnlyList<string> argv = SafeAgentArgumentBuilder.BuildStartArguments(AgentId, projectId, options);
        var psi = new ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string arg in argv)
        {
            psi.ArgumentList.Add(arg);
        }

        return psi;
    }

    /// <inheritdoc />
    public ValueTask<AgentSessionInfo> StartSessionAsync(
        string projectId,
        IReadOnlyDictionary<string, string>? options,
        CancellationToken cancellationToken)
    {
        _ = BuildStartInfo(projectId, options);
        string id = $"{AgentId}-{Guid.NewGuid():N}"[..20];
        var info = new AgentSessionInfo(id, AgentId, projectId, "started", timeProvider.GetUtcNow());
        sessions[id] = info;
        return ValueTask.FromResult(info);
    }

    /// <inheritdoc />
    public ValueTask<bool> StopSessionAsync(string sessionId, CancellationToken cancellationToken)
    {
        if (sessions.TryGetValue(sessionId, out AgentSessionInfo? existing))
        {
            sessions[sessionId] = existing with { State = "exited" };
            return ValueTask.FromResult(true);
        }

        return ValueTask.FromResult(false);
    }

    /// <inheritdoc />
    public ValueTask<bool> SendPromptAsync(string sessionId, string text, CancellationToken cancellationToken) =>
        ValueTask.FromResult(sessions.TryGetValue(sessionId, out AgentSessionInfo? s) && s.State != "exited");

    /// <inheritdoc />
    public ValueTask<bool> ApplyPermissionDecisionAsync(string requestId, string decision, string scope, CancellationToken cancellationToken) =>
        ValueTask.FromResult(decision is "allow" or "deny");

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<AgentSessionInfo>> ListSessionsAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<IReadOnlyList<AgentSessionInfo>>(sessions.Values.ToArray());
}


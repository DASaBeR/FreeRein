using System.Collections.Concurrent;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Models;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Adapters;

/// <summary>
/// Clearly labeled local interactive walkthrough/demo adapter (<c>guided-demo</c>).
/// Never calls any external service or modifies files on disk; provides realistic deterministic
/// activity events, ANSI terminal output, tool calls, a permission prompt, and multi-tab interactive
/// questions (single-choice with Recommended, multiple-choice with Other, and free-text) so new users
/// can explore FreeRein immediately before connecting a real CLI agent.
/// </summary>
public sealed class GuidedDemoAgentAdapter : IInteractiveAgentAdapter
{
    private readonly PeerStreamBridge streamBridge;
    private readonly PermissionRequestTracker permissionTracker;
    private readonly QuestionRequestTracker questionTracker;
    private readonly SessionActivityStore activityStore;
    private readonly TimeProvider timeProvider;
    private readonly ConcurrentDictionary<string, DemoSession> sessions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> permissionToSession = new(StringComparer.Ordinal);

    /// <summary>Creates the local guided demo adapter.</summary>
    public GuidedDemoAgentAdapter(
        PeerStreamBridge streamBridge,
        PermissionRequestTracker permissionTracker,
        QuestionRequestTracker questionTracker,
        SessionActivityStore activityStore,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(streamBridge);
        ArgumentNullException.ThrowIfNull(permissionTracker);
        ArgumentNullException.ThrowIfNull(questionTracker);
        ArgumentNullException.ThrowIfNull(activityStore);

        this.streamBridge = streamBridge;
        this.permissionTracker = permissionTracker;
        this.questionTracker = questionTracker;
        this.activityStore = activityStore;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public string AgentId => "guided-demo";

    /// <inheritdoc />
    public string DisplayName => "Interactive Demo (Local Walkthrough)";

    /// <inheritdoc />
    public AgentCapabilityProfile Capabilities => new(
        AgentId: AgentId,
        DisplayName: DisplayName,
        IntegrationType: "Built-in local simulator (read-only)",
        IsAvailable: true,
        DetectedPath: "Built-in",
        StreamingOutput: true,
        StructuredQuestions: true,
        MultipleChoice: true,
        RecommendedOptions: true,
        CustomResponses: true,
        ToolEvents: true,
        ApprovalRequests: true,
        TerminalOutput: true,
        Cancellation: true,
        SessionResume: true,
        IsDemo: true,
        LimitationsNote: "Local practice session for learning FreeRein. Does not run shell commands or edit files.");

    /// <inheritdoc />
    public async ValueTask<AgentSessionInfo> StartSessionForPeerAsync(
        string peerDeviceId,
        string projectId,
        IReadOnlyDictionary<string, string>? options,
        CancellationToken cancellationToken)
    {
        string effectiveProject = string.IsNullOrWhiteSpace(projectId) ? "demo-workspace" : projectId;
        string sessionId = $"demo-{Guid.NewGuid():N}"[..16];
        DateTimeOffset now = timeProvider.GetUtcNow();
        var info = new AgentSessionInfo(sessionId, AgentId, effectiveProject, "waiting_for_input", now);
        var demo = new DemoSession(sessionId, peerDeviceId, info);
        sessions[sessionId] = demo;

        activityStore.UpsertSession(sessionId, AgentId, effectiveProject, "running", now, "Guided Walkthrough");
        await streamBridge.EnqueueLifecycleAsync(peerDeviceId, sessionId, "started", AgentId, effectiveProject, "Guided Walkthrough", cancellationToken).ConfigureAwait(false);

        await EmitActivityAsync(demo, "lifecycle", "Session started", $"Started local walkthrough on workspace '{effectiveProject}'.", status: "running", cancellationToken: cancellationToken).ConfigureAwait(false);
        await EmitActivityAsync(demo, "message", "Agent", "Welcome to FreeRein! I'm running a safe local walkthrough so you can try live activity monitoring, approvals, and interactive question tabs.", status: "done", cancellationToken: cancellationToken).ConfigureAwait(false);
        await EmitActivityAsync(demo, "tool_start", "Inspecting workspace", "Scanning project structure and test setup", toolName: "inspect_workspace", detail: "{\"path\":\"" + effectiveProject + "\",\"depth\":2}", status: "running", cancellationToken: cancellationToken).ConfigureAwait(false);
        await EmitActivityAsync(
            demo,
            "terminal",
            "Terminal output",
            "Ran workspace health check",
            command: "dotnet test --list-tests",
            rawText: "\u001b[32m✓\u001b[0m Build configuration verified\n\u001b[36minfo\u001b[0m Found 3 architecture decisions ready for your input\n",
            status: "done",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        await EmitActivityAsync(demo, "tool_result", "Workspace scan complete", "Detected web service + database configuration templates.", toolName: "inspect_workspace", detail: "Files inspected: Program.cs, appsettings.json, Dockerfile (read-only simulation).", status: "done", cancellationToken: cancellationToken).ConfigureAwait(false);
        await EmitActivityAsync(demo, "file_change", "Planned changes", "Ready to generate configuration after your answers", filePath: "config/database.yml", detail: "+ provider: <waiting for your selection>\n+ auth: <waiting for your selection>", status: "pending", cancellationToken: cancellationToken).ConfigureAwait(false);

        // Register 3 simultaneous interactive questions covering Single + Recommended + Other, Multiple + Other, and Free-text.
        var q1 = new AgentQuestion(
            QuestionId: $"{sessionId}-q-db",
            SessionId: sessionId,
            TabLabel: "Database",
            Prompt: "Which database would you like to use?",
            Description: "Choose the primary datastore for this service. PostgreSQL is recommended for production reliability and migrations.",
            InputMode: "single",
            Options:
            [
                new AgentQuestionOption("sqlite", "SQLite", "Single-file database ideal for lightweight local apps."),
                new AgentQuestionOption("postgres", "PostgreSQL", "Full-featured relational database with strong concurrency.", IsRecommended: true),
                new AgentQuestionOption("mysql", "MySQL", "Widely deployed relational database."),
            ],
            AllowOther: true,
            OtherLabel: "Other...",
            OtherPlaceholder: "Enter another database (e.g., DuckDB, SQL Server)",
            Required: true,
            Status: "pending",
            CreatedAtUtc: now);

        var q2 = new AgentQuestion(
            QuestionId: $"{sessionId}-q-auth",
            SessionId: sessionId,
            TabLabel: "Authentication",
            Prompt: "Which sign-in methods should be enabled?",
            Description: "Select all authentication providers you want configured.",
            InputMode: "multiple",
            Options:
            [
                new AgentQuestionOption("passkey", "Passkeys (WebAuthn)", "Passwordless biometric sign-in.", IsRecommended: true),
                new AgentQuestionOption("email-link", "Email magic links", "One-time sign-in links without storing passwords."),
                new AgentQuestionOption("oauth", "OAuth / OIDC SSO", "Connect an existing identity provider."),
            ],
            AllowOther: true,
            OtherLabel: "Other...",
            OtherPlaceholder: "Add custom provider or requirement",
            Required: true,
            Status: "pending",
            CreatedAtUtc: now.AddMilliseconds(10));

        var q3 = new AgentQuestion(
            QuestionId: $"{sessionId}-q-deploy",
            SessionId: sessionId,
            TabLabel: "Deployment",
            Prompt: "Any deployment environment notes or constraints?",
            Description: "Share target OS, reverse proxy, or resource limits.",
            InputMode: "text",
            Options: [],
            AllowOther: false,
            OtherPlaceholder: "e.g., Self-hosted Docker behind Caddy on Ubuntu 24.04",
            Required: true,
            Status: "pending",
            CreatedAtUtc: now.AddMilliseconds(20));

        foreach (AgentQuestion q in new[] { q1, q2, q3 })
        {
            questionTracker.TryRegister(q, peerDeviceId);
            await streamBridge.EnqueueAgentQuestionAsync(peerDeviceId, q, cancellationToken).ConfigureAwait(false);
        }

        // Also register one realistic explicit permission approval request.
        string permId = $"{sessionId}-perm-1";
        if (permissionTracker.TryRegisterPrompt(permId, sessionId, peerDeviceId))
        {
            permissionToSession[permId] = sessionId;
            activityStore.RecordPermissionRequest(permId, sessionId, peerDeviceId, "write_config", "Preview writing config/database.yml (simulated — no real file changes)");
            await streamBridge.EnqueuePermissionRequestAsync(
                peerDeviceId,
                sessionId,
                permId,
                "write_config",
                "Preview writing config/database.yml (simulated — no real file changes)",
                cancellationToken).ConfigureAwait(false);
        }

        activityStore.UpsertSession(sessionId, AgentId, effectiveProject, "waiting_for_input", now);
        await EmitActivityAsync(demo, "progress", "Waiting for your input", "3 questions and 1 approval request are ready for review.", status: "waiting", cancellationToken: cancellationToken).ConfigureAwait(false);
        return info;
    }

    /// <inheritdoc />
    public ValueTask<AgentSessionInfo> StartSessionAsync(
        string projectId,
        IReadOnlyDictionary<string, string>? options,
        CancellationToken cancellationToken) =>
        StartSessionForPeerAsync("LOCAL_COMPANION", projectId, options, cancellationToken);

    /// <inheritdoc />
    public async ValueTask<bool> StopSessionAsync(string sessionId, CancellationToken cancellationToken)
    {
        if (!sessions.TryGetValue(sessionId, out DemoSession? demo))
        {
            return false;
        }

        demo.Info = demo.Info with { State = "exited" };
        activityStore.UpsertSession(sessionId, AgentId, demo.Info.ProjectId, "exited", demo.Info.StartedAtUtc);
        IReadOnlyList<AgentQuestion> cancelled = questionTracker.CancelSessionQuestions(sessionId);
        foreach (AgentQuestion q in cancelled)
        {
            await streamBridge.EnqueueQuestionStateAsync(demo.PeerDeviceId, q.QuestionId, sessionId, "cancelled", "Session stopped.", cancellationToken).ConfigureAwait(false);
        }

        await EmitActivityAsync(demo, "lifecycle", "Session stopped", "Walkthrough session was stopped cleanly.", status: "exited", cancellationToken: cancellationToken).ConfigureAwait(false);
        await streamBridge.EnqueueLifecycleAsync(demo.PeerDeviceId, sessionId, "exited", AgentId, demo.Info.ProjectId, null, cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<bool> SendPromptAsync(string sessionId, string text, CancellationToken cancellationToken)
    {
        if (!sessions.TryGetValue(sessionId, out DemoSession? demo) || demo.Info.State == "exited")
        {
            return false;
        }

        await EmitActivityAsync(demo, "message", "You", text, status: "sent", cancellationToken: cancellationToken).ConfigureAwait(false);
        await EmitActivityAsync(
            demo,
            "message",
            "Agent",
            $"Received your message in the local demo: \"{text}\". Answer any remaining question tabs above or stop the demo when you're ready to run a real agent.",
            status: "done",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<bool> SubmitQuestionAnswerAsync(
        AgentQuestion question,
        QuestionAnswerPayload answer,
        string formattedAnswer,
        CancellationToken cancellationToken)
    {
        if (!sessions.TryGetValue(question.SessionId, out DemoSession? demo))
        {
            return false;
        }

        await EmitActivityAsync(
            demo,
            "message",
            $"Answered: {question.TabLabel}",
            formattedAnswer,
            detail: $"Question: {question.Prompt}",
            status: "done",
            cancellationToken: cancellationToken).ConfigureAwait(false);

        int remaining = questionTracker.List(question.SessionId).Count(q => q.Status == "pending");
        if (remaining == 0)
        {
            demo.Info = demo.Info with { State = "running" };
            activityStore.UpsertSession(question.SessionId, AgentId, demo.Info.ProjectId, "running", demo.Info.StartedAtUtc);
            await EmitActivityAsync(
                demo,
                "message",
                "Agent",
                "All questions answered! In a real agent session, the agent immediately resumes working with your choices.",
                status: "done",
                cancellationToken: cancellationToken).ConfigureAwait(false);
            await streamBridge.EnqueueLifecycleAsync(demo.PeerDeviceId, question.SessionId, "idle", AgentId, demo.Info.ProjectId, null, cancellationToken).ConfigureAwait(false);
        }

        return true;
    }

    /// <inheritdoc />
    public async ValueTask<bool> ApplyPermissionDecisionAsync(string requestId, string decision, string scope, CancellationToken cancellationToken)
    {
        if (!permissionToSession.TryRemove(requestId, out string? sessionId) ||
            !sessions.TryGetValue(sessionId, out DemoSession? demo))
        {
            return false;
        }

        activityStore.MarkPermissionResolved(requestId, decision);
        string summary = decision == "allow"
            ? "Permission allowed once (simulated — no files were modified)."
            : "Permission denied — agent skipped the action safely.";
        await EmitActivityAsync(demo, "approval", $"Approval: {decision}", summary, toolName: "write_config", status: decision, cancellationToken: cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<AgentSessionInfo>> ListSessionsAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<IReadOnlyList<AgentSessionInfo>>(sessions.Values.Select(s => s.Info).ToArray());

    private async ValueTask EmitActivityAsync(
        DemoSession demo,
        string kind,
        string title,
        string summary,
        string? detail = null,
        string? toolName = null,
        string? command = null,
        string? filePath = null,
        string? status = null,
        string? rawText = null,
        CancellationToken cancellationToken = default)
    {
        NormalizedActivityEvent ev = activityStore.AppendEvent(
            demo.SessionId,
            kind,
            title,
            summary,
            detail,
            toolName,
            command,
            filePath,
            status,
            rawText ?? $"[{kind}] {title}: {summary}\n");

        await streamBridge.EnqueueActivityEventAsync(demo.PeerDeviceId, ev, cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(rawText))
        {
            await streamBridge.EnqueueAgentOutputAsync(demo.PeerDeviceId, demo.SessionId, "stdout", rawText, eof: false, cancellationToken).ConfigureAwait(false);
        }
    }

    private sealed class DemoSession(string sessionId, string peerDeviceId, AgentSessionInfo info)
    {
        public string SessionId { get; } = sessionId;
        public string PeerDeviceId { get; } = peerDeviceId;
        public AgentSessionInfo Info { get; set; } = info;
    }
}


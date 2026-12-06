using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Adapters;

/// <summary>
/// Real child-process <see cref="IInteractiveAgentAdapter"/> (roadmap 7B):
/// spawns a local OS process (<c>UseShellExecute = false</c>, never a shell) with working directory resolved
/// strictly from <see cref="ProjectRegistry"/>, streams <c>stdout</c>/<c>stderr</c> through
/// <see cref="PeerStreamBridge"/> (<see cref="StreamFlowController"/> + <see cref="ResumeRingBuffer"/>),
/// and bridges structured <c>FREEREIN_PERM_REQ:</c> / <c>FREEREIN_PERM_DECISION:</c> permission prompts
/// and <c>FREEREIN_QUESTION:</c> / <c>FREEREIN_QUESTION_ANSWER:</c> interactive questions.
/// </summary>
public sealed class LiveProcessAgentAdapter : IInteractiveAgentAdapter, IAsyncDisposable
{
    /// <summary>Structured stdout prefix emitted by an agent process to request explicit Mobile permission.</summary>
    public const string PermissionRequestPrefix = "FREEREIN_PERM_REQ:";

    /// <summary>Structured stdin prefix written when an authorized Mobile explicitly approves or denies a prompt.</summary>
    public const string PermissionDecisionPrefix = "FREEREIN_PERM_DECISION:";

    /// <summary>Structured stdout prefix emitted by an agent process to present a dedicated question tab.</summary>
    public const string QuestionRequestPrefix = "FREEREIN_QUESTION:";

    /// <summary>Structured stdin prefix written when the user submits an answer to a pending question tab.</summary>
    public const string QuestionAnswerPrefix = "FREEREIN_QUESTION_ANSWER:";

    private readonly string executablePath;
    private readonly IReadOnlyList<string> staticPrefixArgs;
    private readonly ProjectRegistry projectRegistry;
    private readonly PeerStreamBridge streamBridge;
    private readonly PermissionRequestTracker permissionTracker;
    private readonly QuestionRequestTracker? questionTracker;
    private readonly SessionActivityStore? activityStore;
    private readonly TimeProvider timeProvider;
    private readonly bool appendStandardAgentArgs;

    private readonly ConcurrentDictionary<string, LiveSession> sessions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> requestToSession = new(StringComparer.Ordinal);
    private bool disposed;

    /// <summary>Creates a real child-process agent adapter.</summary>
    public LiveProcessAgentAdapter(
        string agentId,
        string displayName,
        string executablePath,
        ProjectRegistry projectRegistry,
        PeerStreamBridge streamBridge,
        PermissionRequestTracker permissionTracker,
        IReadOnlyList<string>? staticPrefixArgs = null,
        bool appendStandardAgentArgs = true,
        TimeProvider? timeProvider = null,
        QuestionRequestTracker? questionTracker = null,
        SessionActivityStore? activityStore = null)
    {
        if (!SafeAgentArgumentBuilder.IsSafeIdentifier(agentId))
        {
            throw new ArgumentException("Invalid agent identifier.", nameof(agentId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentNullException.ThrowIfNull(projectRegistry);
        ArgumentNullException.ThrowIfNull(streamBridge);
        ArgumentNullException.ThrowIfNull(permissionTracker);

        AgentId = agentId;
        DisplayName = displayName;
        this.executablePath = executablePath;
        this.staticPrefixArgs = staticPrefixArgs ?? [];
        this.projectRegistry = projectRegistry;
        this.streamBridge = streamBridge;
        this.permissionTracker = permissionTracker;
        this.questionTracker = questionTracker;
        this.activityStore = activityStore;
        this.appendStandardAgentArgs = appendStandardAgentArgs;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public string AgentId { get; }

    /// <inheritdoc />
    public string DisplayName { get; }

    /// <inheritdoc />
    public AgentCapabilityProfile Capabilities
    {
        get
        {
            (bool found, string? resolved) = CliExecutableLocator.Probe(executablePath);
            return new AgentCapabilityProfile(
                AgentId: AgentId,
                DisplayName: DisplayName,
                IntegrationType: "Live stdio CLI process",
                IsAvailable: found,
                DetectedPath: resolved,
                StreamingOutput: true,
                StructuredQuestions: true,
                MultipleChoice: true,
                RecommendedOptions: true,
                CustomResponses: true,
                ToolEvents: false,
                ApprovalRequests: true,
                TerminalOutput: true,
                Cancellation: true,
                SessionResume: false,
                IsDemo: false,
                LimitationsNote: found
                    ? "Streams live stdout/stderr and supports FREEREIN_PERM_REQ / FREEREIN_QUESTION structured markers."
                    : $"Executable '{executablePath}' not detected on PATH.");
        }
    }

    /// <summary>Starts a real child process bound to <paramref name="peerDeviceId"/> and a registered <paramref name="projectId"/>.</summary>
    public async ValueTask<AgentSessionInfo> StartSessionForPeerAsync(
        string peerDeviceId,
        string projectId,
        IReadOnlyDictionary<string, string>? options,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);

        // Always validate arguments via SafeAgentArgumentBuilder (Sec_NoShellInjection).
        IReadOnlyList<string> validatedArgs = SafeAgentArgumentBuilder.BuildStartArguments(AgentId, projectId, options);

        RegisteredProject? project = await projectRegistry.GetAsync(projectId, cancellationToken).ConfigureAwait(false);
        if (project is null || !Directory.Exists(project.WorkingDirectory))
        {
            throw new InvalidOperationException($"Project '{projectId}' is not registered or its directory does not exist.");
        }

        var psi = new ProcessStartInfo
        {
            FileName = executablePath,
            WorkingDirectory = project.WorkingDirectory,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true,
        };

        foreach (string arg in staticPrefixArgs)
        {
            psi.ArgumentList.Add(arg);
        }

        if (appendStandardAgentArgs)
        {
            foreach (string arg in validatedArgs)
            {
                psi.ArgumentList.Add(arg);
            }
        }

        var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException($"Failed to start local agent process '{AgentId}'.");
        }

        string sessionId = $"{AgentId}-{Guid.NewGuid():N}"[..20];
        var info = new AgentSessionInfo(sessionId, AgentId, projectId, "started", timeProvider.GetUtcNow());
        var cts = new CancellationTokenSource();
        var live = new LiveSession(sessionId, peerDeviceId, info, process, cts);
        sessions[sessionId] = live;

        live.PumpTask = Task.Run(() => PumpStreamsAsync(live, cts.Token), CancellationToken.None);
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
        if (!sessions.TryGetValue(sessionId, out LiveSession? live))
        {
            return false;
        }

        await TerminateSessionAsync(live).ConfigureAwait(false);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<bool> SendPromptAsync(string sessionId, string text, CancellationToken cancellationToken)
    {
        if (!sessions.TryGetValue(sessionId, out LiveSession? live) || live.Process.HasExited)
        {
            return false;
        }

        await live.StdinLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (live.Process.HasExited)
            {
                return false;
            }

            await live.Process.StandardInput.WriteLineAsync(text.AsMemory(), cancellationToken).ConfigureAwait(false);
            await live.Process.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            live.StdinLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<bool> ApplyPermissionDecisionAsync(string requestId, string decision, string scope, CancellationToken cancellationToken)
    {
        if (decision is not ("allow" or "deny") || !requestToSession.TryRemove(requestId, out string? sessionId))
        {
            return false;
        }

        if (!sessions.TryGetValue(sessionId, out LiveSession? live) || live.Process.HasExited)
        {
            return false;
        }

        string line = $"{PermissionDecisionPrefix}{{\"requestId\":{JsonSerializer.Serialize(requestId)},\"decision\":{JsonSerializer.Serialize(decision)},\"scope\":{JsonSerializer.Serialize(scope)}}}";
        await live.StdinLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (live.Process.HasExited)
            {
                return false;
            }

            await live.Process.StandardInput.WriteLineAsync(line.AsMemory(), cancellationToken).ConfigureAwait(false);
            await live.Process.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            live.StdinLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<bool> SubmitQuestionAnswerAsync(
        AgentQuestion question,
        QuestionAnswerPayload answer,
        string formattedAnswer,
        CancellationToken cancellationToken)
    {
        if (!sessions.TryGetValue(question.SessionId, out LiveSession? live) || live.Process.HasExited)
        {
            return false;
        }

        string line = QuestionAnswerPrefix + JsonSerializer.Serialize(new
        {
            questionId = question.QuestionId,
            selectedOptionIds = answer.SelectedOptionIds,
            otherSelected = answer.OtherSelected,
            customText = answer.CustomText,
            formattedAnswer,
        });

        await live.StdinLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (live.Process.HasExited)
            {
                return false;
            }

            await live.Process.StandardInput.WriteLineAsync(line.AsMemory(), cancellationToken).ConfigureAwait(false);
            await live.Process.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
            activityStore?.AppendEvent(question.SessionId, "message", $"Answered: {question.TabLabel}", formattedAnswer, detail: question.Prompt, status: "done");
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            live.StdinLock.Release();
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<AgentSessionInfo>> ListSessionsAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<IReadOnlyList<AgentSessionInfo>>(sessions.Values.Select(s => s.Info).ToArray());

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        foreach (LiveSession live in sessions.Values)
        {
            await TerminateSessionAsync(live).ConfigureAwait(false);
        }
    }

    private async Task PumpStreamsAsync(LiveSession live, CancellationToken ct)
    {
        Task stdoutTask = PumpReaderAsync(live, live.Process.StandardOutput, "stdout", parsePermissionMarkers: true, ct);
        Task stderrTask = PumpReaderAsync(live, live.Process.StandardError, "stderr", parsePermissionMarkers: false, ct);

        try
        {
            await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
            await live.Process.WaitForExitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Stopped cleanly.
        }
        finally
        {
            live.Info = live.Info with { State = "exited" };
            try
            {
                await streamBridge.EnqueueAgentOutputAsync(live.PeerDeviceId, live.SessionId, "stdout", string.Empty, eof: true, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort EOF signal on shutdown.
            }
        }
    }

    private async Task PumpReaderAsync(LiveSession live, StreamReader reader, string streamName, bool parsePermissionMarkers, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null)
            {
                break;
            }

            if (parsePermissionMarkers && line.StartsWith(PermissionRequestPrefix, StringComparison.Ordinal))
            {
                if (TryHandlePermissionMarker(live, line[PermissionRequestPrefix.Length..], out ValueTask forwardTask))
                {
                    await forwardTask.ConfigureAwait(false);
                    continue;
                }
            }

            if (parsePermissionMarkers && questionTracker is not null && line.StartsWith(QuestionRequestPrefix, StringComparison.Ordinal))
            {
                IReadOnlyList<AgentQuestion> questions = AntigravityAgentAdapter.ParseStructuredQuestions(line, live.SessionId, timeProvider.GetUtcNow());
                if (questions.Count > 0)
                {
                    foreach (AgentQuestion q in questions)
                    {
                        if (questionTracker.TryRegister(q, live.PeerDeviceId))
                        {
                            await streamBridge.EnqueueAgentQuestionAsync(live.PeerDeviceId, q, CancellationToken.None).ConfigureAwait(false);
                            activityStore?.AppendEvent(live.SessionId, "question", $"Question: {q.TabLabel}", q.Prompt, status: "waiting", rawText: line + "\n");
                        }
                    }

                    continue;
                }
            }

            activityStore?.AppendEvent(live.SessionId, streamName == "stderr" ? "warning" : "terminal", streamName == "stderr" ? "Stderr" : "Terminal", line, rawText: line + "\n");
            await streamBridge.EnqueueAgentOutputAsync(live.PeerDeviceId, live.SessionId, streamName, line + "\n", eof: false, ct).ConfigureAwait(false);
        }
    }

    private bool TryHandlePermissionMarker(LiveSession live, string json, out ValueTask forwardTask)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            if (!root.TryGetProperty("requestId", out JsonElement idEl) || idEl.ValueKind != JsonValueKind.String)
            {
                forwardTask = ValueTask.CompletedTask;
                return false;
            }

            string requestId = idEl.GetString()!;
            string tool = root.TryGetProperty("tool", out JsonElement tEl) && tEl.ValueKind == JsonValueKind.String ? tEl.GetString()! : "tool";
            string summary = root.TryGetProperty("summary", out JsonElement sEl) && sEl.ValueKind == JsonValueKind.String ? sEl.GetString()! : "Agent requested permission";

            if (permissionTracker.TryRegisterPrompt(requestId, live.SessionId, live.PeerDeviceId))
            {
                requestToSession[requestId] = live.SessionId;
                forwardTask = streamBridge.EnqueuePermissionRequestAsync(live.PeerDeviceId, live.SessionId, requestId, tool, summary, CancellationToken.None);
                return true;
            }
        }
        catch (JsonException)
        {
            // Fall through and stream as regular output line.
        }

        forwardTask = ValueTask.CompletedTask;
        return false;
    }

    private static async ValueTask TerminateSessionAsync(LiveSession live)
    {
        live.Info = live.Info with { State = "exited" };
        await live.Cts.CancelAsync().ConfigureAwait(false);
        try
        {
            if (!live.Process.HasExited)
            {
                live.Process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Ignore race if process exited concurrently.
        }

        if (live.PumpTask is not null)
        {
            try
            {
                await live.PumpTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }
            catch
            {
                // Ignore shutdown wait timeout.
            }
        }

        live.Process.Dispose();
        live.Cts.Dispose();
        live.StdinLock.Dispose();
    }

    private sealed class LiveSession(string sessionId, string peerDeviceId, AgentSessionInfo info, Process process, CancellationTokenSource cts)
    {
        public string SessionId { get; } = sessionId;
        public string PeerDeviceId { get; } = peerDeviceId;
        public AgentSessionInfo Info { get; set; } = info;
        public Process Process { get; } = process;
        public CancellationTokenSource Cts { get; } = cts;
        public SemaphoreSlim StdinLock { get; } = new(1, 1);
        public Task? PumpTask { get; set; }
    }
}


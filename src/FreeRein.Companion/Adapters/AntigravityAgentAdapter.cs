using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Adapters;

/// <summary>
/// Live <see cref="IInteractiveAgentAdapter"/> for the Google Antigravity CLI (<c>agy.exe</c>):
/// spawns <c>agy</c> in <c>--input-format stream-json --output-format stream-json</c> mode with
/// <c>UseShellExecute = false</c> and BOM-free UTF-8 stdio inside a registered <see cref="ProjectRegistry"/>
/// workspace, delivers prompts as NDJSON <c>user</c> events, normalizes <c>step_update</c>/<c>result</c>/question
/// events into structured FreeRein activity and question tabs, and streams chunks back to Mobile via <see cref="PeerStreamBridge"/>.
/// </summary>
public sealed class AntigravityAgentAdapter : IInteractiveAgentAdapter, IAsyncDisposable
{
    /// <summary>Structured stdout prefix emitted by an agent to raise a dedicated interactive question tab.</summary>
    public const string QuestionRequestPrefix = "FREEREIN_QUESTION:";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly IReadOnlyList<string> DefaultStreamJsonArgs =
        ["--input-format", "stream-json", "--output-format", "stream-json"];

    private readonly string executablePath;
    private readonly IReadOnlyList<string> processArgs;
    private readonly ProjectRegistry projectRegistry;
    private readonly PeerStreamBridge streamBridge;
    private readonly PermissionRequestTracker permissionTracker;
    private readonly QuestionRequestTracker? questionTracker;
    private readonly SessionActivityStore? activityStore;
    private readonly TimeProvider timeProvider;

    private readonly ConcurrentDictionary<string, LiveSession> sessions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> requestToSession = new(StringComparer.Ordinal);
    private bool disposed;

    /// <summary>Creates an Antigravity CLI adapter.</summary>
    public AntigravityAgentAdapter(
        ProjectRegistry projectRegistry,
        PeerStreamBridge streamBridge,
        PermissionRequestTracker permissionTracker,
        string? executablePath = null,
        IReadOnlyList<string>? overrideProcessArgs = null,
        string agentId = "agy",
        string displayName = "Google Antigravity (agy)",
        TimeProvider? timeProvider = null,
        QuestionRequestTracker? questionTracker = null,
        SessionActivityStore? activityStore = null)
    {
        if (!SafeAgentArgumentBuilder.IsSafeIdentifier(agentId))
        {
            throw new ArgumentException("Invalid agent identifier.", nameof(agentId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);
        ArgumentNullException.ThrowIfNull(projectRegistry);
        ArgumentNullException.ThrowIfNull(streamBridge);
        ArgumentNullException.ThrowIfNull(permissionTracker);

        AgentId = agentId;
        DisplayName = displayName;
        this.executablePath = string.IsNullOrWhiteSpace(executablePath)
            ? ResolveDefaultExecutable()
            : executablePath;
        this.processArgs = overrideProcessArgs ?? DefaultStreamJsonArgs;
        this.projectRegistry = projectRegistry;
        this.streamBridge = streamBridge;
        this.permissionTracker = permissionTracker;
        this.questionTracker = questionTracker;
        this.activityStore = activityStore;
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
                IntegrationType: "Structured NDJSON CLI (stream-json)",
                IsAvailable: found,
                DetectedPath: resolved,
                StreamingOutput: true,
                StructuredQuestions: true,
                MultipleChoice: true,
                RecommendedOptions: true,
                CustomResponses: true,
                ToolEvents: true,
                ApprovalRequests: true,
                TerminalOutput: true,
                Cancellation: true,
                SessionResume: false,
                IsDemo: false,
                LimitationsNote: found
                    ? "Uses structured NDJSON events for messages, tool calls, permissions, and interactive questions."
                    : $"Antigravity CLI ('{executablePath}') was not found. Install agy or set FREEREIN_COMPANION__AntigravityExecutable.");
        }
    }

    /// <summary>Resolves <c>agy.exe</c> from PATH or <c>%USERPROFILE%\.gemini\bin\agy.exe</c>.</summary>
    public static string ResolveDefaultExecutable()
    {
        string userGeminiBin = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".gemini",
            "bin",
            OperatingSystem.IsWindows() ? "agy.exe" : "agy");
        if (File.Exists(userGeminiBin))
        {
            return userGeminiBin;
        }

        return OperatingSystem.IsWindows() ? "agy.exe" : "agy";
    }

    /// <inheritdoc />
    public async ValueTask<AgentSessionInfo> StartSessionForPeerAsync(
        string peerDeviceId,
        string projectId,
        IReadOnlyDictionary<string, string>? options,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);

        _ = SafeAgentArgumentBuilder.BuildStartArguments(AgentId, projectId, options);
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
            StandardInputEncoding = Utf8NoBom,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true,
        };

        foreach (string arg in processArgs)
        {
            psi.ArgumentList.Add(arg);
        }

        AppendValidatedRuntimeFlags(psi.ArgumentList, options);

        var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException("Failed to start Antigravity CLI process.");
        }

        string sessionId = $"{AgentId}-{Guid.NewGuid():N}"[..20];
        var info = new AgentSessionInfo(sessionId, AgentId, projectId, "started", timeProvider.GetUtcNow());
        var cts = new CancellationTokenSource();
        var live = new LiveSession(sessionId, peerDeviceId, info, process, cts);
        sessions[sessionId] = live;

        live.PumpTask = Task.Run(() => PumpStreamsAsync(live, cts.Token), CancellationToken.None);

        // Emit immediate session banner so Mobile records activeSessionId before waiting for the first prompt turn.
        await streamBridge.EnqueueAgentOutputAsync(
            peerDeviceId,
            sessionId,
            "stdout",
            $"[antigravity] session {sessionId} ready (project={projectId})\n",
            eof: false,
            cancellationToken).ConfigureAwait(false);

        if (options is not null &&
            options.TryGetValue("prompt", out string? initialPrompt) &&
            !string.IsNullOrWhiteSpace(initialPrompt))
        {
            await SendPromptAsync(sessionId, initialPrompt, cancellationToken).ConfigureAwait(false);
        }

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
        if (!sessions.TryRemove(sessionId, out LiveSession? live))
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

        string ndjson = $"{{\"event\":\"user\",\"message\":{{\"role\":\"user\",\"content\":{JsonSerializer.Serialize(text)}}}}}";
        await live.StdinLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (live.Process.HasExited)
            {
                return false;
            }

            await live.Process.StandardInput.WriteLineAsync(ndjson.AsMemory(), cancellationToken).ConfigureAwait(false);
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

        string ndjson = $"{{\"event\":\"permission_decision\",\"requestId\":{JsonSerializer.Serialize(requestId)},\"decision\":{JsonSerializer.Serialize(decision)},\"scope\":{JsonSerializer.Serialize(scope)}}}";
        await live.StdinLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (live.Process.HasExited)
            {
                return false;
            }

            await live.Process.StandardInput.WriteLineAsync(ndjson.AsMemory(), cancellationToken).ConfigureAwait(false);
            await live.Process.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
            activityStore?.MarkPermissionResolved(requestId, decision);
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

        string ndjson = JsonSerializer.Serialize(new
        {
            @event = "question_answer",
            questionId = question.QuestionId,
            tabLabel = question.TabLabel,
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

            await live.Process.StandardInput.WriteLineAsync(ndjson.AsMemory(), cancellationToken).ConfigureAwait(false);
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

        sessions.Clear();
    }

    /// <summary>
    /// Formats an NDJSON line emitted by <c>agy --output-format stream-json</c> into clean human-readable output,
    /// or extracts a structured permission prompt when present.
    /// </summary>
    public static FormattedAntigravityEvent ParseOutputLine(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return FormattedAntigravityEvent.None;
        }

        if (line.StartsWith(LiveProcessAgentAdapter.PermissionRequestPrefix, StringComparison.Ordinal))
        {
            return ParsePermissionJson(line[LiveProcessAgentAdapter.PermissionRequestPrefix.Length..]) ??
                   FormattedAntigravityEvent.Text(line + "\n");
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(line);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("event", out JsonElement eventEl) ||
                eventEl.ValueKind != JsonValueKind.String)
            {
                return FormattedAntigravityEvent.Text(line + "\n");
            }

            string? ev = eventEl.GetString();
            switch (ev)
            {
                case "init":
                {
                    string conv = root.TryGetProperty("conversation_id", out JsonElement cid) && cid.ValueKind == JsonValueKind.String
                        ? ShortId(cid.GetString()!)
                        : "?";
                    string permMode = root.TryGetProperty("init", out JsonElement initEl) &&
                                      initEl.TryGetProperty("permission_mode", out JsonElement pmEl) &&
                                      pmEl.ValueKind == JsonValueKind.String
                        ? pmEl.GetString()!
                        : "default";
                    return FormattedAntigravityEvent.Text($"[init] conversation={conv} permission_mode={permMode}\n");
                }

                case "step_update":
                    return ParseStepUpdate(root);

                case "permission_request":
                    return ParsePermissionJson(line) ?? FormattedAntigravityEvent.None;

                case "result":
                {
                    if (!root.TryGetProperty("result", out JsonElement resEl) || resEl.ValueKind != JsonValueKind.Object)
                    {
                        return FormattedAntigravityEvent.None;
                    }

                    string status = resEl.TryGetProperty("status", out JsonElement stEl) && stEl.ValueKind == JsonValueKind.String
                        ? stEl.GetString()!
                        : "UNKNOWN";
                    if (string.Equals(status, "ERROR", StringComparison.OrdinalIgnoreCase))
                    {
                        string err = resEl.TryGetProperty("error", out JsonElement errEl) && errEl.ValueKind == JsonValueKind.String
                            ? errEl.GetString()!
                            : "Unknown error";
                        return FormattedAntigravityEvent.Text($"\n[error] {err}\n");
                    }

                    double secs = resEl.TryGetProperty("duration_seconds", out JsonElement durEl) && durEl.TryGetDouble(out double d)
                        ? d
                        : 0;
                    return FormattedAntigravityEvent.Text(
                        string.Create(CultureInfo.InvariantCulture, $"\n[done in {secs:F1}s]\n"));
                }

                default:
                    return FormattedAntigravityEvent.None;
            }
        }
        catch (JsonException)
        {
            return FormattedAntigravityEvent.Text(line + "\n");
        }
    }

    private static FormattedAntigravityEvent ParseStepUpdate(JsonElement root)
    {
        if (!root.TryGetProperty("step_update", out JsonElement su) || su.ValueKind != JsonValueKind.Object)
        {
            return FormattedAntigravityEvent.None;
        }

        string stepType = su.TryGetProperty("step_type", out JsonElement st) && st.ValueKind == JsonValueKind.String
            ? st.GetString()!
            : string.Empty;
        string state = su.TryGetProperty("state", out JsonElement stateEl) && stateEl.ValueKind == JsonValueKind.String
            ? stateEl.GetString()!
            : string.Empty;

        if (string.Equals(stepType, "agent_response", StringComparison.Ordinal))
        {
            if (su.TryGetProperty("text_delta", out JsonElement td) && td.ValueKind == JsonValueKind.String)
            {
                string? delta = td.GetString();
                return string.IsNullOrEmpty(delta) ? FormattedAntigravityEvent.None : FormattedAntigravityEvent.Text(delta);
            }

            return FormattedAntigravityEvent.None;
        }

        if (string.Equals(stepType, "tool", StringComparison.Ordinal))
        {
            string toolName = su.TryGetProperty("tool_name", out JsonElement tn) && tn.ValueKind == JsonValueKind.String
                ? tn.GetString()!
                : "tool";

            if (string.Equals(state, "ACTIVE", StringComparison.Ordinal))
            {
                string paramPreview = su.TryGetProperty("tool_info", out JsonElement ti) &&
                                      ti.TryGetProperty("parameters", out JsonElement p)
                    ? Truncate(p.GetRawText(), 160)
                    : string.Empty;
                return FormattedAntigravityEvent.Text($"\n[tool:{toolName}] {paramPreview}\n");
            }

            if (string.Equals(state, "DONE", StringComparison.Ordinal))
            {
                string outPreview = su.TryGetProperty("tool_info", out JsonElement ti) &&
                                    ti.TryGetProperty("output", out JsonElement outEl) &&
                                    outEl.ValueKind == JsonValueKind.String
                    ? Truncate(outEl.GetString()!.ReplaceLineEndings(" "), 180)
                    : "ok";
                return FormattedAntigravityEvent.Text($"[tool done:{toolName}] {outPreview}\n");
            }
        }

        return FormattedAntigravityEvent.None;
    }

    private static FormattedAntigravityEvent? ParsePermissionJson(string json)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            if (!root.TryGetProperty("requestId", out JsonElement idEl) || idEl.ValueKind != JsonValueKind.String)
            {
                return null;
            }

            string requestId = idEl.GetString()!;
            string tool = root.TryGetProperty("tool", out JsonElement tEl) && tEl.ValueKind == JsonValueKind.String
                ? tEl.GetString()!
                : "tool";
            string summary = root.TryGetProperty("summary", out JsonElement sEl) && sEl.ValueKind == JsonValueKind.String
                ? sEl.GetString()!
                : "Antigravity requested tool permission";
            return FormattedAntigravityEvent.Permission(requestId, tool, summary);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static void AppendValidatedRuntimeFlags(Collection<string> argv, IReadOnlyDictionary<string, string>? options)
    {
        if (options is null)
        {
            return;
        }

        if (options.TryGetValue("mode", out string? mode) &&
            mode is "plan" or "accept-edits" or "auto")
        {
            argv.Add("--mode");
            argv.Add(mode);
        }

        if (options.TryGetValue("model", out string? model) &&
            SafeAgentArgumentBuilder.IsSafeIdentifier(model, maxLength: 64))
        {
            argv.Add("--model");
            argv.Add(model);
        }

        if (options.TryGetValue("sandbox", out string? sandbox) &&
            string.Equals(sandbox, "true", StringComparison.OrdinalIgnoreCase))
        {
            argv.Add("--sandbox");
        }
    }

    private static string ShortId(string id) => id.Length <= 8 ? id : id[..8];

    private static string Truncate(string s, int maxChars) =>
        s.Length <= maxChars ? s : string.Concat(s.AsSpan(0, maxChars), "...");

    private async Task PumpStreamsAsync(LiveSession live, CancellationToken ct)
    {
        Task stdoutTask = PumpReaderAsync(live, live.Process.StandardOutput, "stdout", parseEvents: true, ct);
        Task stderrTask = PumpReaderAsync(live, live.Process.StandardError, "stderr", parseEvents: false, ct);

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
                await streamBridge.EnqueueAgentOutputAsync(
                    live.PeerDeviceId,
                    live.SessionId,
                    "stdout",
                    string.Empty,
                    eof: true,
                    CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort EOF signal on shutdown.
            }
        }
    }

    private async Task PumpReaderAsync(
        LiveSession live,
        StreamReader reader,
        string streamName,
        bool parseEvents,
        CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null)
            {
                break;
            }

            if (!parseEvents)
            {
                if (!string.IsNullOrWhiteSpace(line))
                {
                    await streamBridge.EnqueueAgentOutputAsync(
                        live.PeerDeviceId,
                        live.SessionId,
                        streamName,
                        line + "\n",
                        eof: false,
                        ct).ConfigureAwait(false);
                }

                continue;
            }

            FormattedAntigravityEvent parsed = ParseOutputLine(line);
            IReadOnlyList<AgentQuestion> structuredQuestions = ParseStructuredQuestions(line, live.SessionId, timeProvider.GetUtcNow());
            if (structuredQuestions.Count > 0 && questionTracker is not null)
            {
                foreach (AgentQuestion q in structuredQuestions)
                {
                    if (questionTracker.TryRegister(q, live.PeerDeviceId))
                    {
                        await streamBridge.EnqueueAgentQuestionAsync(live.PeerDeviceId, q, CancellationToken.None).ConfigureAwait(false);
                        if (activityStore is not null)
                        {
                            NormalizedActivityEvent qEv = activityStore.AppendEvent(
                                live.SessionId,
                                "question",
                                $"Question: {q.TabLabel}",
                                q.Prompt,
                                status: "waiting",
                                rawText: line + "\n");
                            await streamBridge.EnqueueActivityEventAsync(live.PeerDeviceId, qEv, CancellationToken.None).ConfigureAwait(false);
                        }
                    }
                }

                continue;
            }

            if (parsed.PermissionRequestId is not null)
            {
                if (permissionTracker.TryRegisterPrompt(parsed.PermissionRequestId, live.SessionId, live.PeerDeviceId))
                {
                    requestToSession[parsed.PermissionRequestId] = live.SessionId;
                    activityStore?.RecordPermissionRequest(
                        parsed.PermissionRequestId,
                        live.SessionId,
                        live.PeerDeviceId,
                        parsed.PermissionTool!,
                        parsed.PermissionSummary!);
                    if (activityStore is not null)
                    {
                        NormalizedActivityEvent pEv = activityStore.AppendEvent(
                            live.SessionId,
                            "approval",
                            $"Approval requested: {parsed.PermissionTool}",
                            parsed.PermissionSummary!,
                            toolName: parsed.PermissionTool,
                            status: "pending",
                            rawText: line + "\n");
                        await streamBridge.EnqueueActivityEventAsync(live.PeerDeviceId, pEv, CancellationToken.None).ConfigureAwait(false);
                    }

                    await streamBridge.EnqueuePermissionRequestAsync(
                        live.PeerDeviceId,
                        live.SessionId,
                        parsed.PermissionRequestId,
                        parsed.PermissionTool!,
                        parsed.PermissionSummary!,
                        CancellationToken.None).ConfigureAwait(false);
                }
            }
            else if (!string.IsNullOrEmpty(parsed.OutputText))
            {
                if (activityStore is not null)
                {
                    NormalizedActivityEvent? structuredEv = BuildActivityFromLine(live.SessionId, line, parsed.OutputText, activityStore);
                    if (structuredEv is not null)
                    {
                        await streamBridge.EnqueueActivityEventAsync(live.PeerDeviceId, structuredEv, ct).ConfigureAwait(false);
                    }
                }

                await streamBridge.EnqueueAgentOutputAsync(
                    live.PeerDeviceId,
                    live.SessionId,
                    streamName,
                    parsed.OutputText,
                    eof: false,
                    ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Extracts zero or more normalized <see cref="AgentQuestion"/> objects from an Antigravity NDJSON line
    /// (<c>question_request</c>, <c>ask_question</c> tool step, or <c>FREEREIN_QUESTION:</c> marker).
    /// Never invents recommendations unless explicitly provided by the agent.
    /// </summary>
    public static IReadOnlyList<AgentQuestion> ParseStructuredQuestions(string line, string sessionId, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return [];
        }

        string json = line.StartsWith(QuestionRequestPrefix, StringComparison.Ordinal)
            ? line[QuestionRequestPrefix.Length..]
            : line;

        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return [];
            }

            if (line.StartsWith(QuestionRequestPrefix, StringComparison.Ordinal) ||
                (root.TryGetProperty("event", out JsonElement evEl) &&
                 evEl.ValueKind == JsonValueKind.String &&
                 string.Equals(evEl.GetString(), "question_request", StringComparison.Ordinal)))
            {
                AgentQuestion? single = ParseSingleQuestionObject(root, sessionId, nowUtc, 0);
                return single is not null ? [single] : [];
            }

            // Support Antigravity ask_question tool invocations cleanly.
            if (root.TryGetProperty("event", out JsonElement suEv) &&
                suEv.ValueKind == JsonValueKind.String &&
                string.Equals(suEv.GetString(), "step_update", StringComparison.Ordinal) &&
                root.TryGetProperty("step_update", out JsonElement su) &&
                su.TryGetProperty("tool_name", out JsonElement tn) &&
                string.Equals(tn.GetString(), "ask_question", StringComparison.Ordinal) &&
                su.TryGetProperty("tool_info", out JsonElement ti) &&
                ti.TryGetProperty("parameters", out JsonElement parms) &&
                parms.TryGetProperty("questions", out JsonElement qsEl) &&
                qsEl.ValueKind == JsonValueKind.Array)
            {
                List<AgentQuestion> list = [];
                int idx = 0;
                foreach (JsonElement qEl in qsEl.EnumerateArray())
                {
                    AgentQuestion? parsedQ = ParseSingleQuestionObject(qEl, sessionId, nowUtc, idx++);
                    if (parsedQ is not null)
                    {
                        list.Add(parsedQ);
                    }
                }

                return list;
            }
        }
        catch (JsonException)
        {
            // Not a structured question payload.
        }

        return [];
    }

    private static AgentQuestion? ParseSingleQuestionObject(JsonElement el, string sessionId, DateTimeOffset nowUtc, int index)
    {
        string? prompt = ReadString(el, "prompt") ?? ReadString(el, "question");
        if (string.IsNullOrWhiteSpace(prompt))
        {
            return null;
        }

        string questionId = ReadString(el, "questionId") ?? ReadString(el, "id") ?? $"{sessionId}-q-{nowUtc.ToUnixTimeMilliseconds()}-{index}";
        string tabLabel = ReadString(el, "tabLabel") ?? ReadString(el, "title") ?? ReadString(el, "header") ?? DeriveTabLabel(prompt, index);
        string? description = ReadString(el, "description");
        bool multiSelect = (el.TryGetProperty("is_multi_select", out JsonElement ms) && ms.ValueKind == JsonValueKind.True) ||
                           string.Equals(ReadString(el, "inputMode"), "multiple", StringComparison.OrdinalIgnoreCase);

        List<AgentQuestionOption> options = [];
        if (el.TryGetProperty("options", out JsonElement optsEl) && optsEl.ValueKind == JsonValueKind.Array)
        {
            int optIdx = 0;
            foreach (JsonElement o in optsEl.EnumerateArray())
            {
                if (o.ValueKind == JsonValueKind.String && o.GetString() is { } rawLabel)
                {
                    bool isRec = rawLabel.StartsWith("(Recommended)", StringComparison.OrdinalIgnoreCase);
                    string cleanLabel = isRec ? rawLabel["(Recommended)".Length..].Trim() : rawLabel.Trim();
                    options.Add(new AgentQuestionOption($"opt-{optIdx++}", cleanLabel, null, isRec));
                }
                else if (o.ValueKind == JsonValueKind.Object)
                {
                    string? objLabel = ReadString(o, "label") ?? ReadString(o, "title");
                    if (string.IsNullOrWhiteSpace(objLabel))
                    {
                        continue;
                    }

                    bool explicitlyRecommended =
                        (o.TryGetProperty("recommended", out JsonElement r1) && r1.ValueKind == JsonValueKind.True) ||
                        (o.TryGetProperty("isRecommended", out JsonElement r2) && r2.ValueKind == JsonValueKind.True) ||
                        objLabel.StartsWith("(Recommended)", StringComparison.OrdinalIgnoreCase);
                    string cleanLabel = objLabel.StartsWith("(Recommended)", StringComparison.OrdinalIgnoreCase)
                        ? objLabel["(Recommended)".Length..].Trim()
                        : objLabel.Trim();
                    string optId = ReadString(o, "id") ?? $"opt-{optIdx}";
                    options.Add(new AgentQuestionOption(optId, cleanLabel, ReadString(o, "description"), explicitlyRecommended));
                    optIdx++;
                }
            }
        }

        string inputMode = ReadString(el, "inputMode") switch
        {
            "single" or "multiple" or "text" => ReadString(el, "inputMode")!,
            _ => options.Count == 0 ? "text" : (multiSelect ? "multiple" : "single"),
        };

        bool allowOther = el.TryGetProperty("allowOther", out JsonElement ao)
            ? ao.ValueKind == JsonValueKind.True
            : options.Count > 0;

        DateTimeOffset? expiresAt = null;
        if (el.TryGetProperty("expiresAtUnix", out JsonElement expEl) && expEl.TryGetInt64(out long expUnix))
        {
            expiresAt = DateTimeOffset.FromUnixTimeSeconds(expUnix);
        }

        return new AgentQuestion(
            QuestionId: questionId,
            SessionId: sessionId,
            TabLabel: tabLabel,
            Prompt: prompt,
            InputMode: inputMode,
            Options: options,
            AllowOther: allowOther,
            Description: description,
            OtherLabel: ReadString(el, "otherLabel") ?? "Other...",
            OtherPlaceholder: ReadString(el, "otherPlaceholder") ?? "Enter your custom answer...",
            Required: !el.TryGetProperty("required", out JsonElement reqEl) || reqEl.ValueKind != JsonValueKind.False,
            Status: "pending",
            CreatedAtUtc: nowUtc,
            ExpiresAtUtc: expiresAt);
    }

    private static NormalizedActivityEvent? BuildActivityFromLine(
        string sessionId,
        string rawLine,
        string fallbackText,
        SessionActivityStore store)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(rawLine);
            JsonElement root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object &&
                root.TryGetProperty("event", out JsonElement evEl) &&
                evEl.ValueKind == JsonValueKind.String)
            {
                string? ev = evEl.GetString();
                if (ev == "init")
                {
                    return store.AppendEvent(sessionId, "lifecycle", "Session initialized", fallbackText.Trim(), rawText: rawLine + "\n", status: "running");
                }

                if (ev == "step_update" && root.TryGetProperty("step_update", out JsonElement su))
                {
                    string stepType = ReadString(su, "step_type") ?? string.Empty;
                    string state = ReadString(su, "state") ?? string.Empty;
                    if (stepType == "agent_response")
                    {
                        return store.AppendEvent(sessionId, "message", "Agent", fallbackText, rawText: fallbackText, status: "running");
                    }

                    if (stepType == "tool")
                    {
                        string toolName = ReadString(su, "tool_name") ?? "tool";
                        if (state == "ACTIVE")
                        {
                            string? paramRaw = su.TryGetProperty("tool_info", out JsonElement ti) && ti.TryGetProperty("parameters", out JsonElement p)
                                ? p.GetRawText()
                                : null;
                            string? cmd = su.TryGetProperty("tool_info", out JsonElement ti2) &&
                                          ti2.TryGetProperty("parameters", out JsonElement p2) &&
                                          p2.ValueKind == JsonValueKind.Object
                                ? ReadString(p2, "CommandLine") ?? ReadString(p2, "command")
                                : null;
                            string kind = cmd is not null ? "command" : "tool_start";
                            return store.AppendEvent(sessionId, kind, cmd is not null ? "Running command" : $"Using {toolName}", cmd ?? $"Running {toolName}", detail: paramRaw, toolName: toolName, command: cmd, status: "running", rawText: fallbackText);
                        }

                        if (state == "DONE")
                        {
                            string? output = su.TryGetProperty("tool_info", out JsonElement ti) && ti.TryGetProperty("output", out JsonElement o) && o.ValueKind == JsonValueKind.String
                                ? o.GetString()
                                : "Completed";
                            return store.AppendEvent(sessionId, "tool_result", $"Finished {toolName}", Truncate((output ?? "ok").ReplaceLineEndings(" "), 180), detail: output, toolName: toolName, status: "done", rawText: fallbackText);
                        }
                    }
                }

                if (ev == "result" && root.TryGetProperty("result", out JsonElement resEl))
                {
                    string status = ReadString(resEl, "status") ?? "SUCCESS";
                    if (string.Equals(status, "ERROR", StringComparison.OrdinalIgnoreCase))
                    {
                        string err = ReadString(resEl, "error") ?? "Unknown error";
                        return store.AppendEvent(sessionId, "error", "Agent error", err, status: "error", rawText: fallbackText);
                    }

                    return store.AppendEvent(sessionId, "progress", "Turn completed", fallbackText.Trim(), status: "done", rawText: fallbackText);
                }
            }
        }
        catch (JsonException)
        {
            // Fallback below.
        }

        return store.AppendEvent(sessionId, "terminal", "Output", fallbackText.Trim(), rawText: fallbackText);
    }

    private static string DeriveTabLabel(string prompt, int index)
    {
        string[] words = prompt.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (words.Length == 0)
        {
            return $"Question {index + 1}";
        }

        string candidate = string.Join(' ', words.Take(2)).TrimEnd('?', ':', '.', ',');
        return candidate.Length > 22 ? candidate[..22] : candidate;
    }

    private static string? ReadString(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object &&
        obj.TryGetProperty(name, out JsonElement el) &&
        el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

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

    /// <summary>Parsed output from one Antigravity CLI stdout NDJSON line.</summary>
    public readonly record struct FormattedAntigravityEvent(
        string? OutputText,
        string? PermissionRequestId,
        string? PermissionTool,
        string? PermissionSummary)
    {
        /// <summary>Empty/ignored event.</summary>
        public static readonly FormattedAntigravityEvent None = new(null, null, null, null);

        /// <summary>Text delta or status line for the Mobile console.</summary>
        public static FormattedAntigravityEvent Text(string text) => new(text, null, null, null);

        /// <summary>Blocking permission request forwarded to the Mobile permission modal.</summary>
        public static FormattedAntigravityEvent Permission(string requestId, string tool, string summary) =>
            new(null, requestId, tool, summary);
    }

    private sealed class LiveSession(
        string sessionId,
        string peerDeviceId,
        AgentSessionInfo info,
        Process process,
        CancellationTokenSource cts)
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

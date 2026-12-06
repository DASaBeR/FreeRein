using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Bridge;

/// <summary>Configuration for <see cref="CodexSessionBridgeProvider"/>.</summary>
public sealed class CodexBridgeOptions
{
    /// <summary>Root directory containing Codex CLI rollout sessions (<c>~/.codex/sessions</c>).</summary>
    public string SessionsDirectory { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".codex",
        "sessions");

    /// <summary>Optional path override for the OpenAI Codex CLI binary.</summary>
    public string? ExecutablePath { get; init; }

    /// <summary>Optional fixed prefix arguments (primarily for deterministic testing).</summary>
    public IReadOnlyList<string>? BaseProcessArguments { get; init; }

    /// <summary>Polling fallback interval complementing <see cref="FileSystemWatcher"/> for live tailing.</summary>
    public TimeSpan LiveTailPollInterval { get; init; } = TimeSpan.FromMilliseconds(400);

    /// <summary>Maximum number of recent Codex rollout files inspected during discovery.</summary>
    public int MaxDiscoveredSessions { get; init; } = 100;
}

/// <summary>
/// Live <see cref="ISessionBridgeProvider"/> for OpenAI Codex CLI.
/// Discovers rollout transcripts under <c>~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl</c>,
/// maps sessions accurately via <c>session_meta.cwd</c>, live-tails transcripts for Mobile mirroring,
/// and starts/resumes sessions via <c>codex exec --json</c> / <c>codex exec resume --json &lt;id&gt; -</c>.
/// </summary>
public sealed class CodexSessionBridgeProvider : ISessionBridgeProvider, IAsyncDisposable
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly CodexBridgeOptions options;
    private readonly BridgedSessionMetadataStore metadataStore;
    private readonly TimeProvider timeProvider;
    private readonly ConcurrentDictionary<string, string> sessionFileMap = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CachedParse> parseCache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ActiveCliTurn> activeTurns = new(StringComparer.Ordinal);
    private bool disposed;

    /// <summary>Creates the OpenAI Codex session bridge provider.</summary>
    public CodexSessionBridgeProvider(
        BridgedSessionMetadataStore metadataStore,
        CodexBridgeOptions? options = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(metadataStore);
        this.metadataStore = metadataStore;
        this.options = options ?? new CodexBridgeOptions();
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public string ProviderId => "codex";

    /// <inheritdoc />
    public string DisplayName => "OpenAI Codex";

    /// <inheritdoc />
    public IReadOnlyList<string> Aliases { get; } = ["codex-cli"];

    /// <inheritdoc />
    public BridgeProviderInfo GetProviderInfo()
    {
        ResolvedCliCommand cli = BridgeCliLocator.ResolveCodex(options.ExecutablePath);
        bool storeExists = Directory.Exists(options.SessionsDirectory);
        return new BridgeProviderInfo(
            ProviderId: ProviderId,
            DisplayName: DisplayName,
            IsAvailable: cli.Found || storeExists,
            DetectedPath: cli.DisplayPath,
            SupportsDiscovery: storeExists || cli.Found,
            SupportsLiveTail: true,
            SupportsResume: cli.Found,
            SupportsCreate: cli.Found,
            LimitationsNote: cli.Found
                ? "Bridges OpenAI Codex CLI sessions via ~/.codex/sessions rollout JSONL and codex exec resume."
                : "Codex CLI was not found on PATH; live transcript mirroring works if ~/.codex/sessions exists.");
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<BridgedSessionSummary>> DiscoverSessionsAsync(
        IReadOnlyList<RegisteredProject> projects,
        CancellationToken cancellationToken)
    {
        List<BridgedSessionSummary> summaries = [];
        HashSet<string> seen = new(StringComparer.Ordinal);

        foreach ((string fallbackId, string path) in EnumerateRecentRolloutFiles())
        {
            cancellationToken.ThrowIfCancellationRequested();
            ParsedCodexTranscript parsed = ParseCached(fallbackId, path, projects);
            sessionFileMap[parsed.SessionId] = path;
            if (!string.Equals(parsed.SessionId, fallbackId, StringComparison.Ordinal))
            {
                sessionFileMap[fallbackId] = path;
            }

            if (parsed.Items.Count == 0 && metadataStore.TryGetCached(parsed.SessionId) is null)
            {
                continue;
            }

            summaries.Add(BuildSummary(parsed, path));
            seen.Add(parsed.SessionId);
        }

        foreach (BridgedSessionLink link in metadataStore.ListCached())
        {
            if (!string.Equals(link.ProviderId, ProviderId, StringComparison.OrdinalIgnoreCase) || seen.Contains(link.SessionId))
            {
                continue;
            }

            bool hasActive = activeTurns.TryGetValue(link.SessionId, out ActiveCliTurn? turn) && !turn.IsCompleted;
            summaries.Add(new BridgedSessionSummary(
                SessionId: link.SessionId,
                ProviderId: ProviderId,
                ProviderDisplayName: DisplayName,
                ProjectId: link.ProjectId,
                Title: link.CustomTitle ?? $"OpenAI Codex · {link.ProjectId}",
                RunState: hasActive ? BridgedRunState.Running : BridgedRunState.Idle,
                Source: link.Source,
                CanSendPrompt: true,
                CanStop: hasActive,
                CreatedAtUtc: link.CreatedAtUtc,
                LastActivityUtc: link.CreatedAtUtc,
                ItemCount: 0));
        }

        return ValueTask.FromResult<IReadOnlyList<BridgedSessionSummary>>(summaries);
    }

    /// <inheritdoc />
    public ValueTask<BridgedSessionSummary?> GetSessionAsync(
        string sessionId,
        IReadOnlyList<RegisteredProject> projects,
        CancellationToken cancellationToken)
    {
        if (!IsValidSessionId(sessionId))
        {
            return ValueTask.FromResult<BridgedSessionSummary?>(null);
        }

        string? path = ResolveSessionFilePath(sessionId);
        if (path is not null && File.Exists(path))
        {
            ParsedCodexTranscript parsed = ParseCached(sessionId, path, projects);
            return ValueTask.FromResult<BridgedSessionSummary?>(BuildSummary(parsed, path));
        }

        BridgedSessionLink? link = metadataStore.TryGetCached(sessionId);
        if (link is not null && string.Equals(link.ProviderId, ProviderId, StringComparison.OrdinalIgnoreCase))
        {
            bool hasActive = activeTurns.TryGetValue(sessionId, out ActiveCliTurn? turn) && !turn.IsCompleted;
            return ValueTask.FromResult<BridgedSessionSummary?>(new BridgedSessionSummary(
                SessionId: sessionId,
                ProviderId: ProviderId,
                ProviderDisplayName: DisplayName,
                ProjectId: link.ProjectId,
                Title: link.CustomTitle ?? $"OpenAI Codex · {link.ProjectId}",
                RunState: hasActive ? BridgedRunState.Running : BridgedRunState.Idle,
                Source: link.Source,
                CanSendPrompt: true,
                CanStop: hasActive,
                CreatedAtUtc: link.CreatedAtUtc,
                LastActivityUtc: link.CreatedAtUtc,
                ItemCount: 0));
        }

        return ValueTask.FromResult<BridgedSessionSummary?>(null);
    }

    /// <inheritdoc />
    public async ValueTask<BridgedSessionHistoryPage?> ReadHistoryAsync(
        string sessionId,
        IReadOnlyList<RegisteredProject> projects,
        long? beforeSequence,
        long? afterSequence,
        int limit,
        CancellationToken cancellationToken)
    {
        if (!IsValidSessionId(sessionId))
        {
            return null;
        }

        string? path = ResolveSessionFilePath(sessionId);
        if (path is null || !File.Exists(path))
        {
            BridgedSessionSummary? fallback = await GetSessionAsync(sessionId, projects, cancellationToken).ConfigureAwait(false);
            return fallback is null
                ? null
                : new BridgedSessionHistoryPage(fallback, [], HasMore: false, TotalCount: 0, []);
        }

        ParsedCodexTranscript parsed = ParseCached(sessionId, path, projects);
        BridgedSessionSummary summary = BuildSummary(parsed, path);

        IEnumerable<ChatTranscriptItem> filtered = parsed.Items;
        if (afterSequence.HasValue)
        {
            filtered = filtered.Where(i => i.Sequence > afterSequence.Value);
        }

        if (beforeSequence.HasValue)
        {
            filtered = filtered.Where(i => i.Sequence < beforeSequence.Value);
        }

        List<ChatTranscriptItem> list = filtered.ToList();
        bool hasMore = list.Count > limit;
        List<ChatTranscriptItem> pageItems = afterSequence.HasValue
            ? list.Take(limit).ToList()
            : (list.Count > limit ? list.GetRange(list.Count - limit, limit) : list);

        return new BridgedSessionHistoryPage(summary, pageItems, hasMore, parsed.Items.Count, []);
    }

    /// <inheritdoc />
    public ValueTask<ISessionLiveSubscription?> StartLiveTailAsync(
        string sessionId,
        IReadOnlyList<RegisteredProject> projects,
        Func<ChatTranscriptItem, string, ValueTask> onItem,
        Func<BridgedSessionSummary, ValueTask> onSessionUpdated,
        CancellationToken cancellationToken)
    {
        if (!IsValidSessionId(sessionId))
        {
            return ValueTask.FromResult<ISessionLiveSubscription?>(null);
        }

        var tailer = new CodexLiveTailer(
            this,
            sessionId,
            projects,
            options.LiveTailPollInterval,
            onItem,
            onSessionUpdated);
        tailer.Start();
        return ValueTask.FromResult<ISessionLiveSubscription?>(tailer);
    }

    /// <inheritdoc />
    public async ValueTask<BridgedSessionSummary> CreateSessionAsync(
        CreateBridgedSessionRequest request,
        RegisteredProject project,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(project);

        DateTimeOffset now = timeProvider.GetUtcNow();
        bool hasInitialPrompt = !string.IsNullOrWhiteSpace(request.InitialPrompt);
        if (!hasInitialPrompt)
        {
            string pendingId = Guid.NewGuid().ToString("D");
            string emptyTitle = !string.IsNullOrWhiteSpace(request.Title)
                ? request.Title!.Trim()
                : $"OpenAI Codex · {project.DisplayName ?? project.ProjectId}";
            return new BridgedSessionSummary(
                SessionId: pendingId,
                ProviderId: ProviderId,
                ProviderDisplayName: DisplayName,
                ProjectId: project.ProjectId,
                Title: emptyTitle,
                RunState: BridgedRunState.Idle,
                Source: "freerein",
                CanSendPrompt: true,
                CanStop: false,
                CreatedAtUtc: now,
                LastActivityUtc: now,
                ItemCount: 0);
        }

        ProcessStartInfo psi = BuildCreateStartInfo(project.WorkingDirectory, request.Model);
        var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException("Failed to launch OpenAI Codex CLI.");
        }

        var threadIdTcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var cts = new CancellationTokenSource();
        var turn = new ActiveCliTurn(process, cts, threadIdTcs);
        turn.PumpTask = Task.Run(() => PumpCliOutputAsync(turn, initialSessionId: null, cts.Token), CancellationToken.None);

        await process.StandardInput.WriteLineAsync(request.InitialPrompt!.AsMemory(), cancellationToken).ConfigureAwait(false);
        await process.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
        process.StandardInput.Close();

        string? nativeId = null;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            nativeId = await threadIdTcs.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Fallback UUID if Codex didn't emit thread.started within timeout.
        }

        string sessionId = !string.IsNullOrWhiteSpace(nativeId) && IsValidSessionId(nativeId!)
            ? nativeId!
            : Guid.NewGuid().ToString("D");

        turn.SessionId = sessionId;
        activeTurns[sessionId] = turn;

        string title = !string.IsNullOrWhiteSpace(request.Title)
            ? request.Title!.Trim()
            : TruncateSingleLine(request.InitialPrompt!, 80);

        return new BridgedSessionSummary(
            SessionId: sessionId,
            ProviderId: ProviderId,
            ProviderDisplayName: DisplayName,
            ProjectId: project.ProjectId,
            Title: title,
            RunState: BridgedRunState.Running,
            Source: "freerein",
            CanSendPrompt: true,
            CanStop: true,
            CreatedAtUtc: now,
            LastActivityUtc: now,
            ItemCount: 0,
            LastPreview: TruncateSingleLine(request.InitialPrompt!, 120));
    }

    /// <inheritdoc />
    public async ValueTask<bool> DispatchPromptAsync(
        string sessionId,
        RegisteredProject project,
        string peerDeviceId,
        string text,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!IsValidSessionId(sessionId) || string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        bool hasExistingRollout = ResolveSessionFilePath(sessionId) is { } p && File.Exists(p);
        ProcessStartInfo psi = hasExistingRollout
            ? BuildResumeStartInfo(project.WorkingDirectory, sessionId)
            : BuildCreateStartInfo(project.WorkingDirectory, model: null);

        var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        if (!process.Start())
        {
            process.Dispose();
            return false;
        }

        var cts = new CancellationTokenSource();
        var turn = new ActiveCliTurn(process, cts, threadIdTcs: null) { SessionId = sessionId };
        activeTurns[sessionId] = turn;
        turn.PumpTask = Task.Run(() => PumpCliOutputAsync(turn, sessionId, cts.Token), CancellationToken.None);

        try
        {
            await process.StandardInput.WriteLineAsync(text.AsMemory(), cancellationToken).ConfigureAwait(false);
            await process.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
            process.StandardInput.Close();
            return true;
        }
        catch
        {
            await TerminateTurnAsync(turn).ConfigureAwait(false);
            activeTurns.TryRemove(new KeyValuePair<string, ActiveCliTurn>(sessionId, turn));
            return false;
        }
    }

    /// <inheritdoc />
    public async ValueTask<bool> StopActiveRunAsync(string sessionId, CancellationToken cancellationToken)
    {
        if (!activeTurns.TryRemove(sessionId, out ActiveCliTurn? turn))
        {
            return false;
        }

        await TerminateTurnAsync(turn).ConfigureAwait(false);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        foreach (ActiveCliTurn turn in activeTurns.Values)
        {
            await TerminateTurnAsync(turn).ConfigureAwait(false);
        }

        activeTurns.Clear();
    }

    internal ProcessStartInfo BuildCreateStartInfo(string workingDirectory, string? model)
    {
        ProcessStartInfo psi = CreateBaseStartInfo(workingDirectory);
        psi.ArgumentList.Add("exec");
        psi.ArgumentList.Add("--json");
        psi.ArgumentList.Add("-C");
        psi.ArgumentList.Add(workingDirectory);
        if (!string.IsNullOrWhiteSpace(model) && SafeAgentArgumentBuilder.IsSafeIdentifier(model, maxLength: 64))
        {
            psi.ArgumentList.Add("-m");
            psi.ArgumentList.Add(model);
        }

        psi.ArgumentList.Add("-");
        return psi;
    }

    internal ProcessStartInfo BuildResumeStartInfo(string workingDirectory, string sessionId)
    {
        ProcessStartInfo psi = CreateBaseStartInfo(workingDirectory);
        psi.ArgumentList.Add("exec");
        psi.ArgumentList.Add("resume");
        psi.ArgumentList.Add("--json");
        psi.ArgumentList.Add(sessionId);
        psi.ArgumentList.Add("-");
        return psi;
    }

    private ProcessStartInfo CreateBaseStartInfo(string workingDirectory)
    {
        ResolvedCliCommand resolved = BridgeCliLocator.ResolveCodex(options.ExecutablePath);
        var psi = new ProcessStartInfo
        {
            FileName = resolved.FileName,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = Utf8NoBom,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true,
        };

        foreach (string arg in resolved.PrefixArgs)
        {
            psi.ArgumentList.Add(arg);
        }

        if (options.BaseProcessArguments is not null)
        {
            foreach (string arg in options.BaseProcessArguments)
            {
                psi.ArgumentList.Add(arg);
            }
        }

        return psi;
    }

    internal string? ResolveSessionFilePath(string sessionId)
    {
        if (sessionFileMap.TryGetValue(sessionId, out string? cached) && File.Exists(cached))
        {
            return cached;
        }

        if (!Directory.Exists(options.SessionsDirectory))
        {
            return cached;
        }

        try
        {
            foreach (string file in Directory.EnumerateFiles(options.SessionsDirectory, $"*{sessionId}*.jsonl", SearchOption.AllDirectories))
            {
                sessionFileMap[sessionId] = file;
                return file;
            }
        }
        catch
        {
            // Ignore transient filesystem errors.
        }

        return cached;
    }

    internal ParsedCodexTranscript ParseCached(
        string fallbackId,
        string path,
        IReadOnlyList<RegisteredProject> projects)
    {
        var fi = new FileInfo(path);
        long len = fi.Exists ? fi.Length : 0;
        DateTime mtime = fi.Exists ? fi.LastWriteTimeUtc : DateTime.MinValue;
        string fp = ComputeProjectsFingerprint(projects);

        if (parseCache.TryGetValue(path, out CachedParse? cached) &&
            cached.FileLength == len &&
            cached.LastWriteUtc == mtime &&
            string.Equals(cached.ProjectsFingerprint, fp, StringComparison.Ordinal))
        {
            return cached.Transcript;
        }

        ParsedCodexTranscript parsed = CodexTranscriptParser.ParseFile(fallbackId, path, projects);
        parseCache[path] = new CachedParse(len, mtime, fp, parsed);
        return parsed;
    }

    internal BridgedSessionSummary BuildSummary(ParsedCodexTranscript parsed, string transcriptPath)
    {
        BridgedSessionLink? persisted = metadataStore.TryGetCached(parsed.SessionId);
        string? projectId = persisted?.ProjectId ?? parsed.MatchedProjectId;
        bool hasActiveFreeRein = activeTurns.TryGetValue(parsed.SessionId, out ActiveCliTurn? turn) && !turn.IsCompleted;

        DateTimeOffset latestWriteUtc = File.Exists(transcriptPath)
            ? new DateTimeOffset(File.GetLastWriteTimeUtc(transcriptPath), TimeSpan.Zero)
            : parsed.LastActivityUtc;
        DateTimeOffset effective = latestWriteUtc > parsed.LastActivityUtc ? latestWriteUtc : parsed.LastActivityUtc;
        bool recentlyActive = (timeProvider.GetUtcNow() - effective) <= TimeSpan.FromMinutes(2);

        string runState = hasActiveFreeRein || (recentlyActive && string.Equals(parsed.RunState, BridgedRunState.Running, StringComparison.Ordinal))
            ? BridgedRunState.Running
            : BridgedRunState.Idle;

        string title = persisted?.CustomTitle
            ?? parsed.InferredTitle
            ?? $"OpenAI Codex · {ShortId(parsed.SessionId)}";

        return new BridgedSessionSummary(
            SessionId: parsed.SessionId,
            ProviderId: ProviderId,
            ProviderDisplayName: DisplayName,
            ProjectId: projectId,
            Title: title,
            RunState: runState,
            Source: persisted?.Source ?? "external",
            CanSendPrompt: true,
            CanStop: hasActiveFreeRein,
            CreatedAtUtc: parsed.CreatedAtUtc,
            LastActivityUtc: effective,
            ItemCount: parsed.Items.Count,
            LastPreview: parsed.LastPreview);
    }

    private async Task PumpCliOutputAsync(ActiveCliTurn turn, string? initialSessionId, CancellationToken ct)
    {
        try
        {
            Task stderrDrain = Task.Run(async () =>
            {
                try
                {
                    while (!ct.IsCancellationRequested &&
                           await turn.Process.StandardError.ReadLineAsync(ct).ConfigureAwait(false) is not null)
                    {
                    }
                }
                catch
                {
                    // Ignore shutdown races.
                }
            }, CancellationToken.None);

            while (!ct.IsCancellationRequested)
            {
                string? line = await turn.Process.StandardOutput.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                try
                {
                    using JsonDocument doc = JsonDocument.Parse(line);
                    JsonElement root = doc.RootElement;
                    if (root.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    if (root.TryGetProperty("thread_id", out JsonElement tidEl) && tidEl.ValueKind == JsonValueKind.String)
                    {
                        turn.ThreadIdTcs?.TrySetResult(tidEl.GetString());
                    }
                    else if (root.TryGetProperty("session_id", out JsonElement sidEl) && sidEl.ValueKind == JsonValueKind.String)
                    {
                        turn.ThreadIdTcs?.TrySetResult(sidEl.GetString());
                    }

                    if (root.TryGetProperty("type", out JsonElement typeEl) &&
                        typeEl.ValueKind == JsonValueKind.String &&
                        typeEl.GetString() is "turn.completed" or "turn.failed")
                    {
                        turn.IsCompleted = true;
                    }
                }
                catch (JsonException)
                {
                    // Ignore non-JSON output lines.
                }
            }

            await stderrDrain.ConfigureAwait(false);
            await turn.Process.WaitForExitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Stopped cleanly.
        }
        finally
        {
            turn.IsCompleted = true;
            turn.ThreadIdTcs?.TrySetResult(null);
            string? sid = turn.SessionId ?? initialSessionId;
            if (!string.IsNullOrWhiteSpace(sid))
            {
                activeTurns.TryRemove(new KeyValuePair<string, ActiveCliTurn>(sid, turn));
            }
        }
    }

    private IEnumerable<(string FallbackId, string Path)> EnumerateRecentRolloutFiles()
    {
        if (!Directory.Exists(options.SessionsDirectory))
        {
            return [];
        }

        List<(string FallbackId, string Path, DateTime LastWriteUtc)> candidates = [];
        try
        {
            foreach (string file in Directory.EnumerateFiles(options.SessionsDirectory, "*.jsonl", SearchOption.AllDirectories))
            {
                string id = CodexTranscriptParser.ExtractSessionIdFromFileName(file);
                if (!IsValidSessionId(id))
                {
                    continue;
                }

                candidates.Add((id, file, File.GetLastWriteTimeUtc(file)));
            }
        }
        catch
        {
            // Ignore transient filesystem errors.
        }

        return candidates
            .OrderByDescending(c => c.LastWriteUtc)
            .Take(options.MaxDiscoveredSessions)
            .Select(c => (c.FallbackId, c.Path));
    }

    private static async Task TerminateTurnAsync(ActiveCliTurn turn)
    {
        turn.IsCompleted = true;
        await turn.Cts.CancelAsync().ConfigureAwait(false);
        try
        {
            if (!turn.Process.HasExited)
            {
                turn.Process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Ignore exit race.
        }

        if (turn.PumpTask is not null)
        {
            try
            {
                await turn.PumpTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }
            catch
            {
                // Bounded wait.
            }
        }

        turn.Process.Dispose();
        turn.Cts.Dispose();
    }

    private static bool IsValidSessionId(string sessionId) =>
        SafeAgentArgumentBuilder.IsSafeIdentifier(sessionId, maxLength: 128);

    private static string ShortId(string id) => id.Length <= 8 ? id : id[..8];

    private static string TruncateSingleLine(string text, int maxChars)
    {
        string single = text.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return single.Length <= maxChars ? single : string.Concat(single.AsSpan(0, maxChars - 3), "...");
    }

    private static string ComputeProjectsFingerprint(IReadOnlyList<RegisteredProject> projects)
    {
        if (projects.Count == 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder();
        foreach (RegisteredProject p in projects)
        {
            sb.Append(p.ProjectId).Append('=').Append(p.WorkingDirectory).Append(';');
        }

        return sb.ToString();
    }

    private sealed record CachedParse(
        long FileLength,
        DateTime LastWriteUtc,
        string ProjectsFingerprint,
        ParsedCodexTranscript Transcript);

    private sealed class ActiveCliTurn(Process process, CancellationTokenSource cts, TaskCompletionSource<string?>? threadIdTcs)
    {
        public Process Process { get; } = process;
        public CancellationTokenSource Cts { get; } = cts;
        public TaskCompletionSource<string?>? ThreadIdTcs { get; } = threadIdTcs;
        public string? SessionId { get; set; }
        public Task? PumpTask { get; set; }
        public volatile bool IsCompleted;
    }

    private sealed class CodexLiveTailer(
        CodexSessionBridgeProvider owner,
        string sessionId,
        IReadOnlyList<RegisteredProject> projects,
        TimeSpan pollInterval,
        Func<ChatTranscriptItem, string, ValueTask> onItem,
        Func<BridgedSessionSummary, ValueTask> onSessionUpdated) : ISessionLiveSubscription
    {
        private readonly CancellationTokenSource cts = new();
        private readonly Dictionary<string, ChatTranscriptItem> emitted = new(StringComparer.Ordinal);
        private readonly SemaphoreSlim wakeSignal = new(0, 1);
        private FileSystemWatcher? watcher;
        private Task? loopTask;
        private string? watchedPath;
        private string? lastRunState;
        private int lastItemCount = -1;
        private long lastFileLength = -1;
        private DateTime lastFileWriteUtc = DateTime.MinValue;

        public string SessionId => sessionId;

        public void Start()
        {
            string? path = owner.ResolveSessionFilePath(sessionId);
            if (path is not null && File.Exists(path))
            {
                var fi = new FileInfo(path);
                lastFileLength = fi.Length;
                lastFileWriteUtc = fi.LastWriteTimeUtc;
                ParsedCodexTranscript initial = owner.ParseCached(sessionId, path, projects);
                foreach (ChatTranscriptItem item in initial.Items)
                {
                    emitted[item.Id] = item;
                }

                BridgedSessionSummary summary = owner.BuildSummary(initial, path);
                lastRunState = summary.RunState;
                lastItemCount = summary.ItemCount;
                TryAttachWatcher(path);
            }

            loopTask = Task.Run(() => PollLoopAsync(cts.Token), CancellationToken.None);
        }

        public async ValueTask DisposeAsync()
        {
            await cts.CancelAsync().ConfigureAwait(false);
            if (watcher is not null)
            {
                watcher.EnableRaisingEvents = false;
                watcher.Dispose();
                watcher = null;
            }

            if (loopTask is not null)
            {
                try
                {
                    await loopTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                }
                catch
                {
                    // Bounded shutdown.
                }
            }

            cts.Dispose();
            wakeSignal.Dispose();
        }

        private void TryAttachWatcher(string path)
        {
            if (watcher is not null && string.Equals(watchedPath, path, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            string? dir = Path.GetDirectoryName(path);
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            {
                return;
            }

            try
            {
                watcher?.Dispose();
                watcher = new FileSystemWatcher(dir, Path.GetFileName(path))
                {
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime | NotifyFilters.FileName,
                    EnableRaisingEvents = true,
                };
                watchedPath = path;
                watcher.Changed += (_, _) => SignalWake();
                watcher.Created += (_, _) => SignalWake();
                watcher.Renamed += (_, _) => SignalWake();
            }
            catch
            {
                watcher?.Dispose();
                watcher = null;
            }
        }

        private void SignalWake()
        {
            try
            {
                if (wakeSignal.CurrentCount == 0)
                {
                    wakeSignal.Release();
                }
            }
            catch
            {
                // Ignore if disposed.
            }
        }

        private async Task PollLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await wakeSignal.WaitAsync(pollInterval, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                if (ct.IsCancellationRequested)
                {
                    break;
                }

                try
                {
                    await CheckForChangesAsync().ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    // Transient filesystem lock or parse race; retry on the next poll tick.
                }
            }
        }

        private async Task CheckForChangesAsync()
        {
            bool activeFreeRein = owner.activeTurns.TryGetValue(sessionId, out ActiveCliTurn? turn) && !turn.IsCompleted;
            string? path = owner.ResolveSessionFilePath(sessionId);
            if (path is null || !File.Exists(path))
            {
                if (!activeFreeRein && string.Equals(lastRunState, BridgedRunState.Running, StringComparison.Ordinal))
                {
                    lastRunState = BridgedRunState.Idle;
                    BridgedSessionSummary? fallback = await owner.GetSessionAsync(sessionId, projects, CancellationToken.None).ConfigureAwait(false);
                    if (fallback is not null)
                    {
                        await onSessionUpdated(fallback).ConfigureAwait(false);
                    }
                }

                return;
            }

            TryAttachWatcher(path);
            var fi = new FileInfo(path);
            bool fileChanged = fi.Length != lastFileLength || fi.LastWriteTimeUtc != lastFileWriteUtc;
            if (!fileChanged &&
                ((activeFreeRein && string.Equals(lastRunState, BridgedRunState.Running, StringComparison.Ordinal)) ||
                 (!activeFreeRein && string.Equals(lastRunState, BridgedRunState.Idle, StringComparison.Ordinal))))
            {
                return;
            }

            ParsedCodexTranscript parsed = owner.ParseCached(sessionId, path, projects);
            BridgedSessionSummary summary = owner.BuildSummary(parsed, path);
            lastFileLength = fi.Length;
            lastFileWriteUtc = fi.LastWriteTimeUtc;

            foreach (ChatTranscriptItem item in parsed.Items)
            {
                if (!emitted.TryGetValue(item.Id, out ChatTranscriptItem? prev) || prev != item)
                {
                    emitted[item.Id] = item;
                    await onItem(item, summary.RunState).ConfigureAwait(false);
                }
            }

            if (!string.Equals(summary.RunState, lastRunState, StringComparison.Ordinal) ||
                summary.ItemCount != lastItemCount)
            {
                lastRunState = summary.RunState;
                lastItemCount = summary.ItemCount;
                await onSessionUpdated(summary).ConfigureAwait(false);
            }
        }
    }
}

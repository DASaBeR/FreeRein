using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using FreeRein.Companion.Adapters;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Bridge;

/// <summary>Configuration for <see cref="AntigravitySessionBridgeProvider"/>.</summary>
public sealed class AntigravityBridgeOptions
{
    /// <summary>Primary root directory containing Antigravity Desktop conversation brain folders.</summary>
    public string BrainDirectory { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".gemini",
        "antigravity",
        "brain");

    /// <summary>
    /// Additional Antigravity surface brain directories (such as <c>~/.gemini/antigravity-cli/brain</c>
    /// and <c>~/.gemini/antigravity-ide/brain</c>). Set to an empty list in isolated tests.
    /// </summary>
    public IReadOnlyList<string>? AdditionalBrainDirectories { get; init; }

    /// <summary>Path or executable name for the Antigravity CLI (<c>agy.exe</c>).</summary>
    public string? ExecutablePath { get; init; }

    /// <summary>Optional extra arguments prepended before CLI flags (primarily for deterministic testing with scripts).</summary>
    public IReadOnlyList<string>? BaseProcessArguments { get; init; }

    /// <summary>Polling fallback interval complementing <see cref="FileSystemWatcher"/> for Windows live tailing.</summary>
    public TimeSpan LiveTailPollInterval { get; init; } = TimeSpan.FromMilliseconds(400);

    /// <summary>Whether to invoke <c>agy conversations list</c> for enriched titles and live CLI run states.</summary>
    public bool EnableCliConversationList { get; init; } = true;

    /// <summary>Maximum number of recent Antigravity brain directories inspected during discovery.</summary>
    public int MaxDiscoveredSessions { get; init; } = 100;

    /// <summary>Optional documented Antigravity <c>ConversationService</c> host:port (<c>ANTIGRAVITY_LS_ADDRESS</c>).</summary>
    public string? ConversationServiceAddress { get; init; }

    /// <summary>Optional documented Antigravity CSRF token (<c>ANTIGRAVITY_CSRF_TOKEN</c>).</summary>
    public string? ConversationServiceCsrfToken { get; init; }

    /// <summary>Optional documented Antigravity project UUID (<c>ANTIGRAVITY_PROJECT_ID</c>).</summary>
    public string? DesktopProjectId { get; init; }
}

/// <summary>
/// Live <see cref="ISessionBridgeProvider"/> for Google Antigravity (Desktop 2.0, IDE, and <c>agy</c> CLI).
/// Discovers conversations from Antigravity's shared local store, live-tails <c>transcript.jsonl</c>
/// for real-time Mobile mirroring, and dispatches follow-up prompts or new conversations via
/// <c>agy --conversation &lt;id&gt; --input-format stream-json --output-format stream-json</c>.
/// </summary>
public sealed partial class AntigravitySessionBridgeProvider : ISessionBridgeProvider, IAsyncDisposable
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly TimeSpan CliListCacheTtl = TimeSpan.FromSeconds(5);

    private readonly AntigravityBridgeOptions options;
    private readonly string executablePath;
    private readonly IReadOnlyList<(string BrainDir, string SurfaceName)> brainRoots;
    private readonly string? lsAddress;
    private readonly string? lsCsrfToken;
    private readonly string? defaultDesktopProjectId;
    private readonly HttpClient desktopHttp = new() { Timeout = TimeSpan.FromSeconds(5) };
    private readonly BridgedSessionMetadataStore metadataStore;
    private readonly TimeProvider timeProvider;
    private readonly ConcurrentDictionary<string, CachedParse> parseCache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ActiveCliTurn> activeTurns = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> desktopProjectByRegisteredProject = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim cliListLock = new(1, 1);
    private readonly SemaphoreSlim desktopListLock = new(1, 1);

    private IReadOnlyDictionary<string, CliConversationEntry> cliListCache = new Dictionary<string, CliConversationEntry>(StringComparer.Ordinal);
    private DateTimeOffset cliListFetchedAtUtc = DateTimeOffset.MinValue;
    private IReadOnlyDictionary<string, DesktopConversationEntry> desktopListCache = new Dictionary<string, DesktopConversationEntry>(StringComparer.Ordinal);
    private DateTimeOffset desktopListFetchedAtUtc = DateTimeOffset.MinValue;
    private bool disposed;

    /// <summary>Creates the Antigravity session bridge provider.</summary>
    public AntigravitySessionBridgeProvider(
        BridgedSessionMetadataStore metadataStore,
        AntigravityBridgeOptions? options = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(metadataStore);
        this.metadataStore = metadataStore;
        this.options = options ?? new AntigravityBridgeOptions();
        executablePath = string.IsNullOrWhiteSpace(this.options.ExecutablePath)
            ? AntigravityAgentAdapter.ResolveDefaultExecutable()
            : this.options.ExecutablePath!;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        brainRoots = BuildBrainRoots(this.options);
        lsAddress = this.options.ConversationServiceAddress ?? Environment.GetEnvironmentVariable("ANTIGRAVITY_LS_ADDRESS");
        lsCsrfToken = this.options.ConversationServiceCsrfToken ?? Environment.GetEnvironmentVariable("ANTIGRAVITY_CSRF_TOKEN");
        defaultDesktopProjectId = this.options.DesktopProjectId ?? Environment.GetEnvironmentVariable("ANTIGRAVITY_PROJECT_ID");
    }

    private bool HasDesktopConversationService =>
        !string.IsNullOrWhiteSpace(lsAddress) && !string.IsNullOrWhiteSpace(lsCsrfToken);

    /// <inheritdoc />
    public string ProviderId => "antigravity";

    /// <inheritdoc />
    public string DisplayName => "Google Antigravity";

    /// <inheritdoc />
    public IReadOnlyList<string> Aliases { get; } = ["agy"];

    /// <inheritdoc />
    public BridgeProviderInfo GetProviderInfo()
    {
        (bool found, string? resolved) = CliExecutableLocator.Probe(executablePath);
        bool brainExists = brainRoots.Any(r => Directory.Exists(r.BrainDir));
        return new BridgeProviderInfo(
            ProviderId: ProviderId,
            DisplayName: DisplayName,
            IsAvailable: found || brainExists || HasDesktopConversationService,
            DetectedPath: resolved,
            SupportsDiscovery: brainExists || found || HasDesktopConversationService,
            SupportsLiveTail: true,
            SupportsResume: found,
            SupportsCreate: found || HasDesktopConversationService,
            LimitationsNote: HasDesktopConversationService
                ? "Connected to Antigravity Desktop ConversationService + CLI transcripts (Desktop, IDE, and CLI sessions)."
                : found
                    ? "Bridges Antigravity Desktop, IDE, and CLI transcripts. New sessions created from phone use agy CLI unless Companion is launched with Antigravity ConversationService."
                    : $"Antigravity CLI ('{executablePath}') was not found; live transcript reading works if Antigravity Desktop/IDE is installed.");
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<BridgedSessionSummary>> DiscoverSessionsAsync(
        IReadOnlyList<RegisteredProject> projects,
        CancellationToken cancellationToken)
    {
        IReadOnlyDictionary<string, CliConversationEntry> cliEntries =
            await GetCliConversationMapAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyDictionary<string, DesktopConversationEntry> desktopEntries =
            await GetDesktopConversationMapAsync(cancellationToken).ConfigureAwait(false);

        List<BridgedSessionSummary> summaries = [];
        HashSet<string> seen = new(StringComparer.Ordinal);
        List<(string SessionId, string TranscriptPath, string SurfaceName, DateTime LastWriteUtc)> candidates = [];

        foreach ((string brainDir, string surfaceName) in brainRoots)
        {
            if (!Directory.Exists(brainDir))
            {
                continue;
            }

            try
            {
                foreach (string convDir in Directory.EnumerateDirectories(brainDir))
                {
                    string sessionId = Path.GetFileName(convDir);
                    if (string.IsNullOrWhiteSpace(sessionId) || sessionId.StartsWith('.'))
                    {
                        continue;
                    }

                    string transcriptPath = BuildTranscriptPath(brainDir, sessionId);
                    if (!File.Exists(transcriptPath))
                    {
                        continue;
                    }

                    candidates.Add((sessionId, transcriptPath, surfaceName, File.GetLastWriteTimeUtc(transcriptPath)));
                }
            }
            catch
            {
                // Ignore transient filesystem enumeration races.
            }
        }

        foreach ((string sessionId, string transcriptPath, string surfaceName, _) in candidates
            .OrderByDescending(c => c.LastWriteUtc)
            .Take(options.MaxDiscoveredSessions))
        {
            if (!seen.Add(sessionId))
            {
                continue;
            }

            cancellationToken.ThrowIfCancellationRequested();
            ParsedAntigravityTranscript parsed = ParseCached(sessionId, transcriptPath, projects);
            cliEntries.TryGetValue(sessionId, out CliConversationEntry? cliInfo);
            desktopEntries.TryGetValue(sessionId, out DesktopConversationEntry? desktopInfo);
            BridgedSessionSummary summary = BuildSummary(parsed, transcriptPath, surfaceName, cliInfo, desktopInfo);
            if (!string.IsNullOrWhiteSpace(summary.ProjectId) && !string.IsNullOrWhiteSpace(desktopInfo?.DesktopProjectId))
            {
                desktopProjectByRegisteredProject[summary.ProjectId] = desktopInfo.DesktopProjectId!;
            }

            summaries.Add(summary);
        }

        // Include newly created FreeRein sessions whose transcript.jsonl hasn't been flushed by Antigravity yet.
        foreach (BridgedSessionLink link in metadataStore.ListCached())
        {
            if (!string.Equals(link.ProviderId, ProviderId, StringComparison.OrdinalIgnoreCase) || seen.Contains(link.SessionId))
            {
                continue;
            }

            cliEntries.TryGetValue(link.SessionId, out CliConversationEntry? cliInfo);
            desktopEntries.TryGetValue(link.SessionId, out DesktopConversationEntry? desktopInfo);
            bool hasActiveRun = activeTurns.TryGetValue(link.SessionId, out ActiveCliTurn? turn) && !turn.IsCompleted;
            bool isRunning = hasActiveRun ||
                             string.Equals(cliInfo?.Status, "running", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(cliInfo?.Status, "active", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(desktopInfo?.RunState, "RUN_STATE_RUNNING", StringComparison.OrdinalIgnoreCase);

            summaries.Add(new BridgedSessionSummary(
                SessionId: link.SessionId,
                ProviderId: ProviderId,
                ProviderDisplayName: desktopInfo is not null ? "Antigravity Desktop" : "Antigravity CLI",
                ProjectId: link.ProjectId,
                Title: link.CustomTitle ?? desktopInfo?.Title ?? cliInfo?.Title ?? $"Antigravity · {link.ProjectId}",
                RunState: isRunning ? BridgedRunState.Running : BridgedRunState.Idle,
                Source: link.Source,
                CanSendPrompt: true,
                CanStop: hasActiveRun,
                CreatedAtUtc: link.CreatedAtUtc,
                LastActivityUtc: desktopInfo?.UpdateTimeUtc ?? cliInfo?.ModifiedUtc ?? link.CreatedAtUtc,
                ItemCount: 0,
                LastPreview: null));
        }

        return summaries;
    }

    /// <inheritdoc />
    public async ValueTask<BridgedSessionSummary?> GetSessionAsync(
        string sessionId,
        IReadOnlyList<RegisteredProject> projects,
        CancellationToken cancellationToken)
    {
        if (!IsValidSessionId(sessionId))
        {
            return null;
        }

        IReadOnlyDictionary<string, CliConversationEntry> cliEntries =
            await GetCliConversationMapAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyDictionary<string, DesktopConversationEntry> desktopEntries =
            await GetDesktopConversationMapAsync(cancellationToken).ConfigureAwait(false);
        cliEntries.TryGetValue(sessionId, out CliConversationEntry? cliInfo);
        desktopEntries.TryGetValue(sessionId, out DesktopConversationEntry? desktopInfo);

        (string transcriptPath, string surfaceName)? located = LocateExistingTranscript(sessionId);
        if (located is not null)
        {
            ParsedAntigravityTranscript parsed = ParseCached(sessionId, located.Value.transcriptPath, projects);
            return BuildSummary(parsed, located.Value.transcriptPath, located.Value.surfaceName, cliInfo, desktopInfo);
        }

        BridgedSessionLink? link = metadataStore.TryGetCached(sessionId);
        if (link is not null && string.Equals(link.ProviderId, ProviderId, StringComparison.OrdinalIgnoreCase))
        {
            bool hasActiveRun = activeTurns.TryGetValue(sessionId, out ActiveCliTurn? turn) && !turn.IsCompleted;
            return new BridgedSessionSummary(
                SessionId: sessionId,
                ProviderId: ProviderId,
                ProviderDisplayName: desktopInfo is not null ? "Antigravity Desktop" : "Antigravity CLI",
                ProjectId: link.ProjectId,
                Title: link.CustomTitle ?? desktopInfo?.Title ?? cliInfo?.Title ?? $"Antigravity · {link.ProjectId}",
                RunState: hasActiveRun ? BridgedRunState.Running : BridgedRunState.Idle,
                Source: link.Source,
                CanSendPrompt: true,
                CanStop: hasActiveRun,
                CreatedAtUtc: link.CreatedAtUtc,
                LastActivityUtc: desktopInfo?.UpdateTimeUtc ?? cliInfo?.ModifiedUtc ?? link.CreatedAtUtc,
                ItemCount: 0);
        }

        return null;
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

        IReadOnlyDictionary<string, CliConversationEntry> cliEntries =
            await GetCliConversationMapAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyDictionary<string, DesktopConversationEntry> desktopEntries =
            await GetDesktopConversationMapAsync(cancellationToken).ConfigureAwait(false);
        cliEntries.TryGetValue(sessionId, out CliConversationEntry? cliInfo);
        desktopEntries.TryGetValue(sessionId, out DesktopConversationEntry? desktopInfo);

        (string transcriptPath, string surfaceName)? located = LocateExistingTranscript(sessionId);
        if (located is null)
        {
            BridgedSessionSummary? fallback = await GetSessionAsync(sessionId, projects, cancellationToken).ConfigureAwait(false);
            return fallback is null
                ? null
                : new BridgedSessionHistoryPage(fallback, [], HasMore: false, TotalCount: 0, []);
        }

        ParsedAntigravityTranscript parsed = ParseCached(sessionId, located.Value.transcriptPath, projects);
        BridgedSessionSummary summary = BuildSummary(parsed, located.Value.transcriptPath, located.Value.surfaceName, cliInfo, desktopInfo);
        IReadOnlyList<ChatTranscriptItem> all = parsed.Items;

        IEnumerable<ChatTranscriptItem> filtered = all;
        if (afterSequence.HasValue)
        {
            filtered = filtered.Where(i => i.Sequence > afterSequence.Value);
        }

        if (beforeSequence.HasValue)
        {
            filtered = filtered.Where(i => i.Sequence < beforeSequence.Value);
        }

        List<ChatTranscriptItem> filteredList = filtered.ToList();
        bool hasMore;
        List<ChatTranscriptItem> pageItems;

        if (afterSequence.HasValue)
        {
            hasMore = filteredList.Count > limit;
            pageItems = filteredList.Take(limit).ToList();
        }
        else
        {
            hasMore = filteredList.Count > limit;
            pageItems = filteredList.Count > limit
                ? filteredList.GetRange(filteredList.Count - limit, limit)
                : filteredList;
        }

        return new BridgedSessionHistoryPage(summary, pageItems, hasMore, all.Count, []);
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

        var tailer = new TranscriptLiveTailer(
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

        // Prefer documented Antigravity Desktop ConversationService when available so new sessions appear in Desktop 2.0 on PC!
        if (HasDesktopConversationService)
        {
            BridgedSessionSummary? desktopCreated = await TryCreateDesktopConversationAsync(request, project, cancellationToken).ConfigureAwait(false);
            if (desktopCreated is not null)
            {
                return desktopCreated;
            }
        }

        var psi = BuildCliProcessStartInfo(
            project.WorkingDirectory,
            resumeSessionId: null,
            model: request.Model,
            mode: request.Mode);

        var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException("Failed to launch Antigravity CLI to create a new session.");
        }

        var initTcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var cts = new CancellationTokenSource();
        var turn = new ActiveCliTurn(process, cts, initTcs);
        turn.PumpTask = Task.Run(() => PumpCliTurnAsync(turn, initialSessionId: null, cancellationToken: cts.Token), CancellationToken.None);

        // Wait up to 8 seconds for Antigravity's init event with the canonical native conversation UUID.
        string? nativeId = null;
        using var initTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        initTimeout.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            nativeId = await initTcs.Task.WaitAsync(initTimeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Fallback ID if CLI didn't emit init before timeout.
        }

        string sessionId = !string.IsNullOrWhiteSpace(nativeId) && IsValidSessionId(nativeId!)
            ? nativeId!
            : Guid.NewGuid().ToString("D");

        turn.SessionId = sessionId;
        activeTurns[sessionId] = turn;

        DateTimeOffset now = timeProvider.GetUtcNow();
        bool hasInitialPrompt = !string.IsNullOrWhiteSpace(request.InitialPrompt);
        if (hasInitialPrompt)
        {
            await SendUserTurnToProcessAsync(turn, request.InitialPrompt!, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            // No prompt yet -> close stdin cleanly so the empty conversation stays saved and idle.
            turn.CloseStdinSafe();
        }

        string title = !string.IsNullOrWhiteSpace(request.Title)
            ? request.Title!.Trim()
            : hasInitialPrompt
                ? TruncateSingleLine(request.InitialPrompt!, 80)
                : $"Antigravity · {project.DisplayName ?? project.ProjectId}";

        return new BridgedSessionSummary(
            SessionId: sessionId,
            ProviderId: ProviderId,
            ProviderDisplayName: DisplayName,
            ProjectId: project.ProjectId,
            Title: title,
            RunState: hasInitialPrompt ? BridgedRunState.Running : BridgedRunState.Idle,
            Source: "freerein",
            CanSendPrompt: true,
            CanStop: hasInitialPrompt,
            CreatedAtUtc: now,
            LastActivityUtc: now,
            ItemCount: 0,
            LastPreview: hasInitialPrompt ? TruncateSingleLine(request.InitialPrompt!, 120) : null);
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

        // Reuse an already-running FreeRein CLI turn if idle-ready, otherwise launch `agy --conversation <id>`.
        if (activeTurns.TryGetValue(sessionId, out ActiveCliTurn? existing) && !existing.IsCompleted && !existing.Process.HasExited)
        {
            return await SendUserTurnToProcessAsync(existing, text, cancellationToken).ConfigureAwait(false);
        }

        var psi = BuildCliProcessStartInfo(
            project.WorkingDirectory,
            resumeSessionId: sessionId,
            model: null,
            mode: null);

        var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        if (!process.Start())
        {
            process.Dispose();
            return false;
        }

        var cts = new CancellationTokenSource();
        var turn = new ActiveCliTurn(process, cts, initTcs: null) { SessionId = sessionId };
        activeTurns[sessionId] = turn;
        turn.PumpTask = Task.Run(() => PumpCliTurnAsync(turn, sessionId, cts.Token), CancellationToken.None);

        bool sent = await SendUserTurnToProcessAsync(turn, text, cancellationToken).ConfigureAwait(false);
        if (sent)
        {
            // Close stdin after delivering the single turn so agy exits cleanly once the turn finishes.
            turn.CloseStdinSafe();
        }

        return sent;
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
        cliListLock.Dispose();
        desktopListLock.Dispose();
        desktopHttp.Dispose();
    }

    /// <summary>Parses the tabular output of <c>agy conversations list</c> into structured entries.</summary>
    public static IReadOnlyDictionary<string, CliConversationEntry> ParseCliConversationsListOutput(string output)
    {
        Dictionary<string, CliConversationEntry> map = new(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(output))
        {
            return map;
        }

        foreach (string rawLine in output.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            Match m = CliListRowRegex().Match(rawLine);
            if (!m.Success)
            {
                continue;
            }

            string id = m.Groups["id"].Value.Trim();
            string status = m.Groups["status"].Value.Trim().ToLowerInvariant();
            string title = m.Groups["title"].Value.Trim();
            DateTimeOffset? modified = DateTimeOffset.TryParseExact(
                m.Groups["modified"].Value.Trim(),
                "yyyy-MM-dd HH:mm",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeLocal,
                out DateTimeOffset dt)
                ? dt.ToUniversalTime()
                : null;

            map[id] = new CliConversationEntry(id, status, title, modified);
        }

        return map;
    }

    /// <summary>Builds a safe <see cref="ProcessStartInfo"/> for <c>agy</c> (always <c>UseShellExecute = false</c>).</summary>
    internal ProcessStartInfo BuildCliProcessStartInfo(
        string workingDirectory,
        string? resumeSessionId,
        string? model,
        string? mode)
    {
        var psi = new ProcessStartInfo
        {
            FileName = executablePath,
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

        if (options.BaseProcessArguments is not null)
        {
            foreach (string arg in options.BaseProcessArguments)
            {
                psi.ArgumentList.Add(arg);
            }
        }

        psi.ArgumentList.Add("--input-format");
        psi.ArgumentList.Add("stream-json");
        psi.ArgumentList.Add("--output-format");
        psi.ArgumentList.Add("stream-json");

        if (!string.IsNullOrWhiteSpace(resumeSessionId))
        {
            if (!IsValidSessionId(resumeSessionId))
            {
                throw new ArgumentException("Invalid conversation identifier.", nameof(resumeSessionId));
            }

            psi.ArgumentList.Add("--conversation");
            psi.ArgumentList.Add(resumeSessionId);
        }

        if (!string.IsNullOrWhiteSpace(mode) && mode is "plan" or "accept-edits" or "auto")
        {
            psi.ArgumentList.Add("--mode");
            psi.ArgumentList.Add(mode);
        }

        if (!string.IsNullOrWhiteSpace(model) && SafeAgentArgumentBuilder.IsSafeIdentifier(model, maxLength: 64))
        {
            psi.ArgumentList.Add("--model");
            psi.ArgumentList.Add(model);
        }

        return psi;
    }

    internal static string BuildTranscriptPath(string brainDir, string sessionId) =>
        Path.Combine(brainDir, sessionId, ".system_generated", "logs", "transcript.jsonl");

    internal (string TranscriptPath, string SurfaceName)? LocateExistingTranscript(string sessionId)
    {
        foreach ((string brainDir, string surfaceName) in brainRoots)
        {
            string candidate = BuildTranscriptPath(brainDir, sessionId);
            if (File.Exists(candidate))
            {
                return (candidate, surfaceName);
            }
        }

        return null;
    }

    private static List<(string BrainDir, string SurfaceName)> BuildBrainRoots(AntigravityBridgeOptions opts)
    {
        List<(string BrainDir, string SurfaceName)> roots = [];
        HashSet<string> seen = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

        void AddRoot(string dir, string label)
        {
            if (string.IsNullOrWhiteSpace(dir))
            {
                return;
            }

            string full = Path.GetFullPath(dir);
            if (seen.Add(full))
            {
                roots.Add((full, label));
            }
        }

        AddRoot(opts.BrainDirectory, InferSurfaceLabel(opts.BrainDirectory));

        if (opts.AdditionalBrainDirectories is not null)
        {
            foreach (string extra in opts.AdditionalBrainDirectories)
            {
                AddRoot(extra, InferSurfaceLabel(extra));
            }
        }
        else
        {
            string defaultDesktop = Path.GetFullPath(new AntigravityBridgeOptions().BrainDirectory);
            if (string.Equals(Path.GetFullPath(opts.BrainDirectory), defaultDesktop, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            {
                string userGemini = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".gemini");
                AddRoot(Path.Combine(userGemini, "antigravity-cli", "brain"), "Antigravity CLI");
                AddRoot(Path.Combine(userGemini, "antigravity-ide", "brain"), "Antigravity IDE");
            }
        }

        return roots;
    }

    private static string InferSurfaceLabel(string brainDir)
    {
        string normalized = brainDir.Replace('\\', '/');
        if (normalized.Contains("antigravity-cli", StringComparison.OrdinalIgnoreCase))
        {
            return "Antigravity CLI";
        }

        if (normalized.Contains("antigravity-ide", StringComparison.OrdinalIgnoreCase))
        {
            return "Antigravity IDE";
        }

        return "Antigravity Desktop";
    }

    internal ParsedAntigravityTranscript ParseCached(
        string sessionId,
        string transcriptPath,
        IReadOnlyList<RegisteredProject> projects)
    {
        var fi = new FileInfo(transcriptPath);
        long length = fi.Exists ? fi.Length : 0;
        DateTime lastWrite = fi.Exists ? fi.LastWriteTimeUtc : DateTime.MinValue;
        string projectsFingerprint = ComputeProjectsFingerprint(projects);

        if (parseCache.TryGetValue(sessionId, out CachedParse? cached) &&
            cached.FileLength == length &&
            cached.LastWriteUtc == lastWrite &&
            string.Equals(cached.ProjectsFingerprint, projectsFingerprint, StringComparison.Ordinal))
        {
            return cached.Transcript;
        }

        ParsedAntigravityTranscript parsed = AntigravityTranscriptParser.ParseFile(sessionId, transcriptPath, projects);
        parseCache[sessionId] = new CachedParse(length, lastWrite, projectsFingerprint, parsed);
        return parsed;
    }

    internal BridgedSessionSummary BuildSummary(
        ParsedAntigravityTranscript parsed,
        string transcriptPath,
        string surfaceName,
        CliConversationEntry? cliInfo,
        DesktopConversationEntry? desktopInfo = null)
    {
        BridgedSessionLink? persisted = metadataStore.TryGetCached(parsed.SessionId);
        string? projectId = persisted?.ProjectId ?? parsed.MatchedProjectId;
        bool hasActiveFreeReinTurn = activeTurns.TryGetValue(parsed.SessionId, out ActiveCliTurn? turn) && !turn.IsCompleted;
        bool cliSaysRunning = string.Equals(cliInfo?.Status, "running", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(cliInfo?.Status, "active", StringComparison.OrdinalIgnoreCase);
        bool cliSaysIdle = string.Equals(cliInfo?.Status, "idle", StringComparison.OrdinalIgnoreCase);
        bool desktopSaysRunning = string.Equals(desktopInfo?.RunState, "RUN_STATE_RUNNING", StringComparison.OrdinalIgnoreCase);
        bool desktopSaysIdle = string.Equals(desktopInfo?.RunState, "RUN_STATE_IDLE", StringComparison.OrdinalIgnoreCase);

        DateTimeOffset latestWriteUtc = File.Exists(transcriptPath)
            ? new DateTimeOffset(File.GetLastWriteTimeUtc(transcriptPath), TimeSpan.Zero)
            : parsed.LastActivityUtc;
        DateTimeOffset effectiveActivityUtc = latestWriteUtc > parsed.LastActivityUtc ? latestWriteUtc : parsed.LastActivityUtc;
        TimeSpan age = timeProvider.GetUtcNow() - effectiveActivityUtc;
        bool recentlyActive = age <= TimeSpan.FromMinutes(2);

        string runState;
        if (hasActiveFreeReinTurn || cliSaysRunning || desktopSaysRunning)
        {
            runState = BridgedRunState.Running;
        }
        else if (cliSaysIdle || desktopSaysIdle)
        {
            // Trust Antigravity's authoritative idle state unless transcript was written in the last few seconds mid-turn.
            runState = age <= TimeSpan.FromSeconds(10) && string.Equals(parsed.RunState, BridgedRunState.Running, StringComparison.Ordinal)
                ? BridgedRunState.Running
                : BridgedRunState.Idle;
        }
        else
        {
            runState = recentlyActive && string.Equals(parsed.RunState, BridgedRunState.Running, StringComparison.Ordinal)
                ? BridgedRunState.Running
                : BridgedRunState.Idle;
        }

        string title = persisted?.CustomTitle
            ?? (!string.IsNullOrWhiteSpace(desktopInfo?.Title) ? desktopInfo!.Title : null)
            ?? (!string.IsNullOrWhiteSpace(cliInfo?.Title) ? cliInfo!.Title : null)
            ?? parsed.InferredTitle
            ?? $"Antigravity · {ShortId(parsed.SessionId)}";

        return new BridgedSessionSummary(
            SessionId: parsed.SessionId,
            ProviderId: ProviderId,
            ProviderDisplayName: surfaceName,
            ProjectId: projectId,
            Title: title,
            RunState: runState,
            Source: persisted?.Source ?? "external",
            CanSendPrompt: true,
            CanStop: hasActiveFreeReinTurn,
            CreatedAtUtc: parsed.CreatedAtUtc,
            LastActivityUtc: effectiveActivityUtc,
            ItemCount: parsed.Items.Count,
            LastPreview: parsed.LastPreview);
    }

    private async ValueTask<BridgedSessionSummary?> TryCreateDesktopConversationAsync(
        CreateBridgedSessionRequest request,
        RegisteredProject project,
        CancellationToken ct)
    {
        if (!HasDesktopConversationService)
        {
            return null;
        }

        string? desktopProjectId = desktopProjectByRegisteredProject.TryGetValue(project.ProjectId, out string? mapped)
            ? mapped
            : defaultDesktopProjectId;

        try
        {
            Dictionary<string, object> body = [];
            if (!string.IsNullOrWhiteSpace(desktopProjectId))
            {
                body["projectId"] = desktopProjectId;
            }

            if (!string.IsNullOrWhiteSpace(request.Title))
            {
                body["title"] = request.Title.Trim();
            }

            if (!string.IsNullOrWhiteSpace(request.Model))
            {
                body["model"] = request.Model.Trim();
            }

            bool hasPrompt = !string.IsNullOrWhiteSpace(request.InitialPrompt);
            if (hasPrompt)
            {
                body["prompt"] = new[] { new { text = request.InitialPrompt } };
            }

            using var reqMsg = CreateConversationServiceRequest("CreateConversation", body);
            using HttpResponseMessage resp = await desktopHttp.SendAsync(reqMsg, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return null;
            }

            string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using JsonDocument doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("conversation", out JsonElement convEl) ||
                !convEl.TryGetProperty("id", out JsonElement idEl) ||
                idEl.ValueKind != JsonValueKind.String ||
                string.IsNullOrWhiteSpace(idEl.GetString()))
            {
                return null;
            }

            string sessionId = idEl.GetString()!;
            DateTimeOffset now = timeProvider.GetUtcNow();
            string title = !string.IsNullOrWhiteSpace(request.Title)
                ? request.Title.Trim()
                : hasPrompt
                    ? TruncateSingleLine(request.InitialPrompt!, 80)
                    : $"Antigravity · {project.DisplayName ?? project.ProjectId}";

            return new BridgedSessionSummary(
                SessionId: sessionId,
                ProviderId: ProviderId,
                ProviderDisplayName: "Antigravity Desktop",
                ProjectId: project.ProjectId,
                Title: title,
                RunState: hasPrompt ? BridgedRunState.Running : BridgedRunState.Idle,
                Source: "freerein",
                CanSendPrompt: true,
                CanStop: false,
                CreatedAtUtc: now,
                LastActivityUtc: now,
                ItemCount: 0,
                LastPreview: hasPrompt ? TruncateSingleLine(request.InitialPrompt!, 120) : null);
        }
        catch
        {
            return null;
        }
    }

    private async ValueTask<IReadOnlyDictionary<string, DesktopConversationEntry>> GetDesktopConversationMapAsync(CancellationToken ct)
    {
        if (!HasDesktopConversationService)
        {
            return desktopListCache;
        }

        if (timeProvider.GetUtcNow() - desktopListFetchedAtUtc < CliListCacheTtl)
        {
            return desktopListCache;
        }

        await desktopListLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (timeProvider.GetUtcNow() - desktopListFetchedAtUtc < CliListCacheTtl)
            {
                return desktopListCache;
            }

            using var reqMsg = CreateConversationServiceRequest("ListConversations", new { pageSize = 100, includeArchived = false });
            using HttpResponseMessage resp = await desktopHttp.SendAsync(reqMsg, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                using JsonDocument doc = JsonDocument.Parse(json);
                var map = new Dictionary<string, DesktopConversationEntry>(StringComparer.Ordinal);
                if (doc.RootElement.TryGetProperty("conversations", out JsonElement listEl) && listEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement conv in listEl.EnumerateArray())
                    {
                        if (!conv.TryGetProperty("id", out JsonElement idEl) || idEl.ValueKind != JsonValueKind.String)
                        {
                            continue;
                        }

                        string id = idEl.GetString()!;
                        string? desktopProj = conv.TryGetProperty("metadata", out JsonElement meta) &&
                                              meta.TryGetProperty("projectId", out JsonElement pidEl) &&
                                              pidEl.ValueKind == JsonValueKind.String
                            ? pidEl.GetString()
                            : null;
                        string? title = conv.TryGetProperty("annotations", out JsonElement ann) &&
                                        ann.TryGetProperty("title", out JsonElement titleEl) &&
                                        titleEl.ValueKind == JsonValueKind.String
                            ? titleEl.GetString()
                            : null;
                        string? runState = conv.TryGetProperty("state", out JsonElement st) &&
                                           st.TryGetProperty("runState", out JsonElement rsEl) &&
                                           rsEl.ValueKind == JsonValueKind.String
                            ? rsEl.GetString()
                            : null;
                        DateTimeOffset? updateTime = conv.TryGetProperty("state", out JsonElement st2) &&
                                                     st2.TryGetProperty("updateTime", out JsonElement utEl) &&
                                                     utEl.ValueKind == JsonValueKind.String &&
                                                     DateTimeOffset.TryParse(utEl.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset parsedDt)
                            ? parsedDt.ToUniversalTime()
                            : null;
                        map[id] = new DesktopConversationEntry(id, desktopProj, title, runState, updateTime);
                    }
                }

                desktopListCache = map;
            }
        }
        catch
        {
            // Keep last known cache if ConversationService is temporarily unreachable.
        }
        finally
        {
            desktopListFetchedAtUtc = timeProvider.GetUtcNow();
            desktopListLock.Release();
        }

        return desktopListCache;
    }

    private HttpRequestMessage CreateConversationServiceRequest(string method, object body)
    {
        string json = JsonSerializer.Serialize(body);
        var req = new HttpRequestMessage(HttpMethod.Post, $"http://{lsAddress}/product.v1.ConversationService/{method}")
        {
            Content = new StringContent(json, Utf8NoBom, "application/json"),
        };
        req.Headers.Add("Connect-Protocol-Version", "1");
        req.Headers.Add("x-antigravity-csrf-token", lsCsrfToken!);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return req;
    }

    private async ValueTask<IReadOnlyDictionary<string, CliConversationEntry>> GetCliConversationMapAsync(CancellationToken ct)
    {
        if (!options.EnableCliConversationList)
        {
            return cliListCache;
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        if (now - cliListFetchedAtUtc < CliListCacheTtl)
        {
            return cliListCache;
        }

        await cliListLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (timeProvider.GetUtcNow() - cliListFetchedAtUtc < CliListCacheTtl)
            {
                return cliListCache;
            }

            (bool found, _) = CliExecutableLocator.Probe(executablePath);
            if (!found)
            {
                cliListFetchedAtUtc = timeProvider.GetUtcNow();
                return cliListCache;
            }

            var psi = new ProcessStartInfo
            {
                FileName = executablePath,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
                CreateNoWindow = true,
            };

            if (options.BaseProcessArguments is not null)
            {
                foreach (string arg in options.BaseProcessArguments)
                {
                    psi.ArgumentList.Add(arg);
                }
            }

            psi.ArgumentList.Add("conversations");
            psi.ArgumentList.Add("list");
            psi.ArgumentList.Add("--limit");
            psi.ArgumentList.Add("0");
            psi.ArgumentList.Add("--sort");
            psi.ArgumentList.Add("age");

            using var process = new Process { StartInfo = psi };
            if (!process.Start())
            {
                cliListFetchedAtUtc = timeProvider.GetUtcNow();
                return cliListCache;
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                string stdout = await process.StandardOutput.ReadToEndAsync(timeoutCts.Token).ConfigureAwait(false);
                await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                cliListCache = ParseCliConversationsListOutput(stdout);
            }
            catch
            {
                try
                {
                    if (!process.HasExited)
                    {
                        process.Kill(entireProcessTree: true);
                    }
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }

            cliListFetchedAtUtc = timeProvider.GetUtcNow();
            return cliListCache;
        }
        finally
        {
            cliListLock.Release();
        }
    }

    private static async ValueTask<bool> SendUserTurnToProcessAsync(ActiveCliTurn turn, string text, CancellationToken ct)
    {
        string ndjson = $"{{\"event\":\"user\",\"message\":{{\"role\":\"user\",\"content\":{JsonSerializer.Serialize(text)}}}}}";
        await turn.StdinLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (turn.Process.HasExited)
            {
                return false;
            }

            await turn.Process.StandardInput.WriteLineAsync(ndjson.AsMemory(), ct).ConfigureAwait(false);
            await turn.Process.StandardInput.FlushAsync(ct).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            turn.StdinLock.Release();
        }
    }

    private async Task PumpCliTurnAsync(ActiveCliTurn turn, string? initialSessionId, CancellationToken cancellationToken)
    {
        try
        {
            Task stderrDrain = Task.Run(async () =>
            {
                try
                {
                    while (!cancellationToken.IsCancellationRequested &&
                           await turn.Process.StandardError.ReadLineAsync(cancellationToken).ConfigureAwait(false) is not null)
                    {
                    }
                }
                catch
                {
                    // Ignore shutdown races.
                }
            }, CancellationToken.None);

            while (!cancellationToken.IsCancellationRequested)
            {
                string? line = await turn.Process.StandardOutput.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                try
                {
                    using JsonDocument doc = JsonDocument.Parse(line);
                    JsonElement root = doc.RootElement;
                    if (root.ValueKind == JsonValueKind.Object &&
                        root.TryGetProperty("event", out JsonElement evEl) &&
                        evEl.ValueKind == JsonValueKind.String)
                    {
                        string? ev = evEl.GetString();
                        if (string.Equals(ev, "init", StringComparison.Ordinal) &&
                            root.TryGetProperty("conversation_id", out JsonElement cidEl) &&
                            cidEl.ValueKind == JsonValueKind.String)
                        {
                            turn.InitTcs?.TrySetResult(cidEl.GetString());
                        }
                        else if (string.Equals(ev, "result", StringComparison.Ordinal))
                        {
                            turn.IsCompleted = true;
                        }
                    }
                }
                catch (JsonException)
                {
                    // Ignore non-JSON CLI lines.
                }
            }

            await stderrDrain.ConfigureAwait(false);
            await turn.Process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Stopped cleanly.
        }
        finally
        {
            turn.IsCompleted = true;
            turn.InitTcs?.TrySetResult(null);
            string? sid = turn.SessionId ?? initialSessionId;
            if (!string.IsNullOrWhiteSpace(sid))
            {
                activeTurns.TryRemove(new KeyValuePair<string, ActiveCliTurn>(sid, turn));
            }
        }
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
            // Ignore race on exit.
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
        turn.StdinLock.Dispose();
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

    [GeneratedRegex(@"^(?<id>[A-Za-z0-9\-_]{8,128})\s+[0-9.]+\s+[KMG]?B\s+(?<modified>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})\s+(?<status>\S+)\s+(?<title>.*)$", RegexOptions.Compiled)]
    private static partial Regex CliListRowRegex();

    /// <summary>One row parsed from <c>agy conversations list</c>.</summary>
    public sealed record CliConversationEntry(string SessionId, string Status, string Title, DateTimeOffset? ModifiedUtc);

    /// <summary>One entry returned by Antigravity Desktop's documented <c>ConversationService.ListConversations</c>.</summary>
    public sealed record DesktopConversationEntry(
        string SessionId,
        string? DesktopProjectId,
        string? Title,
        string? RunState,
        DateTimeOffset? UpdateTimeUtc);

    private sealed record CachedParse(
        long FileLength,
        DateTime LastWriteUtc,
        string ProjectsFingerprint,
        ParsedAntigravityTranscript Transcript);

    private sealed class ActiveCliTurn(Process process, CancellationTokenSource cts, TaskCompletionSource<string?>? initTcs)
    {
        public Process Process { get; } = process;
        public CancellationTokenSource Cts { get; } = cts;
        public TaskCompletionSource<string?>? InitTcs { get; } = initTcs;
        public SemaphoreSlim StdinLock { get; } = new(1, 1);
        public string? SessionId { get; set; }
        public Task? PumpTask { get; set; }
        public volatile bool IsCompleted;

        public void CloseStdinSafe()
        {
            try
            {
                if (!Process.HasExited)
                {
                    Process.StandardInput.Close();
                }
            }
            catch
            {
                // Best effort.
            }
        }
    }

    private sealed class TranscriptLiveTailer(
        AntigravitySessionBridgeProvider owner,
        string sessionId,
        IReadOnlyList<RegisteredProject> projects,
        TimeSpan pollInterval,
        Func<ChatTranscriptItem, string, ValueTask> onItem,
        Func<BridgedSessionSummary, ValueTask> onSessionUpdated) : ISessionLiveSubscription
    {
        private readonly CancellationTokenSource cts = new();
        private readonly Dictionary<string, ChatTranscriptItem> emitted = new(StringComparer.Ordinal);
        private string? resolvedTranscriptPath;
        private string resolvedSurfaceName = "Antigravity Desktop";
        private FileSystemWatcher? watcher;
        private Task? loopTask;
        private string? lastRunState;
        private int lastItemCount = -1;
        private long lastFileLength = -1;
        private DateTime lastFileWriteUtc = DateTime.MinValue;
        private readonly SemaphoreSlim wakeSignal = new(0, 1);

        public string SessionId => sessionId;

        public void Start()
        {
            // Seed snapshot from current file so live tailer only emits deltas after subscribe.
            (string path, string surface)? located = owner.LocateExistingTranscript(sessionId);
            if (located is not null)
            {
                resolvedTranscriptPath = located.Value.path;
                resolvedSurfaceName = located.Value.surface;
                var fi = new FileInfo(resolvedTranscriptPath);
                lastFileLength = fi.Length;
                lastFileWriteUtc = fi.LastWriteTimeUtc;
                ParsedAntigravityTranscript initial = owner.ParseCached(sessionId, resolvedTranscriptPath, projects);
                foreach (ChatTranscriptItem item in initial.Items)
                {
                    emitted[item.Id] = item;
                }

                BridgedSessionSummary initialSummary = owner.BuildSummary(initial, resolvedTranscriptPath, resolvedSurfaceName, cliInfo: null);
                lastRunState = initialSummary.RunState;
                lastItemCount = initialSummary.ItemCount;
            }

            TryAttachWatcher();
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

        private void TryAttachWatcher()
        {
            if (string.IsNullOrWhiteSpace(resolvedTranscriptPath))
            {
                (string path, string surface)? located = owner.LocateExistingTranscript(sessionId);
                if (located is null)
                {
                    return;
                }

                resolvedTranscriptPath = located.Value.path;
                resolvedSurfaceName = located.Value.surface;
            }

            string? dir = Path.GetDirectoryName(resolvedTranscriptPath);
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            {
                return;
            }

            try
            {
                watcher = new FileSystemWatcher(dir, Path.GetFileName(resolvedTranscriptPath))
                {
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime | NotifyFilters.FileName,
                    EnableRaisingEvents = true,
                };
                watcher.Changed += (_, _) => SignalWake();
                watcher.Created += (_, _) => SignalWake();
                watcher.Renamed += (_, _) => SignalWake();
            }
            catch
            {
                // Fallback timer polling continues cleanly if FileSystemWatcher cannot attach.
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

                if (watcher is null)
                {
                    TryAttachWatcher();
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
            bool activeFreeReinTurn = owner.activeTurns.TryGetValue(sessionId, out ActiveCliTurn? turn) && !turn.IsCompleted;
            if (string.IsNullOrWhiteSpace(resolvedTranscriptPath) || !File.Exists(resolvedTranscriptPath))
            {
                (string path, string surface)? located = owner.LocateExistingTranscript(sessionId);
                if (located is not null)
                {
                    resolvedTranscriptPath = located.Value.path;
                    resolvedSurfaceName = located.Value.surface;
                    TryAttachWatcher();
                }
                else
                {
                    if (!activeFreeReinTurn && string.Equals(lastRunState, BridgedRunState.Running, StringComparison.Ordinal))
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
            }

            var fi = new FileInfo(resolvedTranscriptPath);
            bool fileChanged = fi.Length != lastFileLength || fi.LastWriteTimeUtc != lastFileWriteUtc;

            if (!fileChanged &&
                ((activeFreeReinTurn && string.Equals(lastRunState, BridgedRunState.Running, StringComparison.Ordinal)) ||
                 (!activeFreeReinTurn && string.Equals(lastRunState, BridgedRunState.Idle, StringComparison.Ordinal))))
            {
                return;
            }

            ParsedAntigravityTranscript parsed = owner.ParseCached(sessionId, resolvedTranscriptPath, projects);
            BridgedSessionSummary summary = owner.BuildSummary(parsed, resolvedTranscriptPath, resolvedSurfaceName, cliInfo: null);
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

using System.Collections.Concurrent;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;

namespace FreeRein.Companion.Bridge;

/// <summary>
/// Central provider-agnostic orchestrator for discovering local PC agent sessions, managing shared live
/// transcript tail subscriptions per session, enforcing Smart Prompt Queueing when sessions are mid-turn,
/// and streaming updates to subscribed Mobile peers over <see cref="PeerStreamBridge"/>.
/// </summary>
public sealed class SessionBridgeCoordinator : IAsyncDisposable
{
    private readonly ProjectRegistry projectRegistry;
    private readonly PeerStreamBridge streamBridge;
    private readonly BridgedSessionMetadataStore metadataStore;
    private readonly SessionPromptScheduler promptQueue;
    private readonly ConcurrentDictionary<string, ISessionBridgeProvider> providers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, ISessionBridgeProvider> aliases = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SessionRuntimeRecord> sessionCache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ActiveMirror> activeMirrors = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim mirrorLock = new(1, 1);
    private bool disposed;

    /// <summary>Creates a session bridge coordinator.</summary>
    public SessionBridgeCoordinator(
        ProjectRegistry projectRegistry,
        PeerStreamBridge streamBridge,
        BridgedSessionMetadataStore metadataStore,
        SessionPromptScheduler? promptQueue = null)
    {
        ArgumentNullException.ThrowIfNull(projectRegistry);
        ArgumentNullException.ThrowIfNull(streamBridge);
        ArgumentNullException.ThrowIfNull(metadataStore);

        this.projectRegistry = projectRegistry;
        this.streamBridge = streamBridge;
        this.metadataStore = metadataStore;
        this.promptQueue = promptQueue ?? new SessionPromptScheduler();

        // Seed cache from persisted metadata links so policy resolution works immediately on restart.
        foreach (BridgedSessionLink link in metadataStore.ListCached())
        {
            sessionCache[link.SessionId] = new SessionRuntimeRecord(link.ProviderId, link.ProjectId, BridgedRunState.Idle);
        }
    }

    /// <summary>Registers a session bridge provider and its aliases.</summary>
    public void RegisterProvider(ISessionBridgeProvider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        providers[provider.ProviderId] = provider;
        foreach (string alias in provider.Aliases)
        {
            if (!string.IsNullOrWhiteSpace(alias))
            {
                aliases[alias] = provider;
            }
        }
    }

    /// <summary>Looks up a provider by canonical ID or alias.</summary>
    public bool TryGetProvider(string idOrAlias, out ISessionBridgeProvider? provider) =>
        providers.TryGetValue(idOrAlias, out provider) || aliases.TryGetValue(idOrAlias, out provider);

    /// <summary>Returns capability profiles for all registered bridge providers.</summary>
    public IReadOnlyList<BridgeProviderInfo> ListProviders() =>
        providers.Values
            .Select(p => p.GetProviderInfo())
            .OrderBy(p => p.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToArray();

    /// <summary>Fast synchronous lookup of the approved <c>projectId</c> owning <paramref name="sessionId"/>, for <c>AuthorizedMessageRouter</c>.</summary>
    public string? ResolveProjectId(string sessionId)
    {
        if (sessionCache.TryGetValue(sessionId, out SessionRuntimeRecord? rec) && !string.IsNullOrWhiteSpace(rec.ProjectId))
        {
            return rec.ProjectId;
        }

        return metadataStore.TryGetCached(sessionId)?.ProjectId;
    }

    /// <summary>Whether <paramref name="sessionId"/> is tracked by any registered bridge provider.</summary>
    public bool IsKnownBridgedSession(string sessionId) =>
        sessionCache.ContainsKey(sessionId) || metadataStore.TryGetCached(sessionId) is not null;

    /// <summary>Returns the number of Mobile peers currently mirroring <paramref name="sessionId"/>.</summary>
    public int GetSubscribedPeerCount(string sessionId)
    {
        if (!activeMirrors.TryGetValue(sessionId, out ActiveMirror? mirror))
        {
            return 0;
        }

        lock (mirror.PeersGate)
        {
            return mirror.Peers.Count;
        }
    }

    /// <summary>
    /// Discovers sessions across all registered providers, optionally filtered by <paramref name="projectIdFilter"/>,
    /// <paramref name="providerIdFilter"/>, and a peer's <paramref name="allowedProjects"/> allowlist.
    /// </summary>
    public async ValueTask<IReadOnlyList<BridgedSessionSummary>> DiscoverSessionsAsync(
        string? projectIdFilter = null,
        string? providerIdFilter = null,
        IReadOnlySet<string>? allowedProjects = null,
        CancellationToken cancellationToken = default)
    {
        IReadOnlyList<RegisteredProject> projects = await projectRegistry.ListAsync(cancellationToken).ConfigureAwait(false);
        List<BridgedSessionSummary> results = [];

        foreach (ISessionBridgeProvider provider in providers.Values)
        {
            if (!string.IsNullOrWhiteSpace(providerIdFilter) &&
                !string.Equals(provider.ProviderId, providerIdFilter, StringComparison.OrdinalIgnoreCase) &&
                !provider.Aliases.Any(a => string.Equals(a, providerIdFilter, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            IReadOnlyList<BridgedSessionSummary> found = await provider.DiscoverSessionsAsync(projects, cancellationToken).ConfigureAwait(false);
            foreach (BridgedSessionSummary raw in found)
            {
                BridgedSessionSummary enriched = EnrichSummary(raw);
                UpdateCache(enriched);

                if (allowedProjects is not null)
                {
                    if (string.IsNullOrWhiteSpace(enriched.ProjectId) || !allowedProjects.Contains(enriched.ProjectId))
                    {
                        continue;
                    }
                }

                if (!string.IsNullOrWhiteSpace(projectIdFilter) &&
                    !string.Equals(enriched.ProjectId, projectIdFilter, StringComparison.Ordinal))
                {
                    continue;
                }

                results.Add(enriched);
            }
        }

        return results
            .OrderByDescending(s => string.Equals(s.RunState, BridgedRunState.Running, StringComparison.Ordinal))
            .ThenByDescending(s => s.LastActivityUtc)
            .ToArray();
    }

    /// <summary>Resolves a single bridged session across registered providers.</summary>
    public async ValueTask<(ISessionBridgeProvider Provider, BridgedSessionSummary Summary)?> ResolveSessionAsync(
        string sessionId,
        CancellationToken cancellationToken = default)
    {
        IReadOnlyList<RegisteredProject> projects = await projectRegistry.ListAsync(cancellationToken).ConfigureAwait(false);

        if (sessionCache.TryGetValue(sessionId, out SessionRuntimeRecord? cached) &&
            providers.TryGetValue(cached.ProviderId, out ISessionBridgeProvider? cachedProvider))
        {
            BridgedSessionSummary? s = await cachedProvider.GetSessionAsync(sessionId, projects, cancellationToken).ConfigureAwait(false);
            if (s is not null)
            {
                BridgedSessionSummary enriched = EnrichSummary(s);
                UpdateCache(enriched);
                return (cachedProvider, enriched);
            }
        }

        foreach (ISessionBridgeProvider provider in providers.Values)
        {
            BridgedSessionSummary? s = await provider.GetSessionAsync(sessionId, projects, cancellationToken).ConfigureAwait(false);
            if (s is not null)
            {
                BridgedSessionSummary enriched = EnrichSummary(s);
                UpdateCache(enriched);
                return (provider, enriched);
            }
        }

        return null;
    }

    /// <summary>
    /// Subscribes <paramref name="peerDeviceId"/> to live transcript mirroring for <paramref name="sessionId"/>
    /// and returns the initial <see cref="BridgedSessionHistoryPage"/>.
    /// </summary>
    public async ValueTask<BridgedSessionHistoryPage?> SubscribePeerAsync(
        string peerDeviceId,
        string sessionId,
        long? afterSequence = null,
        int limit = 80,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        (ISessionBridgeProvider Provider, BridgedSessionSummary Summary)? resolved =
            await ResolveSessionAsync(sessionId, cancellationToken).ConfigureAwait(false);
        if (resolved is null)
        {
            return null;
        }

        IReadOnlyList<RegisteredProject> projects = await projectRegistry.ListAsync(cancellationToken).ConfigureAwait(false);
        await EnsureLiveMirrorAsync(resolved.Value.Provider, sessionId, peerDeviceId, projects, cancellationToken).ConfigureAwait(false);

        BridgedSessionHistoryPage? page = await resolved.Value.Provider.ReadHistoryAsync(
            sessionId,
            projects,
            beforeSequence: null,
            afterSequence: afterSequence,
            limit: Math.Clamp(limit, 1, 200),
            cancellationToken).ConfigureAwait(false);

        if (page is null)
        {
            return null;
        }

        BridgedSessionSummary enriched = EnrichSummary(page.Session);
        UpdateCache(enriched);
        return page with
        {
            Session = enriched,
            QueuedPrompts = promptQueue.List(sessionId),
        };
    }

    /// <summary>Reads a history page without modifying subscription state.</summary>
    public async ValueTask<BridgedSessionHistoryPage?> ReadHistoryAsync(
        string sessionId,
        long? beforeSequence = null,
        long? afterSequence = null,
        int limit = 80,
        CancellationToken cancellationToken = default)
    {
        (ISessionBridgeProvider Provider, BridgedSessionSummary Summary)? resolved =
            await ResolveSessionAsync(sessionId, cancellationToken).ConfigureAwait(false);
        if (resolved is null)
        {
            return null;
        }

        IReadOnlyList<RegisteredProject> projects = await projectRegistry.ListAsync(cancellationToken).ConfigureAwait(false);
        BridgedSessionHistoryPage? page = await resolved.Value.Provider.ReadHistoryAsync(
            sessionId,
            projects,
            beforeSequence,
            afterSequence,
            Math.Clamp(limit, 1, 200),
            cancellationToken).ConfigureAwait(false);

        if (page is null)
        {
            return null;
        }

        return page with
        {
            Session = EnrichSummary(page.Session),
            QueuedPrompts = promptQueue.List(sessionId),
        };
    }

    /// <summary>Unsubscribes <paramref name="peerDeviceId"/> from <paramref name="sessionId"/>.</summary>
    public async ValueTask UnsubscribePeerAsync(string peerDeviceId, string sessionId, CancellationToken cancellationToken = default)
    {
        await mirrorLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!activeMirrors.TryGetValue(sessionId, out ActiveMirror? mirror))
            {
                return;
            }

            int remaining;
            lock (mirror.PeersGate)
            {
                mirror.Peers.Remove(peerDeviceId);
                remaining = mirror.Peers.Count;
            }

            if (remaining == 0 && promptQueue.Count(sessionId) == 0 && activeMirrors.TryRemove(sessionId, out ActiveMirror? removed))
            {
                await removed.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            mirrorLock.Release();
        }
    }

    /// <summary>Detaches a peer from all active mirrors (called when the Noise channel closes).</summary>
    public async Task DetachPeerAsync(string peerDeviceId)
    {
        string[] sessionIds = activeMirrors.Keys.ToArray();
        foreach (string sid in sessionIds)
        {
            await UnsubscribePeerAsync(peerDeviceId, sid, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>Creates a new bridged session in an approved workspace and subscribes the requesting peer.</summary>
    public async ValueTask<BridgedSessionSummary> CreateSessionAsync(
        CreateBridgedSessionRequest request,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!TryGetProvider(request.ProviderId, out ISessionBridgeProvider? provider) || provider is null)
        {
            throw new InvalidOperationException($"Bridge provider '{request.ProviderId}' is not registered.");
        }

        RegisteredProject? project = await projectRegistry.GetAsync(request.ProjectId, cancellationToken).ConfigureAwait(false);
        if (project is null || !Directory.Exists(project.WorkingDirectory))
        {
            throw new InvalidOperationException($"Project '{request.ProjectId}' is not registered or its folder does not exist.");
        }

        BridgedSessionSummary created = await provider.CreateSessionAsync(request, project, cancellationToken).ConfigureAwait(false);
        await metadataStore.UpsertAsync(
            new BridgedSessionLink(
                created.SessionId,
                provider.ProviderId,
                project.ProjectId,
                "freerein",
                created.CreatedAtUtc,
                request.Title),
            cancellationToken).ConfigureAwait(false);

        BridgedSessionSummary enriched = EnrichSummary(created with { ProjectId = project.ProjectId });
        UpdateCache(enriched);

        IReadOnlyList<RegisteredProject> projects = await projectRegistry.ListAsync(cancellationToken).ConfigureAwait(false);
        await EnsureLiveMirrorAsync(provider, created.SessionId, request.PeerDeviceId, projects, cancellationToken).ConfigureAwait(false);
        await streamBridge.EnqueueSessionUpdatedAsync(request.PeerDeviceId, enriched, cancellationToken).ConfigureAwait(false);
        return enriched;
    }

    /// <summary>
    /// Submits a prompt to a bridged session: dispatches immediately if idle, or enqueues in the
    /// Smart Prompt Queue if the session is actively running mid-turn on PC or FreeRein.
    /// </summary>
    public async ValueTask<PromptDispatchResult> SubmitPromptAsync(
        string peerDeviceId,
        string sessionId,
        string text,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (string.IsNullOrWhiteSpace(text))
        {
            return new PromptDispatchResult(false, false, BridgedRunState.Idle, Error: "Prompt text cannot be empty.");
        }

        (ISessionBridgeProvider Provider, BridgedSessionSummary Summary)? resolved =
            await ResolveSessionAsync(sessionId, cancellationToken).ConfigureAwait(false);
        if (resolved is null)
        {
            return new PromptDispatchResult(false, false, BridgedRunState.Exited, Error: "Bridged session was not found.");
        }

        ISessionBridgeProvider provider = resolved.Value.Provider;
        BridgedSessionSummary summary = resolved.Value.Summary;
        if (string.IsNullOrWhiteSpace(summary.ProjectId))
        {
            return new PromptDispatchResult(false, false, summary.RunState, Error: "Session is not linked to an approved workspace folder.");
        }

        RegisteredProject? project = await projectRegistry.GetAsync(summary.ProjectId, cancellationToken).ConfigureAwait(false);
        if (project is null || !Directory.Exists(project.WorkingDirectory))
        {
            return new PromptDispatchResult(false, false, summary.RunState, Error: "Approved workspace folder no longer exists.");
        }

        // Persist project link so future lookups remain instant even across Companion restarts.
        if (metadataStore.TryGetCached(sessionId) is null)
        {
            await metadataStore.UpsertAsync(
                new BridgedSessionLink(sessionId, provider.ProviderId, project.ProjectId, summary.Source, summary.CreatedAtUtc),
                cancellationToken).ConfigureAwait(false);
        }

        IReadOnlyList<RegisteredProject> projects = await projectRegistry.ListAsync(cancellationToken).ConfigureAwait(false);
        await EnsureLiveMirrorAsync(provider, sessionId, peerDeviceId, projects, cancellationToken).ConfigureAwait(false);

        bool isBusy = string.Equals(summary.RunState, BridgedRunState.Running, StringComparison.Ordinal) ||
                      string.Equals(summary.RunState, BridgedRunState.Cancelling, StringComparison.Ordinal) ||
                      promptQueue.Count(sessionId) > 0;

        if (isBusy)
        {
            QueuedPromptEntry? queued = promptQueue.TryEnqueue(sessionId, peerDeviceId, text);
            if (queued is null)
            {
                return new PromptDispatchResult(false, false, summary.RunState, Error: "Prompt queue is full for this session.");
            }

            await BroadcastQueueStateAsync(sessionId, summary.RunState, peerDeviceId, cancellationToken).ConfigureAwait(false);
            return new PromptDispatchResult(true, true, summary.RunState, queued.QueueId);
        }

        // Idle and empty queue -> dispatch right away.
        bool dispatched = await provider.DispatchPromptAsync(sessionId, project, peerDeviceId, text, cancellationToken).ConfigureAwait(false);
        if (!dispatched)
        {
            return new PromptDispatchResult(false, false, summary.RunState, Error: "Provider could not dispatch the prompt to this session.");
        }

        UpdateRunStateCache(sessionId, BridgedRunState.Running);
        await BroadcastQueueStateAsync(sessionId, BridgedRunState.Running, peerDeviceId, cancellationToken).ConfigureAwait(false);
        return new PromptDispatchResult(true, false, BridgedRunState.Running);
    }

    /// <summary>Cancels a queued prompt that has not started dispatching yet.</summary>
    public async ValueTask<bool> CancelQueuedPromptAsync(
        string peerDeviceId,
        string sessionId,
        string queueId,
        CancellationToken cancellationToken = default)
    {
        bool removed = promptQueue.TryCancel(sessionId, queueId, peerDeviceId);
        if (removed)
        {
            string runState = sessionCache.TryGetValue(sessionId, out SessionRuntimeRecord? rec)
                ? rec.RunState
                : BridgedRunState.Idle;
            await BroadcastQueueStateAsync(sessionId, runState, peerDeviceId, cancellationToken).ConfigureAwait(false);
        }

        return removed;
    }

    /// <summary>Stops an active FreeRein-dispatched run for <paramref name="sessionId"/>.</summary>
    public async ValueTask<bool> StopActiveRunAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        (ISessionBridgeProvider Provider, BridgedSessionSummary Summary)? resolved =
            await ResolveSessionAsync(sessionId, cancellationToken).ConfigureAwait(false);
        if (resolved is null)
        {
            return false;
        }

        bool stopped = await resolved.Value.Provider.StopActiveRunAsync(sessionId, cancellationToken).ConfigureAwait(false);
        if (stopped)
        {
            UpdateRunStateCache(sessionId, BridgedRunState.Idle);
            await BroadcastQueueStateAsync(sessionId, BridgedRunState.Idle, fallbackPeerDeviceId: null, cancellationToken).ConfigureAwait(false);
            _ = Task.Run(() => TryDrainQueueAsync(resolved.Value.Provider, sessionId), CancellationToken.None);
        }

        return stopped;
    }

    /// <summary>Returns current queued prompts for a session.</summary>
    public IReadOnlyList<QueuedPromptInfo> ListQueuedPrompts(string sessionId) => promptQueue.List(sessionId);

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        foreach (ActiveMirror mirror in activeMirrors.Values)
        {
            await mirror.DisposeAsync().ConfigureAwait(false);
        }

        activeMirrors.Clear();
        mirrorLock.Dispose();
    }

    private async ValueTask EnsureLiveMirrorAsync(
        ISessionBridgeProvider provider,
        string sessionId,
        string peerDeviceId,
        IReadOnlyList<RegisteredProject> projects,
        CancellationToken cancellationToken)
    {
        await mirrorLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (activeMirrors.TryGetValue(sessionId, out ActiveMirror? existing))
            {
                lock (existing.PeersGate)
                {
                    existing.Peers.Add(peerDeviceId);
                }

                return;
            }

            var mirror = new ActiveMirror(sessionId, provider);
            lock (mirror.PeersGate)
            {
                mirror.Peers.Add(peerDeviceId);
            }

            ISessionLiveSubscription? sub = await provider.StartLiveTailAsync(
                sessionId,
                projects,
                onItem: (item, runState) => HandleLiveItemAsync(mirror, item, runState),
                onSessionUpdated: summary => HandleSessionUpdatedAsync(mirror, summary),
                cancellationToken).ConfigureAwait(false);

            mirror.Subscription = sub;
            activeMirrors[sessionId] = mirror;
        }
        finally
        {
            mirrorLock.Release();
        }
    }

    private async ValueTask HandleLiveItemAsync(ActiveMirror mirror, ChatTranscriptItem item, string runState)
    {
        UpdateRunStateCache(mirror.SessionId, runState);
        string[] peers = mirror.SnapshotPeers();
        foreach (string peer in peers)
        {
            await streamBridge.EnqueueChatItemAsync(peer, mirror.SessionId, item, runState, CancellationToken.None).ConfigureAwait(false);
        }
    }

    private async ValueTask HandleSessionUpdatedAsync(ActiveMirror mirror, BridgedSessionSummary summary)
    {
        BridgedSessionSummary enriched = EnrichSummary(summary);
        UpdateCache(enriched);

        string[] peers = mirror.SnapshotPeers();
        foreach (string peer in peers)
        {
            await streamBridge.EnqueueSessionUpdatedAsync(peer, enriched, CancellationToken.None).ConfigureAwait(false);
        }

        if (string.Equals(enriched.RunState, BridgedRunState.Idle, StringComparison.Ordinal) &&
            promptQueue.Count(mirror.SessionId) > 0)
        {
            await TryDrainQueueAsync(mirror.Provider, mirror.SessionId).ConfigureAwait(false);
        }
    }

    private async Task TryDrainQueueAsync(ISessionBridgeProvider provider, string sessionId)
    {
        if (disposed)
        {
            return;
        }

        QueuedPromptEntry? next = promptQueue.TryBeginNextDispatch(sessionId);
        if (next is null)
        {
            return;
        }

        string? projectId = ResolveProjectId(sessionId);
        if (string.IsNullOrWhiteSpace(projectId))
        {
            promptQueue.CompleteDispatch(sessionId, next.QueueId, requeueOnFailure: false);
            await BroadcastQueueStateAsync(sessionId, BridgedRunState.Idle, next.PeerDeviceId, CancellationToken.None).ConfigureAwait(false);
            return;
        }

        RegisteredProject? project = await projectRegistry.GetAsync(projectId, CancellationToken.None).ConfigureAwait(false);
        if (project is null || !Directory.Exists(project.WorkingDirectory))
        {
            promptQueue.CompleteDispatch(sessionId, next.QueueId, requeueOnFailure: false);
            await BroadcastQueueStateAsync(sessionId, BridgedRunState.Idle, next.PeerDeviceId, CancellationToken.None).ConfigureAwait(false);
            return;
        }

        await BroadcastQueueStateAsync(sessionId, BridgedRunState.Running, next.PeerDeviceId, CancellationToken.None).ConfigureAwait(false);

        bool dispatched = false;
        try
        {
            dispatched = await provider.DispatchPromptAsync(sessionId, project, next.PeerDeviceId, next.Text, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            dispatched = false;
        }

        promptQueue.CompleteDispatch(sessionId, next.QueueId, requeueOnFailure: false);
        string nextState = dispatched ? BridgedRunState.Running : BridgedRunState.Idle;
        UpdateRunStateCache(sessionId, nextState);
        await BroadcastQueueStateAsync(sessionId, nextState, next.PeerDeviceId, CancellationToken.None).ConfigureAwait(false);
    }

    private async ValueTask BroadcastQueueStateAsync(
        string sessionId,
        string runState,
        string? fallbackPeerDeviceId,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<QueuedPromptInfo> queued = promptQueue.List(sessionId);
        HashSet<string> targets = new(StringComparer.Ordinal);
        if (activeMirrors.TryGetValue(sessionId, out ActiveMirror? mirror))
        {
            foreach (string peer in mirror.SnapshotPeers())
            {
                targets.Add(peer);
            }
        }

        if (!string.IsNullOrWhiteSpace(fallbackPeerDeviceId))
        {
            targets.Add(fallbackPeerDeviceId);
        }

        foreach (string peer in targets)
        {
            await streamBridge.EnqueueQueueStateAsync(peer, sessionId, queued, runState, cancellationToken).ConfigureAwait(false);
        }
    }

    private BridgedSessionSummary EnrichSummary(BridgedSessionSummary summary)
    {
        BridgedSessionLink? persisted = metadataStore.TryGetCached(summary.SessionId);
        string? projectId = !string.IsNullOrWhiteSpace(summary.ProjectId)
            ? summary.ProjectId
            : persisted?.ProjectId;
        string title = !string.IsNullOrWhiteSpace(persisted?.CustomTitle)
            ? persisted.CustomTitle!
            : summary.Title;
        string source = persisted?.Source ?? summary.Source;

        return summary with
        {
            ProjectId = projectId,
            Title = title,
            Source = source,
            QueuedPromptCount = promptQueue.Count(summary.SessionId),
            SubscribedPeerCount = GetSubscribedPeerCount(summary.SessionId),
        };
    }

    private void UpdateCache(BridgedSessionSummary summary)
    {
        sessionCache[summary.SessionId] = new SessionRuntimeRecord(summary.ProviderId, summary.ProjectId, summary.RunState);
    }

    private void UpdateRunStateCache(string sessionId, string runState)
    {
        sessionCache.AddOrUpdate(
            sessionId,
            _ => new SessionRuntimeRecord("antigravity", metadataStore.TryGetCached(sessionId)?.ProjectId, runState),
            (_, prev) => prev with { RunState = runState });
    }

    private sealed record SessionRuntimeRecord(string ProviderId, string? ProjectId, string RunState);

    private sealed class ActiveMirror(string sessionId, ISessionBridgeProvider provider) : IAsyncDisposable
    {
        public string SessionId { get; } = sessionId;
        public ISessionBridgeProvider Provider { get; } = provider;
        public object PeersGate { get; } = new();
        public HashSet<string> Peers { get; } = new(StringComparer.Ordinal);
        public ISessionLiveSubscription? Subscription { get; set; }

        public string[] SnapshotPeers()
        {
            lock (PeersGate)
            {
                return Peers.ToArray();
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Subscription is not null)
            {
                await Subscription.DisposeAsync().ConfigureAwait(false);
                Subscription = null;
            }
        }
    }
}

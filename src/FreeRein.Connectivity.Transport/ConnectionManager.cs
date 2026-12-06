using System.Net.Sockets;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport;

/// <summary>Configuration for <see cref="ConnectionManager"/> (ADR-012, ADR-013, protocol doc section 9).</summary>
public sealed class ConnectionManagerOptions
{
    /// <summary>Per-attempt transport connect timeout (3 to 5 s recommended by ADR-013). Default 4 s.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(4);

    /// <summary>Idle interval before sending an inner <c>ping</c>. Default 15 s (protocol doc section 9).</summary>
    public TimeSpan HeartbeatInterval { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>Baseline dead-link timeout when no bytes arrive. Default 30 s; adapts up to <see cref="MaxDeadTimeout"/> on slow links.</summary>
    public TimeSpan BaseDeadTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Upper bound for adaptive dead-link timeout. Default 45 s (protocol doc section 9).</summary>
    public TimeSpan MaxDeadTimeout { get; init; } = TimeSpan.FromSeconds(45);

    /// <summary>RTT above which link quality is reported as <see cref="LinkQuality.SlowOrLossy"/>. Default 5 s.</summary>
    public TimeSpan SlowRttThreshold { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Probe timeout after app resume or network transition. Default 2 s (ADR-013).</summary>
    public TimeSpan ResumeProbeTimeout { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Initial reconnect backoff. Default 0.5 s (protocol doc section 9).</summary>
    public TimeSpan InitialBackoff { get; init; } = TimeSpan.FromMilliseconds(500);

    /// <summary>Maximum reconnect backoff cap. Default 30 s (protocol doc section 9).</summary>
    public TimeSpan MaxBackoff { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Relative jitter applied to backoff (±20% default, protocol doc section 9).</summary>
    public double BackoffJitterFraction { get; init; } = 0.20;

    /// <summary>Duration of stable connectivity after which the backoff attempt counter resets. Default 60 s.</summary>
    public TimeSpan StableConnectionResetDuration { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Time provider for all timers, delays, and elapsed-time checks (injectable for deterministic tests).</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Optional deterministic random sample in [0, 1) for backoff jitter testing.</summary>
    public Func<double>? JitterSample { get; init; }

    /// <summary>Optional hook indicating whether mDNS recently saw the target PC (enables <see cref="DiagnosticCode.FirewallSuspected"/> on connect timeout).</summary>
    public Func<bool>? IsMdnsDiscovered { get; init; }

    /// <summary>
    /// Optional hook indicating whether a private network route/tunnel is currently up (ADR-013 item 2).
    /// When provided and returning <see langword="false"/>, <see cref="EndpointKind.PrivateNetwork"/> endpoints are skipped.
    /// </summary>
    public Func<bool>? IsPrivateNetworkAvailable { get; init; }

    /// <summary>
    /// Delay between launching successive endpoints in a staggered parallel race (ADR-013 item 3).
    /// Default 250 ms; set to <see cref="TimeSpan.Zero"/> to try endpoints strictly sequentially.
    /// </summary>
    public TimeSpan EndpointRaceStagger { get; init; } = TimeSpan.FromMilliseconds(250);
}

/// <summary>
/// Manages endpoint selection, the <see cref="ConnectionState"/> machine, heartbeats, liveness by any received bytes,
/// adaptive timeouts, exponential backoff with jitter, network-available backoff reset, and ~2 s resume probes
/// (ADR-012, ADR-013, protocol doc section 9).
/// </summary>
public sealed class ConnectionManager : IConnectionManager
{
    private readonly Dictionary<EndpointKind, IConnectionProvider> providers;
    private readonly Func<IReadOnlyList<ConnectionEndpoint>> endpointSource;
    private readonly Func<ITransportConnection, ConnectionEndpoint, CancellationToken, ValueTask<ISecureChannel>> channelFactory;
    private readonly MessageRouter router;
    private readonly INonVpnNetworkMonitor? networkMonitor;
    private readonly ConnectionManagerOptions options;
    private readonly TimeProvider timeProvider;
    private readonly object stateGate = new();
    private readonly SemaphoreSlim probeLock = new(1, 1);

    private CancellationTokenSource? runCts;
    private Task? runTask;
    private CancellationTokenSource? backoffWakeCts;
    private CancellationTokenSource? networkWaitCts;
    private ISecureChannel? activeChannel;
    private long lastBytesReceivedTick;
    private long? pendingPingSentTick;
    private TaskCompletionSource<bool>? pendingBytesWaiter;
    private TimeSpan currentDeadTimeout;
    private int backoffAttempt;
    private bool skipNextBackoff;
    private ConnectionState state = ConnectionState.Disconnected;
    private LinkQuality quality = LinkQuality.Unknown;
    private DiagnosticCode? lastDiagnostic;
    private bool disposed;

    /// <summary>Creates a connection manager.</summary>
    public ConnectionManager(
        IEnumerable<IConnectionProvider> providers,
        Func<IReadOnlyList<ConnectionEndpoint>> endpointSource,
        Func<ITransportConnection, ConnectionEndpoint, CancellationToken, ValueTask<ISecureChannel>> channelFactory,
        MessageRouter router,
        INonVpnNetworkMonitor? networkMonitor = null,
        ConnectionManagerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(providers);
        ArgumentNullException.ThrowIfNull(endpointSource);
        ArgumentNullException.ThrowIfNull(channelFactory);
        ArgumentNullException.ThrowIfNull(router);

        this.providers = providers.ToDictionary(p => p.Kind);
        this.endpointSource = endpointSource;
        this.channelFactory = channelFactory;
        this.router = router;
        this.networkMonitor = networkMonitor;
        this.options = options ?? new ConnectionManagerOptions();
        timeProvider = this.options.TimeProvider;
        currentDeadTimeout = this.options.BaseDeadTimeout;

        if (this.networkMonitor is not null)
        {
            this.networkMonitor.AvailabilityChanged += OnNetworkAvailabilityChanged;
        }
    }

    // Written under stateGate; read under it too so a caller on another thread never sees a torn or stale value.
    /// <inheritdoc />
    public ConnectionState State
    {
        get { lock (stateGate) { return state; } }
        private set => state = value;
    }

    /// <inheritdoc />
    public LinkQuality Quality
    {
        get { lock (stateGate) { return quality; } }
        private set => quality = value;
    }

    /// <inheritdoc />
    public DiagnosticCode? LastDiagnostic
    {
        get { lock (stateGate) { return lastDiagnostic; } }
        private set => lastDiagnostic = value;
    }

    /// <summary>The active secure channel when connected, or <see langword="null"/>.</summary>
    public ISecureChannel? ActiveChannel
    {
        get
        {
            lock (stateGate)
            {
                return activeChannel;
            }
        }
    }

    /// <summary>The current adaptive dead-link timeout.</summary>
    public TimeSpan CurrentDeadTimeout
    {
        get
        {
            lock (stateGate)
            {
                return currentDeadTimeout;
            }
        }
    }

    /// <inheritdoc />
    public event EventHandler<ConnectionStateChange>? StateChanged;

    /// <summary>Raised when <see cref="Quality"/> changes on an active connection (for example to <see cref="LinkQuality.SlowOrLossy"/>).</summary>
    public event EventHandler<LinkQuality>? QualityChanged;

    /// <inheritdoc />
    public ValueTask StartAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        cancellationToken.ThrowIfCancellationRequested();

        lock (stateGate)
        {
            if (runTask is not null)
            {
                return ValueTask.CompletedTask;
            }

            skipNextBackoff = false;
            runCts = new CancellationTokenSource();
            runTask = Task.Run(() => RunLoopAsync(runCts.Token), CancellationToken.None);
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public async ValueTask StopAsync(CancellationToken cancellationToken)
    {
        Task? loop;
        CancellationTokenSource? cts;
        ISecureChannel? channel;

        lock (stateGate)
        {
            cts = runCts;
            loop = runTask;
            channel = activeChannel;
            runCts = null;
            runTask = null;
            activeChannel = null;
        }

        if (cts is not null)
        {
            await cts.CancelAsync().ConfigureAwait(false);
        }

        WakeBackoffAndNetwork();

        if (channel is not null)
        {
            await channel.CloseAsync(null, cancellationToken).ConfigureAwait(false);
            await channel.DisposeAsync().ConfigureAwait(false);
        }

        if (loop is not null)
        {
            try
            {
                await loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected.
            }
        }

        cts?.Dispose();
        Transition(ConnectionState.Disconnected, null, null, LinkQuality.Unknown);
    }

    /// <summary>
    /// Records that bytes arrived from the peer (ADR-012: liveness judged by any received bytes, not only heartbeat replies).
    /// </summary>
    public void NotifyBytesReceived()
    {
        TaskCompletionSource<bool>? waiter;
        LinkQuality? changedQuality = null;
        lock (stateGate)
        {
            long now = timeProvider.GetTimestamp();
            lastBytesReceivedTick = now;

            LinkQuality before = quality;
            if (pendingPingSentTick is { } pingStart)
            {
                TimeSpan rtt = timeProvider.GetElapsedTime(pingStart, now);
                pendingPingSentTick = null;
                UpdateLinkQualityLocked(rtt);
            }
            else if (Quality == LinkQuality.Unknown)
            {
                Quality = LinkQuality.Good;
            }

            if (quality != before)
            {
                changedQuality = quality;
            }

            waiter = pendingBytesWaiter;
            pendingBytesWaiter = null;
        }

        if (changedQuality.HasValue)
        {
            QualityChanged?.Invoke(this, changedQuality.Value);
        }

        waiter?.TrySetResult(true);
    }

    /// <summary>
    /// Signals that a usable non-VPN network became available (ADR-013): resets backoff and triggers an immediate reconnect attempt.
    /// </summary>
    public void NotifyNetworkAvailable()
    {
        lock (stateGate)
        {
            backoffAttempt = 0;
        }

        WakeBackoffAndNetwork();
    }

    /// <summary>
    /// Runs a short (~2 s) liveness probe on app resume or network transition (ADR-013).
    /// Returns <see langword="true"/> if bytes arrive within <see cref="ConnectionManagerOptions.ResumeProbeTimeout"/>;
    /// otherwise drops the dead connection so the manager reconnects immediately.
    /// </summary>
    public async ValueTask<bool> ProbeResumeAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);

        if (!await probeLock.WaitAsync(0, cancellationToken).ConfigureAwait(false))
        {
            // Avoid duplicate probe/reconnect races (spike finding 3b).
            return true;
        }

        try
        {
            ISecureChannel? channel = ActiveChannel;
            if (channel is null)
            {
                NotifyNetworkAvailable();
                return false;
            }

            TaskCompletionSource<bool> waiter;
            lock (stateGate)
            {
                waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                pendingBytesWaiter = waiter;
                pendingPingSentTick ??= timeProvider.GetTimestamp();
            }

            using JsonDocument emptyBody = JsonDocument.Parse("{}");
            try
            {
                await channel.SendAsync("ping", null, emptyBody.RootElement, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                await DropDeadChannelAsync(channel, DiagnosticCode.ConnectTimeout, reconnectImmediately: true).ConfigureAwait(false);
                return false;
            }

            using var probeTimeout = new CancellationTokenSource(options.ResumeProbeTimeout, timeProvider);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, probeTimeout.Token);
            using CancellationTokenRegistration reg = linked.Token.Register(
                static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(),
                waiter);

            try
            {
                await waiter.Task.ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException) when (probeTimeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                await DropDeadChannelAsync(channel, DiagnosticCode.ConnectTimeout, reconnectImmediately: true).ConfigureAwait(false);
                return false;
            }
        }
        finally
        {
            probeLock.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        if (networkMonitor is not null)
        {
            networkMonitor.AvailabilityChanged -= OnNetworkAvailabilityChanged;
        }

        await StopAsync(CancellationToken.None).ConfigureAwait(false);
        probeLock.Dispose();
    }

    private async Task RunLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            if (networkMonitor is not null && !networkMonitor.Current.IsAvailable)
            {
                Transition(ConnectionState.Disconnected, null, null, LinkQuality.Unknown);
                await WaitForNetworkAsync(ct).ConfigureAwait(false);
                continue;
            }

            Transition(ConnectionState.NetworkAvailable, null, null, LinkQuality.Unknown);

            List<ConnectionEndpoint> candidates = SelectEndpoints();
            if (candidates.Count == 0)
            {
                Transition(ConnectionState.Failed, DiagnosticCode.NoRoute, null, LinkQuality.Unreachable);
                await WaitBackoffAsync(ct).ConfigureAwait(false);
                continue;
            }

            (ISecureChannel? channel, ConnectionEndpoint? connectedEndpoint, DiagnosticCode lastError, ConnectionEndpoint? lastEndpoint) =
                await ConnectCandidateAsync(candidates, ct).ConfigureAwait(false);

            if (ct.IsCancellationRequested)
            {
                if (channel is not null)
                {
                    await channel.DisposeAsync().ConfigureAwait(false);
                }

                return;
            }

            if (channel is not null && connectedEndpoint is not null)
            {
                lock (stateGate)
                {
                    activeChannel = channel;
                    lastBytesReceivedTick = timeProvider.GetTimestamp();
                    pendingPingSentTick = null;
                    currentDeadTimeout = options.BaseDeadTimeout;
                }

                Transition(ConnectionState.SecureChannelEstablished, null, connectedEndpoint, LinkQuality.Good);

                try
                {
                    lastError = await RunConnectedSessionAsync(channel, connectedEndpoint, ct).ConfigureAwait(false);
                    lastEndpoint = connectedEndpoint;
                }
                finally
                {
                    lock (stateGate)
                    {
                        if (ReferenceEquals(activeChannel, channel))
                        {
                            activeChannel = null;
                        }
                    }
                }
            }

            if (ct.IsCancellationRequested)
            {
                return;
            }

            Transition(ConnectionState.Failed, lastError, lastEndpoint, LinkQuality.Unreachable);
            await WaitBackoffAsync(ct).ConfigureAwait(false);
        }
    }

    private async Task<DiagnosticCode> RunConnectedSessionAsync(
        ISecureChannel channel,
        ConnectionEndpoint endpoint,
        CancellationToken ct)
    {
        long connectedSince = timeProvider.GetTimestamp();
        using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task receiveTask = RunReceiveLoopAsync(channel, sessionCts.Token);
        Task heartbeatTask = RunHeartbeatLoopAsync(channel, endpoint, connectedSince, sessionCts.Token);

        Task finished = await Task.WhenAny(receiveTask, heartbeatTask).ConfigureAwait(false);
        await sessionCts.CancelAsync().ConfigureAwait(false);

        try
        {
            await Task.WhenAll(receiveTask, heartbeatTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Expected on session teardown.
        }
        catch
        {
            // Failure mapped below.
        }

        _ = finished;
        await channel.DisposeAsync().ConfigureAwait(false);

        if (channel.CloseReason?.Code is { } code && DiagnosticMessages.FromProtocolError(code) is { } diag)
        {
            return diag;
        }

        return DiagnosticCode.ConnectTimeout;
    }

    private async Task RunReceiveLoopAsync(ISecureChannel channel, CancellationToken ct)
    {
        using JsonDocument emptyPong = JsonDocument.Parse("{}");
        while (!ct.IsCancellationRequested)
        {
            InnerMessage? msg = await channel.ReceiveAsync(ct).ConfigureAwait(false);
            if (msg is null)
            {
                return;
            }

            NotifyBytesReceived();

            if (string.Equals(msg.Kind, "ping", StringComparison.Ordinal))
            {
                await channel.SendAsync("pong", msg.Corr, emptyPong.RootElement, ct).ConfigureAwait(false);
                continue;
            }

            if (string.Equals(msg.Kind, "pong", StringComparison.Ordinal))
            {
                continue;
            }

            await router.RouteAndReplyAsync(channel, msg, ct).ConfigureAwait(false);
        }
    }

    private async Task RunHeartbeatLoopAsync(
        ISecureChannel channel,
        ConnectionEndpoint endpoint,
        long connectedSince,
        CancellationToken ct)
    {
        using JsonDocument emptyPing = JsonDocument.Parse("{}");
        while (!ct.IsCancellationRequested)
        {
            TimeSpan wakeDelay;
            bool shouldSendPing = false;
            bool isDead = false;

            lock (stateGate)
            {
                long now = timeProvider.GetTimestamp();
                if (backoffAttempt > 0 && timeProvider.GetElapsedTime(connectedSince, now) >= options.StableConnectionResetDuration)
                {
                    backoffAttempt = 0;
                }

                TimeSpan sinceBytes = timeProvider.GetElapsedTime(lastBytesReceivedTick, now);
                if (sinceBytes >= currentDeadTimeout)
                {
                    isDead = true;
                    wakeDelay = TimeSpan.Zero;
                }
                else
                {
                    TimeSpan timeToDead = currentDeadTimeout - sinceBytes;
                    if (sinceBytes >= options.HeartbeatInterval && pendingPingSentTick is null)
                    {
                        shouldSendPing = true;
                        pendingPingSentTick = now;
                        wakeDelay = timeToDead;
                    }
                    else
                    {
                        TimeSpan timeToPing = options.HeartbeatInterval - sinceBytes;
                        wakeDelay = timeToPing > TimeSpan.Zero && timeToPing < timeToDead ? timeToPing : timeToDead;
                    }
                }
            }

            if (isDead)
            {
                Transition(State, null, endpoint, LinkQuality.Unreachable);
                await channel.CloseAsync(null, CancellationToken.None).ConfigureAwait(false);
                return;
            }

            if (shouldSendPing)
            {
                try
                {
                    await channel.SendAsync("ping", null, emptyPing.RootElement, ct).ConfigureAwait(false);
                }
                catch
                {
                    return;
                }
            }

            if (wakeDelay < TimeSpan.FromMilliseconds(50))
            {
                wakeDelay = TimeSpan.FromMilliseconds(50);
            }

            await Task.Delay(wakeDelay, timeProvider, ct).ConfigureAwait(false);
        }
    }

    private async Task WaitBackoffAsync(CancellationToken ct)
    {
        TimeSpan delay;
        CancellationTokenSource wakeCts;

        lock (stateGate)
        {
            if (skipNextBackoff)
            {
                skipNextBackoff = false;
                return;
            }

            double exp = Math.Pow(2, Math.Min(backoffAttempt, 10));
            double rawMs = Math.Min(options.MaxBackoff.TotalMilliseconds, options.InitialBackoff.TotalMilliseconds * exp);
            double sample = options.JitterSample?.Invoke() ?? Random.Shared.NextDouble();
            double factor = 1.0 + (sample * 2.0 - 1.0) * options.BackoffJitterFraction;
            delay = TimeSpan.FromMilliseconds(Math.Max(10, rawMs * factor));
            backoffAttempt++;

            backoffWakeCts?.Dispose();
            backoffWakeCts = new CancellationTokenSource();
            wakeCts = backoffWakeCts;
        }

        Transition(ConnectionState.Backoff, LastDiagnostic, null, Quality);

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, wakeCts.Token);
        try
        {
            await Task.Delay(delay, timeProvider, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && wakeCts.IsCancellationRequested)
        {
            // Woken early by NotifyNetworkAvailable.
        }
    }

    private async Task WaitForNetworkAsync(CancellationToken ct)
    {
        CancellationTokenSource wakeCts;
        lock (stateGate)
        {
            networkWaitCts?.Dispose();
            networkWaitCts = new CancellationTokenSource();
            wakeCts = networkWaitCts;
        }

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, wakeCts.Token);
        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, timeProvider, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && wakeCts.IsCancellationRequested)
        {
            // Network became available.
        }
    }

    private async Task<(ISecureChannel? Channel, ConnectionEndpoint? ConnectedEndpoint, DiagnosticCode LastError, ConnectionEndpoint? LastEndpoint)>
        ConnectCandidateAsync(List<ConnectionEndpoint> candidates, CancellationToken ct)
    {
        var usable = new List<(ConnectionEndpoint Endpoint, IConnectionProvider Provider)>(candidates.Count);
        foreach (ConnectionEndpoint ep in candidates)
        {
            if (providers.TryGetValue(ep.Kind, out IConnectionProvider? provider))
            {
                usable.Add((ep, provider));
            }
        }

        if (usable.Count == 0)
        {
            return (null, null, DiagnosticCode.NoRoute, null);
        }

        if (usable.Count == 1 || options.EndpointRaceStagger <= TimeSpan.Zero)
        {
            DiagnosticCode lastError = DiagnosticCode.ConnectTimeout;
            ConnectionEndpoint? lastEndpoint = null;
            foreach ((ConnectionEndpoint ep, IConnectionProvider provider) in usable)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                lastEndpoint = ep;
                (ISecureChannel? ch, DiagnosticCode? err) = await TrySingleEndpointAsync(ep, provider, ct).ConfigureAwait(false);
                if (ch is not null)
                {
                    return (ch, ep, DiagnosticCode.ConnectTimeout, ep);
                }

                if (err.HasValue)
                {
                    lastError = err.Value;
                }
            }

            return (null, null, lastError, lastEndpoint);
        }

        // ADR-013 item 3: small-stagger parallel race across ordered endpoints so a blackholed LAN endpoint doesn't stall
        // PrivateNetwork/Relay for the full connect timeout, while a fast LAN still wins before later attempts even start.
        using var raceCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var inFlight = new List<Task<(ISecureChannel? Channel, ConnectionEndpoint Endpoint, DiagnosticCode? Error)>>(usable.Count);
        (ISecureChannel? Channel, ConnectionEndpoint Endpoint, DiagnosticCode? Error)? winner = null;
        var failures = new List<(ConnectionEndpoint Endpoint, DiagnosticCode Error)>();

        for (int i = 0; i < usable.Count; i++)
        {
            if (ct.IsCancellationRequested || winner is not null)
            {
                break;
            }

            (ConnectionEndpoint ep, IConnectionProvider provider) = usable[i];
            inFlight.Add(TrySingleEndpointWithEndpointAsync(ep, provider, raceCts.Token));

            if (i + 1 < usable.Count)
            {
                Task staggerDelay = Task.Delay(options.EndpointRaceStagger, timeProvider, raceCts.Token);
                while (inFlight.Count > 0 && winner is null && !staggerDelay.IsCompleted && !ct.IsCancellationRequested)
                {
                    Task completed = await Task.WhenAny([.. inFlight, staggerDelay]).ConfigureAwait(false);
                    if (ReferenceEquals(completed, staggerDelay))
                    {
                        break;
                    }

                    var attemptTask = (Task<(ISecureChannel? Channel, ConnectionEndpoint Endpoint, DiagnosticCode? Error)>)completed;
                    inFlight.Remove(attemptTask);
                    var result = await attemptTask.ConfigureAwait(false);
                    if (result.Channel is not null)
                    {
                        winner = result;
                        await raceCts.CancelAsync().ConfigureAwait(false);
                        break;
                    }

                    if (result.Error.HasValue)
                    {
                        failures.Add((result.Endpoint, result.Error.Value));
                    }
                }
            }
        }

        while (inFlight.Count > 0)
        {
            Task<(ISecureChannel? Channel, ConnectionEndpoint Endpoint, DiagnosticCode? Error)> completed =
                await Task.WhenAny(inFlight).ConfigureAwait(false);
            inFlight.Remove(completed);
            var result = await completed.ConfigureAwait(false);
            if (result.Channel is not null)
            {
                if (winner is null)
                {
                    winner = result;
                    await raceCts.CancelAsync().ConfigureAwait(false);
                }
                else
                {
                    // Another endpoint already won the race; dispose the extra channel cleanly.
                    await result.Channel.DisposeAsync().ConfigureAwait(false);
                }
            }
            else if (result.Error.HasValue)
            {
                failures.Add((result.Endpoint, result.Error.Value));
            }
        }

        if (winner is not null)
        {
            return (winner.Value.Channel, winner.Value.Endpoint, DiagnosticCode.ConnectTimeout, winner.Value.Endpoint);
        }

        if (failures.Count > 0)
        {
            (ConnectionEndpoint bestEp, DiagnosticCode bestErr) = failures.MaxBy(f => DiagnosticPriority(f.Error));
            return (null, null, bestErr, bestEp);
        }

        return (null, null, DiagnosticCode.ConnectTimeout, usable[^1].Endpoint);
    }

    private async Task<(ISecureChannel? Channel, ConnectionEndpoint Endpoint, DiagnosticCode? Error)> TrySingleEndpointWithEndpointAsync(
        ConnectionEndpoint endpoint,
        IConnectionProvider provider,
        CancellationToken ct)
    {
        (ISecureChannel? channel, DiagnosticCode? error) = await TrySingleEndpointAsync(endpoint, provider, ct).ConfigureAwait(false);
        return (channel, endpoint, error);
    }

    private async Task<(ISecureChannel? Channel, DiagnosticCode? Error)> TrySingleEndpointAsync(
        ConnectionEndpoint endpoint,
        IConnectionProvider provider,
        CancellationToken ct)
    {
        ITransportConnection? transport = null;
        ISecureChannel? channel = null;

        try
        {
            using var connectTimeout = new CancellationTokenSource(options.ConnectTimeout, timeProvider);
            using var connectLinked = CancellationTokenSource.CreateLinkedTokenSource(ct, connectTimeout.Token);

            try
            {
                transport = await provider.ConnectAsync(endpoint, connectLinked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (connectTimeout.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                throw new TimeoutException("Connect timed out");
            }

            Transition(ConnectionState.TransportConnected, null, endpoint, LinkQuality.Unknown);
            channel = await channelFactory(transport, endpoint, ct).ConfigureAwait(false);
            return (channel, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            if (channel is not null)
            {
                await channel.DisposeAsync().ConfigureAwait(false);
            }
            else if (transport is not null)
            {
                await transport.DisposeAsync().ConfigureAwait(false);
            }

            return (null, null);
        }
        catch (Exception ex)
        {
            DiagnosticCode diag = ClassifyException(ex, endpoint);
            if (channel is not null)
            {
                await channel.DisposeAsync().ConfigureAwait(false);
            }
            else if (transport is not null)
            {
                await transport.DisposeAsync().ConfigureAwait(false);
            }

            return (null, diag);
        }
    }

    private static int DiagnosticPriority(DiagnosticCode code) => code switch
    {
        DiagnosticCode.DeviceRevoked => 100,
        DiagnosticCode.PairingExpired => 95,
        DiagnosticCode.ProtocolVersion => 90,
        DiagnosticCode.AuthFailed or DiagnosticCode.DecryptFailed => 85,
        DiagnosticCode.RateLimited => 80,
        DiagnosticCode.FirewallSuspected => 70,
        DiagnosticCode.NoRoute => 60,
        DiagnosticCode.PeerOffline => 50,
        DiagnosticCode.RelayUnreachable => 40,
        _ => 10,
    };

    private List<ConnectionEndpoint> SelectEndpoints()
    {
        IReadOnlyList<ConnectionEndpoint> all = endpointSource();
        NetworkTransportKind transport = networkMonitor?.Current.Transport ?? NetworkTransportKind.WifiOrEthernet;
        bool privateAvailable = options.IsPrivateNetworkAvailable?.Invoke() ?? true;

        return all
            .Where(e => !(e.Kind == EndpointKind.Lan && transport == NetworkTransportKind.Cellular))
            .Where(e => !(e.Kind == EndpointKind.PrivateNetwork && !privateAvailable))
            .OrderBy(e => e.Kind)
            .ToList();
    }

    private DiagnosticCode ClassifyException(Exception ex, ConnectionEndpoint endpoint)
    {
        if (ex is ProtocolException pex)
        {
            return DiagnosticMessages.FromProtocolError(pex.Error.Code) ?? DiagnosticCode.AuthFailed;
        }

        if (ex is TimeoutException)
        {
            if (endpoint.Kind == EndpointKind.Relay)
            {
                return DiagnosticCode.RelayUnreachable;
            }

            return options.IsMdnsDiscovered?.Invoke() == true
                ? DiagnosticCode.FirewallSuspected
                : DiagnosticCode.ConnectTimeout;
        }

        if (ex is SocketException sex)
        {
            if (endpoint.Kind == EndpointKind.Relay)
            {
                return DiagnosticCode.RelayUnreachable;
            }

            return sex.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => DiagnosticCode.FirewallSuspected,
                SocketError.NetworkUnreachable or SocketError.HostUnreachable => DiagnosticCode.NoRoute,
                SocketError.TimedOut => options.IsMdnsDiscovered?.Invoke() == true
                    ? DiagnosticCode.FirewallSuspected
                    : DiagnosticCode.ConnectTimeout,
                _ => DiagnosticCode.ConnectTimeout,
            };
        }

        if (ex.InnerException is not null)
        {
            return ClassifyException(ex.InnerException, endpoint);
        }

        return endpoint.Kind == EndpointKind.Relay ? DiagnosticCode.RelayUnreachable : DiagnosticCode.ConnectTimeout;
    }

    private void UpdateLinkQualityLocked(TimeSpan rtt)
    {
        if (rtt >= options.SlowRttThreshold)
        {
            Quality = LinkQuality.SlowOrLossy;
            TimeSpan adapted = TimeSpan.FromTicks(rtt.Ticks * 3);
            if (adapted > options.BaseDeadTimeout)
            {
                currentDeadTimeout = adapted < options.MaxDeadTimeout ? adapted : options.MaxDeadTimeout;
            }
        }
        else
        {
            Quality = LinkQuality.Good;
            currentDeadTimeout = options.BaseDeadTimeout;
        }
    }

    private async Task DropDeadChannelAsync(ISecureChannel channel, DiagnosticCode diagnostic, bool reconnectImmediately)
    {
        lock (stateGate)
        {
            lastDiagnostic = diagnostic;
            if (reconnectImmediately)
            {
                // ADR-013: a failed resume probe means the connection is already dead, so reconnect now, not after the old timer.
                backoffAttempt = 0;
                skipNextBackoff = true;
            }
        }

        await channel.CloseAsync(null, CancellationToken.None).ConfigureAwait(false);
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailability availability)
    {
        if (availability.IsAvailable)
        {
            NotifyNetworkAvailable();
        }
    }

    private void WakeBackoffAndNetwork()
    {
        lock (stateGate)
        {
            backoffWakeCts?.Cancel();
            networkWaitCts?.Cancel();
        }
    }

    private void Transition(
        ConnectionState next,
        DiagnosticCode? diagnostic,
        ConnectionEndpoint? endpoint,
        LinkQuality quality)
    {
        ConnectionState previous;
        lock (stateGate)
        {
            previous = State;
            State = next;
            Quality = quality;
            if (diagnostic.HasValue)
            {
                LastDiagnostic = diagnostic;
            }
        }

        if (previous != next || diagnostic.HasValue)
        {
            StateChanged?.Invoke(this, new ConnectionStateChange(previous, next, diagnostic, endpoint, quality));
        }
    }
}

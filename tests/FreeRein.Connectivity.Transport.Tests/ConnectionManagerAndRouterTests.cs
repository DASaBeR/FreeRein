using System.Net;
using System.Text.Json;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Transport.Tests;

public sealed class ConnectionManagerAndRouterTests
{
    private sealed class FakeNonVpnNetworkMonitor : INonVpnNetworkMonitor
    {
        private NetworkAvailability current;

        public FakeNonVpnNetworkMonitor(NetworkAvailability initial)
        {
            current = initial;
        }

        public NetworkAvailability Current => current;

        public event EventHandler<NetworkAvailability>? AvailabilityChanged;

        public void Set(NetworkAvailability next)
        {
            current = next;
            AvailabilityChanged?.Invoke(this, next);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class FailingTimeoutProvider : IConnectionProvider
    {
        public FailingTimeoutProvider(EndpointKind kind, Func<Exception> exceptionFactory)
        {
            Kind = kind;
            ExceptionFactory = exceptionFactory;
        }

        public EndpointKind Kind { get; }

        public Func<Exception> ExceptionFactory { get; }

        public List<ConnectionEndpoint> Attempts { get; } = [];

        public ValueTask<ITransportConnection> ConnectAsync(ConnectionEndpoint endpoint, CancellationToken cancellationToken)
        {
            Attempts.Add(endpoint);
            return ValueTask.FromException<ITransportConnection>(ExceptionFactory());
        }
    }

    [Fact]
    public async Task MessageRouter_Handler_Exception_Becomes_Failed_Not_A_Dead_Connection()
    {
        var router = new MessageRouter();
        router.Register("agent.list", (_, _, _) => throw new InvalidOperationException("handler bug with secret content"));
        router.Register("project.list", (_, _, _) => ValueTask.FromCanceled<RouteOutcome>(new CancellationToken(true)));

        using var empty = JsonDocument.Parse("{}");
        var msg = new InnerMessage(1, 1000, "agent.list", "c1", empty.RootElement);
        Assert.Equal(RouteOutcome.Failed, await router.RouteAsync("PEER123", msg, CancellationToken.None));

        // Cancellation still propagates: it is the caller's, not a handler failure.
        var cancelled = new InnerMessage(2, 1001, "project.list", "c2", empty.RootElement);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await router.RouteAsync("PEER123", cancelled, CancellationToken.None));
    }

    [Fact]
    public async Task MessageRouter_Dispatches_Known_And_Returns_UnsupportedKind_For_Unknown()
    {
        var router = new MessageRouter();
        string? seenPeer = null;
        router.Register("agent.list", (peerId, msg, _) =>
        {
            seenPeer = peerId;
            return ValueTask.FromResult(RouteOutcome.Handled);
        });

        using var empty = JsonDocument.Parse("{}");
        var knownMsg = new InnerMessage(1, 1000, "agent.list", "c1", empty.RootElement);
        var unknownMsg = new InnerMessage(2, 1001, "project.list", "c2", empty.RootElement);
        var bogusMsg = new InnerMessage(3, 1002, "does.not.exist", "c3", empty.RootElement);

        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("PEER123", knownMsg, CancellationToken.None));
        Assert.Equal("PEER123", seenPeer);
        Assert.Equal(RouteOutcome.UnsupportedKind, await router.RouteAsync("PEER123", unknownMsg, CancellationToken.None));
        Assert.Equal(RouteOutcome.UnsupportedKind, await router.RouteAsync("PEER123", bogusMsg, CancellationToken.None));
    }

    [Fact]
    public async Task Integration_Interrupted_Connection_Reconnects_And_Resumes_Over_Loopback_Kestrel()
    {
        using var pcId = DeviceIdentity.Generate();
        using var mobileId = DeviceIdentity.Generate();
        var pcPub = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey);
        var mobilePub = new PeerKeyInfo(mobileId.StaticPublicKey, mobileId.SigningPublicKey);

        var serverRouter = new MessageRouter();
        var serverReceivedAgentList = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        serverRouter.Register("agent.list", (peerId, msg, _) =>
        {
            serverReceivedAgentList.TrySetResult(peerId);
            return ValueTask.FromResult(RouteOutcome.Handled);
        });

        int serverSessionCount = 0;
        Task<KestrelWebSocketListener> StartListenerAsync(int port)
        {
            var listener = new KestrelWebSocketListener(
                new WebSocketListenerOptions
                {
                    BindAddresses = [IPAddress.Loopback],
                    Port = port,
                    PreHandshakeRateLimitPerSecond = 100,
                    PreHandshakeRateBurst = 10,
                },
                async (ctx, ct) =>
                {
                    int n = Interlocked.Increment(ref serverSessionCount);
                    await using NoiseSecureChannel ch = await NoiseSecureChannel.EstablishAsync(
                        ctx.Connection,
                        new SecureChannelOptions
                        {
                            Pattern = NoisePattern.KK,
                            Initiator = false,
                            LocalRole = PeerRole.Pc,
                            LocalStatic = pcId.StaticKeyPair,
                            RemotePeer = mobilePub,
                            OwnsTransport = false,
                        },
                        ct);
                    ctx.CompleteHandshake();

                    if (n == 1)
                    {
                        // Simulate abrupt connection drop on first session.
                        await ctx.Connection.CloseAsync(null, ct);
                        return;
                    }

                    while (!ct.IsCancellationRequested)
                    {
                        InnerMessage? msg = await ch.ReceiveAsync(ct);
                        if (msg is null)
                        {
                            break;
                        }

                        await serverRouter.RouteAndReplyAsync(ch, msg, ct);
                    }
                });
            return StartAsyncHelper(listener);
        }

        static async Task<KestrelWebSocketListener> StartAsyncHelper(KestrelWebSocketListener l)
        {
            await l.StartAsync(CancellationToken.None);
            return l;
        }

        await using KestrelWebSocketListener listener = await StartListenerAsync(0);
        int port = listener.ListeningEndpoints[0].Port;
        ConnectionEndpoint endpoint = EndpointParser.FromAddress(IPAddress.Loopback, port);

        var states = new List<ConnectionState>();
        var establishedFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var establishedSecond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int establishedCount = 0;

        ConnectionManager? manager = null;
        var provider = new WebSocketConnectionProvider(new WebSocketProviderOptions
        {
            ConnectTimeout = TimeSpan.FromSeconds(4),
            TransportOptions = new WebSocketTransportOptions
            {
                OnBytesReceived = _ => manager?.NotifyBytesReceived(),
            },
        });

        var time = new ManualTimeProvider();
        manager = new ConnectionManager(
            [provider],
            () => [endpoint],
            async (transport, _, ct) => await NoiseSecureChannel.EstablishAsync(
                transport,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobileId.StaticKeyPair,
                    RemotePeer = pcPub,
                    TimeProvider = time,
                },
                ct),
            new MessageRouter(),
            options: new ConnectionManagerOptions
            {
                InitialBackoff = TimeSpan.FromMilliseconds(200),
                TimeProvider = time,
                JitterSample = () => 0.5,
            });

        manager.StateChanged += (_, change) =>
        {
            lock (states)
            {
                states.Add(change.Current);
            }

            if (change.Current == ConnectionState.SecureChannelEstablished)
            {
                if (Interlocked.Increment(ref establishedCount) == 1)
                {
                    establishedFirst.TrySetResult();
                }
                else
                {
                    establishedSecond.TrySetResult();
                }
            }
        };

        await manager.StartAsync(CancellationToken.None);
        await establishedFirst.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // First session closes right after handshake -> manager enters Backoff -> advance ManualTimeProvider to trigger reconnect!
        // The backoff timer is registered slightly after the state flips, so keep advancing the
        // manual clock until the second session is up (a single Advance can race on slow CI runners).
        SpinWait.SpinUntil(() => manager.State == ConnectionState.Backoff, TimeSpan.FromSeconds(5));
        DateTime deadline = DateTime.UtcNow.AddSeconds(15);
        while (!establishedSecond.Task.IsCompleted && DateTime.UtcNow < deadline)
        {
            time.Advance(TimeSpan.FromSeconds(1));
            await Task.WhenAny(establishedSecond.Task, Task.Delay(50));
        }

        await establishedSecond.Task.WaitAsync(TimeSpan.FromSeconds(5));
        using var empty = JsonDocument.Parse("{}");
        await manager.ActiveChannel!.SendAsync("agent.list", "resume-check", empty.RootElement, CancellationToken.None);

        string peerSeen = await serverReceivedAgentList.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(mobileId.DeviceId, peerSeen);

        await manager.StopAsync(CancellationToken.None);
        await manager.DisposeAsync();
    }

    [Fact]
    public async Task ConnectionManager_Skips_Lan_On_Cellular_And_Resets_Backoff_On_NetworkAvailable()
    {
        var time = new ManualTimeProvider();
        var monitor = new FakeNonVpnNetworkMonitor(new NetworkAvailability(true, NetworkTransportKind.Cellular));
        var lanProvider = new FailingTimeoutProvider(EndpointKind.Lan, () => new TimeoutException("lan blocked"));
        var relayProvider = new FailingTimeoutProvider(EndpointKind.Relay, () => new TimeoutException("relay down"));

        var lanEp = new ConnectionEndpoint(EndpointKind.Lan, new Uri("ws://192.168.1.2:47321/ws"));
        var relayEp = new ConnectionEndpoint(EndpointKind.Relay, new Uri("wss://relay.example/ws"));

        await using var manager = new ConnectionManager(
            [lanProvider, relayProvider],
            () => [lanEp, relayEp],
            (_, _, _) => throw new InvalidOperationException("should not reach handshake"),
            new MessageRouter(),
            monitor,
            new ConnectionManagerOptions
            {
                InitialBackoff = TimeSpan.FromSeconds(5),
                TimeProvider = time,
                JitterSample = () => 0.5,
            });

        var enteredBackoff = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        manager.StateChanged += (_, c) =>
        {
            if (c.Current == ConnectionState.Backoff)
            {
                enteredBackoff.TrySetResult();
            }
        };

        await manager.StartAsync(CancellationToken.None);
        await enteredBackoff.Task.WaitAsync(TimeSpan.FromSeconds(2));

        // On cellular, LAN was skipped and only Relay was tried.
        Assert.Empty(lanProvider.Attempts);
        Assert.Single(relayProvider.Attempts);
        Assert.Equal(DiagnosticCode.RelayUnreachable, manager.LastDiagnostic);

        // Switch to Wi-Fi: network available resets backoff and wakes immediately without waiting 5 s!
        var retriedOnWifi = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        manager.StateChanged += (_, c) =>
        {
            if (c.Current == ConnectionState.NetworkAvailable)
            {
                retriedOnWifi.TrySetResult();
            }
        };

        monitor.Set(new NetworkAvailability(true, NetworkTransportKind.WifiOrEthernet));
        await retriedOnWifi.Task.WaitAsync(TimeSpan.FromSeconds(2));
        SpinWait.SpinUntil(() => lanProvider.Attempts.Count >= 1, TimeSpan.FromSeconds(2));
        Assert.NotEmpty(lanProvider.Attempts);

        await manager.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task ConnectionManager_Liveness_By_Any_Bytes_And_Resume_Probe()
    {
        using var pcId = DeviceIdentity.Generate();
        using var mobileId = DeviceIdentity.Generate();
        var pcPub = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey);
        var mobilePub = new PeerKeyInfo(mobileId.StaticPublicKey, mobileId.SigningPublicKey);

        var time = new ManualTimeProvider();
        InMemoryTransportPair? currentPair = null;
        NoiseSecureChannel? serverChannel = null;
        int connectAttempts = 0;

        var provider = new SimpleProvider(EndpointKind.Lan, _ep =>
        {
            Interlocked.Increment(ref connectAttempts);
            currentPair = new InMemoryTransportPair();
            _ = Task.Run(async () =>
            {
                serverChannel = await NoiseSecureChannel.EstablishAsync(
                    currentPair.Server,
                    new SecureChannelOptions
                    {
                        Pattern = NoisePattern.KK,
                        Initiator = false,
                        LocalRole = PeerRole.Pc,
                        LocalStatic = pcId.StaticKeyPair,
                        RemotePeer = mobilePub,
                        TimeProvider = time,
                    },
                    CancellationToken.None);
            });
            return currentPair.Client;
        });

        var router = new MessageRouter();
        router.RegisterStub("session.status");

        await using var manager = new ConnectionManager(
            [provider],
            () => [new ConnectionEndpoint(EndpointKind.Lan, new Uri("ws://127.0.0.1:47321/ws"))],
            async (t, _, ct) => (ISecureChannel)await NoiseSecureChannel.EstablishAsync(
                t,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobileId.StaticKeyPair,
                    RemotePeer = pcPub,
                    TimeProvider = time,
                },
                ct),
            router,
            options: new ConnectionManagerOptions
            {
                HeartbeatInterval = TimeSpan.FromSeconds(15),
                BaseDeadTimeout = TimeSpan.FromSeconds(30),
                ResumeProbeTimeout = TimeSpan.FromSeconds(2),
                TimeProvider = time,
            });

        var connected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        manager.StateChanged += (_, c) =>
        {
            if (c.Current == ConnectionState.SecureChannelEstablished)
            {
                connected.TrySetResult();
            }
        };

        await manager.StartAsync(CancellationToken.None);
        await connected.Task.WaitAsync(TimeSpan.FromSeconds(2));
        SpinWait.SpinUntil(() => serverChannel is not null, TimeSpan.FromSeconds(2));

        // Advance 14 s (not dead), send ANY non-pong application message from server -> resets liveness timer!
        time.Advance(TimeSpan.FromSeconds(14));
        using var statusBody = JsonDocument.Parse("{}");
        await serverChannel!.SendAsync("session.status", null, statusBody.RootElement, CancellationToken.None);
        await Task.Delay(50);

        // Advance 20 s more (34 s total, > 30 s BaseDeadTimeout from t=0, but only 20 s since last received bytes): still alive!
        time.Advance(TimeSpan.FromSeconds(20));
        await Task.Delay(50);
        Assert.Equal(ConnectionState.SecureChannelEstablished, manager.State);

        // Resume probe succeeds when server answers ping within 2 s.
        Task<bool> probeAlive = manager.ProbeResumeAsync(CancellationToken.None).AsTask();
        InnerMessage? gotPing = await serverChannel.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(gotPing);
        Assert.Equal("ping", gotPing.Kind);
        using var pongBody = JsonDocument.Parse("{}");
        await serverChannel.SendAsync("pong", gotPing.Corr, pongBody.RootElement, CancellationToken.None);
        Assert.True(await probeAlive.WaitAsync(TimeSpan.FromSeconds(2)));

        // Resume probe fails and drops channel when peer sends nothing for 2 s.
        Task<bool> probeDead = manager.ProbeResumeAsync(CancellationToken.None).AsTask();
        await Task.Delay(30);
        time.Advance(TimeSpan.FromSeconds(3));
        Assert.False(await probeDead.WaitAsync(TimeSpan.FromSeconds(2)));

        // ADR-013: a dead resume probe reconnects at once. Time is manual and is NOT advanced here, so a reconnect that
        // waited for the backoff timer would never happen and this would fail.
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref connectAttempts) >= 2, TimeSpan.FromSeconds(3)),
            "no immediate reconnect after a failed resume probe");

        await serverChannel.DisposeAsync();
        await manager.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task ConnectionManager_Reports_FirewallSuspected_When_Mdns_Discovered_And_Connect_Times_Out()
    {
        var time = new ManualTimeProvider();
        var provider = new FailingTimeoutProvider(EndpointKind.Lan, () => new TimeoutException("timed out"));

        await using var manager = new ConnectionManager(
            [provider],
            () => [new ConnectionEndpoint(EndpointKind.Lan, new Uri("ws://192.168.1.20:47321/ws"))],
            (_, _, _) => throw new InvalidOperationException(),
            new MessageRouter(),
            options: new ConnectionManagerOptions
            {
                TimeProvider = time,
                IsMdnsDiscovered = () => true,
            });

        var failed = new TaskCompletionSource<ConnectionStateChange>(TaskCreationOptions.RunContinuationsAsynchronously);
        manager.StateChanged += (_, c) =>
        {
            if (c.Current == ConnectionState.Failed)
            {
                failed.TrySetResult(c);
            }
        };

        await manager.StartAsync(CancellationToken.None);
        ConnectionStateChange change = await failed.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(DiagnosticCode.FirewallSuspected, change.Diagnostic);

        await manager.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task ConnectionManager_Adapts_To_Slow_Rtt_And_Drops_After_Dead_Timeout()
    {
        using var pcId = DeviceIdentity.Generate();
        using var mobileId = DeviceIdentity.Generate();
        var pcPub = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey);
        var mobilePub = new PeerKeyInfo(mobileId.StaticPublicKey, mobileId.SigningPublicKey);

        var time = new ManualTimeProvider();
        InMemoryTransportPair? currentPair = null;
        NoiseSecureChannel? serverChannel = null;

        var provider = new SimpleProvider(EndpointKind.Lan, _ep =>
        {
            currentPair = new InMemoryTransportPair();
            _ = Task.Run(async () =>
            {
                serverChannel = await NoiseSecureChannel.EstablishAsync(
                    currentPair.Server,
                    new SecureChannelOptions
                    {
                        Pattern = NoisePattern.KK,
                        Initiator = false,
                        LocalRole = PeerRole.Pc,
                        LocalStatic = pcId.StaticKeyPair,
                        RemotePeer = mobilePub,
                        TimeProvider = time,
                    },
                    CancellationToken.None);
            });
            return currentPair.Client;
        });

        await using var manager = new ConnectionManager(
            [provider],
            () => [new ConnectionEndpoint(EndpointKind.Lan, new Uri("ws://127.0.0.1:47321/ws"))],
            async (t, _, ct) => (ISecureChannel)await NoiseSecureChannel.EstablishAsync(
                t,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobileId.StaticKeyPair,
                    RemotePeer = pcPub,
                    TimeProvider = time,
                },
                ct),
            new MessageRouter(),
            options: new ConnectionManagerOptions
            {
                HeartbeatInterval = TimeSpan.FromSeconds(15),
                BaseDeadTimeout = TimeSpan.FromSeconds(30),
                MaxDeadTimeout = TimeSpan.FromSeconds(45),
                SlowRttThreshold = TimeSpan.FromSeconds(5),
                TimeProvider = time,
            });

        var connected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var failed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        manager.StateChanged += (_, c) =>
        {
            if (c.Current == ConnectionState.SecureChannelEstablished)
            {
                connected.TrySetResult();
            }
            else if (c.Current == ConnectionState.Failed)
            {
                failed.TrySetResult();
            }
        };

        await manager.StartAsync(CancellationToken.None);
        await connected.Task.WaitAsync(TimeSpan.FromSeconds(2));
        SpinWait.SpinUntil(() => serverChannel is not null, TimeSpan.FromSeconds(2));

        // Trigger idle heartbeat at 15 s.
        time.Advance(TimeSpan.FromSeconds(15));
        InnerMessage? ping = await serverChannel!.ReceiveAsync(CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal("ping", ping!.Kind);

        // Reply after 12 s (> 5 s SlowRttThreshold) -> SlowOrLossy and adapted dead timeout = 36 s.
        time.Advance(TimeSpan.FromSeconds(12));
        using var pongBody = JsonDocument.Parse("{}");
        await serverChannel.SendAsync("pong", ping.Corr, pongBody.RootElement, CancellationToken.None);
        SpinWait.SpinUntil(() => manager.Quality == LinkQuality.SlowOrLossy, TimeSpan.FromSeconds(2));
        Assert.Equal(TimeSpan.FromSeconds(36), manager.CurrentDeadTimeout);

        // Advance past adapted 36 s dead timeout with no more bytes -> declared dead & moves to Failed.
        time.Advance(TimeSpan.FromSeconds(37));
        await failed.Task.WaitAsync(TimeSpan.FromSeconds(2));

        await serverChannel.DisposeAsync();
        await manager.StopAsync(CancellationToken.None);
    }

    private sealed class SimpleProvider : IConnectionProvider
    {
        private readonly Func<ConnectionEndpoint, ITransportConnection> factory;

        public SimpleProvider(EndpointKind kind, Func<ConnectionEndpoint, ITransportConnection> factory)
        {
            Kind = kind;
            this.factory = factory;
        }

        public EndpointKind Kind { get; }

        public ValueTask<ITransportConnection> ConnectAsync(ConnectionEndpoint endpoint, CancellationToken cancellationToken) =>
            ValueTask.FromResult(factory(endpoint));
    }
}

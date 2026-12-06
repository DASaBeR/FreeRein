using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;
using FreeRein.Connectivity.Windows;

namespace FreeRein.Connectivity.Transport.Tests;

public sealed class PrivateNetworkAndDiagnosticsTests
{
    private sealed class FakeInterfaceProbe(IReadOnlyList<NetworkInterfaceSnapshot> snapshots) : INetworkInterfaceProbe
    {
        public IReadOnlyList<NetworkInterfaceSnapshot> InspectInterfaces() => snapshots;
    }

    private sealed class FakeFirewallProbe(FirewallEnvironmentSnapshot snapshot) : IFirewallEnvironmentProbe
    {
        public FirewallEnvironmentSnapshot Inspect() => snapshot;
    }

    [Fact]
    public void EndpointParser_Handles_Scoped_Ipv6_And_Shareable_Stripping()
    {
        ConnectionEndpoint parsedNumeric = EndpointParser.Parse("[fe80::1%12]:47321", EndpointKind.Lan);
        Assert.Equal("ws://[fe80::1%2512]:47321/ws", parsedNumeric.Uri.OriginalString);

        ConnectionEndpoint parsedNamed = EndpointParser.Parse("ws://[fe80::abcd%eth0]:47321/ws", EndpointKind.Lan);
        Assert.Equal("ws://[fe80::abcd%25eth0]:47321/ws", parsedNamed.Uri.OriginalString);

        ConnectionEndpoint parsedEscaped = EndpointParser.Parse("[fe80::1%2512]:47321", EndpointKind.Lan);
        Assert.Equal("ws://[fe80::1%2512]:47321/ws", parsedEscaped.Uri.OriginalString);

        IPAddress scoped = IPAddress.Parse("fe80::1%12");
        ConnectionEndpoint fromScoped = EndpointParser.FromAddress(scoped, 47321);
        Assert.Equal("ws://[fe80::1%2512]:47321/ws", fromScoped.Uri.OriginalString);
        Assert.Equal("[fe80::1]:47321", EndpointParser.FormatShareableHostPort(scoped, 47321));
    }

    [Fact]
    public async Task MultiAddress_Ipv4_And_Ipv6_Loopback_And_SelfTest_Integration()
    {
        // Pick an ephemeral TCP port available for both 127.0.0.1 and [::1].
        int port;
        using (var probeSocket = new TcpListener(IPAddress.IPv6Loopback, 0))
        {
            probeSocket.Start();
            port = ((IPEndPoint)probeSocket.LocalEndpoint).Port;
        }

        using var pcId = DeviceIdentity.Generate();
        using var mobileId = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        await pairStore.UpsertAsync(
            new PairedDeviceRecord(
                mobileId.DeviceId,
                mobileId.StaticPublicKey,
                mobileId.SigningPublicKey,
                "Redmi 9T",
                "android",
                DateTimeOffset.UtcNow),
            CancellationToken.None);

        using var pairing = new QrPairingService(pcId, pairStore);
        await using var host = new CompanionSessionHost(pcId, pairStore, pairing, new MessageRouter(), (_, _) => ValueTask.FromResult(true));

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback, IPAddress.IPv6Loopback],
                Port = port,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            host.HandleConnectionAsync);

        await listener.StartAsync(CancellationToken.None);
        Assert.Equal(2, listener.ListeningEndpoints.Count);

        var provider = new WebSocketConnectionProvider();
        var pcPeer = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey);

        // Connect over IPv6 loopback [::1]
        ConnectionEndpoint v6Ep = EndpointParser.FromAddress(IPAddress.IPv6Loopback, port);
        await using (ITransportConnection t6 = await provider.ConnectAsync(v6Ep, CancellationToken.None))
        await using (NoiseSecureChannel ch6 = await NoiseSecureChannel.EstablishAsync(
            t6,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileId.StaticKeyPair,
                RemotePeer = pcPeer,
            },
            CancellationToken.None))
        {
            using var empty = JsonDocument.Parse("{}");
            await ch6.SendAsync("ping", "v6-ping", empty.RootElement, CancellationToken.None);
            InnerMessage? pong = await ch6.ReceiveAsync(CancellationToken.None);
            Assert.NotNull(pong);
            Assert.Equal("pong", pong!.Kind);
            Assert.Equal("v6-ping", pong.Corr);
        }

        // Connect over IPv4 loopback 127.0.0.1 on the same multi-address listener
        ConnectionEndpoint v4Ep = EndpointParser.FromAddress(IPAddress.Loopback, port);
        await using (ITransportConnection t4 = await provider.ConnectAsync(v4Ep, CancellationToken.None))
        await using (NoiseSecureChannel ch4 = await NoiseSecureChannel.EstablishAsync(
            t4,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileId.StaticKeyPair,
                RemotePeer = pcPeer,
            },
            CancellationToken.None))
        {
            using var empty = JsonDocument.Parse("{}");
            await ch4.SendAsync("ping", "v4-ping", empty.RootElement, CancellationToken.None);
            InnerMessage? pong = await ch4.ReceiveAsync(CancellationToken.None);
            Assert.NotNull(pong);
            Assert.Equal("pong", pong!.Kind);
            Assert.Equal("v4-ping", pong.Corr);
        }

        // Reachability self-test reports both bound endpoints reachable, and a closed port unreachable.
        var diag = new NetworkDiagnostics(new SystemNetworkInterfaceProbe());
        IReadOnlyList<ReachabilitySelfTestResult> liveSelfTest = await diag.RunReachabilitySelfTestAsync(
            listener.ListeningEndpoints,
            TimeSpan.FromSeconds(2));
        Assert.Equal(2, liveSelfTest.Count);
        Assert.All(liveSelfTest, r => Assert.True(r.Reachable));

        await listener.StopAsync(CancellationToken.None);
        IReadOnlyList<ReachabilitySelfTestResult> closedSelfTest = await diag.RunReachabilitySelfTestAsync(
            [new IPEndPoint(IPAddress.Loopback, port)],
            TimeSpan.FromSeconds(1));
        Assert.Single(closedSelfTest);
        Assert.False(closedSelfTest[0].Reachable);
    }

    [Fact]
    public async Task Scoped_Ipv6_LinkLocal_Listener_And_Connect_Integration()
    {
        // Verify Kestrel binds to a scoped IPv6 link-local address and ListeningEndpoints preserves it.
        var diag = new NetworkDiagnostics(new SystemNetworkInterfaceProbe());
        IReadOnlyList<NetworkInterfaceAddressInfo> allIfaces = diag.InspectInterfaces();

        IPAddress? anyLinkLocal = NetworkInterface.GetAllNetworkInterfaces()
            .Where(ni => ni.OperationalStatus == OperationalStatus.Up)
            .SelectMany(ni => ni.GetIPProperties().UnicastAddresses)
            .Select(ua => ua.Address)
            .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetworkV6 && a.IsIPv6LinkLocal && a.ScopeId != 0);

        if (anyLinkLocal is null)
        {
            return;
        }

        using var pcId = DeviceIdentity.Generate();
        using var mobileId = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        await pairStore.UpsertAsync(
            new PairedDeviceRecord(
                mobileId.DeviceId,
                mobileId.StaticPublicKey,
                mobileId.SigningPublicKey,
                "Redmi 9T",
                "android",
                DateTimeOffset.UtcNow),
            CancellationToken.None);

        using var pairing = new QrPairingService(pcId, pairStore);
        await using var host = new CompanionSessionHost(pcId, pairStore, pairing, new MessageRouter(), (_, _) => ValueTask.FromResult(true));

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [anyLinkLocal],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            host.HandleConnectionAsync);

        await listener.StartAsync(CancellationToken.None);
        Assert.Single(listener.ListeningEndpoints);
        Assert.Equal(AddressFamily.InterNetworkV6, listener.ListeningEndpoints[0].AddressFamily);
        int port = listener.ListeningEndpoints[0].Port;

        // Only usable LAN link-local interfaces are guaranteed routable on the local host (a disconnected Tailscale/VPN
        // tunnel interface returns SocketError.NetworkUnreachable on Windows).
        IPAddress? usableLanLinkLocal = allIfaces
            .Where(i => i.State == AdapterOperationalState.Usable &&
                        i.EndpointKind == EndpointKind.Lan &&
                        i.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
                        i.Address.IsIPv6LinkLocal &&
                        i.Address.ScopeId != 0)
            .Select(i => i.Address)
            .FirstOrDefault();

        if (usableLanLinkLocal is null)
        {
            return;
        }

        await using var lanListener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [usableLanLinkLocal],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            host.HandleConnectionAsync);
        await lanListener.StartAsync(CancellationToken.None);

        ConnectionEndpoint scopedEp = EndpointParser.FromAddress(usableLanLinkLocal, lanListener.ListeningEndpoints[0].Port);
        var provider = new WebSocketConnectionProvider();
        await using ITransportConnection transport = await provider.ConnectAsync(scopedEp, CancellationToken.None);
        await using NoiseSecureChannel channel = await NoiseSecureChannel.EstablishAsync(
            transport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileId.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey),
            },
            CancellationToken.None);

        using var empty = JsonDocument.Parse("{}");
        await channel.SendAsync("ping", "ll-ping", empty.RootElement, CancellationToken.None);
        InnerMessage? pong = await channel.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(pong);
        Assert.Equal("pong", pong!.Kind);
        Assert.Equal("ll-ping", pong.Corr);
        _ = port;
    }

    [Fact]
    public async Task ConnectionManager_Prefers_Lan_And_Staggered_Race_Bypasses_Blackholed_Lan()
    {
        using var pcId = DeviceIdentity.Generate();
        using var mobileId = DeviceIdentity.Generate();
        var pcPub = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey);
        var mobilePub = new PeerKeyInfo(mobileId.StaticPublicKey, mobileId.SigningPublicKey);

        var lanEp = new ConnectionEndpoint(EndpointKind.Lan, new Uri("ws://192.168.1.2:47321/ws"));
        var vpnEp = new ConnectionEndpoint(EndpointKind.PrivateNetwork, new Uri("ws://10.66.66.2:47321/ws"));
        var relayEp = new ConnectionEndpoint(EndpointKind.Relay, new Uri("wss://relay.example/ws"));

        // 1. When LAN is fast, LAN wins before PrivateNetwork or Relay are even attempted (stagger = 250 ms).
        var attemptedKinds = new List<EndpointKind>();
        InMemoryTransportPair? fastLanPair = null;
        var fastLanProvider = new DelegateProvider(EndpointKind.Lan, (_, _) =>
        {
            lock (attemptedKinds) { attemptedKinds.Add(EndpointKind.Lan); }
            fastLanPair = new InMemoryTransportPair();
            _ = Task.Run(() => NoiseSecureChannel.EstablishAsync(
                fastLanPair.Server,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = false,
                    LocalRole = PeerRole.Pc,
                    LocalStatic = pcId.StaticKeyPair,
                    RemotePeer = mobilePub,
                },
                CancellationToken.None).AsTask());
            return ValueTask.FromResult<ITransportConnection>(fastLanPair.Client);
        });
        var fastVpnProvider = new DelegateProvider(EndpointKind.PrivateNetwork, (_, _) =>
        {
            lock (attemptedKinds) { attemptedKinds.Add(EndpointKind.PrivateNetwork); }
            throw new InvalidOperationException("VPN should not be touched when LAN wins immediately");
        });

        var connected = new TaskCompletionSource<ConnectionEndpoint?>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using (var mgr = new ConnectionManager(
            [fastLanProvider, fastVpnProvider],
            () => [vpnEp, lanEp], // deliberately out of order: selection must prefer LAN
            (t, _, ct) => EstablishMobileKkAsync(t, mobileId, pcPub, TimeProvider.System, ct),
            new MessageRouter(),
            options: new ConnectionManagerOptions { EndpointRaceStagger = TimeSpan.FromMilliseconds(250) }))
        {
            mgr.StateChanged += (_, c) =>
            {
                if (c.Current == ConnectionState.SecureChannelEstablished)
                {
                    connected.TrySetResult(c.Endpoint);
                }
            };
            await mgr.StartAsync(CancellationToken.None);
            ConnectionEndpoint? winner = await connected.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(EndpointKind.Lan, winner?.Kind);
            Assert.Equal([EndpointKind.Lan], attemptedKinds);
            await mgr.StopAsync(CancellationToken.None);
        }

        // 2. When LAN hangs until ConnectTimeout (4 s), staggered PrivateNetwork starts after 50 ms and wins fast!
        var raceStartedOrder = new List<EndpointKind>();
        InMemoryTransportPair? vpnPair = null;
        var blackholeLan = new DelegateProvider(EndpointKind.Lan, async (_, ct) =>
        {
            lock (raceStartedOrder) { raceStartedOrder.Add(EndpointKind.Lan); }
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            throw new TimeoutException();
        });
        var workingVpn = new DelegateProvider(EndpointKind.PrivateNetwork, (_, _) =>
        {
            lock (raceStartedOrder) { raceStartedOrder.Add(EndpointKind.PrivateNetwork); }
            vpnPair = new InMemoryTransportPair();
            _ = Task.Run(() => NoiseSecureChannel.EstablishAsync(
                vpnPair.Server,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = false,
                    LocalRole = PeerRole.Pc,
                    LocalStatic = pcId.StaticKeyPair,
                    RemotePeer = mobilePub,
                },
                CancellationToken.None).AsTask());
            return ValueTask.FromResult<ITransportConnection>(vpnPair.Client);
        });

        var vpnConnected = new TaskCompletionSource<ConnectionEndpoint?>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using (var mgr2 = new ConnectionManager(
            [blackholeLan, workingVpn],
            () => [vpnEp, lanEp],
            (t, _, ct) => EstablishMobileKkAsync(t, mobileId, pcPub, TimeProvider.System, ct),
            new MessageRouter(),
            options: new ConnectionManagerOptions
            {
                ConnectTimeout = TimeSpan.FromSeconds(5),
                EndpointRaceStagger = TimeSpan.FromMilliseconds(50),
            }))
        {
            mgr2.StateChanged += (_, c) =>
            {
                if (c.Current == ConnectionState.SecureChannelEstablished)
                {
                    vpnConnected.TrySetResult(c.Endpoint);
                }
            };
            await mgr2.StartAsync(CancellationToken.None);
            ConnectionEndpoint? winner = await vpnConnected.Task.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(EndpointKind.PrivateNetwork, winner?.Kind);
            Assert.Equal([EndpointKind.Lan, EndpointKind.PrivateNetwork], raceStartedOrder);
            await mgr2.StopAsync(CancellationToken.None);
        }

        // 3. IsPrivateNetworkAvailable = false skips PrivateNetwork and reports NoRoute if no other endpoint exists.
        var skippedVpn = new DelegateProvider(EndpointKind.PrivateNetwork, (_, _) => throw new InvalidOperationException("must be skipped"));
        var noRouteTcs = new TaskCompletionSource<DiagnosticCode?>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using (var mgr3 = new ConnectionManager(
            [skippedVpn],
            () => [vpnEp],
            (t, _, ct) => EstablishMobileKkAsync(t, mobileId, pcPub, TimeProvider.System, ct),
            new MessageRouter(),
            options: new ConnectionManagerOptions { IsPrivateNetworkAvailable = () => false }))
        {
            mgr3.StateChanged += (_, c) =>
            {
                if (c.Current == ConnectionState.Failed)
                {
                    noRouteTcs.TrySetResult(c.Diagnostic);
                }
            };
            await mgr3.StartAsync(CancellationToken.None);
            Assert.Equal(DiagnosticCode.NoRoute, await noRouteTcs.Task.WaitAsync(TimeSpan.FromSeconds(2)));
            await mgr3.StopAsync(CancellationToken.None);
        }

        // 4. Lossy-path user message matches spec
        Assert.Equal("Connected, but the network is losing packets.", LinkQualityMessages.UserMessage(LinkQuality.SlowOrLossy));
        _ = relayEp;
    }

    [Fact]
    public void NetworkDiagnostics_Detects_Tailscale_Apipa_WireGuard_Firewall_And_MeshVpn_Hints()
    {
        IPAddress lanIp = IPAddress.Parse("192.168.1.2");
        IPAddress wgIp = IPAddress.Parse("10.66.66.2");
        IPAddress tsApipa = IPAddress.Parse("169.254.10.20");
        IPAddress hyperVIp = IPAddress.Parse("172.25.160.1");

        var ifaceProbe = new FakeInterfaceProbe(
        [
            new NetworkInterfaceSnapshot("Ethernet", "Realtek PCIe GbE", NetworkInterfaceType.Ethernet, true, [(lanIp, IPAddress.Parse("255.255.255.0"))]),
            new NetworkInterfaceSnapshot("pc", "WireGuard Tunnel", NetworkInterfaceType.Tunnel, true, [(wgIp, IPAddress.Parse("255.255.255.0"))]),
            new NetworkInterfaceSnapshot("Tailscale", "Tailscale Tunnel", NetworkInterfaceType.Tunnel, true, [(tsApipa, IPAddress.Parse("255.255.0.0"))]),
            new NetworkInterfaceSnapshot("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", NetworkInterfaceType.Ethernet, true, [(hyperVIp, IPAddress.Parse("255.255.240.0"))]),
            new NetworkInterfaceSnapshot("Loopback", "Software Loopback", NetworkInterfaceType.Loopback, true, [(IPAddress.Loopback, IPAddress.Parse("255.0.0.0"))]),
        ]);

        // WireGuard tunnel adapter is on the Public profile without an allow rule -> must get Option A with 10.66.66.0/24!
        var fwProbe = new FakeFirewallProbe(new FirewallEnvironmentSnapshot(
            ProbeAvailable: true,
            ActiveProfileMask: 4,
            PublicFirewallEnabled: true,
            PrivateFirewallEnabled: true,
            DomainFirewallEnabled: true,
            Interfaces:
            [
                new InterfaceProfileInfo("Ethernet", Guid.NewGuid(), WindowsNetworkProfile.Private, lanIp, IPAddress.Parse("255.255.255.0")),
                new InterfaceProfileInfo("pc", Guid.NewGuid(), WindowsNetworkProfile.Public, wgIp, IPAddress.Parse("255.255.255.0")),
            ],
            InboundRules: [new FirewallRuleSnapshot("FreeRein LAN", true, true, true, 6, "47321", 2, "192.168.1.0/24")]));

        var diag = new NetworkDiagnostics(ifaceProbe, new WindowsFirewallDiagnostic(fwProbe));
        NetworkDiagnosticsReport report = diag.DiagnoseEnvironment([new IPEndPoint(lanIp, 47321), new IPEndPoint(wgIp, 47321)]);

        // Recommended bind addresses: LAN first, then WireGuard; NEVER Tailscale APIPA, Hyper-V, or Loopback.
        Assert.Equal([lanIp, wgIp], report.RecommendedBindAddresses);
        Assert.True(report.HasUsableLan);
        Assert.True(report.HasUsablePrivateNetwork);

        NetworkInterfaceAddressInfo tsInfo = Assert.Single(report.Interfaces, i => i.Kind == NetworkAdapterKind.Tailscale);
        Assert.Equal(AdapterOperationalState.InstalledNotConnected, tsInfo.State);
        Assert.Null(tsInfo.EndpointKind);
        Assert.Contains("169.254", tsInfo.StatusNote, StringComparison.Ordinal);

        NetworkInterfaceAddressInfo hvInfo = Assert.Single(report.Interfaces, i => i.Kind == NetworkAdapterKind.Virtual);
        Assert.Equal(AdapterOperationalState.ExcludedVirtual, hvInfo.State);

        // WireGuard bound endpoint is flagged Public-profile blocked with 10.66.66.0/24 CIDR in Option A
        BoundEndpointDiagnostic wgBound = Assert.Single(report.BoundEndpoints, b => b.Endpoint.Address.Equals(wgIp));
        Assert.Equal(FirewallDiagnosticStatus.BlockedByPublicProfile, wgBound.Firewall?.Status);
        Assert.Contains("10.66.66.0/24", wgBound.Firewall?.OptionA?.AddCommandText, StringComparison.Ordinal);

        // Hints include: firewall on tunnel, mesh VPN installed-not-connected, and prefer-LAN
        Assert.Contains(report.Hints, h => h.Code == "FIREWALL_BLOCKING_BOUND_ENDPOINT");
        Assert.Contains(report.Hints, h => h.Code == "MESH_VPN_UNAVAILABLE");
        Assert.Contains(report.Hints, h => h.Code == "PREFER_LAN_OVER_VPN");

        // Connected Tailscale (100.64.0.0/10) IS usable and no MESH_VPN_UNAVAILABLE hint unless sign-in failure reported
        var connectedTsProbe = new FakeInterfaceProbe(
        [
            new NetworkInterfaceSnapshot("Tailscale", "Tailscale Tunnel", NetworkInterfaceType.Tunnel, true, [(IPAddress.Parse("100.101.22.5"), IPAddress.Parse("255.192.0.0"))]),
        ]);
        var diagTs = new NetworkDiagnostics(connectedTsProbe);
        NetworkDiagnosticsReport tsOk = diagTs.DiagnoseEnvironment([]);
        Assert.True(tsOk.HasUsablePrivateNetwork);
        Assert.DoesNotContain(tsOk.Hints, h => h.Code == "MESH_VPN_UNAVAILABLE");

        NetworkDiagnosticsReport tsSignInFail = diagTs.DiagnoseEnvironment([], userReportsMeshVpnSignInFailure: true);
        Assert.Contains(tsSignInFail.Hints, h => h.Code == "MESH_VPN_UNAVAILABLE" && h.SuggestedAction.Contains("Relay", StringComparison.Ordinal));
    }

    private static async ValueTask<ISecureChannel> EstablishMobileKkAsync(
        ITransportConnection transport,
        DeviceIdentity mobileId,
        PeerKeyInfo pcPub,
        TimeProvider timeProvider,
        CancellationToken ct)
    {
        return await NoiseSecureChannel.EstablishAsync(
            transport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileId.StaticKeyPair,
                RemotePeer = pcPub,
                TimeProvider = timeProvider,
            },
            ct);
    }

    private sealed class DelegateProvider(
        EndpointKind kind,
        Func<ConnectionEndpoint, CancellationToken, ValueTask<ITransportConnection>> connect) : IConnectionProvider
    {
        public EndpointKind Kind { get; } = kind;
        public ValueTask<ITransportConnection> ConnectAsync(ConnectionEndpoint endpoint, CancellationToken cancellationToken) =>
            connect(endpoint, cancellationToken);
    }
}

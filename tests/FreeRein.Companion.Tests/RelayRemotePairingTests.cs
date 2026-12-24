using System.Globalization;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Text.Json;
using FreeRein.Companion.Connectivity;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;
using FreeRein.Connectivity.Transport;
using FreeRein.Relay.Storage;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FreeRein.Companion.Tests;

/// <summary>
/// Remote access plan 10B-1, end to end in .NET: the Companion connects to a real (in-process) Relay with a
/// <c>freerein+server://</c> link, shows a pairing QR that carries the rendezvous and a one-time phone invite, and a
/// simulated phone on "another network" enrolls, pairs (XXpsk3 + SAS) through the Relay, gets a Relay grant, reconnects
/// with Noise KK through the Relay, and is cut off again when the PC revokes it.
/// </summary>
public sealed class RelayRemotePairingTests : IDisposable
{
    private const string RelayUrl = "wss://relay.test/ws";
    private readonly string relayDir;
    private readonly string companionDir;

    public RelayRemotePairingTests()
    {
        string root = Path.Combine(Path.GetTempPath(), "freerein-remote-" + Guid.NewGuid().ToString("N"));
        relayDir = Path.Combine(root, "relay");
        companionDir = Path.Combine(root, "companion");
        Directory.CreateDirectory(relayDir);
        Directory.CreateDirectory(companionDir);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(Path.GetDirectoryName(relayDir)!, recursive: true);
        }
        catch (IOException)
        {
            // Transient SQLite lock on Windows teardown.
        }
    }

    [Fact]
    public async Task Phone_OnAnotherNetwork_PairsThroughRelay_ThenReconnectsWithKk_AndRevokeCutsItOff()
    {
        await using RelayFactory relay = new(relayDir);
        RelayRegistry registry = relay.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("default");
        string serverLink = EnrollmentLink.Build(RelayUrl, (await registry.CreateInviteAsync("default", TimeSpan.FromMinutes(30), maxUses: 1)).Token);

        using DeviceIdentity pc = DeviceIdentity.Generate();
        using DeviceIdentity phone = DeviceIdentity.Generate();
        await using CompanionUnderTest companion = new(pc, companionDir, relay);

        // 1. "Connect to server": the PC enrolls, saves the server, and stays connected.
        Assert.Null(await companion.Hub.ConnectWithLinkAsync(serverLink, CancellationToken.None));
        await WaitUntilAsync(() => companion.Hub.Status.State == RelayLinkState.Connected);
        RelayConfig? saved = new RelayConfigStore(companionDir).Load();
        Assert.Equal(RelayUrl, saved?.RelayUrl);
        string savedJson = await File.ReadAllTextAsync(Path.Combine(companionDir, "relay.json"));
        Assert.DoesNotContain("invite", savedJson, StringComparison.OrdinalIgnoreCase);

        // 2. Pairing QR with rendezvous + one-time phone invite.
        RelayPairingTicket? ticket = await companion.Hub.PreparePairingAsync(DateTimeOffset.UtcNow.AddSeconds(110), CancellationToken.None);
        Assert.NotNull(ticket);
        ActivePairingSession session = companion.Pairing.BeginSession(
            lanEndpoints: null,
            relayUrl: ticket.RelayUrl,
            rendezvousId: ticket.RendezvousId,
            ttl: TimeSpan.FromSeconds(110),
            relaySpkiPin: ticket.SpkiPin,
            relayInvite: ticket.PhoneInvite);

        // 3. The phone scans it: enrolls with the invite from the QR and pairs through the Relay.
        Assert.True(PairingUri.TryParse(session.QrUri, TimeProvider.System, out PairingQrPayload? qr, out _));
        string phoneInvite;
        using (qr!)
        {
            Assert.Equal(RelayUrl, qr!.RelayUrl);
            phoneInvite = qr.RelayInvite!;
        }

        string? phoneSas = null;
        await using (RelayClient phoneRelay = relay.CreateClient(phone))
        {
            await phoneRelay.ConnectAndEnrollAsync(new Uri(RelayUrl), phoneInvite, CancellationToken.None);
            Assert.False((await registry.GetDeviceAsync(phone.DeviceId))!.CanInvite);

            await using ITransportConnection pairTransport = phoneRelay.AsTransportConnection(ownsClient: false);
            PairingCompletion done = await PairingClient.PairAsync(
                pairTransport,
                phone,
                "Redmi 9T",
                "android",
                session.QrUri,
                confirmSasAsync: (req, _) =>
                {
                    phoneSas = req.SasCode;
                    return ValueTask.FromResult(true);
                },
                mode: NoiseMode.Relay).AsTask().WaitAsync(TimeSpan.FromSeconds(15));
            await using NoiseSecureChannel pairChannel = done.Channel;
            Assert.Equal(pc.DeviceId, done.Peer.DeviceId);

            // Barrier: once the PC answers on the pairing channel it has processed pair.confirm and saved the pair.
            Assert.Equal("pong", (await PingAsync(pairChannel, "c-pair-1"))?.Kind);
        }

        Assert.NotNull(phoneSas);
        Assert.Equal(companion.LastPcSas, phoneSas);
        Assert.NotNull(await companion.PairStore.GetAsync(phone.DeviceId, CancellationToken.None));

        // 4. The PC created the dual-signed grant, so the phone can reach it again without a rendezvous.
        await WaitUntilAsync(() => registry.HasActiveGrantAsync(pc.DeviceId, phone.DeviceId, allowCrossTenant: false).GetAwaiter().GetResult());

        // The invite in the QR was single-use.
        using (DeviceIdentity intruder = DeviceIdentity.Generate())
        await using (RelayClient intruderRelay = relay.CreateClient(intruder))
        {
            await Assert.ThrowsAsync<ProtocolException>(async () =>
                await intruderRelay.ConnectAndEnrollAsync(new Uri(RelayUrl), phoneInvite, CancellationToken.None));
        }

        // 5. Reconnect from "another network": Noise KK through the Relay, then ping/pong with the Companion host.
        await using (RelayClient phoneRelay2 = relay.CreateClient(phone))
        {
            await phoneRelay2.ConnectAsync(new Uri(RelayUrl), CancellationToken.None);
            await using ITransportConnection kkTransport = phoneRelay2.AsTransportConnection(ownsClient: false);
            await using NoiseSecureChannel kk = await EstablishKkAsync(kkTransport, phone, pc);
            Assert.Equal("pong", (await PingAsync(kk, "c-kk-1"))?.Kind);
            Assert.Equal(1, companion.Hub.Status.ActivePeers);
        }

        // 6. Revoking the phone on the PC also removes the Relay grant.
        await companion.Hub.TryRevokeGrantAsync(phone.DeviceId, CancellationToken.None);
        Assert.False(await registry.HasActiveGrantAsync(pc.DeviceId, phone.DeviceId, allowCrossTenant: false));
    }

    [Fact]
    public async Task Restart_UsesSavedServer_WithoutNewLink_AndForgetRemovesIt()
    {
        await using RelayFactory relay = new(relayDir);
        RelayRegistry registry = relay.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("default");
        string serverLink = EnrollmentLink.Build(RelayUrl, (await registry.CreateInviteAsync("default", TimeSpan.FromMinutes(30), maxUses: 1)).Token);
        using DeviceIdentity pc = DeviceIdentity.Generate();

        await using (CompanionUnderTest first = new(pc, companionDir, relay))
        {
            Assert.Null(await first.Hub.ConnectWithLinkAsync(serverLink, CancellationToken.None));
            await WaitUntilAsync(() => first.Hub.Status.State == RelayLinkState.Connected);
        }

        await using CompanionUnderTest second = new(pc, companionDir, relay);
        await second.Hub.StartAsync(CancellationToken.None);
        await WaitUntilAsync(() => second.Hub.Status.State == RelayLinkState.Connected);
        Assert.NotNull(await second.Hub.PreparePairingAsync(DateTimeOffset.UtcNow.AddSeconds(60), CancellationToken.None));

        await second.Hub.ForgetAsync(CancellationToken.None);
        Assert.Equal(RelayLinkState.NotConfigured, second.Hub.Status.State);
        Assert.Null(new RelayConfigStore(companionDir).Load());
        Assert.Null(await second.Hub.PreparePairingAsync(DateTimeOffset.UtcNow.AddSeconds(60), CancellationToken.None));
    }

    [Fact]
    public async Task ConnectWithLink_BadOrUsedLink_ReportsHint_AndSavesNothing()
    {
        await using RelayFactory relay = new(relayDir);
        RelayRegistry registry = relay.Services.GetRequiredService<RelayRegistry>();
        await registry.CreateTenantAsync("default");
        string invite = (await registry.CreateInviteAsync("default", TimeSpan.FromMinutes(30), maxUses: 1)).Token;
        using DeviceIdentity pc = DeviceIdentity.Generate();
        using DeviceIdentity otherPc = DeviceIdentity.Generate();

        await using (CompanionUnderTest other = new(otherPc, Path.Combine(companionDir, "other"), relay))
        {
            Assert.Null(await other.Hub.ConnectWithLinkAsync(EnrollmentLink.Build(RelayUrl, invite), CancellationToken.None));
        }

        await using CompanionUnderTest companion = new(pc, companionDir, relay);

        RelayProblem? invalid = await companion.Hub.ConnectWithLinkAsync("https://example.com/not-a-link", CancellationToken.None);
        Assert.Equal("invalid_link", invalid?.Code);

        RelayProblem? used = await companion.Hub.ConnectWithLinkAsync(EnrollmentLink.Build(RelayUrl, invite), CancellationToken.None);
        Assert.Equal("invite_rejected", used?.Code);
        Assert.Contains("--new-code", used!.Hint, StringComparison.Ordinal);

        Assert.Equal(RelayLinkState.NotConfigured, companion.Hub.Status.State);
        Assert.False(File.Exists(Path.Combine(companionDir, "relay.json")));
    }

    [Fact]
    public void Describe_MapsFailuresToActionableHints()
    {
        Assert.Equal("certificate", CompanionRelayHub.Describe(new HttpRequestException("tls", new AuthenticationException("bad cert")), enrolling: true).Code);
        Assert.Equal("certificate", CompanionRelayHub.Describe(new WebSocketException("wrapped", new HttpRequestException("x", new AuthenticationException())), enrolling: false).Code);

        var notAuthorized = new ProtocolException(new ProtocolError(ProtocolErrorCode.NotAuthorized, "no"));
        Assert.Equal("invite_rejected", CompanionRelayHub.Describe(notAuthorized, enrolling: true).Code);
        Assert.Equal("auth_failed", CompanionRelayHub.Describe(notAuthorized, enrolling: false).Code);
        Assert.Equal("auth_failed", CompanionRelayHub.Describe(new ProtocolException(new ProtocolError(ProtocolErrorCode.AuthFailed, "clock")), enrolling: false).Code);
        Assert.Equal("protocol", CompanionRelayHub.Describe(new ProtocolException(new ProtocolError(ProtocolErrorCode.ProtocolVersion, "v")), enrolling: false).Code);

        Assert.Equal("unreachable", CompanionRelayHub.Describe(new HttpRequestException("refused", new System.Net.Sockets.SocketException(10061)), enrolling: true).Code);
        Assert.Equal("unreachable", CompanionRelayHub.Describe(new WebSocketException("closed"), enrolling: false).Code);
        Assert.Equal("unreachable", CompanionRelayHub.Describe(new TimeoutException(), enrolling: false).Code);
        Assert.Equal("unknown", CompanionRelayHub.Describe(new InvalidOperationException("?"), enrolling: false).Code);

        foreach (RelayProblem p in new[]
                 {
                     CompanionRelayHub.Describe(notAuthorized, enrolling: true),
                     CompanionRelayHub.Describe(new TimeoutException(), enrolling: false),
                 })
        {
            Assert.False(string.IsNullOrWhiteSpace(p.Message));
            Assert.False(string.IsNullOrWhiteSpace(p.Hint));
        }
    }

    private static async Task<NoiseSecureChannel> EstablishKkAsync(ITransportConnection transport, DeviceIdentity phone, DeviceIdentity pc) =>
        await NoiseSecureChannel.EstablishAsync(
            transport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                Mode = NoiseMode.Relay,
                LocalStatic = phone.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pc.StaticPublicKey, pc.SigningPublicKey),
                DestinationId = pc.DeviceId,
                OwnsTransport = false,
            },
            CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(10));

    private static async Task<InnerMessage?> PingAsync(NoiseSecureChannel channel, string corr)
    {
        using JsonDocument empty = JsonDocument.Parse("{}");
        await channel.SendAsync("ping", corr, empty.RootElement, CancellationToken.None);
        return await channel.ReceiveAsync(CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(10);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "condition not met within 10 s");
            await Task.Delay(25);
        }
    }

    /// <summary>The Companion's connectivity pieces, wired as in Program.cs, with the Relay WebSocket going to the test server.</summary>
    private sealed class CompanionUnderTest : IAsyncDisposable
    {
        public CompanionUnderTest(DeviceIdentity identity, string dataDir, RelayFactory relay)
        {
            PairStore = new InMemoryPairStore();
            Pairing = new QrPairingService(identity, PairStore);
            Host = new CompanionSessionHost(
                identity,
                PairStore,
                Pairing,
                new MessageRouter(),
                confirmSasAsync: (req, _) =>
                {
                    LastPcSas = req.SasCode;
                    return ValueTask.FromResult(true);
                });
            Hub = new CompanionRelayHub(identity, Host, new RelayConfigStore(dataDir), webSocketFactory: relay.ConnectWebSocketAsync);
            CompanionRelayHub hub = Hub;
            Host.PairingCompleted = async (completion, mode, ct) =>
            {
                if (mode == NoiseMode.Relay)
                {
                    await hub.TryCreateGrantAsync(completion, ct);
                }
            };
        }

        public InMemoryPairStore PairStore { get; }

        public QrPairingService Pairing { get; }

        public CompanionSessionHost Host { get; }

        public CompanionRelayHub Hub { get; }

        public string? LastPcSas { get; private set; }

        public async ValueTask DisposeAsync()
        {
            await Hub.DisposeAsync();
            await Host.DisposeAsync();
            Pairing.Dispose();
        }
    }

    private sealed class RelayFactory(string dataDir) : WebApplicationFactory<global::Program>
    {
        public async ValueTask<WebSocket> ConnectWebSocketAsync(Uri uri, CancellationToken ct)
        {
            WebSocketClient client = Server.CreateWebSocketClient();
            return await client.ConnectAsync(new Uri("ws://localhost" + uri.PathAndQuery), ct);
        }

        public RelayClient CreateClient(DeviceIdentity identity) =>
            new(identity, new RelayClientOptions { WebSocketFactory = ConnectWebSocketAsync });

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_RELAY:DataDir"] = dataDir,
                    ["FREEREIN_RELAY:PublicUrl"] = RelayUrl,
                    ["FREEREIN_RELAY:Limits:FramesPerSecond"] = 200.ToString(CultureInfo.InvariantCulture),
                });
            });
        }
    }
}

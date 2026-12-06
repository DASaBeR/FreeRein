using System.Net;
using System.Net.WebSockets;
using System.Text;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Transport;
using FreeRein.Relay.Cli;
using FreeRein.Relay.Metrics;
using FreeRein.Relay.Routing;
using FreeRein.Relay.Storage;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FreeRein.Relay.Tests;

public sealed class RelaySkeletonTests : IDisposable
{
    private readonly string tempDir;

    public RelaySkeletonTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-relay-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(tempDir))
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Ignore transient SQLite file lock on Windows test teardown.
            }
        }
    }

    [Fact]
    public async Task WebSocket_Plumbing_Routes_Multiple_Independent_Pairs_And_Overwrites_Src()
    {
        await using RelayTestFactory factory = new(tempDir);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        RelayTenant tenant = await registry.CreateTenantAsync("default");

        using var pc1Id = DeviceIdentity.Generate();
        using var mob1Id = DeviceIdentity.Generate();
        using var pc2Id = DeviceIdentity.Generate();
        using var mob2Id = DeviceIdentity.Generate();

        await registry.RegisterDeviceAsync("default", pc1Id.DeviceId, pc1Id.SigningPublicKey, pc1Id.StaticPublicKey);
        await registry.RegisterDeviceAsync("default", mob1Id.DeviceId, mob1Id.SigningPublicKey, mob1Id.StaticPublicKey);
        await registry.RegisterDeviceAsync("default", pc2Id.DeviceId, pc2Id.SigningPublicKey, pc2Id.StaticPublicKey);
        await registry.RegisterDeviceAsync("default", mob2Id.DeviceId, mob2Id.SigningPublicKey, mob2Id.StaticPublicKey);
        await registry.CreateGrantAsync(pc1Id.DeviceId, mob1Id.DeviceId, tenant.Id);
        await registry.CreateGrantAsync(pc2Id.DeviceId, mob2Id.DeviceId, tenant.Id);

        await using RelayClient pc1 = CreateClient(factory, pc1Id);
        await using RelayClient mob1 = CreateClient(factory, mob1Id);
        await using RelayClient pc2 = CreateClient(factory, pc2Id);
        await using RelayClient mob2 = CreateClient(factory, mob2Id);

        Uri wsUri = new("ws://localhost/ws");
        await pc1.ConnectAsync(wsUri, CancellationToken.None);
        await mob1.ConnectAsync(wsUri, CancellationToken.None);
        await pc2.ConnectAsync(wsUri, CancellationToken.None);
        await mob2.ConnectAsync(wsUri, CancellationToken.None);

        // Pair 1 sends a frame with a spoofed src -> Relay overwrites src with pc1Id.DeviceId.
        byte[] payload1 = Encoding.UTF8.GetBytes("ciphertext-pair-1");
        byte[] frame1 = EncodeDataFrame(dst: mob1Id.DeviceId, spoofedSrc: "SPOOFED_ID", body: payload1);
        await pc1.SendFrameAsync(frame1, CancellationToken.None);

        // Pair 2 sends an independent frame.
        byte[] payload2 = Encoding.UTF8.GetBytes("ciphertext-pair-2");
        byte[] frame2 = EncodeDataFrame(dst: mob2Id.DeviceId, spoofedSrc: null, body: payload2);
        await pc2.SendFrameAsync(frame2, CancellationToken.None);

        Frame got1 = await ReceiveFrameAsync(mob1);
        Assert.Equal(pc1Id.DeviceId, got1.Header.Src);
        Assert.Equal(mob1Id.DeviceId, got1.Header.Dst);
        Assert.Equal(payload1, got1.Body.ToArray());

        Frame got2 = await ReceiveFrameAsync(mob2);
        Assert.Equal(pc2Id.DeviceId, got2.Header.Src);
        Assert.Equal(mob2Id.DeviceId, got2.Header.Dst);
        Assert.Equal(payload2, got2.Body.ToArray());

        // Metrics reflect routed frames and contain no device IDs or payload text.
        using HttpClient http = factory.CreateClient();
        string metricsText = await http.GetStringAsync("/metrics");
        Assert.Contains("freerein_relay_frames_routed_total 2", metricsText, StringComparison.Ordinal);
        Assert.DoesNotContain(pc1Id.DeviceId, metricsText, StringComparison.Ordinal);
        Assert.DoesNotContain("ciphertext-pair-1", metricsText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Graceful_Shutdown_Sends_1001_GoingAway_And_Clients_Reconnect_After_Restart()
    {
        using var pcId = DeviceIdentity.Generate();
        using var mobId = DeviceIdentity.Generate();
        Uri wsUri = new("ws://localhost/ws");

        await using (RelayTestFactory factory1 = new(tempDir))
        {
            RelayRegistry registry1 = factory1.Services.GetRequiredService<RelayRegistry>();
            RelayTenant tenant = await registry1.CreateTenantAsync("default");
            await registry1.RegisterDeviceAsync("default", pcId.DeviceId, pcId.SigningPublicKey, pcId.StaticPublicKey);
            await registry1.RegisterDeviceAsync("default", mobId.DeviceId, mobId.SigningPublicKey, mobId.StaticPublicKey);
            await registry1.CreateGrantAsync(pcId.DeviceId, mobId.DeviceId, tenant.Id);

            await using RelayClient pc1 = CreateClient(factory1, pcId);
            await pc1.ConnectAsync(wsUri, CancellationToken.None);
            Assert.Equal(RelayClientState.Authenticated, pc1.State);

            IRelayConnectionRouter router = factory1.Services.GetRequiredService<IRelayConnectionRouter>();
            await router.ShutdownGoingAwayAsync(CancellationToken.None);

            // ReceiveFrameAsync returns null once 1001 Going Away arrives.
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            byte[]? eof = await pc1.ReceiveFrameAsync(cts.Token);
            Assert.Null(eof);
            Assert.Equal(RelayClientState.GoingAway, pc1.State);
        }

        // Restart Relay on the same SQLite data directory -> clients reconnect using persisted devices & grants.
        await using (RelayTestFactory factory2 = new(tempDir))
        {
            await using RelayClient pc2 = CreateClient(factory2, pcId);
            await using RelayClient mob2 = CreateClient(factory2, mobId);
            await pc2.ConnectAsync(wsUri, CancellationToken.None);
            await mob2.ConnectAsync(wsUri, CancellationToken.None);

            byte[] frame = EncodeDataFrame(mobId.DeviceId, null, Encoding.UTF8.GetBytes("after-restart"));
            await pc2.SendFrameAsync(frame, CancellationToken.None);

            Frame received = await ReceiveFrameAsync(mob2);
            Assert.Equal("after-restart", Encoding.UTF8.GetString(received.Body.Span));
        }
    }

    [Fact]
    public async Task AdminCli_And_SqliteRegistry_Manage_Tenants_HashedInvites_Devices_Grants_And_Healthcheck()
    {
        await using RelayTestFactory factory = new(tempDir);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();

        // 1. tenant create & list
        (int code1, string out1, _) = await RunCliAsync(registry, ["tenant", "create", "--name", "home"]);
        Assert.Equal(0, code1);
        Assert.Contains("home", out1, StringComparison.Ordinal);

        (int code2, string out2, _) = await RunCliAsync(registry, ["tenant", "list"]);
        Assert.Equal(0, code2);
        Assert.Contains("home", out2, StringComparison.Ordinal);

        // 2. invite create -> plaintext token returned once, NEVER stored in SQLite
        (int code3, string out3, _) = await RunCliAsync(registry, ["invite", "create", "--tenant", "home", "--ttl", "24h", "--uses", "1"]);
        Assert.Equal(0, code3);
        string[] lines = out3.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string token = lines[^1];
        Assert.True(token.Length >= 40);

        SqliteConnection.ClearAllPools();
        using (var fs = new FileStream(Path.Combine(tempDir, "relay.db"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            byte[] dbBytes = new byte[fs.Length];
            await fs.ReadExactlyAsync(dbBytes);
            string dbAscii = Encoding.Latin1.GetString(dbBytes);
            Assert.DoesNotContain(token, dbAscii, StringComparison.Ordinal);
        }

        // 3. devices & grants list/revoke
        using var pc = DeviceIdentity.Generate();
        using var mob = DeviceIdentity.Generate();
        await registry.RegisterDeviceAsync("home", pc.DeviceId, pc.SigningPublicKey, pc.StaticPublicKey);
        await registry.RegisterDeviceAsync("home", mob.DeviceId, mob.SigningPublicKey, mob.StaticPublicKey);
        IReadOnlyList<RelayTenant> tenants = await registry.ListTenantsAsync();
        await registry.CreateGrantAsync(pc.DeviceId, mob.DeviceId, tenants[0].Id);

        (int code4, string out4, _) = await RunCliAsync(registry, ["device", "list", "--tenant", "home"]);
        Assert.Equal(0, code4);
        Assert.Contains(pc.DeviceId, out4, StringComparison.Ordinal);

        (int code5, string out5, _) = await RunCliAsync(registry, ["grant", "list"]);
        Assert.Equal(0, code5);
        Assert.Contains(mob.DeviceId, out5, StringComparison.Ordinal);

        (int code6, _, _) = await RunCliAsync(registry, ["grant", "revoke", pc.DeviceId, mob.DeviceId]);
        Assert.Equal(0, code6);

        (int code7, _, _) = await RunCliAsync(registry, ["device", "revoke", mob.DeviceId]);
        Assert.Equal(0, code7);

        IReadOnlyList<RelayDevice> devicesAfter = await registry.ListDevicesAsync("home");
        Assert.Contains(devicesAfter, d => d.DeviceId == mob.DeviceId && d.RevokedAt.HasValue);

        // 4. healthcheck subcommand against /healthz
        using var swOut = new StringWriter();
        using var swErr = new StringWriter();
        int hcCode = await RelayAdminCli.ExecuteAsync(
            ["healthcheck", "--url", "http://localhost/healthz"],
            registry,
            swOut,
            swErr,
            healthHttpHandler: factory.Server.CreateHandler());
        Assert.Equal(0, hcCode);
        Assert.Contains("ok", swOut.ToString(), StringComparison.Ordinal);

        // 5. --print-body echoes the response (used by CI to grep /metrics from inside the container).
        using var bodyOut = new StringWriter();
        using var bodyErr = new StringWriter();
        int bodyCode = await RelayAdminCli.ExecuteAsync(
            ["healthcheck", "--url", "http://localhost/metrics", "--print-body"],
            registry,
            bodyOut,
            bodyErr,
            healthHttpHandler: factory.Server.CreateHandler());
        Assert.Equal(0, bodyCode);
        Assert.Contains("freerein_relay_active_connections", bodyOut.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RateLimiter_Returns_429_And_Increments_Metrics_On_Flood()
    {
        await using RelayTestFactory factory = new(tempDir, handshakesPerIpPerMinute: 2);
        using HttpClient http = factory.CreateClient();

        // First 2 requests pass rate limiter (return 400 because plain HTTP GET is not a WebSocket upgrade).
        Assert.Equal(HttpStatusCode.BadRequest, (await http.GetAsync("/ws")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.GetAsync("/ws")).StatusCode);

        // 3rd request hits the rate limiter -> 429 Too Many Requests.
        Assert.Equal(HttpStatusCode.TooManyRequests, (await http.GetAsync("/ws")).StatusCode);

        RelayMetrics metrics = factory.Services.GetRequiredService<RelayMetrics>();
        Assert.True(metrics.RateLimitHits >= 1);
    }

    private static byte[] EncodeDataFrame(string dst, string? spoofedSrc, byte[] body)
    {
        var header = new OuterHeader
        {
            Type = FrameType.Data,
            Dst = dst,
            Src = spoofedSrc,
            Channel = "ch-relay-4a-test",
            Id = "AAAAAAAAAAAAAAAA",
        };
        Assert.True(FrameCodec.TryEncode(header, body, FrameCodecOptions.Default, out byte[]? encoded, out _));
        return encoded!;
    }

    private static RelayClient CreateClient(RelayTestFactory factory, DeviceIdentity identity) =>
        new(identity, new RelayClientOptions
        {
            WebSocketFactory = async (uri, ct) =>
            {
                WebSocketClient wsClient = factory.Server.CreateWebSocketClient();
                return await wsClient.ConnectAsync(uri, ct);
            },
        });

    private static async Task<Frame> ReceiveFrameAsync(RelayClient client)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        byte[]? raw = await client.ReceiveFrameAsync(cts.Token);
        Assert.NotNull(raw);
        Assert.True(FrameCodec.TryDecode(raw, FrameCodecOptions.Default, out Frame frame, out _));
        return frame;
    }

    private static async Task<(int Code, string StdOut, string StdErr)> RunCliAsync(RelayRegistry registry, string[] args)
    {
        using var swOut = new StringWriter();
        using var swErr = new StringWriter();
        int code = await RelayAdminCli.ExecuteAsync(args, registry, swOut, swErr);
        return (code, swOut.ToString(), swErr.ToString());
    }

    private sealed class RelayTestFactory(string dataDir, int handshakesPerIpPerMinute = 100) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_RELAY:DataDir"] = dataDir,
                    ["FREEREIN_RELAY:PublicUrl"] = "wss://relay.test/ws",
                    ["FREEREIN_RELAY:Limits:HandshakesPerIpPerMinute"] = handshakesPerIpPerMinute.ToString(System.Globalization.CultureInfo.InvariantCulture),
                });
            });
        }
    }
}


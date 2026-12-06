using System.Diagnostics;
using System.Globalization;
using System.Text;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Transport;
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
using Xunit.Abstractions;

namespace FreeRein.Relay.Tests;

/// <summary>
/// Relay load and reconnect-storm measurements at 10, 50, and 100 concurrent pairs (roadmap 5B).
/// Verifies zero misrouted frames and logs measured throughput, p50/p95/p99 latency, CPU time, and memory.
/// Results are measurements on stated hardware, not capacity guarantees.
/// </summary>
public sealed class RelayLoadTests(ITestOutputHelper output) : IDisposable
{
    private readonly string tempDir = CreateTempDir();
    private static readonly Uri RelayWsUri = new("ws://localhost/ws");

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
                // Ignore transient SQLite WAL lock on Windows teardown.
            }
        }
    }

    [Theory]
    [InlineData(10, 10)]
    [InlineData(50, 10)]
    [InlineData(100, 10)]
    public async Task Load_ConcurrentPairs_ZeroMisroutedFrames_MeasuresLatencyAndThroughput(int pairCount, int framesPerPair)
    {
        string runDir = Path.Combine(tempDir, $"pairs-{pairCount}");
        Directory.CreateDirectory(runDir);

        await using var factory = new LoadRelayFactory(runDir, maxTotalConnections: pairCount * 2 + 64);
        RelayRegistry registry = factory.Services.GetRequiredService<RelayRegistry>();
        RelayTenant tenant = await registry.CreateTenantAsync("load");

        List<DeviceIdentity> pcs = new(pairCount);
        List<DeviceIdentity> mobs = new(pairCount);
        List<RelayClient> pcClients = new(pairCount);
        List<RelayClient> mobClients = new(pairCount);

        try
        {
            for (int i = 0; i < pairCount; i++)
            {
                var pc = DeviceIdentity.Generate();
                var mob = DeviceIdentity.Generate();
                pcs.Add(pc);
                mobs.Add(mob);
                await registry.RegisterDeviceAsync("load", pc.DeviceId, pc.SigningPublicKey, pc.StaticPublicKey);
                await registry.RegisterDeviceAsync("load", mob.DeviceId, mob.SigningPublicKey, mob.StaticPublicKey);
                await registry.CreateGrantAsync(pc.DeviceId, mob.DeviceId, tenant.Id);
                pcClients.Add(CreateClient(factory, pc));
                mobClients.Add(CreateClient(factory, mob));
            }

            // Connect all 2 * pairCount devices concurrently.
            await Task.WhenAll(
                pcClients.Select(c => c.ConnectAsync(RelayWsUri, CancellationToken.None).AsTask())
                    .Concat(mobClients.Select(c => c.ConnectAsync(RelayWsUri, CancellationToken.None).AsTask())));

            RelayMetrics metrics = factory.Services.GetRequiredService<RelayMetrics>();
            Assert.Equal(pairCount * 2, metrics.ActiveConnections);

            using Process proc = Process.GetCurrentProcess();
            TimeSpan cpuStart = proc.TotalProcessorTime;
            long gcStart = GC.GetTotalMemory(forceFullCollection: false);
            var totalSw = Stopwatch.StartNew();

            // Each pair exchanges framesPerPair tagged 1 KiB frames concurrently.
            double[][] latenciesByPair = new double[pairCount][];
            int misrouted = 0;

            await Task.WhenAll(Enumerable.Range(0, pairCount).Select(async pairIdx =>
            {
                double[] pairLatencies = new double[framesPerPair];
                latenciesByPair[pairIdx] = pairLatencies;
                string expectedSrc = pcs[pairIdx].DeviceId;
                string expectedDst = mobs[pairIdx].DeviceId;

                for (int m = 0; m < framesPerPair; m++)
                {
                    string tag = $"P{pairIdx:D3}-M{m:D3}:";
                    byte[] payload = new byte[1024];
                    Encoding.ASCII.GetBytes(tag, payload);

                    byte[] wire = EncodeDataFrame(expectedDst, payload);
                    var sw = Stopwatch.StartNew();
                    await pcClients[pairIdx].SendFrameAsync(wire, CancellationToken.None);

                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    byte[]? receivedRaw = await mobClients[pairIdx].ReceiveFrameAsync(cts.Token);
                    sw.Stop();
                    pairLatencies[m] = sw.Elapsed.TotalMilliseconds;

                    if (receivedRaw is null ||
                        !FrameCodec.TryDecode(receivedRaw, FrameCodecOptions.Default, out Frame frame, out _) ||
                        !string.Equals(frame.Header.Src, expectedSrc, StringComparison.Ordinal) ||
                        !string.Equals(frame.Header.Dst, expectedDst, StringComparison.Ordinal) ||
                        !frame.Body.Span.StartsWith(Encoding.ASCII.GetBytes(tag)))
                    {
                        Interlocked.Increment(ref misrouted);
                    }
                }
            }));

            totalSw.Stop();
            TimeSpan cpuDelta = proc.TotalProcessorTime - cpuStart;
            long managedBytes = GC.GetTotalMemory(forceFullCollection: false);
            long workingSetMb = proc.WorkingSet64 / (1024 * 1024);

            Assert.Equal(0, misrouted);

            double[] allLatencies = latenciesByPair.SelectMany(x => x).OrderBy(x => x).ToArray();
            int totalFrames = pairCount * framesPerPair;
            double p50 = Percentile(allLatencies, 0.50);
            double p95 = Percentile(allLatencies, 0.95);
            double p99 = Percentile(allLatencies, 0.99);
            double fps = totalFrames / Math.Max(0.001, totalSw.Elapsed.TotalSeconds);

            output.WriteLine(string.Create(
                CultureInfo.InvariantCulture,
                $"LOAD_RESULT pairs={pairCount} conns={pairCount * 2} frames={totalFrames} misrouted={misrouted} elapsedMs={totalSw.Elapsed.TotalMilliseconds:F1} fps={fps:F1} p50Ms={p50:F2} p95Ms={p95:F2} p99Ms={p99:F2} cpuMs={cpuDelta.TotalMilliseconds:F1} managedMiB={managedBytes / (1024.0 * 1024.0):F1} deltaManagedMiB={(managedBytes - gcStart) / (1024.0 * 1024.0):F1} workingSetMiB={workingSetMb}"));
        }
        finally
        {
            await Task.WhenAll(pcClients.Select(c => c.DisposeAsync().AsTask()).Concat(mobClients.Select(c => c.DisposeAsync().AsTask())));
            foreach (DeviceIdentity d in pcs)
            {
                d.Dispose();
            }

            foreach (DeviceIdentity d in mobs)
            {
                d.Dispose();
            }
        }
    }

    [Fact]
    public async Task Load_ReconnectStorm_50Devices_RecoverCleanlyAfter1001GoingAway()
    {
        const int DeviceCount = 50;
        string runDir = Path.Combine(tempDir, "storm-50");
        Directory.CreateDirectory(runDir);

        List<DeviceIdentity> devices = [];
        try
        {
            await using (var factory1 = new LoadRelayFactory(runDir, maxTotalConnections: 256))
            {
                RelayRegistry reg1 = factory1.Services.GetRequiredService<RelayRegistry>();
                await reg1.CreateTenantAsync("storm");

                List<RelayClient> clients1 = [];
                try
                {
                    for (int i = 0; i < DeviceCount; i++)
                    {
                        var id = DeviceIdentity.Generate();
                        devices.Add(id);
                        await reg1.RegisterDeviceAsync("storm", id.DeviceId, id.SigningPublicKey, id.StaticPublicKey);
                        clients1.Add(CreateClient(factory1, id));
                    }

                    await Task.WhenAll(clients1.Select(c => c.ConnectAsync(RelayWsUri, CancellationToken.None).AsTask()));

                    IRelayConnectionRouter router = factory1.Services.GetRequiredService<IRelayConnectionRouter>();
                    await router.ShutdownGoingAwayAsync(CancellationToken.None);

                    await Task.WhenAll(clients1.Select(async c =>
                    {
                        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                        Assert.Null(await c.ReceiveFrameAsync(cts.Token));
                        Assert.Equal(RelayClientState.GoingAway, c.State);
                    }));
                }
                finally
                {
                    await Task.WhenAll(clients1.Select(c => c.DisposeAsync().AsTask()));
                }
            }

            // Reconnect storm against restarted Relay on same SQLite directory.
            await using var factory2 = new LoadRelayFactory(runDir, maxTotalConnections: 256);
            List<RelayClient> clients2 = devices.Select(d => CreateClient(factory2, d)).ToList();
            try
            {
                var sw = Stopwatch.StartNew();
                await Task.WhenAll(clients2.Select(c => c.ConnectAsync(RelayWsUri, CancellationToken.None).AsTask()));
                sw.Stop();

                Assert.All(clients2, c => Assert.Equal(RelayClientState.Authenticated, c.State));
                output.WriteLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"STORM_RESULT devices={DeviceCount} reconnectElapsedMs={sw.Elapsed.TotalMilliseconds:F1}"));
            }
            finally
            {
                await Task.WhenAll(clients2.Select(c => c.DisposeAsync().AsTask()));
            }
        }
        finally
        {
            foreach (DeviceIdentity d in devices)
            {
                d.Dispose();
            }
        }
    }

    private static double Percentile(double[] sorted, double p)
    {
        if (sorted.Length == 0)
        {
            return 0;
        }

        int idx = (int)Math.Ceiling(p * sorted.Length) - 1;
        return sorted[Math.Clamp(idx, 0, sorted.Length - 1)];
    }

    private static RelayClient CreateClient(WebApplicationFactory<Program> factory, DeviceIdentity identity) =>
        new(identity, new RelayClientOptions
        {
            WebSocketFactory = async (uri, ct) =>
            {
                WebSocketClient wsClient = factory.Server.CreateWebSocketClient();
                return await wsClient.ConnectAsync(uri, ct);
            },
        });

    private static byte[] EncodeDataFrame(string dst, byte[] body)
    {
        var header = new OuterHeader
        {
            Type = FrameType.Data,
            Dst = dst,
            Channel = "ch-relay-5b-load",
            Id = "AAAAAAAAAAAAAAAA",
        };
        Assert.True(FrameCodec.TryEncode(header, body, FrameCodecOptions.Default, out byte[]? encoded, out _));
        return encoded!;
    }

    private static string CreateTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "freerein-relay-load-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private sealed class LoadRelayFactory(string dataDir, int maxTotalConnections) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_RELAY:DataDir"] = dataDir,
                    ["FREEREIN_RELAY:PublicUrl"] = "wss://relay.load/ws",
                    ["FREEREIN_RELAY:Limits:MaxTotalConnections"] = maxTotalConnections.ToString(CultureInfo.InvariantCulture),
                    ["FREEREIN_RELAY:Limits:HandshakesPerIpPerMinute"] = "10000",
                    ["FREEREIN_RELAY:Limits:FramesPerSecond"] = "10000",
                    ["FREEREIN_RELAY:Limits:BytesPerSecond"] = "104857600",
                });
            });
        }
    }
}


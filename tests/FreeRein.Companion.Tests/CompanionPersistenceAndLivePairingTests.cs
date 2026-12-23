using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FreeRein.Companion.Connectivity;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;
using FreeRein.Connectivity.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace FreeRein.Companion.Tests;

public sealed class CompanionPersistenceAndLivePairingTests : IDisposable
{
    private static readonly string[] AllowedProjects = ["proj-7a"];
    private readonly string tempDir;

    public CompanionPersistenceAndLivePairingTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-comp-7a-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(tempDir))
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Ignore transient cleanup error on Windows.
            }
        }
    }

    [Fact]
    public async Task Companion_PersistsIdentityPairsAndPolicies_AcrossRestart_And_EnforcesLiveRevoke()
    {
        using var mobileId = DeviceIdentity.Generate();
        string pcDeviceId1;
        byte[] pcStaticPub;
        byte[] pcSigningPub;

        // 1. First Companion run: live QR pairing over KestrelWebSocketListener + UI SAS approval + policy save.
        await using (var factory1 = new Companion7ATestFactory(tempDir))
        {
            using HttpClient http1 = factory1.CreateClient();
            DeviceIdentity pcIdentity1 = factory1.Services.GetRequiredService<DeviceIdentity>();
            pcDeviceId1 = pcIdentity1.DeviceId;
            pcStaticPub = pcIdentity1.StaticPublicKey.ToArray();
            pcSigningPub = pcIdentity1.SigningPublicKey.ToArray();

            CompanionConnectivityService conn1 = factory1.Services.GetRequiredService<CompanionConnectivityService>();
            Assert.NotEmpty(conn1.ListeningEndpoints);
            Uri wsUri1 = new($"ws://127.0.0.1:{conn1.ListeningEndpoints[0].Port}/ws");

            // Start QR pairing via REST API.
            HttpResponseMessage startResp = await http1.PostAsync("/api/pairing/start", content: null);
            Assert.Equal(HttpStatusCode.OK, startResp.StatusCode);
            using JsonDocument startDoc = JsonDocument.Parse(await startResp.Content.ReadAsStringAsync());
            string qrUri = startDoc.RootElement.GetProperty("qrUri").GetString()!;

            // Mobile connects over real WebSocket and runs XXpsk3 QR pairing.
            var provider = new WebSocketConnectionProvider();
            await using ITransportConnection mobTransport = await provider.ConnectAsync(
                new ConnectionEndpoint(EndpointKind.Lan, wsUri1),
                CancellationToken.None);

            string? mobileSas = null;
            Task<PairingCompletion> pairTask = PairingClient.PairAsync(
                mobTransport,
                mobileId,
                deviceName: "Redmi 9T",
                platform: "android",
                qrUri: qrUri,
                confirmSasAsync: (req, _) =>
                {
                    mobileSas = req.SasCode;
                    return ValueTask.FromResult(true);
                }).AsTask();

            // Poll Companion UI SAS endpoint until the pending SAS prompt appears, then approve it.
            PendingSasView? pendingSas = null;
            for (int i = 0; i < 60; i++)
            {
                PendingSasView[]? list = await http1.GetFromJsonAsync<PendingSasView[]>("/api/pairing/sas");
                if (list is { Length: > 0 })
                {
                    pendingSas = list[0];
                    break;
                }

                await Task.Delay(50);
            }

            Assert.NotNull(pendingSas);
            Assert.Equal(mobileId.DeviceId, pendingSas!.PeerDeviceId);

            HttpResponseMessage approveResp = await http1.PostAsJsonAsync(
                $"/api/pairing/sas/{pendingSas.RequestId}",
                new { approved = true });
            Assert.Equal(HttpStatusCode.OK, approveResp.StatusCode);

            PairingCompletion completed = await pairTask.WaitAsync(TimeSpan.FromSeconds(5));
            await using NoiseSecureChannel _ch = completed.Channel;
            Assert.Equal(mobileSas, pendingSas.SasCode);
            Assert.Equal(pcDeviceId1, completed.Peer.DeviceId);

            // Save persistent per-pair policy via UI API.
            HttpResponseMessage putPol = await http1.PutAsJsonAsync($"/api/policies/{mobileId.DeviceId}", new
            {
                allowedProjects = AllowedProjects,
                mayStartAgents = true,
                mayStopAgents = true,
                maySendPrompts = true,
                mayApprovePermissions = false,
                mayReadSessions = true,
            });
            Assert.Equal(HttpStatusCode.OK, putPol.StatusCode);
        }

        // 2. Restart Companion on the EXACT SAME DataDir -> identity, pairs, and policies must reload!
        await using (var factory2 = new Companion7ATestFactory(tempDir))
        {
            using HttpClient http2 = factory2.CreateClient();
            DeviceIdentity pcIdentity2 = factory2.Services.GetRequiredService<DeviceIdentity>();
            Assert.Equal(pcDeviceId1, pcIdentity2.DeviceId);

            string pairsJson = await http2.GetStringAsync("/api/pairs");
            Assert.Contains(mobileId.DeviceId, pairsJson, StringComparison.Ordinal);

            HttpResponseMessage getPol = await http2.GetAsync($"/api/policies/{mobileId.DeviceId}");
            Assert.Equal(HttpStatusCode.OK, getPol.StatusCode);
            Assert.Contains("proj-7a", await getPol.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // Live Noise_KK reconnect without re-pairing!
            CompanionConnectivityService conn2 = factory2.Services.GetRequiredService<CompanionConnectivityService>();
            Uri wsUri2 = new($"ws://127.0.0.1:{conn2.ListeningEndpoints[0].Port}/ws");

            var provider = new WebSocketConnectionProvider();
            await using ITransportConnection mobTransport2 = await provider.ConnectAsync(
                new ConnectionEndpoint(EndpointKind.Lan, wsUri2),
                CancellationToken.None);

            await using NoiseSecureChannel kkChannel = await NoiseSecureChannel.EstablishAsync(
                mobTransport2,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobileId.StaticKeyPair,
                    RemotePeer = new PeerKeyInfo(pcStaticPub, pcSigningPub),
                },
                CancellationToken.None);

            // Send an authorized agent.start over the encrypted KK channel and verify audit entry.
            using JsonDocument startBody = JsonDocument.Parse("{\"agent\":\"claude-code\",\"projectId\":\"proj-7a\",\"options\":{}}");
            await kkChannel.SendAsync("agent.start", "c-7a", startBody.RootElement, CancellationToken.None);

            // Poll /api/audit until the routed action is persisted.
            string auditJson = string.Empty;
            for (int i = 0; i < 40; i++)
            {
                auditJson = await http2.GetStringAsync("/api/audit?limit=20");
                if (auditJson.Contains("proj-7a", StringComparison.Ordinal))
                {
                    break;
                }

                await Task.Delay(50);
            }

            Assert.Contains("proj-7a", auditJson, StringComparison.Ordinal);

            // 3. Live 1-click UI Revoke closes active session with DEVICE_REVOKED and removes policy.
            // Start receiving on the client (as a real Mobile app's receive loop does) before triggering revoke.
            using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));

            // On connect the PC sends the Claude Code Away state (Phase 11C-5). Read it first, so the client is already
            // waiting when the PC closes; otherwise the close can land while nothing reads and its reason is lost.
            InnerMessage? awayState = await kkChannel.ReceiveAsync(closeCts.Token);
            Assert.Equal("claude_away", awayState?.Body.GetProperty("type").GetString());

            Task<InnerMessage?> receiveTask = kkChannel.ReceiveAsync(closeCts.Token).AsTask();

            HttpResponseMessage revokeResp = await http2.PostAsync($"/api/pairs/{mobileId.DeviceId}/revoke", content: null);
            Assert.Equal(HttpStatusCode.OK, revokeResp.StatusCode);

            InnerMessage? eof = await receiveTask;
            Assert.Null(eof);
            Assert.Equal(ProtocolErrorCode.DeviceRevoked, kkChannel.CloseReason?.Code);

            Assert.Equal(HttpStatusCode.NotFound, (await http2.GetAsync($"/api/policies/{mobileId.DeviceId}")).StatusCode);

            // Subsequent KK reconnect from the revoked device must be rejected.
            await using ITransportConnection mobTransport3 = await provider.ConnectAsync(
                new ConnectionEndpoint(EndpointKind.Lan, wsUri2),
                CancellationToken.None);
            await Assert.ThrowsAsync<ProtocolException>(async () =>
                await NoiseSecureChannel.EstablishAsync(
                    mobTransport3,
                    new SecureChannelOptions
                    {
                        Pattern = NoisePattern.KK,
                        Initiator = true,
                        LocalRole = PeerRole.Mobile,
                        LocalStatic = mobileId.StaticKeyPair,
                        RemotePeer = new PeerKeyInfo(pcStaticPub, pcSigningPub),
                    },
                    CancellationToken.None));
        }
    }

    [Fact]
    public async Task Companion_LocalQrScript_NoExternalCdns_And_QrSecretNeverLoggedAtTrace()
    {
        var logCapture = new CapturingLoggerProvider();
        await using var factory = new Companion7ATestFactory(tempDir, logCapture);
        using HttpClient http = factory.CreateClient();

        // Local QR generator script is served from 127.0.0.1 and index.html has no external CDN URLs.
        string html = await http.GetStringAsync("/");
        Assert.DoesNotContain("https://", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("http://", html, StringComparison.OrdinalIgnoreCase);

        string qrJs = await http.GetStringAsync("/qr.js");
        Assert.Contains("FreeReinQr", qrJs, StringComparison.Ordinal);

        // Start QR pairing and assert neither qrUri nor its PSK appear in Trace logs.
        HttpResponseMessage startResp = await http.PostAsync("/api/pairing/start", content: null);
        Assert.Equal(HttpStatusCode.OK, startResp.StatusCode);
        using JsonDocument doc = JsonDocument.Parse(await startResp.Content.ReadAsStringAsync());
        string qrUri = doc.RootElement.GetProperty("qrUri").GetString()!;
        Assert.True(PairingUri.TryParse(qrUri, TimeProvider.System, out PairingQrPayload? parsed, out _));
        string pskB64;
        using (PairingQrPayload owned = parsed!)
        {
            pskB64 = Base64Url.Encode(owned.CopyPsk());
        }

        string allLogs = string.Join('\n', logCapture.Entries);
        Assert.DoesNotContain(qrUri, allLogs, StringComparison.Ordinal);
        Assert.DoesNotContain(pskB64, allLogs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Companion_PairingStart_ReplacesUnusedQr_ForSecondPhone_AndStatusTracksWindow()
    {
        await using var factory = new Companion7ATestFactory(tempDir);
        using HttpClient http = factory.CreateClient();

        // Nothing open yet.
        using (JsonDocument none = JsonDocument.Parse(await http.GetStringAsync("/api/pairing/status")))
        {
            Assert.False(none.RootElement.GetProperty("active").GetBoolean());
        }

        HttpResponseMessage first = await http.PostAsync("/api/pairing/start", content: null);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        using JsonDocument firstDoc = JsonDocument.Parse(await first.Content.ReadAsStringAsync());
        string firstId = firstDoc.RootElement.GetProperty("sessionId").GetString()!;

        // Asking again (second phone, or a reloaded page) must NOT 409: the unused window is replaced.
        HttpResponseMessage second = await http.PostAsync("/api/pairing/start", content: null);
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        using JsonDocument secondDoc = JsonDocument.Parse(await second.Content.ReadAsStringAsync());
        string secondId = secondDoc.RootElement.GetProperty("sessionId").GetString()!;
        Assert.NotEqual(firstId, secondId);
        Assert.NotEqual(
            firstDoc.RootElement.GetProperty("qrUri").GetString(),
            secondDoc.RootElement.GetProperty("qrUri").GetString());

        using (JsonDocument status = JsonDocument.Parse(await http.GetStringAsync("/api/pairing/status")))
        {
            Assert.True(status.RootElement.GetProperty("active").GetBoolean());
            Assert.Equal(secondId, status.RootElement.GetProperty("sessionId").GetString());
            Assert.Equal(0, status.RootElement.GetProperty("pendingApprovals").GetInt32());
        }

        await http.PostAsync("/api/pairing/cancel", content: null);
        using (JsonDocument closed = JsonDocument.Parse(await http.GetStringAsync("/api/pairing/status")))
        {
            Assert.False(closed.RootElement.GetProperty("active").GetBoolean());
        }
    }

    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        public ConcurrentQueue<string> Entries { get; } = new();
        public ILogger CreateLogger(string categoryName) => new LoggerImpl(categoryName, Entries);
        public void Dispose() { }

        private sealed class LoggerImpl(string category, ConcurrentQueue<string> entries) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => entries.Enqueue($"[{logLevel}] {category}: {formatter(state, exception)} {exception}");
        }
    }

    private sealed class Companion7ATestFactory(string dataDir, CapturingLoggerProvider? logCapture = null) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            if (logCapture is not null)
            {
                builder.ConfigureLogging(logging =>
                {
                    logging.SetMinimumLevel(LogLevel.Trace);
                    logging.AddProvider(logCapture);
                });
            }

            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_COMPANION:DataDir"] = dataDir,
                    ["FREEREIN_COMPANION:ListenerPort"] = "0",
                    ["FREEREIN_COMPANION:EnableMdns"] = "false",
                });
            });
        }
    }
}

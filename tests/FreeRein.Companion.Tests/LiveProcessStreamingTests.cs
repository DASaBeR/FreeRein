using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using FreeRein.Companion.Adapters;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;
using FreeRein.Connectivity.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FreeRein.Companion.Tests;

public sealed class LiveProcessStreamingTests : IDisposable
{
    private static readonly string[] AllowedProjects = ["proj-live"];
    private readonly string tempDir;
    private readonly string projectDir;

    public LiveProcessStreamingTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-comp-7b-" + Guid.NewGuid().ToString("N"));
        projectDir = Path.Combine(tempDir, "workspace");
        Directory.CreateDirectory(projectDir);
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
    public async Task LiveProcessAdapter_StreamsUtf8Output_ForwardsPermissions_And_DeliversPromptsOverNoiseKk()
    {
        // Deterministic local child-process script (UTF-8 output + permission prompt + prompt echo).
        string scriptPath = Path.Combine(tempDir, "sim-agent.ps1");
        await File.WriteAllTextAsync(
            scriptPath,
            """
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            [Console]::InputEncoding = [System.Text.Encoding]::UTF8
            [Console]::WriteLine('HELLO-UTF8-OK')
            [Console]::WriteLine('FREEREIN_PERM_REQ:{"requestId":"perm-7b-1","tool":"file.write","summary":"Write README.md"}')
            [Console]::Out.Flush()
            $dec = [Console]::ReadLine()
            [Console]::WriteLine("DECISION_APPLIED:$dec")
            [Console]::Out.Flush()
            $prompt = [Console]::ReadLine()
            [Console]::WriteLine("ECHO_PROMPT:$prompt")
            [Console]::Out.Flush()
            """,
            Encoding.UTF8);

        await using var factory = new Companion7BTestFactory(tempDir);
        using HttpClient http = factory.CreateClient();

        // Register the real local project directory via /api/projects.
        HttpResponseMessage regProj = await http.PutAsJsonAsync("/api/projects/proj-live", new
        {
            workingDirectory = projectDir,
            displayName = "Live Test Workspace",
        });
        Assert.Equal(HttpStatusCode.OK, regProj.StatusCode);

        // Register a live child-process adapter wired to ProjectRegistry, PeerStreamBridge, and PermissionRequestTracker.
        var adapterRegistry = factory.Services.GetRequiredService<AgentAdapterRegistry>();
        await using var liveAdapter = new LiveProcessAgentAdapter(
            agentId: "sim-agent",
            displayName: "Simulated Local Agent",
            executablePath: "powershell.exe",
            projectRegistry: factory.Services.GetRequiredService<ProjectRegistry>(),
            streamBridge: factory.Services.GetRequiredService<PeerStreamBridge>(),
            permissionTracker: factory.Services.GetRequiredService<PermissionRequestTracker>(),
            staticPrefixArgs: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath],
            appendStandardAgentArgs: false);
        adapterRegistry.Register(liveAdapter);

        // Seed paired mobile device and policy.
        using var mobileId = DeviceIdentity.Generate();
        IPairStore pairStore = factory.Services.GetRequiredService<IPairStore>();
        await pairStore.UpsertAsync(
            new PairedDeviceRecord(
                mobileId.DeviceId,
                mobileId.StaticPublicKey,
                mobileId.SigningPublicKey,
                "Redmi 9T",
                "android",
                DateTimeOffset.UtcNow),
            CancellationToken.None);

        HttpResponseMessage putPol = await http.PutAsJsonAsync($"/api/policies/{mobileId.DeviceId}", new
        {
            allowedProjects = AllowedProjects,
            mayStartAgents = true,
            mayStopAgents = true,
            maySendPrompts = true,
            mayApprovePermissions = true,
            mayReadSessions = true,
        });
        Assert.Equal(HttpStatusCode.OK, putPol.StatusCode);

        // Connect Mobile over real Noise_KK WebSocket to the live Companion listener.
        DeviceIdentity pcId = factory.Services.GetRequiredService<DeviceIdentity>();
        CompanionConnectivityService conn = factory.Services.GetRequiredService<CompanionConnectivityService>();
        Uri wsUri = new($"ws://127.0.0.1:{conn.ListeningEndpoints[0].Port}/ws");

        var provider = new WebSocketConnectionProvider();
        await using ITransportConnection mobTransport = await provider.ConnectAsync(
            new ConnectionEndpoint(EndpointKind.Lan, wsUri),
            CancellationToken.None);

        await using NoiseSecureChannel kk = await NoiseSecureChannel.EstablishAsync(
            mobTransport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileId.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey),
            },
            CancellationToken.None);

        // 1. Start the real child process over Noise_KK.
        using JsonDocument startBody = JsonDocument.Parse("{\"agent\":\"sim-agent\",\"projectId\":\"proj-live\",\"options\":{}}");
        await kk.SendAsync("agent.start", "c-start", startBody.RootElement, CancellationToken.None);

        // 2. Receive streamed stdout banner AND structured permission.request (never auto-approved).
        bool sawHello = false;
        bool sawPermissionReq = false;
        string? sessionId = null;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        while (!sawHello || !sawPermissionReq)
        {
            InnerMessage? msg = await kk.ReceiveAsync(cts.Token);
            Assert.NotNull(msg);
            if (msg!.Kind == "agent.stream")
            {
                sessionId ??= msg.Body.GetProperty("sessionId").GetString();
                if (msg.Body.GetProperty("chunk").GetString()!.Contains("HELLO-UTF8-OK", StringComparison.Ordinal))
                {
                    sawHello = true;
                }
            }
            else if (msg.Kind == "permission.request")
            {
                Assert.Equal("perm-7b-1", msg.Body.GetProperty("requestId").GetString());
                sessionId ??= msg.Body.GetProperty("sessionId").GetString();
                sawPermissionReq = true;
            }
        }

        Assert.NotNull(sessionId);

        // Confirm prompt is strictly pending until Mobile sends explicit permission.decision.
        PermissionRequestTracker tracker = factory.Services.GetRequiredService<PermissionRequestTracker>();
        Assert.True(tracker.IsPending("perm-7b-1"));

        // 3. Send explicit permission.decision (allow) -> child process receives it and outputs DECISION_APPLIED.
        using JsonDocument permDecision = JsonDocument.Parse("{\"requestId\":\"perm-7b-1\",\"decision\":\"allow\",\"scope\":\"once\"}");
        await kk.SendAsync("permission.decision", "c-perm", permDecision.RootElement, cts.Token);

        // 4. Send agent.prompt -> child process echoes it and exits cleanly with eof=true.
        using JsonDocument promptBody = JsonDocument.Parse($"{{\"sessionId\":\"{sessionId}\",\"text\":\"build-feature\"}}");
        await kk.SendAsync("agent.prompt", "c-prompt", promptBody.RootElement, cts.Token);

        bool sawDecisionApplied = false;
        bool sawEchoPrompt = false;
        bool sawEof = false;

        while (!sawDecisionApplied || !sawEchoPrompt || !sawEof)
        {
            InnerMessage? msg = await kk.ReceiveAsync(cts.Token);
            Assert.NotNull(msg);
            if (msg!.Kind == "agent.stream")
            {
                string chunk = msg.Body.GetProperty("chunk").GetString()!;
                if (chunk.Contains("DECISION_APPLIED:", StringComparison.Ordinal))
                {
                    sawDecisionApplied = true;
                }

                if (chunk.Contains("ECHO_PROMPT:build-feature", StringComparison.Ordinal))
                {
                    sawEchoPrompt = true;
                }

                if (msg.Body.GetProperty("eof").GetBoolean())
                {
                    sawEof = true;
                }
            }
        }

        Assert.False(tracker.IsPending("perm-7b-1"));
    }

    [Fact]
    public async Task PeerStreamBridge_CreditStall_InteractivePreempts_And_ResumeReplaysOrSignalsGap()
    {
        await using var factory = new Companion7BTestFactory(tempDir, initialCreditsBytes: 16, resumeMaxBytes: 120);
        PeerStreamBridge bridge = factory.Services.GetRequiredService<PeerStreamBridge>();

        using var mobileId = DeviceIdentity.Generate();
        IPairStore pairStore = factory.Services.GetRequiredService<IPairStore>();
        await pairStore.UpsertAsync(
            new PairedDeviceRecord(
                mobileId.DeviceId,
                mobileId.StaticPublicKey,
                mobileId.SigningPublicKey,
                "Redmi 9T",
                "android",
                DateTimeOffset.UtcNow),
            CancellationToken.None);

        IPairPolicyStore policyStore = factory.Services.GetRequiredService<IPairPolicyStore>();
        await policyStore.SetPolicyAsync(new PairPolicy { PeerDeviceId = mobileId.DeviceId });

        DeviceIdentity pcId = factory.Services.GetRequiredService<DeviceIdentity>();
        CompanionConnectivityService conn = factory.Services.GetRequiredService<CompanionConnectivityService>();
        Uri wsUri = new($"ws://127.0.0.1:{conn.ListeningEndpoints[0].Port}/ws");
        var provider = new WebSocketConnectionProvider();

        ulong lastSeq = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        // Session 1: verify credit exhaustion stalls bulk while interactive permission.request preempts immediately.
        await using (ITransportConnection t1 = await provider.ConnectAsync(new ConnectionEndpoint(EndpointKind.Lan, wsUri), cts.Token))
        await using (NoiseSecureChannel kk1 = await NoiseSecureChannel.EstablishAsync(
            t1,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileId.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey),
            },
            cts.Token))
        {
            // Confirm server attached channel via ping/pong.
            using JsonDocument empty = JsonDocument.Parse("{}");
            await kk1.SendAsync("ping", "p1", empty.RootElement, cts.Token);
            InnerMessage? pong = await kk1.ReceiveAsync(cts.Token);
            Assert.Equal("pong", pong?.Kind);

            // Emit 16 bytes (exhausts credits) + 24 bytes (stalled waiting for credit).
            await bridge.EnqueueAgentOutputAsync(mobileId.DeviceId, "s1", "stdout", new string('A', 16), eof: false, cts.Token);
            await bridge.EnqueueAgentOutputAsync(mobileId.DeviceId, "s1", "stdout", new string('B', 24), eof: false, cts.Token);

            // Interactive permission.request MUST preempt even at 0 stream credits!
            await bridge.EnqueuePermissionRequestAsync(mobileId.DeviceId, "s1", "req-int-1", "bash", "Run tests", cts.Token);

            InnerMessage? m1 = await kk1.ReceiveAsync(cts.Token);
            InnerMessage? m2 = await kk1.ReceiveAsync(cts.Token);
            Assert.Equal("agent.stream", m1?.Kind);
            Assert.Equal("permission.request", m2?.Kind);
            lastSeq = bridge.GetResumeBuffer(mobileId.DeviceId).HighestRecordedSeq;

            // Replenish credits -> stalled 'B' chunk delivers!
            using JsonDocument creditBody = JsonDocument.Parse("{\"stream\":\"stdout\",\"bytes\":256}");
            await kk1.SendAsync("credit", "c-cred", creditBody.RootElement, cts.Token);

            InnerMessage? m3 = await kk1.ReceiveAsync(cts.Token);
            Assert.Equal("agent.stream", m3?.Kind);
            Assert.Contains("BBBB", m3!.Body.GetProperty("chunk").GetString(), StringComparison.Ordinal);
            lastSeq = bridge.GetResumeBuffer(mobileId.DeviceId).HighestRecordedSeq;
        }

        // Disconnect happened -> enqueue offline message while Mobile is disconnected.
        await Task.Delay(100);
        await bridge.EnqueueAgentOutputAsync(mobileId.DeviceId, "s1", "stdout", "MISSED_WHILE_OFFLINE", eof: false, cts.Token);

        // Session 2: Mobile reconnects and sends resume{lastSeqReceived} -> receives missed message!
        await using (ITransportConnection t2 = await provider.ConnectAsync(new ConnectionEndpoint(EndpointKind.Lan, wsUri), cts.Token))
        await using (NoiseSecureChannel kk2 = await NoiseSecureChannel.EstablishAsync(
            t2,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileId.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey),
            },
            cts.Token))
        {
            using JsonDocument resumeOk = JsonDocument.Parse($"{{\"lastSeqReceived\":{lastSeq}}}");
            await kk2.SendAsync("resume", "c-res1", resumeOk.RootElement, cts.Token);

            InnerMessage? replayed = await kk2.ReceiveAsync(cts.Token);
            Assert.Equal("agent.stream", replayed?.Kind);
            Assert.Contains("MISSED_WHILE_OFFLINE", replayed!.Body.GetProperty("chunk").GetString(), StringComparison.Ordinal);

            // Requesting seq 0 after earlier entries were evicted by the 120-byte cap triggers error{RESUME_GAP}.
            using JsonDocument resumeGap = JsonDocument.Parse("{\"lastSeqReceived\":0}");
            await kk2.SendAsync("resume", "c-res2", resumeGap.RootElement, cts.Token);

            InnerMessage? gapErr = await kk2.ReceiveAsync(cts.Token);
            Assert.Equal("error", gapErr?.Kind);
            Assert.Equal("RESUME_GAP", gapErr!.Body.GetProperty("code").GetString());
        }
    }

    [Fact]
    public async Task ProjectRegistry_RejectsUnsafeIds_And_PersistsAcrossRestart()
    {
        using (var reg1 = new ProjectRegistry(tempDir))
        {
            await Assert.ThrowsAsync<ArgumentException>(async () => await reg1.UpsertAsync("../escape", projectDir));
            await Assert.ThrowsAsync<ArgumentException>(async () => await reg1.UpsertAsync("proj; whoami", projectDir));

            RegisteredProject saved = await reg1.UpsertAsync("proj-safe", projectDir, "Safe Project");
            Assert.Equal("proj-safe", saved.ProjectId);
        }

        using (var reg2 = new ProjectRegistry(tempDir))
        {
            RegisteredProject? loaded = await reg2.GetAsync("proj-safe");
            Assert.NotNull(loaded);
            Assert.Equal(Path.GetFullPath(projectDir), loaded!.WorkingDirectory);
        }
    }

    private sealed class Companion7BTestFactory(
        string dataDir,
        long initialCreditsBytes = StreamFlowController.DefaultInitialCreditsBytes,
        int resumeMaxBytes = ResumeRingBuffer.DefaultMaxBytes) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_COMPANION:DataDir"] = dataDir,
                    ["FREEREIN_COMPANION:ListenerPort"] = "0",
                    ["FREEREIN_COMPANION:EnableMdns"] = "false",
                });
            });
            builder.ConfigureServices(services =>
            {
                ServiceDescriptor? existing = services.FirstOrDefault(d => d.ServiceType == typeof(PeerStreamBridge));
                if (existing is not null)
                {
                    services.Remove(existing);
                }

                services.AddSingleton(_ => new PeerStreamBridge(new PeerStreamBridgeOptions
                {
                    InitialStreamCreditsBytes = initialCreditsBytes,
                    ResumeBufferMaxBytes = resumeMaxBytes,
                }));
            });
        }
    }
}


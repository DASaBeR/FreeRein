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

public sealed class AntigravityAdapterTests : IDisposable
{
    private static readonly string[] AllowedProjects = ["proj-agy"];
    private readonly string tempDir;
    private readonly string projectDir;

    public AntigravityAdapterTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-comp-agy-" + Guid.NewGuid().ToString("N"));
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
                // Ignore transient cleanup race on Windows.
            }
        }
    }

    [Fact]
    public void ParseOutputLine_TranslatesAntigravityNdjsonEventsCleanly()
    {
        var init = AntigravityAgentAdapter.ParseOutputLine(
            """{"event":"init","conversation_id":"12345678-abcd","init":{"permission_mode":"request-review"}}""");
        Assert.Equal("[init] conversation=12345678 permission_mode=request-review\n", init.OutputText);

        var delta = AntigravityAgentAdapter.ParseOutputLine(
            """{"event":"step_update","step_update":{"step_index":1,"state":"ACTIVE","step_type":"agent_response","text_delta":"Hello "}}""");
        Assert.Equal("Hello ", delta.OutputText);

        var toolActive = AntigravityAgentAdapter.ParseOutputLine(
            """{"event":"step_update","step_update":{"step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"parameters":{"CommandLine":"dotnet test"}}}}""");
        Assert.Contains("[tool:run_command]", toolActive.OutputText, StringComparison.Ordinal);

        var toolDone = AntigravityAgentAdapter.ParseOutputLine(
            """{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"output":"Passed 245 tests"}}}""");
        Assert.Equal("[tool done:run_command] Passed 245 tests\n", toolDone.OutputText);

        var resultOk = AntigravityAgentAdapter.ParseOutputLine(
            """{"event":"result","result":{"status":"SUCCESS","duration_seconds":3.5}}""");
        Assert.Equal("\n[done in 3.5s]\n", resultOk.OutputText);

        var perm = AntigravityAgentAdapter.ParseOutputLine(
            """{"event":"permission_request","requestId":"perm-agy-1","tool":"run_command","summary":"Run git status"}""");
        Assert.Equal("perm-agy-1", perm.PermissionRequestId);
        Assert.Equal("run_command", perm.PermissionTool);
    }

    [Fact]
    public async Task CompanionRegistersAgyAndAntigravityAlias_WithoutDiagnosticDuplicates()
    {
        await using var factory = new AntigravityTestFactory(tempDir);
        AgentAdapterRegistry registry = factory.Services.GetRequiredService<AgentAdapterRegistry>();

        Assert.True(registry.TryGetAdapter("agy", out IAgentAdapter? byPrimary));
        Assert.True(registry.TryGetAdapter("antigravity", out IAgentAdapter? byAlias));
        Assert.Same(byPrimary, byAlias);

        using HttpClient http = factory.CreateClient();
        using JsonDocument diag = JsonDocument.Parse(await http.GetStringAsync("/api/diagnostics"));
        string[] ids = diag.RootElement.GetProperty("adapters")
            .EnumerateArray()
            .Select(e => e.GetProperty("agentId").GetString()!)
            .ToArray();
        Assert.Single(ids, id => id == "agy");
        Assert.DoesNotContain("antigravity", ids);
    }

    [Fact]
    public async Task AntigravityAdapter_StreamsBomFreeNdjsonAndHandlesAliasStartOverNoiseKk()
    {
        // Simulated agy CLI validating BOM-free NDJSON input, streaming tokens, tool events, permission prompts, and result.
        string scriptPath = Path.Combine(tempDir, "sim-agy.ps1");
        await File.WriteAllTextAsync(
            scriptPath,
            """
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            [Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
            [Console]::WriteLine('{"event":"init","conversation_id":"conv-12345678","init":{"permission_mode":"request-review"}}')
            [Console]::Out.Flush()
            $line = [Console]::ReadLine()
            if ($line.StartsWith([string][char]0xFEFF, [StringComparison]::Ordinal)) {
              $b = [System.Text.Encoding]::UTF8.GetBytes($line) | ForEach-Object { $_.ToString("X2") }
              [Console]::WriteLine(('{"event":"result","result":{"status":"ERROR","error":"BOM_DETECTED bytes=' + ($b -join '-') + '"}}'))
              exit 1
            }
            $obj = $line | ConvertFrom-Json
            $prompt = $obj.message.content
            [Console]::WriteLine(('{"event":"step_update","step_update":{"step_index":1,"state":"ACTIVE","step_type":"agent_response","text_delta":"AGY_REPLY:' + $prompt + '"}}'))
            [Console]::WriteLine('{"event":"permission_request","requestId":"agy-perm-1","tool":"run_command","summary":"Execute echo check"}')
            [Console]::Out.Flush()
            $dec = [Console]::ReadLine()
            [Console]::WriteLine(('{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"output":' + ($dec | ConvertTo-Json -Compress) + '}}}'))
            [Console]::WriteLine('{"event":"result","result":{"status":"SUCCESS","duration_seconds":1.2}}')
            [Console]::Out.Flush()
            """,
            Encoding.UTF8);

        await using var factory = new AntigravityTestFactory(
            tempDir,
            executablePath: "powershell.exe",
            overrideArgs: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath]);
        using HttpClient http = factory.CreateClient();

        HttpResponseMessage regProj = await http.PutAsJsonAsync("/api/projects/proj-agy", new
        {
            workingDirectory = projectDir,
            displayName = "Antigravity Test Workspace",
        });
        Assert.Equal(HttpStatusCode.OK, regProj.StatusCode);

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

        CompanionConnectivityService conn = factory.Services.GetRequiredService<CompanionConnectivityService>();
        Uri wsUri = new($"ws://127.0.0.1:{conn.ListeningEndpoints[0].Port}/ws");
        var provider = new WebSocketConnectionProvider();
        await using ITransportConnection mobTransport = await provider.ConnectAsync(
            new ConnectionEndpoint(EndpointKind.Lan, wsUri),
            CancellationToken.None);

        DeviceIdentity pcId = factory.Services.GetRequiredService<DeviceIdentity>();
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

        // Start using alias "antigravity" just like a Mobile user would type on the Agents tab.
        using JsonDocument startBody = JsonDocument.Parse("{\"agent\":\"antigravity\",\"projectId\":\"proj-agy\",\"options\":{}}");
        await kk.SendAsync("agent.start", "c-agy-start", startBody.RootElement, CancellationToken.None);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        string? sessionId = null;
        bool sawReady = false;
        bool sawInit = false;

        var log = new List<string>();
        while (!sawReady || !sawInit)
        {
            InnerMessage? msg = await kk.ReceiveAsync(cts.Token);
            Assert.NotNull(msg);
            log.Add($"{msg!.Kind}:{msg.Body.GetRawText()}");
            if (msg.Kind == "agent.stream")
            {
                sessionId ??= msg.Body.GetProperty("sessionId").GetString();
                string chunk = msg.Body.GetProperty("chunk").GetString()!;
                if (chunk.Contains("[antigravity] session", StringComparison.Ordinal))
                {
                    sawReady = true;
                }

                if (chunk.Contains("[init] conversation=conv-123", StringComparison.Ordinal))
                {
                    sawInit = true;
                }

                if (msg.Body.GetProperty("eof").GetBoolean())
                {
                    Assert.Fail("Unexpected EOF before init: " + string.Join(" | ", log));
                }
            }
        }

        Assert.NotNull(sessionId);

        using JsonDocument promptBody = JsonDocument.Parse($"{{\"sessionId\":\"{sessionId}\",\"text\":\"check status\"}}");
        await kk.SendAsync("agent.prompt", "c-agy-prompt", promptBody.RootElement, cts.Token);

        bool sawReply = false;
        bool sawPermission = false;
        while (!sawReply || !sawPermission)
        {
            InnerMessage? msg = await kk.ReceiveAsync(cts.Token);
            Assert.NotNull(msg);
            log.Add($"{msg!.Kind}:{msg.Body.GetRawText()}");
            if (msg.Kind == "agent.stream")
            {
                string chunk = msg.Body.GetProperty("chunk").GetString()!;
                if (chunk.Contains("AGY_REPLY:check status", StringComparison.Ordinal))
                {
                    sawReply = true;
                }
                else if (msg.Body.GetProperty("eof").GetBoolean())
                {
                    Assert.Fail("Unexpected EOF before reply/permission: " + string.Join(" | ", log));
                }
            }
            else if (msg.Kind == "permission.request")
            {
                Assert.Equal("agy-perm-1", msg.Body.GetProperty("requestId").GetString());
                sawPermission = true;
            }
        }

        using JsonDocument decBody = JsonDocument.Parse("{\"requestId\":\"agy-perm-1\",\"decision\":\"allow\",\"scope\":\"once\"}");
        await kk.SendAsync("permission.decision", "c-agy-perm", decBody.RootElement, cts.Token);

        bool sawDone = false;
        bool sawEof = false;
        while (!sawDone || !sawEof)
        {
            InnerMessage? msg = await kk.ReceiveAsync(cts.Token);
            Assert.NotNull(msg);
            if (msg!.Kind == "agent.stream")
            {
                string chunk = msg.Body.GetProperty("chunk").GetString()!;
                if (chunk.Contains("[done in 1.2s]", StringComparison.Ordinal))
                {
                    sawDone = true;
                }

                if (msg.Body.GetProperty("eof").GetBoolean())
                {
                    sawEof = true;
                }
            }
        }
    }

    private sealed class AntigravityTestFactory(
        string dataDir,
        string? executablePath = null,
        IReadOnlyList<string>? overrideArgs = null) : WebApplicationFactory<Program>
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
                    ["FREEREIN_COMPANION:BindAddresses:0"] = "127.0.0.1",
                });
            });

            if (executablePath is not null)
            {
                builder.ConfigureServices(services =>
                {
                    ServiceDescriptor? existing = services.FirstOrDefault(d => d.ServiceType == typeof(AntigravityAgentAdapter));
                    if (existing is not null)
                    {
                        services.Remove(existing);
                    }

                    services.AddSingleton(sp => new AntigravityAgentAdapter(
                        sp.GetRequiredService<ProjectRegistry>(),
                        sp.GetRequiredService<PeerStreamBridge>(),
                        sp.GetRequiredService<PermissionRequestTracker>(),
                        executablePath: executablePath,
                        overrideProcessArgs: overrideArgs));
                });
            }
        }
    }
}


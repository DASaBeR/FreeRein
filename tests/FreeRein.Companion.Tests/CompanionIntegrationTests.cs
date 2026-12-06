using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FreeRein.Companion.Adapters;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FreeRein.Companion.Tests;

public sealed class CompanionIntegrationTests : IDisposable
{
    private static readonly string[] AllowedProjects = ["proj-allowed"];
    private readonly string tempDir;

    public CompanionIntegrationTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-companion-6b-" + Guid.NewGuid().ToString("N"));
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
    public async Task Companion_EndToEnd_PolicyUi_AgentAdapterWiring_PermissionGuard_And_AuditViewer()
    {
        const string SecretPrompt = "SECRET_COMPANION_PROMPT_6B_9001";
        await using var factory = new CompanionTestFactory(tempDir);
        using HttpClient http = factory.CreateClient();

        // 1. Dashboard UI & diagnostics API work on loopback.
        HttpResponseMessage uiResp = await http.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, uiResp.StatusCode);
        string html = await uiResp.Content.ReadAsStringAsync();
        Assert.Contains("FreeRein PC Companion", html, StringComparison.Ordinal);

        string diagJson = await http.GetStringAsync("/api/diagnostics");
        Assert.Contains("Claude Code", diagJson, StringComparison.Ordinal);
        Assert.Contains("OpenAI Codex CLI", diagJson, StringComparison.Ordinal);

        // 2. Configure PairPolicy via Pair Policy UI API.
        HttpResponseMessage putPolicy = await http.PutAsJsonAsync("/api/policies/MOB_6B", new
        {
            allowedProjects = AllowedProjects,
            mayStartAgents = true,
            mayStopAgents = true,
            maySendPrompts = true,
            mayApprovePermissions = true,
            mayReadSessions = true,
        });
        Assert.Equal(HttpStatusCode.OK, putPolicy.StatusCode);

        // 3. Route typed v1 messages through AuthorizedMessageRouter -> AgentAdapterMessageWiring.
        IMessageRouter router = factory.Services.GetRequiredService<IMessageRouter>();
        PermissionRequestTracker permTracker = factory.Services.GetRequiredService<PermissionRequestTracker>();

        // Allowed project starts a local agent session.
        using JsonDocument startOk = JsonDocument.Parse("{\"agent\":\"claude-code\",\"projectId\":\"proj-allowed\",\"options\":{}}");
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_6B", new InnerMessage(1, 1000, "agent.start", "c1", startOk.RootElement), CancellationToken.None));

        // Disallowed project is blocked by policy.
        using JsonDocument startDenied = JsonDocument.Parse("{\"agent\":\"claude-code\",\"projectId\":\"proj-secret\",\"options\":{}}");
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_6B", new InnerMessage(2, 1001, "agent.start", "c2", startDenied.RootElement), CancellationToken.None));

        // Verify started session appears in /api/sessions and send a prompt to it.
        AgentSessionInfo[]? sessions = await http.GetFromJsonAsync<AgentSessionInfo[]>("/api/sessions");
        Assert.NotNull(sessions);
        Assert.Single(sessions!);
        string sessionId = sessions[0].SessionId;

        using JsonDocument promptBody = JsonDocument.Parse($"{{\"sessionId\":\"{sessionId}\",\"text\":\"{SecretPrompt}\"}}");
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_6B", new InnerMessage(3, 1002, "agent.prompt", "c3", promptBody.RootElement), CancellationToken.None));

        // Permission prompt stays pending until explicit Mobile decision resolves it.
        Assert.True(permTracker.TryRegisterPrompt("req-6b", sessionId, "MOB_6B"));
        using JsonDocument permBody = JsonDocument.Parse("{\"requestId\":\"req-6b\",\"decision\":\"allow\",\"scope\":\"once\"}");
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_6B", new InnerMessage(4, 1003, "permission.decision", "c4", permBody.RootElement), CancellationToken.None));
        Assert.False(permTracker.IsPending("req-6b"));

        // Stop session cleanly.
        using JsonDocument stopBody = JsonDocument.Parse($"{{\"sessionId\":\"{sessionId}\"}}");
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_6B", new InnerMessage(5, 1004, "agent.stop", "c5", stopBody.RootElement), CancellationToken.None));

        // 4. Audit Log Viewer API shows all 5 metadata-only actions and NEVER contains SecretPrompt.
        string auditJson = await http.GetStringAsync("/api/audit?limit=50");
        Assert.Contains("agent.start", auditJson, StringComparison.Ordinal);
        Assert.Contains("permission.decision", auditJson, StringComparison.Ordinal);
        Assert.Contains("proj-secret", auditJson, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretPrompt, auditJson, StringComparison.Ordinal);
    }

    private sealed class CompanionTestFactory(string dataDir) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_COMPANION:DataDir"] = dataDir,
                });
            });
        }
    }
}

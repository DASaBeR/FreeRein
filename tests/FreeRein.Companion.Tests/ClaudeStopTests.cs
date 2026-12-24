using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FreeRein.Companion.Bridge;
using FreeRein.Companion.Hooks;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FreeRein.Companion.Tests;

/// <summary>Phase 11C-7b: Stop of a Claude Code session in VS Code through the hooks.</summary>
public sealed class ClaudeStopTests : IDisposable
{
    private const string ProjectId = "freerein";
    private const string SessionId = "7d1c2b3a-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    private readonly string tempDir = Path.Combine(Path.GetTempPath(), "freerein-stop-" + Guid.NewGuid().ToString("N"));
    private readonly string workspace;

    public ClaudeStopTests()
    {
        workspace = Path.Combine(tempDir, "work", "FreeRein");
        Directory.CreateDirectory(workspace);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(tempDir, recursive: true);
        }
        catch
        {
            // Ignore transient cleanup errors on Windows.
        }
    }

    // ---------- stopper ----------

    [Fact]
    public async Task Stop_is_refused_and_never_offered_without_the_hooks()
    {
        await using Harness h = await Harness.CreateAsync(this, hooksInstalled: false);

        Assert.False(h.Stopper.CanStop(SessionId, running: true));
        Assert.False(await h.Stopper.RequestStopAsync(SessionId, "phone"));
        Assert.False(h.Stopper.IsArmed(SessionId));
        Assert.Empty(h.Notifier.Stops);
    }

    [Fact]
    public async Task Armed_stop_denies_the_next_tool_call_once_and_ends_the_turn()
    {
        await using Harness h = await Harness.CreateAsync(this);

        Assert.True(h.Stopper.CanStop(SessionId, running: true));
        Assert.False(h.Stopper.CanStop(SessionId, running: false));
        Assert.True(await h.Stopper.RequestStopAsync(SessionId, "phone"));
        Assert.True(h.Stopper.IsArmed(SessionId));
        Assert.Null(h.Stopper.TryConsume("another-session"));

        string? stop = h.Stopper.TryConsume(SessionId);
        AssertPreToolUseStop(stop);
        Assert.Null(h.Stopper.TryConsume(SessionId)); // once only
        await WaitForAsync(() => h.Notifier.Stops.Count == 2);
        Assert.Equal([("phone", SessionId, "requested"), ("phone", SessionId, "stopped")], h.Notifier.Stops);
    }

    [Fact]
    public async Task Armed_stop_lapses_when_no_further_step_comes()
    {
        await using Harness h = await Harness.CreateAsync(this, window: TimeSpan.FromMilliseconds(150));

        Assert.True(await h.Stopper.RequestStopAsync(SessionId, "phone"));
        await WaitForAsync(() => h.Notifier.Stops.Any(s => s.Status == "expired"));

        Assert.False(h.Stopper.IsArmed(SessionId));
        Assert.Null(h.Stopper.TryConsume(SessionId));
    }

    [Fact]
    public async Task Stop_ends_a_waiting_approval_at_once_and_arms_nothing()
    {
        await using Harness h = await Harness.CreateAsync(this);
        Task<string?> call = h.Approvals.HandlePermissionRequestAsync(PermissionInput(), CancellationToken.None);
        await WaitForAsync(() => h.Approvals.HasPending(SessionId));
        Assert.True(h.Stopper.CanStop(SessionId, running: false)); // waiting on the user counts as running

        Assert.True(await h.Stopper.RequestStopAsync(SessionId, "phone"));

        JsonNode output = JsonNode.Parse((await call)!)!;
        Assert.False((bool)output["continue"]!);
        Assert.Equal("PermissionRequest", (string?)output["hookSpecificOutput"]!["hookEventName"]);
        Assert.Equal("deny", (string?)output["hookSpecificOutput"]!["decision"]!["behavior"]);
        Assert.False(h.Stopper.IsArmed(SessionId));
        Assert.Equal([("phone", SessionId, "stopped")], h.Notifier.Stops);
        Assert.Contains(h.Notifier.ApprovalStates, s => s == "cancelled");
    }

    [Fact]
    public async Task Stop_ends_a_waiting_question_at_once()
    {
        await using Harness h = await Harness.CreateAsync(this);
        Task<string?> call = h.Questions.HandlePreToolUseAsync(QuestionInput(), CancellationToken.None);
        await WaitForAsync(() => h.Questions.HasPending(SessionId));

        Assert.True(await h.Stopper.RequestStopAsync(SessionId, "phone"));

        AssertPreToolUseStop(await call);
        Assert.False(h.Questions.HasPending(SessionId));
        Assert.False(h.Stopper.IsArmed(SessionId));
    }

    // ---------- end to end: agent.stop, hook endpoint, session list ----------

    [Fact]
    public async Task Agent_stop_for_a_vs_code_session_lands_at_its_next_tool_call()
    {
        string dataDir = Path.Combine(tempDir, "companion-data");
        string settings = Path.Combine(tempDir, "claude", "settings.json");
        await using var factory = new StopTestFactory(dataDir, settings);
        using HttpClient http = factory.CreateClient();
        using HttpResponseMessage install = await http.PostAsync("/api/hooks/claude/install", content: null);
        Assert.Equal(HttpStatusCode.OK, install.StatusCode);

        await factory.Services.GetRequiredService<ProjectRegistry>().UpsertAsync(ProjectId, workspace, "FreeRein");
        WriteRunningTranscript(Path.Combine(dataDir, "_test-claude-projects", "d--work-FreeRein"));
        await factory.Services.GetRequiredService<IPairPolicyStore>().SetPolicyAsync(new PairPolicy
        {
            PeerDeviceId = "PHONE_1",
            AllowedProjects = new HashSet<string>([ProjectId], StringComparer.Ordinal),
            MayStopAgents = true,
            MayReadSessions = true,
        });

        (ISessionBridgeProvider Provider, BridgedSessionSummary Summary)? resolved =
            await factory.Services.GetRequiredService<SessionBridgeCoordinator>().ResolveSessionAsync(SessionId);
        Assert.NotNull(resolved);
        Assert.True(resolved.Value.Summary.CanStop); // offered although FreeRein did not start the run

        MessageRouter router = factory.Services.GetRequiredService<MessageRouter>();
        using JsonDocument stopBody = JsonDocument.Parse($$"""{"sessionId":"{{SessionId}}"}""");
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("OTHER_DEVICE", new InnerMessage(1, 1, "agent.stop", "s0", stopBody.RootElement), CancellationToken.None));
        Assert.False(factory.Services.GetRequiredService<ClaudeSessionStopper>().IsArmed(SessionId));
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("PHONE_1", new InnerMessage(1, 2, "agent.stop", "s1", stopBody.RootElement), CancellationToken.None));

        string secret = new ClaudeHookSecretStore(dataDir).GetOrCreate();
        string bash = $$$"""{"hook_event_name":"PreToolUse","session_id":"{{{SessionId}}}","cwd":{{{JsonSerializer.Serialize(workspace)}}},"tool_name":"Bash","tool_input":{"command":"git push"}}""";
        AssertPreToolUseStop(await PostHookAsync(http, bash, secret));
        Assert.Equal("{}", await PostHookAsync(http, bash, secret)); // the next turn is not stopped
    }

    [Fact]
    public async Task Agent_stop_without_the_hooks_still_fails_as_before()
    {
        string dataDir = Path.Combine(tempDir, "companion-data");
        await using var factory = new StopTestFactory(dataDir, Path.Combine(tempDir, "claude", "settings.json"));
        await factory.Services.GetRequiredService<ProjectRegistry>().UpsertAsync(ProjectId, workspace, "FreeRein");
        WriteRunningTranscript(Path.Combine(dataDir, "_test-claude-projects", "d--work-FreeRein"));
        await factory.Services.GetRequiredService<IPairPolicyStore>().SetPolicyAsync(new PairPolicy
        {
            PeerDeviceId = "PHONE_1",
            AllowedProjects = new HashSet<string>([ProjectId], StringComparer.Ordinal),
            MayStopAgents = true,
        });

        (ISessionBridgeProvider Provider, BridgedSessionSummary Summary)? resolved =
            await factory.Services.GetRequiredService<SessionBridgeCoordinator>().ResolveSessionAsync(SessionId);
        Assert.False(resolved!.Value.Summary.CanStop);
        using JsonDocument stopBody = JsonDocument.Parse($$"""{"sessionId":"{{SessionId}}"}""");
        Assert.Equal(
            RouteOutcome.Failed,
            await factory.Services.GetRequiredService<MessageRouter>().RouteAsync("PHONE_1", new InnerMessage(1, 1, "agent.stop", "s1", stopBody.RootElement), CancellationToken.None));
    }

    // ---------- helpers ----------

    private static void AssertPreToolUseStop(string? json)
    {
        Assert.NotNull(json);
        JsonNode output = JsonNode.Parse(json)!;
        Assert.False((bool)output["continue"]!);
        Assert.Equal(ClaudeStopOutput.Reason, (string?)output["stopReason"]);
        Assert.Equal("PreToolUse", (string?)output["hookSpecificOutput"]!["hookEventName"]);
        Assert.Equal("deny", (string?)output["hookSpecificOutput"]!["permissionDecision"]); // continue:false alone still runs the tool
    }

    private static async Task<string> PostHookAsync(HttpClient http, string body, string secret)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, ClaudeHookInstaller.PreToolUsePath) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        req.Headers.Add(ClaudeHookInstaller.TokenHeader, secret);
        using HttpResponseMessage res = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        return await res.Content.ReadAsStringAsync();
    }

    private void WriteRunningTranscript(string dir)
    {
        Directory.CreateDirectory(dir);
        string now = DateTimeOffset.UtcNow.ToString("O");
        string wd = JsonSerializer.Serialize(workspace);
        string[] lines =
        [
            $$$"""{"isSidechain":false,"attachment":{"type":"environment","snapshot":{"workingDirectory":{{{wd}}}}},"timestamp":"{{{now}}}"}""",
            $$$"""{"isSidechain":false,"type":"user","timestamp":"{{{now}}}","message":{"role":"user","content":[{"type":"text","text":"Push the branch"}]}}""",
            $$$"""{"isSidechain":false,"type":"assistant","timestamp":"{{{now}}}","message":{"model":"claude-opus-5-5","role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"git push"}}]}}""",
        ];
        File.WriteAllLines(Path.Combine(dir, SessionId + ".jsonl"), lines);
    }

    private JsonElement PermissionInput() => Parse(new JsonObject
    {
        ["hook_event_name"] = "PermissionRequest",
        ["session_id"] = SessionId,
        ["cwd"] = workspace,
        ["tool_name"] = "Bash",
        ["tool_input"] = new JsonObject { ["command"] = "git push" },
    });

    private JsonElement QuestionInput() => Parse(new JsonObject
    {
        ["hook_event_name"] = "PreToolUse",
        ["session_id"] = SessionId,
        ["cwd"] = workspace,
        ["tool_name"] = "AskUserQuestion",
        ["tool_input"] = JsonNode.Parse("""{"questions":[{"question":"Which option?","header":"Pick","multiSelect":false,"options":[{"label":"A","description":"a"},{"label":"B","description":"b"}]}]}"""),
    });

    private static JsonElement Parse(JsonObject obj) => JsonDocument.Parse(obj.ToJsonString()).RootElement.Clone();

    private static async Task WaitForAsync(Func<bool> condition)
    {
        for (int i = 0; i < 300 && !condition(); i++)
        {
            await Task.Delay(10);
        }

        Assert.True(condition(), "condition not reached");
    }

    private sealed class RecordingNotifier : IClaudeQuestionNotifier
    {
        private readonly ConcurrentQueue<(string Peer, string SessionId, string Status)> stops = new();
        private readonly ConcurrentQueue<string> approvalStates = new();

        public IReadOnlyList<(string Peer, string SessionId, string Status)> Stops => [.. stops];

        public IReadOnlyList<string> ApprovalStates => [.. approvalStates];

        public ValueTask PushQuestionAsync(string peerDeviceId, AgentQuestion question, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask PushStateAsync(string peerDeviceId, string questionId, string sessionId, string status, string? message, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask PushApprovalAsync(string peerDeviceId, string requestId, string sessionId, string tool, string summary, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask PushApprovalStateAsync(string peerDeviceId, string requestId, string sessionId, string status, string? message, CancellationToken cancellationToken)
        {
            approvalStates.Enqueue(status);
            return ValueTask.CompletedTask;
        }

        public ValueTask PushAwayStateAsync(string peerDeviceId, bool away, int waitMinutes, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask PushStopStateAsync(string peerDeviceId, string sessionId, string status, string? message, CancellationToken cancellationToken)
        {
            stops.Enqueue((peerDeviceId, sessionId, status));
            return ValueTask.CompletedTask;
        }
    }

    private sealed class Harness : IAsyncDisposable
    {
        private readonly DeviceIdentity device = DeviceIdentity.Generate();

        private Harness(ClaudeStopTests owner, bool hooksInstalled, TimeSpan? window)
        {
            Projects = new ProjectRegistry(Path.Combine(owner.tempDir, "data"));
            Forwarding.Set(true);
            Questions = new ClaudeQuestionBroker(new QuestionRequestTracker(), Projects, Pairs, Policies, Notifier, Forwarding, TimeSpan.FromMinutes(5));
            Approvals = new ClaudeApprovalBroker(Projects, Pairs, Policies, Notifier, Forwarding, maxWait: TimeSpan.FromMinutes(5));
            Stopper = new ClaudeSessionStopper(Questions, Approvals, () => hooksInstalled, Notifier, window: window);
        }

        public ProjectRegistry Projects { get; }

        public InMemoryPairStore Pairs { get; } = new();

        public InMemoryPairPolicyStore Policies { get; } = new();

        public RecordingNotifier Notifier { get; } = new();

        public ClaudeForwardingSwitch Forwarding { get; } = new();

        public ClaudeQuestionBroker Questions { get; }

        public ClaudeApprovalBroker Approvals { get; }

        public ClaudeSessionStopper Stopper { get; }

        public static async Task<Harness> CreateAsync(ClaudeStopTests owner, bool hooksInstalled = true, TimeSpan? window = null)
        {
            var h = new Harness(owner, hooksInstalled, window);
            await h.Projects.UpsertAsync(ProjectId, owner.workspace, "FreeRein");
            await h.Pairs.UpsertAsync(
                new PairedDeviceRecord(h.device.DeviceId, h.device.StaticPublicKey, h.device.SigningPublicKey, "Browser", "web", DateTimeOffset.UtcNow),
                CancellationToken.None);
            await h.Policies.SetPolicyAsync(new PairPolicy
            {
                PeerDeviceId = h.device.DeviceId,
                AllowedProjects = new HashSet<string>([ProjectId], StringComparer.Ordinal),
                MayApprovePermissions = true,
                MaySendPrompts = true,
                MayReadSessions = true,
            });
            return h;
        }

        public ValueTask DisposeAsync()
        {
            Stopper.Dispose();
            Questions.Dispose();
            Approvals.Dispose();
            Projects.Dispose();
            device.Dispose();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class StopTestFactory(string dataDir, string claudeSettingsPath) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_COMPANION:DataDir"] = dataDir,
                    ["FREEREIN_COMPANION:ClaudeSettingsPath"] = claudeSettingsPath,
                });
            });
        }
    }
}

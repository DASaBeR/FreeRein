using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FreeRein.Companion.Adapters;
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
using Xunit;

namespace FreeRein.Companion.Tests;

/// <summary>Phase 11C-4: Claude Code tool approvals decided from the user's devices or the dashboard.</summary>
public sealed class ClaudeApprovalTests : IDisposable
{
    private const string ProjectId = "freerein";
    private const string SessionId = "5f83d587-792a-4654-8a1b-f8fbe790f916";

    private readonly string tempDir = Path.Combine(Path.GetTempPath(), "freerein-ca-" + Guid.NewGuid().ToString("N"));
    private readonly string workspace;

    public ClaudeApprovalTests()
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

    // ---------- mapper ----------

    [Fact]
    public void Summary_shows_the_command_the_file_and_diff_or_the_address()
    {
        Assert.Equal("$ git push\nPush the branch", Summarize("Bash", """{"command":"git push","description":"Push the branch"}"""));
        Assert.Equal("src/a.cs\n- old line\n+ new line", Summarize("Edit", """{"file_path":"src/a.cs","old_string":"old line","new_string":"new line"}"""));
        Assert.Equal("src/b.cs\nhello", Summarize("Write", """{"file_path":"src/b.cs","content":"hello"}"""));
        Assert.Equal("src/c.cs\n2 edits", Summarize("MultiEdit", """{"file_path":"src/c.cs","edits":[{},{}]}"""));
        Assert.Equal("https://example.com\nsummarize", Summarize("WebFetch", """{"url":"https://example.com","prompt":"summarize"}"""));
        Assert.Equal("""{"server":"x"}""", Summarize("mcp__thing__do", """{"server":"x"}"""));
    }

    [Fact]
    public void Codex_patch_summary_is_the_patch_text()
    {
        Assert.Equal("*** Begin Patch\n*** Add File: a.txt", Summarize("apply_patch", """{"command":"*** Begin Patch\n*** Add File: a.txt"}"""));
    }

    [Fact]
    public void Summary_is_capped()
    {
        string summary = Summarize("Bash", $$"""{"command":"{{new string('x', 5000)}}"}""");
        Assert.Equal(ClaudeApprovalMapper.MaxSummaryChars + 1, summary.Length);
        Assert.EndsWith("…", summary, StringComparison.Ordinal);
    }

    // ---------- broker ----------

    [Fact]
    public async Task Nothing_is_forwarded_unless_away_in_a_workspace_with_an_allowed_device()
    {
        await using (Harness off = await Harness.CreateAsync(this, away: false))
        {
            Assert.Null(await off.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None));
        }

        await using Harness h = await Harness.CreateAsync(this, devices: 0);
        await h.AddDeviceAsync([ProjectId], mayApprove: false);
        await h.AddDeviceAsync(["other-project"]);
        await h.AddDeviceAsync([ProjectId], revoked: true);
        Assert.Null(await h.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None));

        await h.AddDeviceAsync([ProjectId]);
        Assert.Null(await h.Broker.HandlePermissionRequestAsync(HookInput(Path.Combine(tempDir, "elsewhere")), CancellationToken.None));
        Assert.Null(await h.Broker.HandlePermissionRequestAsync(HookInput(workspace, tool: "AskUserQuestion"), CancellationToken.None));
        Assert.Empty(h.Notifier.Approvals);
    }

    [Fact]
    public async Task Allow_returns_an_allow_decision_closes_every_card_and_is_audited()
    {
        await using Harness h = await Harness.CreateAsync(this, devices: 0);
        string phone = await h.AddDeviceAsync([ProjectId]);
        string laptop = await h.AddDeviceAsync([ProjectId]);
        Task<string?> call = h.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None);
        string requestId = await h.Notifier.WaitForApprovalAsync();

        Assert.Equal(2, h.Notifier.Approvals.Count);
        Assert.All(h.Notifier.Approvals, a => Assert.Equal(("Bash", "$ git push"), (a.Tool, a.Summary)));
        Assert.True(h.Broker.Decide(requestId, "allow", phone));
        Assert.False(h.Broker.Decide(requestId, "deny", laptop)); // first decision counts

        JsonNode decision = JsonNode.Parse((await call)!)!["hookSpecificOutput"]!;
        Assert.Equal("PermissionRequest", (string?)decision["hookEventName"]);
        Assert.Equal("allow", (string?)decision["decision"]!["behavior"]);
        Assert.Equal(2, h.Notifier.States.Count(s => s.Status == "allowed"));
        AuditEntry entry = Assert.Single(await h.Audit.ReadEntriesAsync());
        Assert.Equal(("claude.approval", phone, "allow", "Bash", ProjectId), (entry.Kind, entry.PeerDeviceId, entry.Decision, entry.Agent, entry.ProjectId));
        Assert.False(h.Broker.Owns(requestId));
    }

    [Fact]
    public async Task Codex_approvals_say_codex_on_the_card_the_dashboard_and_in_the_audit()
    {
        await using Harness h = await Harness.CreateAsync(this);
        Task<string?> call = h.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None, ClaudeApprovalBroker.CodexAgent);
        string requestId = await h.Notifier.WaitForApprovalAsync();

        Assert.Equal("Codex: Bash", Assert.Single(h.Notifier.Approvals).Tool);
        ClaudeOpenApproval open = Assert.Single(h.Broker.ListOpen());
        Assert.Equal((ClaudeApprovalBroker.CodexAgent, "Bash"), (open.Agent, open.Tool));
        Assert.True(h.Broker.Decide(requestId, "deny", ClaudeApprovalBroker.LocalPeer));

        JsonNode decision = JsonNode.Parse((await call)!)!["hookSpecificOutput"]!;
        Assert.Equal("PermissionRequest", (string?)decision["hookEventName"]);
        Assert.Equal("deny", (string?)decision["decision"]!["behavior"]);
        AuditEntry entry = Assert.Single(await h.Audit.ReadEntriesAsync());
        Assert.Equal(("codex.approval", "deny", "Bash"), (entry.Kind, entry.Decision, entry.Agent));
    }

    [Fact]
    public async Task Deny_returns_a_deny_decision_with_a_message()
    {
        await using Harness h = await Harness.CreateAsync(this);
        Task<string?> call = h.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None);
        string requestId = await h.Notifier.WaitForApprovalAsync();

        Assert.True(h.Broker.Decide(requestId, "deny", ClaudeApprovalBroker.LocalPeer));

        JsonNode decision = JsonNode.Parse((await call)!)!["hookSpecificOutput"]!["decision"]!;
        Assert.Equal("deny", (string?)decision["behavior"]);
        Assert.Equal(ClaudeApprovalBroker.DeniedMessage, (string?)decision["message"]);
    }

    [Fact]
    public async Task No_decision_in_time_denies_with_a_message_and_never_allows()
    {
        await using Harness h = await Harness.CreateAsync(this, maxWait: TimeSpan.FromMilliseconds(200));
        Task<string?> call = h.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None);
        string requestId = await h.Notifier.WaitForApprovalAsync();

        JsonNode decision = JsonNode.Parse((await call)!)!["hookSpecificOutput"]!["decision"]!;

        Assert.Equal("deny", (string?)decision["behavior"]);
        Assert.Equal(ClaudeApprovalBroker.UnansweredMessage, (string?)decision["message"]);
        Assert.Contains(h.Notifier.States, s => s.Status == "expired");
        Assert.False(h.Broker.Decide(requestId, "allow", ClaudeApprovalBroker.LocalPeer));
        Assert.Equal("no decision in time", Assert.Single(await h.Audit.ReadEntriesAsync()).Reason);
    }

    [Fact]
    public async Task Release_away_off_and_a_dropped_request_hand_the_approval_back_to_vs_code()
    {
        await using Harness h = await Harness.CreateAsync(this);

        Task<string?> released = h.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None);
        Assert.True(h.Broker.Release(await h.Notifier.WaitForApprovalAsync()));
        Assert.Null(await released);

        using var cts = new CancellationTokenSource();
        Task<string?> dropped = h.Broker.HandlePermissionRequestAsync(HookInput(workspace), cts.Token);
        await h.Notifier.WaitForApprovalAsync(2);
        await cts.CancelAsync();
        Assert.Null(await dropped);

        Task<string?> back = h.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None);
        await h.Notifier.WaitForApprovalAsync(3);
        h.Forwarding.Set(false);
        Assert.Null(await back);

        Assert.Equal(3, h.Notifier.States.Count(s => s.Status == "cancelled"));
    }

    [Fact]
    public async Task Reconnect_resends_waiting_approvals_to_allowed_devices_and_the_dashboard_lists_them()
    {
        await using Harness h = await Harness.CreateAsync(this, devices: 0);
        string phone = await h.AddDeviceAsync([ProjectId]);
        string stranger = await h.AddDeviceAsync(["other-project"]);
        Task<string?> call = h.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None);
        string requestId = await h.Notifier.WaitForApprovalAsync();

        await h.Broker.RedeliverAsync(phone);
        await h.Broker.RedeliverAsync(stranger);

        Assert.Equal(2, h.Notifier.Approvals.Count(a => a.Peer == phone));
        Assert.DoesNotContain(h.Notifier.Approvals, a => a.Peer == stranger);
        ClaudeOpenApproval open = Assert.Single(h.Broker.ListOpen());
        Assert.Equal((requestId, "Bash", "$ git push", ProjectId, SessionId), (open.RequestId, open.Tool, open.Summary, open.ProjectId, open.SessionId));
        h.Broker.Release(requestId);
        await call;
    }

    // ---------- device decision path (permission.decision) ----------

    [Fact]
    public async Task Device_decision_needs_the_approval_right_for_the_workspace()
    {
        await using Harness h = await Harness.CreateAsync(this, devices: 0);
        string phone = await h.AddDeviceAsync([ProjectId]);
        string viewer = await h.AddDeviceAsync([ProjectId], mayApprove: false);
        string stranger = await h.AddDeviceAsync(["other-project"]);
        MessageRouter router = h.CreateRouter();
        Task<string?> call = h.Broker.HandlePermissionRequestAsync(HookInput(workspace), CancellationToken.None);
        string requestId = await h.Notifier.WaitForApprovalAsync();

        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync(viewer, Decision(requestId, "allow"), CancellationToken.None));
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync(stranger, Decision(requestId, "allow"), CancellationToken.None));
        Assert.True(h.Broker.Owns(requestId));
        Assert.Equal(RouteOutcome.Failed, await router.RouteAsync(phone, Decision("cp-unknown", "allow"), CancellationToken.None));

        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync(phone, Decision(requestId, "deny"), CancellationToken.None));

        Assert.Equal("deny", (string?)JsonNode.Parse((await call)!)!["hookSpecificOutput"]!["decision"]!["behavior"]);
    }

    // ---------- dashboard API ----------

    [Fact]
    public async Task Dashboard_api_lists_and_refuses_unknown_or_invalid_decisions()
    {
        await using var factory = new ApiFactory(tempDir);
        using HttpClient http = factory.CreateClient();

        Assert.Equal("[]", await http.GetStringAsync("/api/hooks/claude/approvals"));
        using HttpResponseMessage bad = await http.PostAsync("/api/hooks/claude/approvals/cp-x/decision", Json("""{"decision":"maybe"}"""));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        using HttpResponseMessage unknown = await http.PostAsync("/api/hooks/claude/approvals/cp-x/decision", Json("""{"decision":"allow"}"""));
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        using HttpResponseMessage release = await http.PostAsync("/api/hooks/claude/approvals/cp-x/release", content: null);
        Assert.Equal(HttpStatusCode.NotFound, release.StatusCode);
    }

    // ---------- helpers ----------

    private static string Summarize(string tool, string input)
    {
        using JsonDocument doc = JsonDocument.Parse(input);
        return ClaudeApprovalMapper.Summarize(tool, doc.RootElement);
    }

    private static StringContent Json(string body) => new(body, Encoding.UTF8, "application/json");

    private static JsonElement HookInput(string cwd, string tool = "Bash")
    {
        var input = new JsonObject
        {
            ["hook_event_name"] = "PermissionRequest",
            ["session_id"] = SessionId,
            ["cwd"] = cwd,
            ["tool_name"] = tool,
            ["tool_input"] = new JsonObject { ["command"] = "git push" },
        };
        return JsonDocument.Parse(input.ToJsonString()).RootElement.Clone();
    }

    private static InnerMessage Decision(string requestId, string decision)
    {
        var body = new JsonObject { ["requestId"] = requestId, ["decision"] = decision, ["scope"] = "once" };
        return new InnerMessage(1, 1, "permission.decision", "c-1", JsonDocument.Parse(body.ToJsonString()).RootElement.Clone());
    }

    private sealed class MemoryAuditLog : IAuditLog
    {
        private readonly ConcurrentQueue<AuditEntry> entries = new();

        public ValueTask AppendAsync(AuditEntry entry, CancellationToken cancellationToken = default)
        {
            entries.Enqueue(entry);
            return ValueTask.CompletedTask;
        }

        public ValueTask<IReadOnlyList<AuditEntry>> ReadEntriesAsync(DateTimeOffset? sinceUtc = null, int maxEntries = 500, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<IReadOnlyList<AuditEntry>>([.. entries]);
    }

    private sealed class RecordingNotifier : IClaudeQuestionNotifier
    {
        private readonly ConcurrentQueue<(string Peer, string RequestId, string Tool, string Summary)> approvals = new();
        private readonly ConcurrentQueue<(string Peer, string RequestId, string Status)> states = new();

        public IReadOnlyList<(string Peer, string RequestId, string Tool, string Summary)> Approvals => [.. approvals];

        public IReadOnlyList<(string Peer, string RequestId, string Status)> States => [.. states];

        public ValueTask PushQuestionAsync(string peerDeviceId, AgentQuestion question, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask PushStateAsync(string peerDeviceId, string questionId, string sessionId, string status, string? message, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask PushApprovalAsync(string peerDeviceId, string requestId, string sessionId, string tool, string summary, CancellationToken cancellationToken)
        {
            approvals.Enqueue((peerDeviceId, requestId, tool, summary));
            return ValueTask.CompletedTask;
        }

        public ValueTask PushApprovalStateAsync(string peerDeviceId, string requestId, string sessionId, string status, string? message, CancellationToken cancellationToken)
        {
            states.Enqueue((peerDeviceId, requestId, status));
            return ValueTask.CompletedTask;
        }

        public ValueTask PushAwayStateAsync(string peerDeviceId, bool away, int waitMinutes, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        /// <summary>Waits until <paramref name="distinct"/> different approvals were pushed; returns the newest id.</summary>
        public async Task<string> WaitForApprovalAsync(int distinct = 1)
        {
            for (int i = 0; i < 200 && approvals.Select(a => a.RequestId).Distinct().Count() < distinct; i++)
            {
                await Task.Delay(10);
            }

            List<string> ids = approvals.Select(a => a.RequestId).Distinct().ToList();
            Assert.True(ids.Count >= distinct, $"expected {distinct} approvals, got {ids.Count}");
            return ids[^1];
        }
    }

    private sealed class Harness : IAsyncDisposable
    {
        private readonly List<DeviceIdentity> identities = [];

        private Harness(ClaudeApprovalTests owner, TimeSpan maxWait, bool away)
        {
            Projects = new ProjectRegistry(Path.Combine(owner.tempDir, "data"));
            Forwarding.Set(away);
            Broker = new ClaudeApprovalBroker(Projects, Pairs, Policies, Notifier, Forwarding, Audit, maxWait);
        }

        public ProjectRegistry Projects { get; }

        public InMemoryPairStore Pairs { get; } = new();

        public InMemoryPairPolicyStore Policies { get; } = new();

        public RecordingNotifier Notifier { get; } = new();

        public MemoryAuditLog Audit { get; } = new();

        public ClaudeForwardingSwitch Forwarding { get; } = new();

        public ClaudeApprovalBroker Broker { get; }

        public static async Task<Harness> CreateAsync(ClaudeApprovalTests owner, bool away = true, int devices = 1, TimeSpan? maxWait = null)
        {
            var h = new Harness(owner, maxWait ?? TimeSpan.FromMinutes(5), away);
            await h.Projects.UpsertAsync(ProjectId, owner.workspace, "FreeRein");
            for (int i = 0; i < devices; i++)
            {
                await h.AddDeviceAsync([ProjectId]);
            }

            return h;
        }

        public async Task<string> AddDeviceAsync(string[] projects, bool revoked = false, bool mayApprove = true)
        {
            DeviceIdentity id = DeviceIdentity.Generate();
            identities.Add(id);
            await Pairs.UpsertAsync(
                new PairedDeviceRecord(id.DeviceId, id.StaticPublicKey, id.SigningPublicKey, "Browser", "web", DateTimeOffset.UtcNow, isRevoked: revoked),
                CancellationToken.None);
            await Policies.SetPolicyAsync(new PairPolicy
            {
                PeerDeviceId = id.DeviceId,
                AllowedProjects = new HashSet<string>(projects, StringComparer.Ordinal),
                MayApprovePermissions = mayApprove,
                MayReadSessions = true,
            });
            return id.DeviceId;
        }

        public MessageRouter CreateRouter()
        {
            var router = new MessageRouter();
            AgentAdapterMessageWiring.RegisterHandlers(
                router,
                new AgentAdapterRegistry(),
                new PermissionRequestTracker(),
                streamBridge: null,
                projectRegistry: Projects,
                policyStore: Policies,
                questionTracker: new QuestionRequestTracker(),
                activityStore: null,
                sessionBridge: null,
                claudeApprovals: Broker);
            return router;
        }

        public ValueTask DisposeAsync()
        {
            Broker.Dispose();
            Projects.Dispose();
            foreach (DeviceIdentity id in identities)
            {
                id.Dispose();
            }

            return ValueTask.CompletedTask;
        }
    }

    private sealed class ApiFactory(string root) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_COMPANION:DataDir"] = Path.Combine(root, "companion-data"),
                    ["FREEREIN_COMPANION:ClaudeSettingsPath"] = Path.Combine(root, "claude", "settings.json"),
                });
            });
        }
    }
}

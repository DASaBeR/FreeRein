using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FreeRein.Companion.Adapters;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Models;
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

public sealed class InteractionAndQuestionWorkflowTests : IDisposable
{
    private static readonly string[] AuthMultiOptions = ["passkey", "oauth"];
    private static readonly string[] DemoAllowedProjects = ["demo-workspace"];
    private readonly string tempDir;

    public InteractionAndQuestionWorkflowTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-ux-" + Guid.NewGuid().ToString("N"));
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
                // Ignore transient cleanup race on Windows.
            }
        }
    }

    [Fact]
    public void AntigravityQuestionParser_ExtractsAskQuestionTabsAndNeverInventsRecommendations()
    {
        const string AskQuestionLine =
            """{"event":"step_update","step_update":{"step_type":"tool","state":"ACTIVE","tool_name":"ask_question","tool_info":{"parameters":{"questions":[{"question":"Which database?","is_multi_select":false,"options":["(Recommended) PostgreSQL","SQLite","MySQL"]},{"question":"Pick extras","is_multi_select":true,"options":["Docker","CI"]}]}}}}""";

        IReadOnlyList<AgentQuestion> parsed = AntigravityAgentAdapter.ParseStructuredQuestions(
            AskQuestionLine,
            "sess-agy-1",
            DateTimeOffset.UtcNow);

        Assert.Equal(2, parsed.Count);
        Assert.Equal("single", parsed[0].InputMode);
        Assert.True(parsed[0].AllowOther);
        Assert.True(parsed[0].Options[0].IsRecommended);
        Assert.Equal("PostgreSQL", parsed[0].Options[0].Label);
        Assert.False(parsed[0].Options[1].IsRecommended);

        // Second question has NO recommended options -> never invented.
        Assert.Equal("multiple", parsed[1].InputMode);
        Assert.All(parsed[1].Options, o => Assert.False(o.IsRecommended));
    }

    [Fact]
    public void QuestionRequestTracker_EnforcesValidation_Expiry_DuplicatePrevention_And_PeerOwnership()
    {
        var clock = new TestTimeProvider(new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero));
        var tracker = new QuestionRequestTracker(clock);

        var q = new AgentQuestion(
            QuestionId: "q-exp",
            SessionId: "s-1",
            TabLabel: "Database",
            Prompt: "Pick DB",
            InputMode: "single",
            Options: [new AgentQuestionOption("pg", "PostgreSQL", IsRecommended: true)],
            AllowOther: true,
            ExpiresAtUtc: clock.GetUtcNow().AddMinutes(2));

        Assert.True(tracker.TryRegister(q, "PEER_A"));

        // Different peer cannot answer
        var wrongPeer = tracker.TrySubmitAnswer(
            new QuestionAnswerPayload("q-exp", "s-1", "sub-0", ["pg"], false, null),
            "PEER_B");
        Assert.Equal(QuestionResolutionStatus.UnauthorizedPeer, wrongPeer.Status);

        // Empty custom answer for Other rejected
        var invalidOther = tracker.TrySubmitAnswer(
            new QuestionAnswerPayload("q-exp", "s-1", "sub-1", [], true, "   "),
            "PEER_A");
        Assert.Equal(QuestionResolutionStatus.InvalidAnswer, invalidOther.Status);

        // Valid answer succeeds and locks against duplicate/replayed submissions
        var ok = tracker.TrySubmitAnswer(
            new QuestionAnswerPayload("q-exp", "s-1", "sub-2", ["pg"], false, null),
            "PEER_A");
        Assert.Equal(QuestionResolutionStatus.Accepted, ok.Status);
        Assert.Equal("PostgreSQL", ok.FormattedAnswerText);

        var dup = tracker.TrySubmitAnswer(
            new QuestionAnswerPayload("q-exp", "s-1", "sub-2", ["pg"], false, null),
            "PEER_A");
        Assert.Equal(QuestionResolutionStatus.DuplicateSubmission, dup.Status);

        // Expired question rejected
        var q2 = q with { QuestionId = "q-timeout" };
        Assert.True(tracker.TryRegister(q2, "PEER_A"));
        clock.Advance(TimeSpan.FromMinutes(3));
        var expired = tracker.TrySubmitAnswer(
            new QuestionAnswerPayload("q-timeout", "s-1", "sub-3", ["pg"], false, null),
            "PEER_A");
        Assert.Equal(QuestionResolutionStatus.Expired, expired.Status);
    }

    [Fact]
    public async Task CompanionWebApi_SupportsGuidedDemo_QuestionTabs_Permissions_Diagnostics_And_CleanHtml()
    {
        await using var factory = new UxTestFactory(tempDir);
        using HttpClient http = factory.CreateClient();

        // 1. Warm light-first Pure Bridge UI loads cleanly: no PC prompt box, no chat view, no demo clutter, unique projId.
        string html = await http.GetStringAsync("/");
        Assert.Contains("FreeRein PC Companion", html, StringComparison.Ordinal);
        Assert.Equal(1, html.Split("id=\"projId\"").Length - 1);
        Assert.Contains("id=\"bridgedSessionsBody\"", html, StringComparison.Ordinal);
        Assert.Contains("id=\"providersMatrixBody\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("composerInput", html, StringComparison.Ordinal);
        Assert.DoesNotContain("activityStream", html, StringComparison.Ordinal);
        Assert.DoesNotContain("startGuidedDemo", html, StringComparison.Ordinal);

        string css = await http.GetStringAsync("/styles.css");
        Assert.Contains("#F7F4EE", css, StringComparison.Ordinal);
        Assert.Contains("#276B58", css, StringComparison.Ordinal);
        Assert.Contains("#292B27", css, StringComparison.Ordinal);

        string js = await http.GetStringAsync("/app.js");
        Assert.Contains("/api/bridge/sessions", js, StringComparison.Ordinal);
        Assert.DoesNotContain("sendSessionMessage", js, StringComparison.Ordinal);

        // 2. Start local Interactive Demo session
        HttpResponseMessage startResp = await http.PostAsJsonAsync("/api/sessions", new
        {
            agent = "guided-demo",
            projectId = "demo-workspace",
            title = "My First Walkthrough",
        });
        Assert.Equal(HttpStatusCode.OK, startResp.StatusCode);
        AgentSessionInfo? started = await startResp.Content.ReadFromJsonAsync<AgentSessionInfo>();
        Assert.NotNull(started);

        // 3. Verify 3 simultaneous interactive questions and 1 pending permission were created
        AgentQuestion[]? questions = await http.GetFromJsonAsync<AgentQuestion[]>($"/api/questions?sessionId={started!.SessionId}");
        Assert.NotNull(questions);
        Assert.Equal(3, questions!.Length);
        Assert.Contains(questions, q => q.TabLabel == "Database" && q.InputMode == "single" && q.Options.Any(o => o.IsRecommended));
        Assert.Contains(questions, q => q.TabLabel == "Authentication" && q.InputMode == "multiple" && q.AllowOther);
        Assert.Contains(questions, q => q.TabLabel == "Deployment" && q.InputMode == "text");

        // 4. Answer Database with custom Other text, Authentication with multi-select + Other, Deployment with free text
        AgentQuestion qDb = questions.Single(q => q.TabLabel == "Database");
        HttpResponseMessage ansDb = await http.PostAsJsonAsync($"/api/questions/{qDb.QuestionId}/answer", new
        {
            selectedOptionIds = Array.Empty<string>(),
            otherSelected = true,
            customText = "DuckDB",
            submissionId = "sub-db-1",
        });
        Assert.Equal(HttpStatusCode.OK, ansDb.StatusCode);

        // Duplicate submission returns 409 Conflict
        HttpResponseMessage dupDb = await http.PostAsJsonAsync($"/api/questions/{qDb.QuestionId}/answer", new
        {
            selectedOptionIds = Array.Empty<string>(),
            otherSelected = true,
            customText = "DuckDB",
            submissionId = "sub-db-1",
        });
        Assert.Equal(HttpStatusCode.Conflict, dupDb.StatusCode);

        AgentQuestion qAuth = questions.Single(q => q.TabLabel == "Authentication");
        HttpResponseMessage ansAuth = await http.PostAsJsonAsync($"/api/questions/{qAuth.QuestionId}/answer", new
        {
            selectedOptionIds = AuthMultiOptions,
            otherSelected = true,
            customText = "FIDO2 key",
            submissionId = "sub-auth-1",
        });
        Assert.Equal(HttpStatusCode.OK, ansAuth.StatusCode);

        AgentQuestion qDeploy = questions.Single(q => q.TabLabel == "Deployment");
        HttpResponseMessage emptyDeploy = await http.PostAsJsonAsync($"/api/questions/{qDeploy.QuestionId}/answer", new
        {
            selectedOptionIds = Array.Empty<string>(),
            otherSelected = false,
            customText = "",
            submissionId = "sub-dep-bad",
        });
        Assert.Equal(HttpStatusCode.BadRequest, emptyDeploy.StatusCode);

        HttpResponseMessage okDeploy = await http.PostAsJsonAsync($"/api/questions/{qDeploy.QuestionId}/answer", new
        {
            selectedOptionIds = Array.Empty<string>(),
            otherSelected = false,
            customText = "Self-hosted Docker on Ubuntu",
            submissionId = "sub-dep-ok",
        });
        Assert.Equal(HttpStatusCode.OK, okDeploy.StatusCode);

        // 5. Rename session and verify activity log contains structured events & ANSI raw output
        HttpResponseMessage renameResp = await http.PatchAsJsonAsync($"/api/sessions/{started.SessionId}", new { title = "Renamed Walkthrough" });
        Assert.Equal(HttpStatusCode.OK, renameResp.StatusCode);

        string actJson = await http.GetStringAsync($"/api/sessions/{started.SessionId}/activity");
        Assert.Contains("inspect_workspace", actJson, StringComparison.Ordinal);
        Assert.Contains("DuckDB", actJson, StringComparison.Ordinal);

        // 6. Resolve pending permission explicitly
        PendingPermissionInfo[]? perms = await http.GetFromJsonAsync<PendingPermissionInfo[]>($"/api/permissions?sessionId={started.SessionId}");
        Assert.NotNull(perms);
        Assert.Single(perms!);
        HttpResponseMessage permResp = await http.PostAsJsonAsync($"/api/permissions/{perms![0].RequestId}/decision", new { decision = "allow", scope = "once" });
        Assert.Equal(HttpStatusCode.OK, permResp.StatusCode);

        // 7. Diagnostics export + notification preferences round-trip
        string exportJson = await http.GetStringAsync("/api/diagnostics/export");
        Assert.Contains("Sanitized support diagnostics bundle", exportJson, StringComparison.Ordinal);
        Assert.DoesNotContain("DuckDB", exportJson, StringComparison.Ordinal);

        HttpResponseMessage putPrefs = await http.PutAsJsonAsync("/api/notifications/preferences", new NotificationPreferences(
            NotifyOnQuestion: true,
            NotifyOnApproval: true,
            NotifyOnCompletion: false,
            NotifyOnError: true,
            NotifyOnDisconnect: false,
            HideSensitiveContent: true,
            UnansweredReminderSeconds: 90));
        Assert.Equal(HttpStatusCode.OK, putPrefs.StatusCode);
        NotificationPreferences? savedPrefs = await http.GetFromJsonAsync<NotificationPreferences>("/api/notifications/preferences");
        Assert.NotNull(savedPrefs);
        Assert.False(savedPrefs!.NotifyOnCompletion);
        Assert.Equal(90, savedPrefs.UnansweredReminderSeconds);

        // 8. Stop session cleanly
        HttpResponseMessage stopResp = await http.PostAsync($"/api/sessions/{started.SessionId}/stop", content: null);
        Assert.Equal(HttpStatusCode.OK, stopResp.StatusCode);
    }

    [Fact]
    public async Task NoiseKk_EndToEnd_AgentCatalog_ProjectList_Questions_And_SecretFreeAudit()
    {
        const string SensitiveAnswer = "PRIVATE_CUSTOM_ANSWER_7741";
        await using var factory = new UxTestFactory(tempDir);
        using HttpClient http = factory.CreateClient();

        string projPath = Path.Combine(tempDir, "demo-workspace");
        Directory.CreateDirectory(projPath);
        Assert.Equal(HttpStatusCode.OK, (await http.PutAsJsonAsync("/api/projects/demo-workspace", new { workingDirectory = projPath, displayName = "Demo Workspace" })).StatusCode);

        using var mobileId = DeviceIdentity.Generate();
        IPairStore pairStore = factory.Services.GetRequiredService<IPairStore>();
        await pairStore.UpsertAsync(
            new PairedDeviceRecord(mobileId.DeviceId, mobileId.StaticPublicKey, mobileId.SigningPublicKey, "Pixel Phone", "android", DateTimeOffset.UtcNow),
            CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, (await http.PutAsJsonAsync($"/api/policies/{mobileId.DeviceId}", new
        {
            allowedProjects = DemoAllowedProjects,
            mayStartAgents = true,
            mayStopAgents = true,
            maySendPrompts = true,
            mayApprovePermissions = true,
            mayReadSessions = true,
        })).StatusCode);

        CompanionConnectivityService conn = factory.Services.GetRequiredService<CompanionConnectivityService>();
        Uri wsUri = new($"ws://127.0.0.1:{conn.ListeningEndpoints[0].Port}/ws");
        var provider = new WebSocketConnectionProvider();
        await using ITransportConnection mobTransport = await provider.ConnectAsync(new ConnectionEndpoint(EndpointKind.Lan, wsUri), CancellationToken.None);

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

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using JsonDocument empty = JsonDocument.Parse("{}");

        // 1. Request agent catalog & project list over Noise KK
        await kk.SendAsync("agent.list", "c-al", empty.RootElement, cts.Token);
        await kk.SendAsync("project.list", "c-pl", empty.RootElement, cts.Token);

        bool sawAgents = false;
        bool sawProjects = false;
        while (!sawAgents || !sawProjects)
        {
            InnerMessage? msg = await kk.ReceiveAsync(cts.Token);
            Assert.NotNull(msg);
            if (msg!.Kind == "agent.list.result")
            {
                Assert.Contains("guided-demo", msg.Body.GetRawText(), StringComparison.Ordinal);
                sawAgents = true;
            }
            else if (msg.Kind == "session.status" && msg.Body.GetProperty("type").GetString() == "project_list")
            {
                Assert.Contains("demo-workspace", msg.Body.GetRawText(), StringComparison.Ordinal);
                sawProjects = true;
            }
        }

        // 2. Start guided-demo over Noise KK and collect structured questions
        using JsonDocument startDoc = JsonDocument.Parse("{\"agent\":\"guided-demo\",\"projectId\":\"demo-workspace\",\"options\":{}}");
        await kk.SendAsync("agent.start", "c-start", startDoc.RootElement, cts.Token);

        string? deployQId = null;
        string? sessionId = null;
        while (deployQId is null)
        {
            InnerMessage? msg = await kk.ReceiveAsync(cts.Token);
            Assert.NotNull(msg);
            if (msg!.Kind == "agent.response" &&
                msg.Body.TryGetProperty("type", out JsonElement tEl) &&
                tEl.GetString() == "question")
            {
                JsonElement qEl = msg.Body.GetProperty("question");
                if (qEl.GetProperty("tabLabel").GetString() == "Deployment")
                {
                    deployQId = qEl.GetProperty("questionId").GetString();
                    sessionId = qEl.GetProperty("sessionId").GetString();
                }
            }
        }

        // 3. Submit structured question answer inside v1 agent.prompt and confirm question_state=answered
        using JsonDocument answerDoc = JsonDocument.Parse(JsonSerializer.Serialize(new
        {
            sessionId,
            text = $"[Answer] {SensitiveAnswer}",
            questionAnswer = new
            {
                questionId = deployQId,
                submissionId = "mob-sub-1",
                selectedOptionIds = Array.Empty<string>(),
                otherSelected = false,
                customText = SensitiveAnswer,
            },
        }));
        await kk.SendAsync("agent.prompt", "c-ans", answerDoc.RootElement, cts.Token);

        bool sawAnswered = false;
        while (!sawAnswered)
        {
            InnerMessage? msg = await kk.ReceiveAsync(cts.Token);
            Assert.NotNull(msg);
            if (msg!.Kind == "agent.response" &&
                msg.Body.TryGetProperty("type", out JsonElement tEl) &&
                tEl.GetString() == "question_state" &&
                msg.Body.GetProperty("questionId").GetString() == deployQId)
            {
                Assert.Equal("answered", msg.Body.GetProperty("status").GetString());
                sawAnswered = true;
            }
        }

        // 4. Verify metadata-only audit log NEVER records SensitiveAnswer
        string auditJson = await http.GetStringAsync("/api/audit?limit=50");
        Assert.Contains("agent.prompt", auditJson, StringComparison.Ordinal);
        Assert.DoesNotContain(SensitiveAnswer, auditJson, StringComparison.Ordinal);
    }

    private sealed class TestTimeProvider(DateTimeOffset initial) : TimeProvider
    {
        private DateTimeOffset current = initial;
        public override DateTimeOffset GetUtcNow() => current;
        public void Advance(TimeSpan delta) => current += delta;
    }

    private sealed class UxTestFactory(string dataDir) : WebApplicationFactory<Program>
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
        }
    }
}

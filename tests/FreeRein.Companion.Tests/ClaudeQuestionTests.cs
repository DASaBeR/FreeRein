using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;
using FreeRein.Companion.Adapters;
using FreeRein.Companion.Bridge;
using FreeRein.Companion.Hooks;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Transport;
using Xunit;

namespace FreeRein.Companion.Tests;

/// <summary>Phase 11C-2: AskUserQuestion becomes FreeRein question cards, and answers go back to the waiting hook.</summary>
public sealed class ClaudeQuestionTests : IDisposable
{
    private const string ProjectId = "freerein";
    private const string SessionId = "5f83d587-792a-4654-8a1b-f8fbe790f916";

    private readonly string tempDir = Path.Combine(Path.GetTempPath(), "freerein-cq-" + Guid.NewGuid().ToString("N"));
    private readonly string workspace;

    public ClaudeQuestionTests()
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

    private const string TwoQuestions = """
        {
          "questions": [
            {
              "question": "Which option?",
              "header": "Next step",
              "multiSelect": false,
              "options": [
                { "label": "Option A (Recommended)", "description": "The default." },
                { "label": "Option B", "description": "The other one." }
              ]
            },
            {
              "question": "Which colors?",
              "header": "Colors",
              "multiSelect": true,
              "options": [
                { "label": "Red", "description": "r" },
                { "label": "Green", "description": "g" },
                { "label": "Blue", "description": "b" }
              ]
            }
          ]
        }
        """;

    // ---------- mapper ----------

    [Fact]
    public void Mapper_turns_questions_into_cards_like_vs_code()
    {
        ClaudeQuestionSet set = Map(TwoQuestions)!;

        Assert.StartsWith(ClaudeQuestionMapper.SetIdPrefix, set.SetId, StringComparison.Ordinal);
        Assert.Equal(2, set.Questions.Count);
        AgentQuestion first = set.Questions[0].Question;
        Assert.Equal($"{set.SetId}:q0", first.QuestionId);
        Assert.Equal(SessionId, first.SessionId);
        Assert.Equal("Next step", first.TabLabel);
        Assert.Equal("Which option?", first.Prompt);
        Assert.Equal("single", first.InputMode);
        Assert.True(first.AllowOther);
        Assert.Equal(["o0", "o1"], first.Options.Select(o => o.Id));
        Assert.True(first.Options[0].IsRecommended);
        Assert.False(first.Options[1].IsRecommended);
        Assert.Equal("The default.", first.Options[0].Description);
        Assert.Equal("Option A (Recommended)", first.Options[0].Label);
        Assert.Equal("multiple", set.Questions[1].Question.InputMode);
        Assert.Equal("Colors", set.Questions[1].Question.TabLabel);
    }

    [Fact]
    public void Mapper_uses_a_numbered_tab_when_there_is_no_header()
    {
        ClaudeQuestionSet set = Map("""{"questions":[{"question":"Q?","options":[{"label":"A"},{"label":"B"}]}]}""")!;
        Assert.Equal("Question 1", set.Questions[0].Question.TabLabel);
    }

    [Theory]
    [InlineData("""{}""")]
    [InlineData("""{"questions":[]}""")]
    [InlineData("""{"questions":"nope"}""")]
    [InlineData("""{"questions":[{"question":"Q?"}]}""")]
    [InlineData("""{"questions":[{"question":"Q?","options":[]}]}""")]
    [InlineData("""{"questions":[{"question":"","options":[{"label":"A"}]}]}""")]
    [InlineData("""{"questions":[{"question":"Q?","options":[{"label":"A"},{"label":"A"}]}]}""")]
    [InlineData("""{"questions":[{"question":"Q?","options":[{"label":"A"}]},{"question":"Q?","options":[{"label":"B"}]}]}""")]
    [InlineData("""{"questions":[{"question":"1","options":[{"label":"A"}]},{"question":"2","options":[{"label":"A"}]},{"question":"3","options":[{"label":"A"}]},{"question":"4","options":[{"label":"A"}]},{"question":"5","options":[{"label":"A"}]}]}""")]
    public void Mapper_refuses_input_it_cannot_answer_faithfully(string toolInput)
    {
        Assert.Null(Map(toolInput));
    }

    [Fact]
    public void FormatAnswer_matches_claude_codes_answer_values()
    {
        ClaudeQuestionSet set = Map(TwoQuestions)!;
        ClaudeMappedQuestion single = set.Questions[0];
        ClaudeMappedQuestion multi = set.Questions[1];

        Assert.Equal("Option A (Recommended)", ClaudeQuestionMapper.FormatAnswer(single, Answer(single, ["o0"])));
        Assert.Equal("my own idea", ClaudeQuestionMapper.FormatAnswer(single, Answer(single, [], other: "  my own idea ")));
        Assert.Equal("Red, Blue", ClaudeQuestionMapper.FormatAnswer(multi, Answer(multi, ["o0", "o2"])));
        Assert.Equal("Red, purple", ClaudeQuestionMapper.FormatAnswer(multi, Answer(multi, ["o0"], other: "purple")));
    }

    // ---------- broker ----------

    [Fact]
    public async Task Broker_does_nothing_while_the_user_is_not_away()
    {
        await using Harness h = await Harness.CreateAsync(this, away: false);

        Assert.Null(await h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None));
        Assert.Empty(h.Notifier.Questions);
    }

    [Fact]
    public async Task Broker_does_nothing_outside_approved_workspaces()
    {
        await using Harness h = await Harness.CreateAsync(this);
        string elsewhere = Path.Combine(tempDir, "work", "FreeReinOther");

        Assert.Null(await h.Broker.HandlePreToolUseAsync(HookInput(elsewhere), CancellationToken.None));
        Assert.Empty(h.Notifier.Questions);
    }

    [Fact]
    public async Task Broker_sends_only_to_devices_allowed_for_the_workspace()
    {
        await using Harness h = await Harness.CreateAsync(this, devices: 0);
        string allowed = await h.AddDeviceAsync(projects: [ProjectId]);
        await h.AddDeviceAsync(projects: ["other-project"]);
        await h.AddDeviceAsync(projects: [ProjectId], revoked: true);
        await h.AddDeviceAsync(projects: [ProjectId], maySendPrompts: false);

        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(Path.Combine(workspace, "src")), CancellationToken.None);
        await h.Notifier.WaitForQuestionsAsync(2);

        Assert.All(h.Notifier.Questions, q => Assert.Equal(allowed, q.Peer));
        await AnswerAllAsync(h);
        Assert.NotNull(await call);
    }

    [Fact]
    public async Task Broker_does_nothing_when_no_device_may_answer()
    {
        await using Harness h = await Harness.CreateAsync(this, devices: 0);
        await h.AddDeviceAsync(projects: ["other-project"]);

        Assert.Null(await h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None));
    }

    [Fact]
    public async Task Broker_returns_allow_with_answers_once_every_question_is_answered()
    {
        await using Harness h = await Harness.CreateAsync(this);
        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None);
        IReadOnlyList<AgentQuestion> cards = await h.Notifier.WaitForQuestionsAsync(2);

        Assert.True(h.Broker.Owns(cards[0].QuestionId));
        Assert.Equal(ProjectId, h.Broker.ProjectIdFor(cards[0].QuestionId));
        Submit(h, cards[0], ["o1"]);
        await Task.Delay(100);
        Assert.False(call.IsCompleted);
        Submit(h, cards[1], ["o0", "o2"], other: "purple");

        string json = (await call)!;
        JsonObject output = JsonNode.Parse(json)!["hookSpecificOutput"]!.AsObject();
        Assert.Equal("PreToolUse", (string?)output["hookEventName"]);
        Assert.Equal("allow", (string?)output["permissionDecision"]);
        JsonObject updated = output["updatedInput"]!.AsObject();
        Assert.Equal("Option B", (string?)updated["answers"]!["Which option?"]);
        Assert.Equal("Red, Blue, purple", (string?)updated["answers"]!["Which colors?"]);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(TwoQuestions)!["questions"], updated["questions"]));
        Assert.False(h.Broker.Owns(cards[0].QuestionId));
        Assert.Equal(2, h.Notifier.States.Count(s => s.Status == "answered"));
    }

    [Fact]
    public async Task Dropped_hook_request_cancels_the_cards()
    {
        await using Harness h = await Harness.CreateAsync(this);
        using var cts = new CancellationTokenSource();
        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(workspace), cts.Token);
        IReadOnlyList<AgentQuestion> cards = await h.Notifier.WaitForQuestionsAsync(2);

        await cts.CancelAsync();

        Assert.Null(await call);
        Assert.All(cards, c => Assert.Equal("cancelled", h.Tracker.Get(c.QuestionId)!.Status));
        Assert.Equal(2, h.Notifier.States.Count(s => s.Status == "cancelled"));
        QuestionResolutionResult late = Submit(h, cards[0], ["o0"]);
        Assert.Equal(QuestionResolutionStatus.AlreadyResolved, late.Status);
    }

    [Fact]
    public async Task Unanswered_question_tells_claude_it_is_still_open()
    {
        await using Harness h = await Harness.CreateAsync(this, maxWait: TimeSpan.FromMilliseconds(300));
        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None);
        IReadOnlyList<AgentQuestion> cards = await h.Notifier.WaitForQuestionsAsync(2);
        Submit(h, cards[0], ["o0"]);

        string json = (await call)!;

        JsonObject output = JsonNode.Parse(json)!["hookSpecificOutput"]!.AsObject();
        Assert.Equal("deny", (string?)output["permissionDecision"]);
        Assert.Equal(ClaudeQuestionBroker.UnansweredReason, (string?)output["permissionDecisionReason"]);
        Assert.Equal("expired", h.Tracker.Get(cards[1].QuestionId)!.Status);
        Assert.Equal("answered", h.Tracker.Get(cards[0].QuestionId)!.Status);
    }

    // ---------- 11C-3: waiting behaviour ----------

    [Fact]
    public async Task Answer_in_vs_code_instead_releases_the_hook_without_a_decision()
    {
        await using Harness h = await Harness.CreateAsync(this);
        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None);
        IReadOnlyList<AgentQuestion> cards = await h.Notifier.WaitForQuestionsAsync(2);
        string setId = SetIdOf(cards[0]);

        Assert.True(h.Broker.Release(setId));

        Assert.Null(await call);
        Assert.All(cards, c => Assert.Equal("cancelled", h.Tracker.Get(c.QuestionId)!.Status));
        Assert.Equal(2, h.Notifier.States.Count(s => s.Status == "cancelled"));
        Assert.False(h.Broker.Release(setId));
        Assert.Empty(h.Broker.ListOpen());
    }

    [Fact]
    public async Task Turning_away_off_moves_open_questions_to_vs_code()
    {
        await using Harness h = await Harness.CreateAsync(this);
        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None);
        await h.Notifier.WaitForQuestionsAsync(2);

        h.Forwarding.Set(false);

        Assert.Null(await call);
    }

    [Fact]
    public async Task Reconnect_resends_only_open_cards_and_only_to_allowed_devices()
    {
        await using Harness h = await Harness.CreateAsync(this, devices: 0);
        string phone = await h.AddDeviceAsync(projects: [ProjectId]);
        string stranger = await h.AddDeviceAsync(projects: ["other-project"]);
        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None);
        IReadOnlyList<AgentQuestion> cards = await h.Notifier.WaitForQuestionsAsync(2);
        Submit(h, cards[0], ["o0"]);
        int before = h.Notifier.Questions.Count;

        await h.Broker.RedeliverAsync(phone);
        await h.Broker.RedeliverAsync(stranger);

        var resent = h.Notifier.Questions.Skip(before).ToList();
        Assert.Single(resent);
        Assert.Equal((phone, cards[1].QuestionId), (resent[0].Peer, resent[0].Question.QuestionId));

        // A browser paired while Claude waits gets the open card, and later its "answered" state.
        string laptop = await h.AddDeviceAsync(projects: [ProjectId]);
        await h.Broker.RedeliverAsync(laptop);
        Assert.Contains(h.Notifier.Questions, q => q.Peer == laptop && q.Question.QuestionId == cards[1].QuestionId);
        Submit(h, cards[1], ["o1"]);
        Assert.NotNull(await call);
        Assert.Contains(h.Notifier.States, s => s.Peer == laptop && s.QuestionId == cards[1].QuestionId && s.Status == "answered");
        Assert.DoesNotContain(h.Notifier.States, s => s.Peer == stranger);
    }

    [Fact]
    public async Task Open_list_shows_the_cards_and_the_users_wait()
    {
        await using Harness h = await Harness.CreateAsync(this, useSwitchWait: true);
        h.Forwarding.SetWaitMinutes(30);
        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None);
        IReadOnlyList<AgentQuestion> cards = await h.Notifier.WaitForQuestionsAsync(2);
        Submit(h, cards[0], ["o0"]);

        ClaudeOpenQuestionSet open = Assert.Single(h.Broker.ListOpen());

        Assert.Equal(SetIdOf(cards[0]), open.SetId);
        Assert.Equal(ProjectId, open.ProjectId);
        Assert.Equal(SessionId, open.SessionId);
        Assert.Equal(TimeSpan.FromMinutes(30), open.WaitsUntil - open.AskedAt);
        Assert.Equal(["answered", "pending"], open.Questions.Select(q => q.Status));
        h.Broker.Release(open.SetId);
        await call;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Pc_notification_follows_the_users_choice(bool enabled)
    {
        await using Harness h = await Harness.CreateAsync(this);
        h.Forwarding.SetPcNotifications(enabled);
        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None);
        await h.Notifier.WaitForQuestionsAsync(2);

        Assert.Equal(enabled ? 1 : 0, h.Alert.Shown.Count);
        if (enabled)
        {
            Assert.Equal(("Next step", "Which option?"), h.Alert.Shown[0]);
        }

        h.Broker.Release(SetIdOf(h.Notifier.Questions[0].Question));
        await call;
    }

    // ---------- 11C-5: Away switch from devices ----------

    [Fact]
    public async Task Device_turns_away_on_only_with_the_prompt_right_and_gets_the_state_back()
    {
        await using Harness h = await Harness.CreateAsync(this, away: false, devices: 0);
        string phone = await h.AddDeviceAsync(projects: [ProjectId]);
        string viewer = await h.AddDeviceAsync(projects: [ProjectId], maySendPrompts: false);
        MessageRouter router = h.CreateRouter();

        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync(viewer, AwayMessage(true), CancellationToken.None));
        Assert.False(h.Forwarding.IsAway);

        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync(phone, AwayMessage(true), CancellationToken.None));
        Assert.True(h.Forwarding.IsAway);
        Assert.Contains((phone, true), h.Notifier.AwayLog);

        // Without "away" the device only asks for the state.
        int before = h.Notifier.AwayLog.Count;
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync(phone, AwayMessage(null), CancellationToken.None));
        Assert.True(h.Forwarding.IsAway);
        Assert.True(h.Notifier.AwayLog.Count > before);
        Assert.DoesNotContain(h.Notifier.AwayLog, a => a.Peer == viewer);
    }

    [Fact]
    public async Task Away_changes_reach_every_device_with_the_prompt_right_and_connect_sends_the_state()
    {
        await using Harness h = await Harness.CreateAsync(this, away: false, devices: 0);
        string phone = await h.AddDeviceAsync(projects: [ProjectId]);
        string laptop = await h.AddDeviceAsync(projects: ["other-project"]);
        string viewer = await h.AddDeviceAsync(projects: [ProjectId], maySendPrompts: false);
        string revoked = await h.AddDeviceAsync(projects: [ProjectId], revoked: true);

        h.Forwarding.Set(true);
        for (int i = 0; i < 100 && h.Notifier.AwayLog.Count < 2; i++)
        {
            await Task.Delay(10);
        }

        Assert.Contains((phone, true), h.Notifier.AwayLog);
        Assert.Contains((laptop, true), h.Notifier.AwayLog);
        Assert.DoesNotContain(h.Notifier.AwayLog, a => a.Peer == viewer || a.Peer == revoked);

        await h.Broker.SendAwayStateAsync(viewer);
        Assert.DoesNotContain(h.Notifier.AwayLog, a => a.Peer == viewer);
        int before = h.Notifier.AwayLog.Count(a => a.Peer == phone);
        await h.Broker.SendAwayStateAsync(phone);
        Assert.Equal(before + 1, h.Notifier.AwayLog.Count(a => a.Peer == phone));
    }

    [Fact]
    public void Transcript_shows_a_vs_code_question_readably()
    {
        string line = new JsonObject
        {
            ["type"] = "assistant",
            ["timestamp"] = "2026-12-23T17:11:31.138Z",
            ["message"] = new JsonObject
            {
                ["role"] = "assistant",
                ["content"] = new JsonArray(new JsonObject
                {
                    ["type"] = "tool_use",
                    ["id"] = "toolu_1",
                    ["name"] = "AskUserQuestion",
                    ["input"] = JsonNode.Parse(TwoQuestions),
                }),
            },
        }.ToJsonString();

        ParsedClaudeTranscript parsed = ClaudeCodeTranscriptParser.ParseLines(SessionId, [line], null, []);

        ChatTranscriptItem item = Assert.Single(parsed.Items, i => i.ToolName == "AskUserQuestion");
        Assert.Equal("running", item.Status);
        Assert.Equal("Claude asks: Which option? (+1 more)", item.ToolSummary);
        Assert.Equal(
            "[Next step] Which option?\n  ○ Option A (Recommended) — The default.\n  ○ Option B — The other one.\n\n" +
            "[Colors] Which colors? (choose one or more)\n  ☐ Red — r\n  ☐ Green — g\n  ☐ Blue — b",
            item.ToolInput);
    }

    // ---------- device answer path (agent.prompt) ----------

    [Fact]
    public async Task Device_answer_reaches_the_hook_and_is_not_sent_as_a_prompt()
    {
        await using Harness h = await Harness.CreateAsync(this, devices: 0);
        string phone = await h.AddDeviceAsync(projects: [ProjectId]);
        string stranger = await h.AddDeviceAsync(projects: ["other-project"]);
        MessageRouter router = h.CreateRouter();

        Task<string?> call = h.Broker.HandlePreToolUseAsync(HookInput(workspace), CancellationToken.None);
        IReadOnlyList<AgentQuestion> cards = await h.Notifier.WaitForQuestionsAsync(2);

        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync(stranger, PromptMessage(cards[0], ["o1"]), CancellationToken.None));
        Assert.Equal("pending", h.Tracker.Get(cards[0].QuestionId)!.Status);

        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync(phone, PromptMessage(cards[0], ["o1"]), CancellationToken.None));
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync(phone, PromptMessage(cards[1], ["o1"]), CancellationToken.None));

        JsonObject answers = JsonNode.Parse((await call)!)!["hookSpecificOutput"]!["updatedInput"]!["answers"]!.AsObject();
        Assert.Equal("Option B", (string?)answers["Which option?"]);
        Assert.Equal("Green", (string?)answers["Which colors?"]);
    }

    // ---------- helpers ----------

    private static ClaudeQuestionSet? Map(string toolInput)
    {
        using JsonDocument doc = JsonDocument.Parse(toolInput);
        return ClaudeQuestionMapper.TryMap(doc.RootElement, SessionId, DateTimeOffset.UtcNow);
    }

    private static string SetIdOf(AgentQuestion card) => card.QuestionId[..card.QuestionId.IndexOf(':', StringComparison.Ordinal)];

    private static QuestionAnswerPayload Answer(ClaudeMappedQuestion q, string[] ids, string? other = null) =>
        new(q.Question.QuestionId, SessionId, null, ids, other is not null, other);

    private static QuestionResolutionResult Submit(Harness h, AgentQuestion card, string[] ids, string? other = null) =>
        h.Tracker.TrySubmitAnswer(new QuestionAnswerPayload(card.QuestionId, SessionId, Guid.NewGuid().ToString("N"), ids, other is not null, other), "LOCAL_COMPANION");

    private static async Task AnswerAllAsync(Harness h)
    {
        foreach (AgentQuestion card in h.Notifier.Questions.Select(q => q.Question).DistinctBy(q => q.QuestionId).ToList())
        {
            Submit(h, card, ["o0"]);
        }

        await Task.Yield();
    }

    private static JsonElement HookInput(string cwd)
    {
        var input = new JsonObject
        {
            ["hook_event_name"] = "PreToolUse",
            ["session_id"] = SessionId,
            ["cwd"] = cwd,
            ["tool_name"] = "AskUserQuestion",
            ["tool_input"] = JsonNode.Parse(TwoQuestions),
        };
        return JsonDocument.Parse(input.ToJsonString()).RootElement.Clone();
    }

    private static InnerMessage AwayMessage(bool? away)
    {
        var body = new JsonObject();
        if (away is { } a)
        {
            body["away"] = a;
        }

        return new InnerMessage(1, 1, "claude.away", "claude-away", JsonDocument.Parse(body.ToJsonString()).RootElement.Clone());
    }

        private static InnerMessage PromptMessage(AgentQuestion card, string[] ids)
    {
        var body = new JsonObject
        {
            ["sessionId"] = SessionId,
            ["text"] = "answer",
            ["questionAnswer"] = new JsonObject
            {
                ["questionId"] = card.QuestionId,
                ["submissionId"] = Guid.NewGuid().ToString("N"),
                ["selectedOptionIds"] = new JsonArray(ids.Select(i => (JsonNode)JsonValue.Create(i)!).ToArray()),
                ["otherSelected"] = false,
            },
        };
        return new InnerMessage(1, 1, "agent.prompt", "c-1", JsonDocument.Parse(body.ToJsonString()).RootElement.Clone());
    }

    private sealed class RecordingNotifier : IClaudeQuestionNotifier
    {
        public ConcurrentQueue<(string Peer, AgentQuestion Question)> QuestionLog { get; } = new();

        public ConcurrentQueue<(string Peer, string QuestionId, string Status)> StateLog { get; } = new();

        public IReadOnlyList<(string Peer, AgentQuestion Question)> Questions => [.. QuestionLog];

        public IReadOnlyList<(string Peer, string QuestionId, string Status)> States => [.. StateLog];

        public ValueTask PushQuestionAsync(string peerDeviceId, AgentQuestion question, CancellationToken cancellationToken)
        {
            QuestionLog.Enqueue((peerDeviceId, question));
            return ValueTask.CompletedTask;
        }

        public ValueTask PushStateAsync(string peerDeviceId, string questionId, string sessionId, string status, string? message, CancellationToken cancellationToken)
        {
            StateLog.Enqueue((peerDeviceId, questionId, status));
            return ValueTask.CompletedTask;
        }

        public ValueTask PushApprovalAsync(string peerDeviceId, string requestId, string sessionId, string tool, string summary, CancellationToken cancellationToken) =>
            ValueTask.CompletedTask;

        public ValueTask PushApprovalStateAsync(string peerDeviceId, string requestId, string sessionId, string status, string? message, CancellationToken cancellationToken) =>
            ValueTask.CompletedTask;

        public ConcurrentQueue<(string Peer, bool Away)> AwayLog { get; } = new();

        public ValueTask PushAwayStateAsync(string peerDeviceId, bool away, int waitMinutes, CancellationToken cancellationToken)
        {
            AwayLog.Enqueue((peerDeviceId, away));
            return ValueTask.CompletedTask;
        }

        public async Task<IReadOnlyList<AgentQuestion>> WaitForQuestionsAsync(int count)
        {
            for (int i = 0; i < 200 && QuestionLog.Count < count; i++)
            {
                await Task.Delay(10);
            }

            Assert.True(QuestionLog.Count >= count, $"expected {count} pushed questions, got {QuestionLog.Count}");
            return QuestionLog.Select(q => q.Question).DistinctBy(q => q.QuestionId).ToList();
        }
    }

    private sealed class RecordingAlert : IClaudeDesktopAlert
    {
        public List<(string Title, string Text)> Shown { get; } = [];

        public void ShowQuestion(string title, string text)
        {
            lock (Shown)
            {
                Shown.Add((title, text));
            }
        }
    }

    private sealed class Harness : IAsyncDisposable
    {
        private readonly List<DeviceIdentity> identities = [];

        private Harness(ClaudeQuestionTests owner, TimeSpan? maxWait, bool away)
        {
            Projects = new ProjectRegistry(Path.Combine(owner.tempDir, "data"));
            Forwarding.Set(away);
            Broker = new ClaudeQuestionBroker(Tracker, Projects, Pairs, Policies, Notifier, Forwarding, maxWait, desktopAlert: Alert);
        }

        public RecordingAlert Alert { get; } = new();

        public QuestionRequestTracker Tracker { get; } = new();

        public ProjectRegistry Projects { get; }

        public InMemoryPairStore Pairs { get; } = new();

        public InMemoryPairPolicyStore Policies { get; } = new();

        public RecordingNotifier Notifier { get; } = new();

        public ClaudeForwardingSwitch Forwarding { get; } = new();

        public ClaudeQuestionBroker Broker { get; }

        public static async Task<Harness> CreateAsync(ClaudeQuestionTests owner, bool away = true, int devices = 1, TimeSpan? maxWait = null, bool useSwitchWait = false)
        {
            var h = new Harness(owner, useSwitchWait ? null : maxWait ?? TimeSpan.FromMinutes(5), away);
            await h.Projects.UpsertAsync(ProjectId, owner.workspace, "FreeRein");
            for (int i = 0; i < devices; i++)
            {
                await h.AddDeviceAsync(projects: [ProjectId]);
            }

            return h;
        }

        public async Task<string> AddDeviceAsync(string[] projects, bool revoked = false, bool maySendPrompts = true)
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
                MaySendPrompts = maySendPrompts,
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
                questionTracker: Tracker,
                activityStore: null,
                sessionBridge: null,
                claudeQuestions: Broker);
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
}

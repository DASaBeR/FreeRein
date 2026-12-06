using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using FreeRein.Companion.Bridge;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Transport;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FreeRein.Companion.Tests;

public sealed class SessionBridgeTests : IDisposable
{
    private static readonly string[] AllowedFreeReinProjects = ["proj-freerein"];
    private readonly string tempDir;
    private readonly string brainDir;
    private readonly string projectFreeReinDir;
    private readonly string projectSecretDir;

    public SessionBridgeTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-bridge-" + Guid.NewGuid().ToString("N"));
        brainDir = Path.Combine(tempDir, "brain");
        projectFreeReinDir = Path.Combine(tempDir, "repos", "FreeRein");
        projectSecretDir = Path.Combine(tempDir, "repos", "FreeReinSecret");
        Directory.CreateDirectory(brainDir);
        Directory.CreateDirectory(projectFreeReinDir);
        Directory.CreateDirectory(projectSecretDir);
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
    public void AntigravityTranscriptParser_ParsesUserThinkingToolsMarkdown_And_MatchesExactProjectRoot()
    {
        RegisteredProject[] projects =
        [
            new RegisteredProject("proj-freerein", projectFreeReinDir, "FreeRein"),
            new RegisteredProject("proj-secret", projectSecretDir, "FreeReinSecret"),
        ];

        string readmePath = Path.Combine(projectFreeReinDir, "README.md");
        string escapedReadme = JsonSerializer.Serialize(readmePath); // produces "\"D:\\...\\FreeRein\\README.md\""
        string doubleQuotedPath = JsonSerializer.Serialize(escapedReadme);

        string[] lines =
        [
            $$"""{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-06T12:00:00Z","content":"<USER_REQUEST>\nSummarize README.md in markdown\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nlocal time\n</ADDITIONAL_METADATA>"}""",
            $$$"""{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-06T12:00:01Z","model":"gemini-4","thinking":"Inspecting README first to gather key highlights.","tool_calls":[{"name":"read_file","args":{"Path":{{{doubleQuotedPath}}}}}]}""",
            """{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","created_at":"2026-12-06T12:00:02Z","content":"Created At: 2026-12-06T13:00:02+01:00\nCompleted At: 2026-12-06T13:00:03+01:00\n# FreeRein\nSelf-hosted remote control."}""",
            """{"step_index":3,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-06T12:00:04Z","model":"gemini-4","thinking":"Formatting final report.","content":"## Summary\n\n- **FreeRein** bridges local agents to Mobile."}""",
        ];

        ParsedAntigravityTranscript parsed = AntigravityTranscriptParser.ParseLines("conv-parse-1", lines, projects);

        Assert.Equal("proj-freerein", parsed.MatchedProjectId);
        Assert.Equal(BridgedRunState.Idle, parsed.RunState);
        Assert.Equal("Summarize README.md in markdown", parsed.InferredTitle);

        // User, Thinking(1), ToolCall(read_file), Thinking(3), Assistant Markdown
        Assert.Equal(5, parsed.Items.Count);
        Assert.Equal(ChatItemKind.User, parsed.Items[0].Kind);
        Assert.Equal("Summarize README.md in markdown", parsed.Items[0].Markdown);

        Assert.Equal(ChatItemKind.Thinking, parsed.Items[1].Kind);
        Assert.Contains("Inspecting README", parsed.Items[1].Markdown, StringComparison.Ordinal);

        ChatTranscriptItem tool = parsed.Items[2];
        Assert.Equal(ChatItemKind.ToolCall, tool.Kind);
        Assert.Equal("read_file", tool.ToolName);
        Assert.Equal("Read README.md", tool.ToolSummary);
        Assert.Equal("done", tool.Status);
        Assert.Equal("# FreeRein\nSelf-hosted remote control.", tool.ToolOutput);

        ChatTranscriptItem reply = parsed.Items[4];
        Assert.Equal(ChatItemKind.Assistant, reply.Kind);
        Assert.Contains("## Summary", reply.Markdown, StringComparison.Ordinal);
        Assert.Equal("done", reply.Status);
    }

    [Fact]
    public void AntigravityTranscriptParser_DetectsRunningState_WhenMidTurn()
    {
        string[] pendingUser =
        [
            """{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-06T12:00:00Z","content":"<USER_REQUEST>\nRun tests\n</USER_REQUEST>"}""",
        ];

        ParsedAntigravityTranscript midUser = AntigravityTranscriptParser.ParseLines("conv-run-1", pendingUser, []);
        Assert.Equal(BridgedRunState.Running, midUser.RunState);

        string[] pendingTool =
        [
            pendingUser[0],
            """{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-06T12:00:01Z","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"dotnet test\""}}]}""",
        ];

        ParsedAntigravityTranscript midTool = AntigravityTranscriptParser.ParseLines("conv-run-1", pendingTool, []);
        Assert.Equal(BridgedRunState.Running, midTool.RunState);
        Assert.Equal("running", midTool.Items[^1].Status);
    }

    [Fact]
    public void ParseCliConversationsListOutput_ExtractsIdsStatusesAndTitles()
    {
        const string Sample = """
            Saved conversations: 2 (total 1.0 MB)

            ID                                    SIZE      MODIFIED          STATUS   TITLE
            8a6a978e-f5f9-4208-b112-15128963cca2  416.0 KB  2026-12-06 13:40  running  Bridge Antigravity to Mobile
            67f6e6a0-b73b-4198-b077-a8d0eacfa5e6  128.5 KB  2026-11-09 19:01  idle     Reply with exactly: ok
            """;

        IReadOnlyDictionary<string, AntigravitySessionBridgeProvider.CliConversationEntry> map =
            AntigravitySessionBridgeProvider.ParseCliConversationsListOutput(Sample);

        Assert.Equal(2, map.Count);
        Assert.Equal("running", map["8a6a978e-f5f9-4208-b112-15128963cca2"].Status);
        Assert.Equal("Bridge Antigravity to Mobile", map["8a6a978e-f5f9-4208-b112-15128963cca2"].Title);
        Assert.Equal("idle", map["67f6e6a0-b73b-4198-b077-a8d0eacfa5e6"].Status);
    }

    [Fact]
    public void SessionPromptScheduler_EnforcesFifoOrderPeerScopedCancelAndCapacity()
    {
        var scheduler = new SessionPromptScheduler();
        QueuedPromptEntry? first = scheduler.TryEnqueue("s1", "PEER_A", "First prompt");
        QueuedPromptEntry? second = scheduler.TryEnqueue("s1", "PEER_A", "Second prompt");
        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.Equal(2, scheduler.Count("s1"));

        // Different peer cannot cancel PEER_A's queued item
        Assert.False(scheduler.TryCancel("s1", second!.QueueId, "PEER_B"));
        Assert.True(scheduler.TryCancel("s1", second.QueueId, "PEER_A"));
        Assert.Equal(1, scheduler.Count("s1"));

        QueuedPromptEntry? active = scheduler.TryBeginNextDispatch("s1");
        Assert.NotNull(active);
        Assert.Equal(first!.QueueId, active!.QueueId);
        Assert.Equal("dispatching", active.Status);

        // Cannot cancel once dispatching, nor start a second concurrent dispatch
        Assert.False(scheduler.TryCancel("s1", first.QueueId, "PEER_A"));
        Assert.Null(scheduler.TryBeginNextDispatch("s1"));

        scheduler.CompleteDispatch("s1", first.QueueId);
        Assert.Equal(0, scheduler.Count("s1"));
    }

    [Fact]
    public async Task LiveTail_And_SmartQueue_AutoDispatchesQueuedPrompt_WhenPcTurnBecomesIdle()
    {
        string convId = "8a6a978e-live-tail-test-0001";
        string transcriptPath = WriteTranscript(convId,
            [
                $$"""{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-06T12:10:00Z","content":"<USER_REQUEST>\nInspect {{projectFreeReinDir.Replace("\\", "\\\\", StringComparison.Ordinal)}}\n</USER_REQUEST>"}""",
            ]);

        // Simulated agy CLI script that records its invocation arguments and BOM-free NDJSON user prompt.
        string captureFile = Path.Combine(tempDir, "agy-dispatch-capture.txt");
        string simScript = Path.Combine(tempDir, "sim-agy-bridge.ps1");
        await File.WriteAllTextAsync(
            simScript,
            $$$"""
            param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Rest)
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            [Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
            $line = [Console]::ReadLine()
            $hasBom = $line.StartsWith([string][char]0xFEFF, [StringComparison]::Ordinal)
            $payload = "ARGS=" + ($Rest -join ' ') + "|BOM=" + $hasBom + "|LINE=" + $line
            [System.IO.File]::WriteAllText('{{{captureFile}}}', $payload, [System.Text.UTF8Encoding]::new($false))
            [Console]::WriteLine('{"event":"init","conversation_id":"{{{convId}}}"}')
            [Console]::WriteLine('{"event":"result","result":{"status":"SUCCESS","duration_seconds":0.1}}')
            [Console]::Out.Flush()
            """);

        using var projectRegistry = new ProjectRegistry(Path.Combine(tempDir, "data"));
        await projectRegistry.UpsertAsync("proj-freerein", projectFreeReinDir, "FreeRein");
        using var metadataStore = new BridgedSessionMetadataStore(Path.Combine(tempDir, "data"));
        using var streamBridge = new PeerStreamBridge();
        await using var provider = new AntigravitySessionBridgeProvider(
            metadataStore,
            new AntigravityBridgeOptions
            {
                BrainDirectory = brainDir,
                ExecutablePath = "powershell.exe",
                BaseProcessArguments = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", simScript],
                LiveTailPollInterval = TimeSpan.FromMilliseconds(80),
                EnableCliConversationList = false,
            });
        await using var coordinator = new SessionBridgeCoordinator(projectRegistry, streamBridge, metadataStore);
        coordinator.RegisterProvider(provider);

        // 1. Subscribe while PC session is actively running (only USER_INPUT so far).
        BridgedSessionHistoryPage? initial = await coordinator.SubscribePeerAsync("MOB_1", convId);
        Assert.NotNull(initial);
        Assert.Equal("proj-freerein", initial!.Session.ProjectId);
        Assert.Equal(BridgedRunState.Running, initial.Session.RunState);
        Assert.Single(initial.Items);

        // 2. Mobile sends a follow-up prompt mid-turn -> Smart Queue buffers it instead of colliding.
        PromptDispatchResult queued = await coordinator.SubmitPromptAsync("MOB_1", convId, "Follow-up from my phone!");
        Assert.True(queued.Accepted);
        Assert.True(queued.Queued);
        Assert.NotNull(queued.QueueId);
        Assert.Single(coordinator.ListQueuedPrompts(convId));
        Assert.False(File.Exists(captureFile));

        // 3. Simulate PC Antigravity finishing its turn by appending the final Markdown response to transcript.jsonl.
        await File.AppendAllTextAsync(
            transcriptPath,
            "\n{\"step_index\":1,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"created_at\":\"2026-12-06T12:10:03Z\",\"thinking\":\"Done inspecting.\",\"content\":\"### All set\\nReady for your next prompt.\"}\n",
            Encoding.UTF8);

        // 4. Wait for live tailer to emit the assistant response AND auto-drain the Smart Queue to agy --conversation.
        DateTime deadline = DateTime.UtcNow.AddSeconds(25);
        while (!File.Exists(captureFile) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(100);
        }

        ResumeReplayResult diagReplay = streamBridge.GetResumeBuffer("MOB_1").ReplayAfter(0);
        string diagFrames = string.Join(" | ", diagReplay.Messages.Select(m => Encoding.UTF8.GetString(m.BodyJsonUtf8.Span)));
        Assert.True(
            File.Exists(captureFile),
            $"Expected Smart Queue to auto-dispatch queued prompt once transcript transitioned to idle. queued={coordinator.ListQueuedPrompts(convId).Count}, frames={diagFrames}");
        string captured = await File.ReadAllTextAsync(captureFile);
        Assert.Contains($"--conversation {convId}", captured, StringComparison.Ordinal);
        Assert.Contains("BOM=False", captured, StringComparison.Ordinal);
        Assert.Contains("Follow-up from my phone!", captured, StringComparison.Ordinal);

        // Verify live chat_item + queue_state messages were recorded into MOB_1's PeerStreamBridge resume buffer.
        ResumeReplayResult replay = streamBridge.GetResumeBuffer("MOB_1").ReplayAfter(0);
        string joinedFrames = string.Join("\n", replay.Messages.Select(m => Encoding.UTF8.GetString(m.BodyJsonUtf8.Span)));
        Assert.Contains("\"type\":\"queue_state\"", joinedFrames, StringComparison.Ordinal);
        Assert.Contains("\"type\":\"chat_item\"", joinedFrames, StringComparison.Ordinal);
        Assert.Contains("### All set", joinedFrames, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CompanionRouter_EnforcesProjectIsolation_AuditHygiene_And_BridgeApis()
    {
        const string SecretPhonePrompt = "TOP_SECRET_PHONE_PROMPT_7788";
        string allowedConvId = "conv-allowed-freerein-01";
        string secretConvId = "conv-denied-secret-02";

        WriteTranscript(allowedConvId,
            [
                $$"""{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-06T12:00:00Z","content":"<USER_REQUEST>\nCheck {{projectFreeReinDir.Replace("\\", "\\\\", StringComparison.Ordinal)}}\n</USER_REQUEST>"}""",
                """{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-06T12:00:02Z","content":"Looks clean."}""",
            ]);
        WriteTranscript(secretConvId,
            [
                $$"""{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-06T12:00:00Z","content":"<USER_REQUEST>\nCheck {{projectSecretDir.Replace("\\", "\\\\", StringComparison.Ordinal)}}\n</USER_REQUEST>"}""",
                """{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-06T12:00:02Z","content":"Secret content."}""",
            ]);

        string simScript = Path.Combine(tempDir, "sim-agy-new.ps1");
        await File.WriteAllTextAsync(
            simScript,
            """
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            [Console]::WriteLine('{"event":"init","conversation_id":"conv-created-from-phone-99"}')
            [Console]::Out.Flush()
            $null = [Console]::ReadLine()
            [Console]::WriteLine('{"event":"result","result":{"status":"SUCCESS","duration_seconds":0.1}}')
            [Console]::Out.Flush()
            """);

        await using var factory = new BridgeTestFactory(tempDir, brainDir);
        using HttpClient http = factory.CreateClient();

        // Register both projects on PC, but only authorize proj-freerein for MOB_BRIDGE.
        Assert.Equal(HttpStatusCode.OK, (await http.PutAsJsonAsync("/api/projects/proj-freerein", new { workingDirectory = projectFreeReinDir, displayName = "FreeRein" })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await http.PutAsJsonAsync("/api/projects/proj-secret", new { workingDirectory = projectSecretDir, displayName = "Secret" })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await http.PutAsJsonAsync("/api/policies/MOB_BRIDGE", new
        {
            allowedProjects = AllowedFreeReinProjects,
            mayStartAgents = true,
            mayStopAgents = true,
            maySendPrompts = true,
            mayApprovePermissions = true,
            mayReadSessions = true,
        })).StatusCode);

        // 1. Loopback PC bridge APIs see providers and sessions.
        string providersJson = await http.GetStringAsync("/api/bridge/providers");
        Assert.Contains("Google Antigravity", providersJson, StringComparison.Ordinal);

        string allSessionsJson = await http.GetStringAsync("/api/bridge/sessions");
        Assert.Contains(allowedConvId, allSessionsJson, StringComparison.Ordinal);
        Assert.Contains(secretConvId, allSessionsJson, StringComparison.Ordinal);

        // 2. Mobile list_sessions sees ONLY proj-freerein sessions (fail-closed isolation).
        IMessageRouter router = factory.Services.GetRequiredService<IMessageRouter>();
        PeerStreamBridge streamBridge = factory.Services.GetRequiredService<PeerStreamBridge>();

        using JsonDocument listDoc = JsonDocument.Parse("{\"action\":\"list_sessions\"}");
        Assert.Equal(
            RouteOutcome.Handled,
            await router.RouteAsync("MOB_BRIDGE", new InnerMessage(1, 1000, "session.read", "c-list", listDoc.RootElement), CancellationToken.None));

        ResumeReplayResult listReplay = streamBridge.GetResumeBuffer("MOB_BRIDGE").ReplayAfter(0);
        string listPayload = Encoding.UTF8.GetString(listReplay.Messages[^1].BodyJsonUtf8.Span);
        Assert.Contains("\"type\":\"bridged_sessions\"", listPayload, StringComparison.Ordinal);
        Assert.Contains(allowedConvId, listPayload, StringComparison.Ordinal);
        Assert.DoesNotContain(secretConvId, listPayload, StringComparison.Ordinal);

        // 3. Subscribing or prompting the unauthorized project's session is denied.
        using JsonDocument subDenied = JsonDocument.Parse($"{{\"action\":\"subscribe\",\"sessionId\":\"{secretConvId}\"}}");
        Assert.Equal(
            RouteOutcome.NotAuthorized,
            await router.RouteAsync("MOB_BRIDGE", new InnerMessage(2, 1001, "session.read", "c-sub-deny", subDenied.RootElement), CancellationToken.None));

        using JsonDocument promptDenied = JsonDocument.Parse($"{{\"sessionId\":\"{secretConvId}\",\"text\":\"{SecretPhonePrompt}\"}}");
        Assert.Equal(
            RouteOutcome.NotAuthorized,
            await router.RouteAsync("MOB_BRIDGE", new InnerMessage(3, 1002, "agent.prompt", "c-p-deny", promptDenied.RootElement), CancellationToken.None));

        // 4. Subscribing to the authorized session returns chunked chat_history.
        using JsonDocument subOk = JsonDocument.Parse($"{{\"action\":\"subscribe\",\"sessionId\":\"{allowedConvId}\"}}");
        Assert.Equal(
            RouteOutcome.Handled,
            await router.RouteAsync("MOB_BRIDGE", new InnerMessage(4, 1003, "session.read", "c-sub-ok", subOk.RootElement), CancellationToken.None));

        ResumeReplayResult histReplay = streamBridge.GetResumeBuffer("MOB_BRIDGE").ReplayAfter(listReplay.Messages[^1].Seq);
        string histPayload = Encoding.UTF8.GetString(histReplay.Messages[^1].BodyJsonUtf8.Span);
        Assert.Contains("\"type\":\"chat_history\"", histPayload, StringComparison.Ordinal);
        Assert.Contains("Looks clean.", histPayload, StringComparison.Ordinal);

        // 5. Audit log NEVER contains prompt text.
        string auditJson = await http.GetStringAsync("/api/audit?limit=50");
        Assert.DoesNotContain(SecretPhonePrompt, auditJson, StringComparison.Ordinal);

        // 6. Unassigned PC conversation can be linked to an approved folder via Pure Bridge API.
        string unassignedId = "conv-unassigned-pc-03";
        WriteTranscript(unassignedId,
            [
                """{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-06T12:20:00Z","content":"<USER_REQUEST>\nBrainstorm architecture\n</USER_REQUEST>"}""",
                """{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-06T12:20:02Z","content":"Sure!"}""",
            ]);

        HttpResponseMessage linkResp = await http.PostAsJsonAsync(
            $"/api/bridge/sessions/{unassignedId}/link",
            new { projectId = "proj-freerein" });
        Assert.Equal(HttpStatusCode.OK, linkResp.StatusCode);

        string filteredByFreeRein = await http.GetStringAsync("/api/bridge/sessions?projectId=proj-freerein");
        Assert.Contains(unassignedId, filteredByFreeRein, StringComparison.Ordinal);
    }

    private string WriteTranscript(string sessionId, IEnumerable<string> lines)
    {
        string logDir = Path.Combine(brainDir, sessionId, ".system_generated", "logs");
        Directory.CreateDirectory(logDir);
        string path = Path.Combine(logDir, "transcript.jsonl");
        File.WriteAllLines(path, lines, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return path;
    }

    private sealed class BridgeTestFactory(string dataDir, string brainDir) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_COMPANION:DataDir"] = Path.Combine(dataDir, "companion-data"),
                    ["FREEREIN_COMPANION:AntigravityBrainDirectory"] = brainDir,
                });
            });
        }
    }
}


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

public sealed class MultiAgentBridgeProvidersTests : IDisposable
{
    private static readonly string[] AllowedProjects = ["proj-freerein"];
    private readonly string tempDir;
    private readonly string brainDir;
    private readonly string claudeProjectsDir;
    private readonly string codexSessionsDir;
    private readonly string projectFreeReinDir;

    public MultiAgentBridgeProvidersTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-multi-" + Guid.NewGuid().ToString("N"));
        brainDir = Path.Combine(tempDir, "brain");
        claudeProjectsDir = Path.Combine(tempDir, "claude-projects");
        codexSessionsDir = Path.Combine(tempDir, "codex-sessions");
        projectFreeReinDir = Path.Combine(tempDir, "repos", "FreeRein");
        Directory.CreateDirectory(brainDir);
        Directory.CreateDirectory(claudeProjectsDir);
        Directory.CreateDirectory(codexSessionsDir);
        Directory.CreateDirectory(projectFreeReinDir);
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
    public void ClaudeCodeTranscriptParser_ParsesTitleThinkingToolsMarkdown_And_CorrelatesToolResults()
    {
        RegisteredProject[] projects = [new RegisteredProject("proj-freerein", projectFreeReinDir, "FreeRein")];
        string wdJson = JsonSerializer.Serialize(projectFreeReinDir);

        string[] lines =
        [
            """{"type":"ai-title","aiTitle":"Fix multi-phone QR pairing"}""",
            $$$"""{"isSidechain":false,"attachment":{"type":"environment","snapshot":{"workingDirectory":{{{wdJson}}}}},"timestamp":"2026-12-06T11:03:52Z"}""",
            """{"isSidechain":false,"type":"user","timestamp":"2026-12-06T11:03:52Z","message":{"role":"user","content":[{"type":"text","text":"Check the QR pairing code"}]}}""",
            """{"isSidechain":true,"type":"user","timestamp":"2026-12-06T11:03:53Z","message":{"role":"user","content":"Sidechain subagent prompt should be ignored"}}""",
            """{"isSidechain":false,"type":"assistant","timestamp":"2026-12-06T11:03:54Z","message":{"model":"claude-sonnet-5-5","role":"assistant","stop_reason":"tool_use","content":[{"type":"thinking","thinking":"Inspecting qr.js first."},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"git status --short","description":"Check git status"}}]}}""",
            """{"isSidechain":false,"type":"user","timestamp":"2026-12-06T11:03:55Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"M wwwroot/qr.js","is_error":false}]}}""",
            """{"isSidechain":false,"type":"assistant","timestamp":"2026-12-06T11:03:57Z","message":{"model":"claude-sonnet-5-5","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"## QR Pairing Fixed\n- Single-use window resets cleanly."}]}}""",
        ];

        ParsedClaudeTranscript parsed = ClaudeCodeTranscriptParser.ParseLines("claude-sess-1", lines, null, projects);

        Assert.Equal("proj-freerein", parsed.MatchedProjectId);
        Assert.Equal("Fix multi-phone QR pairing", parsed.InferredTitle);
        Assert.Equal(BridgedRunState.Idle, parsed.RunState);

        // User, Thinking, ToolCall(Bash), Assistant Markdown (sidechain ignored!)
        Assert.Equal(4, parsed.Items.Count);
        Assert.Equal(ChatItemKind.User, parsed.Items[0].Kind);
        Assert.Equal("Check the QR pairing code", parsed.Items[0].Markdown);

        Assert.Equal(ChatItemKind.Thinking, parsed.Items[1].Kind);
        Assert.Equal("Inspecting qr.js first.", parsed.Items[1].Markdown);

        Assert.Equal(ChatItemKind.ToolCall, parsed.Items[2].Kind);
        Assert.Equal("Bash", parsed.Items[2].ToolName);
        Assert.Equal("Bash: Check git status", parsed.Items[2].ToolSummary);
        Assert.Equal("done", parsed.Items[2].Status);
        Assert.Equal("M wwwroot/qr.js", parsed.Items[2].ToolOutput);

        Assert.Equal(ChatItemKind.Assistant, parsed.Items[3].Kind);
        Assert.Contains("## QR Pairing Fixed", parsed.Items[3].Markdown, StringComparison.Ordinal);
    }

    [Fact]
    public void CodexTranscriptParser_ParsesSessionMetaBoilerplateFilteredUserToolsReasoningAndMarkdown()
    {
        RegisteredProject[] projects = [new RegisteredProject("proj-freerein", projectFreeReinDir, "FreeRein")];
        string cwdJson = JsonSerializer.Serialize(projectFreeReinDir);
        const string CodexId = "01a0afbf-ace5-79e3-b4c1-0eb0e9ff2c3d";

        string[] lines =
        [
            $$$"""{"timestamp":"2026-12-06T14:00:00Z","ordinal":0,"type":"session_meta","payload":{"id":"{{{CodexId}}}","timestamp":"2026-12-06T14:00:00Z","cwd":{{{cwdJson}}}}}""",
            """{"timestamp":"2026-12-06T14:00:01Z","ordinal":1,"type":"turn_context","payload":{"model":"gpt-5.4-codex"}}""",
            """{"timestamp":"2026-12-06T14:00:02Z","ordinal":2,"type":"event_msg","payload":{"type":"task_started"}}""",
            """{"timestamp":"2026-12-06T14:00:02Z","ordinal":3,"type":"response_item","payload":{"type":"message","id":"m1","role":"user","content":[{"type":"input_text","text":"<recommended_plugins>\nIgnore boilerplate"},{"type":"input_text","text":"Add unit tests for Codex bridge"}]}}""",
            """{"timestamp":"2026-12-06T14:00:03Z","ordinal":4,"type":"response_item","payload":{"type":"reasoning","id":"r1","summary":[{"text":"Locating test project first."}]}}""",
            """{"timestamp":"2026-12-06T14:00:04Z","ordinal":5,"type":"response_item","payload":{"type":"custom_tool_call","id":"ct1","call_id":"call_42","name":"exec","input":"dotnet test"}}""",
            """{"timestamp":"2026-12-06T14:00:05Z","ordinal":6,"type":"response_item","payload":{"type":"custom_tool_call_output","id":"cto1","call_id":"call_42","output":[{"type":"input_text","text":"Passed! 20/20"}]}}""",
            """{"timestamp":"2026-12-06T14:00:06Z","ordinal":7,"type":"response_item","payload":{"type":"message","id":"m2","role":"assistant","content":[{"type":"output_text","text":"### Done\nAll 20 tests pass."}]}}""",
            """{"timestamp":"2026-12-06T14:00:07Z","ordinal":8,"type":"event_msg","payload":{"type":"task_complete"}}""",
        ];

        ParsedCodexTranscript parsed = CodexTranscriptParser.ParseLines("fallback", lines, projects);

        Assert.Equal(CodexId, parsed.SessionId);
        Assert.Equal("proj-freerein", parsed.MatchedProjectId);
        Assert.Equal("Add unit tests for Codex bridge", parsed.InferredTitle);
        Assert.Equal(BridgedRunState.Idle, parsed.RunState);

        Assert.Equal(4, parsed.Items.Count);
        Assert.Equal(ChatItemKind.User, parsed.Items[0].Kind);
        Assert.Equal("Add unit tests for Codex bridge", parsed.Items[0].Markdown);

        Assert.Equal(ChatItemKind.Thinking, parsed.Items[1].Kind);
        Assert.Equal("Locating test project first.", parsed.Items[1].Markdown);

        Assert.Equal(ChatItemKind.ToolCall, parsed.Items[2].Kind);
        Assert.Equal("exec", parsed.Items[2].ToolName);
        Assert.Equal("done", parsed.Items[2].Status);
        Assert.Equal("Passed! 20/20", parsed.Items[2].ToolOutput);

        Assert.Equal(ChatItemKind.Assistant, parsed.Items[3].Kind);
        Assert.Contains("### Done", parsed.Items[3].Markdown, StringComparison.Ordinal);
        Assert.Equal("gpt-5.4-codex", parsed.Items[3].Model);
    }

    [Fact]
    public async Task ClaudeCodeProvider_LiveTailsAndAutoDispatchesSmartQueuedPromptViaResume()
    {
        const string SessionId = "f6eccb24-5216-4e62-8efc-524014c3f606";
        string encodedDir = ClaudeCodeTranscriptParser.EncodeProjectDirectoryName(projectFreeReinDir);
        string projSubdir = Path.Combine(claudeProjectsDir, encodedDir);
        Directory.CreateDirectory(projSubdir);
        string jsonlPath = Path.Combine(projSubdir, $"{SessionId}.jsonl");
        string wdJson = JsonSerializer.Serialize(projectFreeReinDir);

        await File.WriteAllLinesAsync(
            jsonlPath,
            [
                $$$"""{"isSidechain":false,"attachment":{"type":"environment","snapshot":{"workingDirectory":{{{wdJson}}}}},"timestamp":"2026-12-06T14:10:00Z"}""",
                """{"isSidechain":false,"type":"user","timestamp":"2026-12-06T14:10:00Z","message":{"role":"user","content":[{"type":"text","text":"Working on PC right now"}]}}""",
            ],
            new UTF8Encoding(false));

        string captureFile = Path.Combine(tempDir, "claude-dispatch.txt");
        string simScript = Path.Combine(tempDir, "sim-claude.ps1");
        await File.WriteAllTextAsync(
            simScript,
            $$$"""
            param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Rest)
            $prompt = [Console]::In.ReadToEnd().Trim()
            [System.IO.File]::WriteAllText('{{{captureFile}}}', "ARGS=" + ($Rest -join ' ') + "|PROMPT=" + $prompt, [System.Text.UTF8Encoding]::new($false))
            [Console]::WriteLine('{"type":"result","subtype":"success"}')
            [Console]::Out.Flush()
            """);

        using var projectRegistry = new ProjectRegistry(Path.Combine(tempDir, "claude-data"));
        await projectRegistry.UpsertAsync("proj-freerein", projectFreeReinDir, "FreeRein");
        using var metadataStore = new BridgedSessionMetadataStore(Path.Combine(tempDir, "claude-data"));
        using var streamBridge = new PeerStreamBridge();
        await using var provider = new ClaudeCodeSessionBridgeProvider(
            metadataStore,
            new ClaudeCodeBridgeOptions
            {
                ProjectsDirectory = claudeProjectsDir,
                ExecutablePath = "powershell.exe",
                BaseProcessArguments = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", simScript],
                LiveTailPollInterval = TimeSpan.FromMilliseconds(80),
            });
        await using var coordinator = new SessionBridgeCoordinator(projectRegistry, streamBridge, metadataStore);
        coordinator.RegisterProvider(provider);

        BridgedSessionHistoryPage? page = await coordinator.SubscribePeerAsync("MOB_CLAUDE", SessionId);
        Assert.NotNull(page);
        Assert.Equal("proj-freerein", page!.Session.ProjectId);
        Assert.Equal(BridgedRunState.Running, page.Session.RunState);

        // Prompt while Claude is mid-turn -> Smart Queued!
        PromptDispatchResult queued = await coordinator.SubmitPromptAsync("MOB_CLAUDE", SessionId, "Next Claude follow-up");
        Assert.True(queued.Accepted);
        Assert.True(queued.Queued);

        // Simulate PC Claude finishing its turn
        await File.AppendAllTextAsync(
            jsonlPath,
            "\n{\"isSidechain\":false,\"type\":\"assistant\",\"timestamp\":\"2026-12-06T14:10:05Z\",\"message\":{\"model\":\"claude-sonnet-5-5\",\"role\":\"assistant\",\"stop_reason\":\"end_turn\",\"content\":[{\"type\":\"text\",\"text\":\"Finished on PC!\"}]}}\n",
            Encoding.UTF8);

        DateTime deadline = DateTime.UtcNow.AddSeconds(25);
        while (!File.Exists(captureFile) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(100);
        }

        ResumeReplayResult diagReplay = streamBridge.GetResumeBuffer("MOB_CLAUDE").ReplayAfter(0);
        string diagFrames = string.Join(" | ", diagReplay.Messages.Select(m => Encoding.UTF8.GetString(m.BodyJsonUtf8.Span)));
        Assert.True(
            File.Exists(captureFile),
            $"Expected Claude Code Smart Queue to auto-dispatch via --resume. queued={coordinator.ListQueuedPrompts(SessionId).Count}, frames={diagFrames}");
        string captured = await File.ReadAllTextAsync(captureFile);
        Assert.Contains($"--resume {SessionId}", captured, StringComparison.Ordinal);
        Assert.Contains("PROMPT=Next Claude follow-up", captured, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CodexProvider_LiveTailsAndAutoDispatchesSmartQueuedPromptViaExecResume()
    {
        const string SessionId = "01a0afbf-ace5-79e3-b4c1-0eb0e9ff2c3d";
        string dayDir = Path.Combine(codexSessionsDir, "2026", "12", "06");
        Directory.CreateDirectory(dayDir);
        string rolloutPath = Path.Combine(dayDir, $"rollout-2026-12-06T14-15-00-{SessionId}.jsonl");
        string cwdJson = JsonSerializer.Serialize(projectFreeReinDir);

        await File.WriteAllLinesAsync(
            rolloutPath,
            [
                $$$"""{"timestamp":"2026-12-06T14:15:00Z","ordinal":0,"type":"session_meta","payload":{"id":"{{{SessionId}}}","cwd":{{{cwdJson}}}}}""",
                """{"timestamp":"2026-12-06T14:15:01Z","ordinal":1,"type":"event_msg","payload":{"type":"task_started"}}""",
                """{"timestamp":"2026-12-06T14:15:01Z","ordinal":2,"type":"response_item","payload":{"type":"message","id":"u1","role":"user","content":[{"type":"input_text","text":"Review Phase 4"}]}}""",
            ],
            new UTF8Encoding(false));

        string captureFile = Path.Combine(tempDir, "codex-dispatch.txt");
        string simScript = Path.Combine(tempDir, "sim-codex.mjs");
        await File.WriteAllTextAsync(
            simScript,
            $$$"""
            import fs from 'node:fs';
            const chunks = [];
            for await (const chunk of process.stdin) { chunks.push(chunk); }
            const prompt = Buffer.concat(chunks).toString('utf8').trim();
            fs.writeFileSync({{{JsonSerializer.Serialize(captureFile)}}}, 'ARGS=' + process.argv.slice(2).join(' ') + '|PROMPT=' + prompt, 'utf8');
            process.stdout.write('{"type":"turn.completed"}\n');
            """);

        using var projectRegistry = new ProjectRegistry(Path.Combine(tempDir, "codex-data"));
        await projectRegistry.UpsertAsync("proj-freerein", projectFreeReinDir, "FreeRein");
        using var metadataStore = new BridgedSessionMetadataStore(Path.Combine(tempDir, "codex-data"));
        using var streamBridge = new PeerStreamBridge();
        await using var provider = new CodexSessionBridgeProvider(
            metadataStore,
            new CodexBridgeOptions
            {
                SessionsDirectory = codexSessionsDir,
                ExecutablePath = OperatingSystem.IsWindows() ? "node.exe" : "node",
                BaseProcessArguments = [simScript],
                LiveTailPollInterval = TimeSpan.FromMilliseconds(80),
            });
        await using var coordinator = new SessionBridgeCoordinator(projectRegistry, streamBridge, metadataStore);
        coordinator.RegisterProvider(provider);

        BridgedSessionHistoryPage? page = await coordinator.SubscribePeerAsync("MOB_CODEX", SessionId);
        Assert.NotNull(page);
        Assert.Equal("proj-freerein", page!.Session.ProjectId);
        Assert.Equal(BridgedRunState.Running, page.Session.RunState);

        PromptDispatchResult queued = await coordinator.SubmitPromptAsync("MOB_CODEX", SessionId, "Next Codex follow-up");
        Assert.True(queued.Accepted);
        Assert.True(queued.Queued);

        await File.AppendAllTextAsync(
            rolloutPath,
            "\n{\"timestamp\":\"2026-12-06T14:15:05Z\",\"ordinal\":3,\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"id\":\"a1\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Review complete!\"}]}}\n" +
            "{\"timestamp\":\"2026-12-06T14:15:06Z\",\"ordinal\":4,\"type\":\"event_msg\",\"payload\":{\"type\":\"task_complete\"}}\n",
            Encoding.UTF8);

        DateTime deadline = DateTime.UtcNow.AddSeconds(25);
        while (!File.Exists(captureFile) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(100);
        }

        ResumeReplayResult diagReplay = streamBridge.GetResumeBuffer("MOB_CODEX").ReplayAfter(0);
        string diagFrames = string.Join(" | ", diagReplay.Messages.Select(m => Encoding.UTF8.GetString(m.BodyJsonUtf8.Span)));
        ResolvedCliCommand resolvedNode = BridgeCliLocator.ResolveCodex(OperatingSystem.IsWindows() ? "node.exe" : "node");
        Assert.True(
            File.Exists(captureFile),
            $"Expected Codex Smart Queue to auto-dispatch via exec resume. nodeFound={resolvedNode.Found}, nodePath={resolvedNode.FileName}, queued={coordinator.ListQueuedPrompts(SessionId).Count}, frames={diagFrames}");
        string captured = await File.ReadAllTextAsync(captureFile);
        Assert.Contains($"exec resume --json {SessionId} -", captured, StringComparison.Ordinal);
        Assert.Contains("PROMPT=Next Codex follow-up", captured, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CompanionHost_DiscoversAllThreeProvidersUnifiedUnderSingleProjectFolder()
    {
        // 1. Seed one Antigravity session
        string agyId = "agy-unified-0001";
        string agyLogDir = Path.Combine(brainDir, agyId, ".system_generated", "logs");
        Directory.CreateDirectory(agyLogDir);
        await File.WriteAllLinesAsync(
            Path.Combine(agyLogDir, "transcript.jsonl"),
            [
                $$"""{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-06T12:00:00Z","content":"<USER_REQUEST>\nInspect {{projectFreeReinDir.Replace("\\", "\\\\", StringComparison.Ordinal)}}\n</USER_REQUEST>"}""",
                """{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-06T12:00:02Z","content":"Antigravity ready."}""",
            ]);

        // 2. Seed one Claude Code session
        string claudeId = "11111111-2222-3333-4444-555555555555";
        string encodedClaudeDir = ClaudeCodeTranscriptParser.EncodeProjectDirectoryName(projectFreeReinDir);
        Directory.CreateDirectory(Path.Combine(claudeProjectsDir, encodedClaudeDir));
        await File.WriteAllLinesAsync(
            Path.Combine(claudeProjectsDir, encodedClaudeDir, $"{claudeId}.jsonl"),
            [
                $$$"""{"isSidechain":false,"attachment":{"type":"environment","snapshot":{"workingDirectory":{{{JsonSerializer.Serialize(projectFreeReinDir)}}}}},"timestamp":"2026-12-06T12:05:00Z"}""",
                """{"isSidechain":false,"type":"user","timestamp":"2026-12-06T12:05:00Z","message":{"role":"user","content":[{"type":"text","text":"Claude Code session"}]}}""",
                """{"isSidechain":false,"type":"assistant","timestamp":"2026-12-06T12:05:02Z","message":{"role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Claude ready."}]}}""",
            ]);

        // 3. Seed one OpenAI Codex session
        string codexId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        string codexDay = Path.Combine(codexSessionsDir, "2026", "12", "06");
        Directory.CreateDirectory(codexDay);
        await File.WriteAllLinesAsync(
            Path.Combine(codexDay, $"rollout-2026-12-06T12-10-00-{codexId}.jsonl"),
            [
                $$$"""{"timestamp":"2026-12-06T12:10:00Z","ordinal":0,"type":"session_meta","payload":{"id":"{{{codexId}}}","cwd":{{{JsonSerializer.Serialize(projectFreeReinDir)}}}}}""",
                """{"timestamp":"2026-12-06T12:10:01Z","ordinal":1,"type":"response_item","payload":{"type":"message","id":"u1","role":"user","content":[{"type":"input_text","text":"Codex session"}]}}""",
                """{"timestamp":"2026-12-06T12:10:02Z","ordinal":2,"type":"response_item","payload":{"type":"message","id":"a1","role":"assistant","content":[{"type":"output_text","text":"Codex ready."}]}}""",
            ]);

        await using var factory = new MultiProviderTestFactory(tempDir, brainDir, claudeProjectsDir, codexSessionsDir);
        using HttpClient http = factory.CreateClient();

        Assert.Equal(HttpStatusCode.OK, (await http.PutAsJsonAsync("/api/projects/proj-freerein", new { workingDirectory = projectFreeReinDir, displayName = "FreeRein" })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await http.PutAsJsonAsync("/api/policies/MOB_MULTI", new
        {
            allowedProjects = AllowedProjects,
            mayStartAgents = true,
            mayStopAgents = true,
            maySendPrompts = true,
            mayApprovePermissions = true,
            mayReadSessions = true,
        })).StatusCode);

        string providersJson = await http.GetStringAsync("/api/bridge/providers");
        Assert.Contains("antigravity", providersJson, StringComparison.Ordinal);
        Assert.Contains("claude-code", providersJson, StringComparison.Ordinal);
        Assert.Contains("codex", providersJson, StringComparison.Ordinal);

        IMessageRouter router = factory.Services.GetRequiredService<IMessageRouter>();
        PeerStreamBridge streamBridge = factory.Services.GetRequiredService<PeerStreamBridge>();

        using JsonDocument listReq = JsonDocument.Parse("{\"action\":\"list_sessions\",\"projectId\":\"proj-freerein\"}");
        Assert.Equal(
            RouteOutcome.Handled,
            await router.RouteAsync("MOB_MULTI", new InnerMessage(1, 1000, "session.read", "c-multi", listReq.RootElement), CancellationToken.None));

        ResumeReplayResult replay = streamBridge.GetResumeBuffer("MOB_MULTI").ReplayAfter(0);
        string payload = string.Join("\n", replay.Messages.Select(m => Encoding.UTF8.GetString(m.BodyJsonUtf8.Span)));
        Assert.Contains(agyId, payload, StringComparison.Ordinal);
        Assert.Contains(claudeId, payload, StringComparison.Ordinal);
        Assert.Contains(codexId, payload, StringComparison.Ordinal);
    }

    private sealed class MultiProviderTestFactory(
        string dataDir,
        string brainDir,
        string claudeDir,
        string codexDir) : WebApplicationFactory<Program>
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
                    ["FREEREIN_COMPANION:ClaudeProjectsDirectory"] = claudeDir,
                    ["FREEREIN_COMPANION:CodexSessionsDirectory"] = codexDir,
                });
            });
        }
    }
}

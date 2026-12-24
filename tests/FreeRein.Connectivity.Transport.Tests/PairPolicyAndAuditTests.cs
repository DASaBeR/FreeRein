using System.Text;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Transport;
using Xunit;

namespace FreeRein.Connectivity.Transport.Tests;

/// <summary>
/// Phase 6A tests for ADR-010 per-pair authorization, append-only metadata-only audit log,
/// and the TB3 threat-model tests (<c>Policy_EnforcedPerPair</c>, <c>Perm_NeverAutoApproved</c>,
/// <c>Sec_NoShellInjection</c>, <c>Audit_RecordsRemoteActions</c>).
/// </summary>
public sealed class PairPolicyAndAuditTests : IDisposable
{
    private readonly string tempDir;

    public PairPolicyAndAuditTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-audit-6a-" + Guid.NewGuid().ToString("N"));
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
    public async Task Policy_EnforcedPerPair()
    {
        var policyStore = new InMemoryPairPolicyStore();
        var auditLog = new AppendOnlyAuditLog(new AuditLogOptions { LogDirectory = tempDir });
        int handlerInvocations = 0;

        var inner = new MessageRouter();
        inner.Register("agent.start", (_, _, _) => { handlerInvocations++; return ValueTask.FromResult(RouteOutcome.Handled); });
        inner.Register("agent.prompt", (_, _, _) => { handlerInvocations++; return ValueTask.FromResult(RouteOutcome.Handled); });
        inner.Register("permission.decision", (_, _, _) => { handlerInvocations++; return ValueTask.FromResult(RouteOutcome.Handled); });

        var router = new AuthorizedMessageRouter(
            inner,
            policyStore,
            auditLog,
            sessionProjectResolver: sid => sid == "sess-beta" ? "proj-beta" : "proj-alpha");

        // 1. Fail-closed: paired device with no policy is denied.
        using JsonDocument startAlpha = JsonDocument.Parse("{\"agent\":\"claude-code\",\"projectId\":\"proj-alpha\",\"options\":{}}");
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_NO_POLICY", new InnerMessage(1, 1000, "agent.start", "c1", startAlpha.RootElement), CancellationToken.None));
        Assert.Equal(0, handlerInvocations);

        // 2. Device A: may start & prompt on proj-alpha only; may NOT approve permissions.
        await policyStore.SetPolicyAsync(new PairPolicy
        {
            PeerDeviceId = "MOB_A",
            AllowedProjects = new HashSet<string>(StringComparer.Ordinal) { "proj-alpha" },
            MayStartAgents = true,
            MaySendPrompts = true,
            MayApprovePermissions = false,
        });

        // Allowed project succeeds.
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_A", new InnerMessage(2, 1001, "agent.start", "c2", startAlpha.RootElement), CancellationToken.None));
        Assert.Equal(1, handlerInvocations);

        // Disallowed project denied.
        using JsonDocument startBeta = JsonDocument.Parse("{\"agent\":\"claude-code\",\"projectId\":\"proj-beta\",\"options\":{}}");
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_A", new InnerMessage(3, 1002, "agent.start", "c3", startBeta.RootElement), CancellationToken.None));
        Assert.Equal(1, handlerInvocations);

        // Prompt targeting a session belonging to disallowed proj-beta is denied.
        using JsonDocument promptBeta = JsonDocument.Parse("{\"sessionId\":\"sess-beta\",\"text\":\"hi\"}");
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_A", new InnerMessage(4, 1003, "agent.prompt", "c4", promptBeta.RootElement), CancellationToken.None));
        Assert.Equal(1, handlerInvocations);

        // Permission approval denied for MOB_A.
        using JsonDocument permAllow = JsonDocument.Parse("{\"requestId\":\"req-1\",\"decision\":\"allow\",\"scope\":\"once\"}");
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_A", new InnerMessage(5, 1004, "permission.decision", "c5", permAllow.RootElement), CancellationToken.None));
        Assert.Equal(1, handlerInvocations);

        // 3. Device B: may approve permissions, may NOT start agents.
        await policyStore.SetPolicyAsync(new PairPolicy
        {
            PeerDeviceId = "MOB_B",
            AllowedProjects = new HashSet<string>(StringComparer.Ordinal) { "proj-beta" },
            MayStartAgents = false,
            MayApprovePermissions = true,
        });

        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_B", new InnerMessage(1, 1005, "agent.start", "c6", startBeta.RootElement), CancellationToken.None));
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_B", new InnerMessage(2, 1006, "permission.decision", "c7", permAllow.RootElement), CancellationToken.None));
        Assert.Equal(2, handlerInvocations);
    }

    [Fact]
    public async Task ClaudeAway_needs_the_prompt_right()
    {
        var policyStore = new InMemoryPairPolicyStore();
        var auditLog = new AppendOnlyAuditLog(new AuditLogOptions { LogDirectory = tempDir });
        int handled = 0;
        var inner = new MessageRouter();
        inner.Register("claude.away", (_, _, _) => { handled++; return ValueTask.FromResult(RouteOutcome.Handled); });
        var router = new AuthorizedMessageRouter(inner, policyStore, auditLog);
        await policyStore.SetPolicyAsync(new PairPolicy { PeerDeviceId = "MOB_VIEW", MaySendPrompts = false, MayReadSessions = true });
        await policyStore.SetPolicyAsync(new PairPolicy { PeerDeviceId = "MOB_PROMPT", MaySendPrompts = true });
        using JsonDocument body = JsonDocument.Parse("{\"away\":true}");

        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_NONE", new InnerMessage(1, 1, "claude.away", "a1", body.RootElement), CancellationToken.None));
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_VIEW", new InnerMessage(1, 1, "claude.away", "a2", body.RootElement), CancellationToken.None));
        Assert.Equal(0, handled);
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_PROMPT", new InnerMessage(1, 1, "claude.away", "a3", body.RootElement), CancellationToken.None));
        Assert.Equal(1, handled);
    }

    [Fact]
    public async Task Perm_NeverAutoApproved()
    {
        var tracker = new PermissionRequestTracker();
        Assert.True(tracker.TryRegisterPrompt("req-42", "sess-1", "MOB_OWNER"));
        Assert.True(tracker.IsPending("req-42"));

        // Wrong peer cannot resolve another device's permission prompt.
        Assert.False(tracker.TryResolveDecision("req-42", "MOB_OTHER", "allow"));
        Assert.True(tracker.IsPending("req-42"));

        // Invalid decision string cannot resolve it.
        Assert.False(tracker.TryResolveDecision("req-42", "MOB_OWNER", "auto"));
        Assert.True(tracker.IsPending("req-42"));

        // Router with MayApprovePermissions=false blocks resolution and keeps prompt pending.
        var policyStore = new InMemoryPairPolicyStore();
        await policyStore.SetPolicyAsync(new PairPolicy
        {
            PeerDeviceId = "MOB_OWNER",
            MayApprovePermissions = false,
        });

        var auditLog = new AppendOnlyAuditLog(new AuditLogOptions { LogDirectory = tempDir });
        var inner = new MessageRouter();
        inner.Register("permission.decision", (peer, msg, _) =>
        {
            string reqId = msg.Body.GetProperty("requestId").GetString()!;
            string dec = msg.Body.GetProperty("decision").GetString()!;
            return ValueTask.FromResult(tracker.TryResolveDecision(reqId, peer, dec) ? RouteOutcome.Handled : RouteOutcome.NotAuthorized);
        });

        var router = new AuthorizedMessageRouter(inner, policyStore, auditLog);
        using JsonDocument decisionBody = JsonDocument.Parse("{\"requestId\":\"req-42\",\"decision\":\"allow\",\"scope\":\"once\"}");
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_OWNER", new InnerMessage(1, 2000, "permission.decision", "c-p1", decisionBody.RootElement), CancellationToken.None));
        Assert.True(tracker.IsPending("req-42"));

        // Once policy explicitly grants MayApprovePermissions=true, explicit Mobile decision resolves it.
        await policyStore.SetPolicyAsync(new PairPolicy
        {
            PeerDeviceId = "MOB_OWNER",
            MayApprovePermissions = true,
        });
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_OWNER", new InnerMessage(2, 2001, "permission.decision", "c-p2", decisionBody.RootElement), CancellationToken.None));
        Assert.False(tracker.IsPending("req-42"));
    }

    [Fact]
    public async Task Sec_NoShellInjection()
    {
        // 1. SafeAgentArgumentBuilder produces argv array for valid identifiers and rejects shell metacharacters.
        IReadOnlyList<string> argv = SafeAgentArgumentBuilder.BuildStartArguments(
            "claude-code",
            "freerein_v1",
            new Dictionary<string, string> { ["model"] = "sonnet" });
        Assert.Equal(["--agent", "claude-code", "--project", "freerein_v1", "--model", "sonnet"], argv);

        string[] maliciousInputs =
        [
            "claude; whoami",
            "claude && calc.exe",
            "claude|powershell",
            "$(rm -rf /)",
            "../secret-project",
            "proj\0null",
        ];

        foreach (string bad in maliciousInputs)
        {
            Assert.Throws<ArgumentException>(() => SafeAgentArgumentBuilder.BuildStartArguments(bad, "valid-proj"));
            Assert.Throws<ArgumentException>(() => SafeAgentArgumentBuilder.BuildStartArguments("claude-code", bad));
        }

        // 2. AuthorizedMessageRouter blocks shell-injection payloads in agent.start before reaching any handler.
        var policyStore = new InMemoryPairPolicyStore();
        await policyStore.SetPolicyAsync(new PairPolicy
        {
            PeerDeviceId = "MOB_1",
            AllowedProjects = new HashSet<string>(StringComparer.Ordinal) { "proj-1", "proj; whoami" },
            MayStartAgents = true,
        });

        var auditLog = new AppendOnlyAuditLog(new AuditLogOptions { LogDirectory = tempDir });
        int handlerCalled = 0;
        var inner = new MessageRouter();
        inner.Register("agent.start", (_, _, _) => { handlerCalled++; return ValueTask.FromResult(RouteOutcome.Handled); });
        var router = new AuthorizedMessageRouter(inner, policyStore, auditLog);

        using JsonDocument injectedAgent = JsonDocument.Parse("{\"agent\":\"claude; whoami\",\"projectId\":\"proj-1\",\"options\":{}}");
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_1", new InnerMessage(1, 3000, "agent.start", null, injectedAgent.RootElement), CancellationToken.None));

        using JsonDocument injectedProject = JsonDocument.Parse("{\"agent\":\"claude-code\",\"projectId\":\"proj; whoami\",\"options\":{}}");
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_1", new InnerMessage(2, 3001, "agent.start", null, injectedProject.RootElement), CancellationToken.None));

        Assert.Equal(0, handlerCalled);
    }

    [Fact]
    public async Task Audit_RecordsRemoteActions()
    {
        const string SecretPrompt = "SECRET_USER_PROMPT_DO_NOT_AUDIT_6A";
        var clock = new ManualTimeProvider();
        var auditLog = new AppendOnlyAuditLog(new AuditLogOptions
        {
            LogDirectory = tempDir,
            TimeProvider = clock,
        });

        var policyStore = new InMemoryPairPolicyStore();
        await policyStore.SetPolicyAsync(new PairPolicy
        {
            PeerDeviceId = "MOB_AUDIT",
            AllowedProjects = new HashSet<string>(StringComparer.Ordinal) { "proj-ok" },
            MayStartAgents = true,
            MaySendPrompts = true,
            MayApprovePermissions = true,
        });

        var inner = new MessageRouter();
        inner.RegisterStub("agent.start");
        inner.RegisterStub("agent.prompt");
        inner.RegisterStub("permission.decision");

        var router = new AuthorizedMessageRouter(inner, policyStore, auditLog, timeProvider: clock);

        using JsonDocument startOk = JsonDocument.Parse("{\"agent\":\"codex\",\"projectId\":\"proj-ok\",\"options\":{}}");
        using JsonDocument promptBody = JsonDocument.Parse($"{{\"sessionId\":\"s-1\",\"text\":\"{SecretPrompt}\"}}");
        using JsonDocument permBody = JsonDocument.Parse("{\"requestId\":\"r-9\",\"decision\":\"allow\",\"scope\":\"once\"}");
        using JsonDocument startDenied = JsonDocument.Parse("{\"agent\":\"codex\",\"projectId\":\"proj-forbidden\",\"options\":{}}");

        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_AUDIT", new InnerMessage(1, 1000, "agent.start", "c1", startOk.RootElement), CancellationToken.None));
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_AUDIT", new InnerMessage(2, 1001, "agent.prompt", "c2", promptBody.RootElement), CancellationToken.None));
        Assert.Equal(RouteOutcome.Handled, await router.RouteAsync("MOB_AUDIT", new InnerMessage(3, 1002, "permission.decision", "c3", permBody.RootElement), CancellationToken.None));
        Assert.Equal(RouteOutcome.NotAuthorized, await router.RouteAsync("MOB_AUDIT", new InnerMessage(4, 1003, "agent.start", "c4", startDenied.RootElement), CancellationToken.None));

        IReadOnlyList<AuditEntry> entries = await auditLog.ReadEntriesAsync();
        Assert.Equal(4, entries.Count);
        Assert.Equal("agent.start", entries[0].Kind);
        Assert.Equal("proj-ok", entries[0].ProjectId);
        Assert.Equal(RouteOutcome.Handled, entries[0].Outcome);

        Assert.Equal("agent.prompt", entries[1].Kind);
        Assert.Equal("s-1", entries[1].SessionId);

        Assert.Equal("permission.decision", entries[2].Kind);
        Assert.Equal("r-9", entries[2].RequestId);
        Assert.Equal("allow", entries[2].Decision);

        Assert.Equal(RouteOutcome.NotAuthorized, entries[3].Outcome);
        Assert.Equal("proj-forbidden", entries[3].ProjectId);

        // Raw JSONL files on disk MUST NEVER contain the prompt text.
        string[] files = Directory.GetFiles(tempDir, "audit-*.jsonl");
        Assert.NotEmpty(files);
        foreach (string file in files)
        {
            string raw = await File.ReadAllTextAsync(file, Encoding.UTF8);
            Assert.DoesNotContain(SecretPrompt, raw, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task AppendOnlyAuditLog_Rotates_And_Prunes_BySize_And_Age()
    {
        var clock = new ManualTimeProvider();
        var log = new AppendOnlyAuditLog(new AuditLogOptions
        {
            LogDirectory = tempDir,
            MaxSegmentBytes = 250,
            MaxTotalBytes = 600,
            RetentionAge = TimeSpan.FromDays(90),
            TimeProvider = clock,
        });

        // Append enough entries to trigger multiple segment rotations and size-based pruning.
        for (ulong i = 1; i <= 12; i++)
        {
            await log.AppendAsync(new AuditEntry(
                clock.GetUtcNow(),
                "MOB_ROT",
                "agent.prompt",
                i,
                $"c-{i}",
                RouteOutcome.Handled,
                SessionId: "sess-1"));
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        long totalBytes = Directory.GetFiles(tempDir, "audit-*.jsonl").Sum(f => new FileInfo(f).Length);
        Assert.True(totalBytes <= 850, $"Expected size-pruned segments, got {totalBytes} bytes across {log.SegmentCount} files.");

        // Advance clock past 90-day retention and append one new entry -> older completed segments are pruned.
        clock.Advance(TimeSpan.FromDays(91));
        await log.AppendAsync(new AuditEntry(
            clock.GetUtcNow(),
            "MOB_ROT",
            "agent.stop",
            13,
            "c-13",
            RouteOutcome.Handled,
            SessionId: "sess-1"));

        // Only the active segment (plus at most one unrotated active file) remains; all 91-day-old segments are gone.
        IReadOnlyList<AuditEntry> remaining = await log.ReadEntriesAsync();
        Assert.Contains(remaining, e => e.Seq == 13);
        Assert.DoesNotContain(remaining, e => e.Seq == 1);
    }
}


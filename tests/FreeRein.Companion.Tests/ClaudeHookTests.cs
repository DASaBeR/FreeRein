using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using FreeRein.Companion.Hooks;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace FreeRein.Companion.Tests;

/// <summary>Phase 11C-1: hook secret, settings-file installer, and the loopback hook endpoints.</summary>
public sealed class ClaudeHookTests : IDisposable
{
    private readonly string tempDir = Path.Combine(Path.GetTempPath(), "freerein-hooks-" + Guid.NewGuid().ToString("N"));

    public ClaudeHookTests() => Directory.CreateDirectory(tempDir);

    private string SettingsPath => Path.Combine(tempDir, "claude", "settings.json");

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

    // ---------- secret ----------

    [Fact]
    public void Secret_is_created_once_persisted_and_compared_exactly()
    {
        var store = new ClaudeHookSecretStore(Path.Combine(tempDir, "data"));
        string secret = store.GetOrCreate();
        Assert.True(secret.Length >= 40);
        Assert.Equal(secret, new ClaudeHookSecretStore(Path.Combine(tempDir, "data")).GetOrCreate());
        Assert.True(store.Matches(secret));
        Assert.False(store.Matches(secret + "x"));
        Assert.False(store.Matches(secret[..^1]));
        Assert.False(store.Matches(""));
        Assert.False(store.Matches(null));
    }

    // ---------- installer ----------

    [Fact]
    public void Install_into_missing_file_writes_both_hooks()
    {
        ClaudeHookInstaller installer = NewInstaller(port: 47322);
        Assert.Equal(ClaudeHookState.NotInstalled, installer.GetStatus().State);

        ClaudeHookChangeResult result = installer.Install();

        Assert.True(result.Ok);
        Assert.Null(result.BackupPath);
        Assert.Equal(ClaudeHookState.Installed, result.Status.State);
        JsonObject root = ReadSettings();
        JsonObject pre = (JsonObject)root["hooks"]!["PreToolUse"]![0]!;
        Assert.Null(pre["matcher"]); // every tool: questions and Stop (11C-7b)
        JsonObject preHook = (JsonObject)pre["hooks"]![0]!;
        Assert.Equal("http", (string?)preHook["type"]);
        Assert.Equal("http://127.0.0.1:47322/hooks/claude/pre-tool-use", (string?)preHook["url"]);
        Assert.Equal(3600, (int)preHook["timeout"]!);
        Assert.Equal(Secret(), (string?)preHook["headers"]![ClaudeHookInstaller.TokenHeader]);
        JsonObject perm = (JsonObject)root["hooks"]!["PermissionRequest"]![0]!;
        Assert.Null(perm["matcher"]);
        Assert.Equal("http://127.0.0.1:47322/hooks/claude/permission-request", (string?)perm["hooks"]![0]!["url"]);
    }

    [Fact]
    public void An_install_from_before_stop_support_shows_outdated_and_update_widens_the_question_hook()
    {
        var installer = new ClaudeHookInstaller(SettingsPath, 47322, new ClaudeHookSecretStore(Path.Combine(tempDir, "data")));
        Assert.True(installer.Install().Ok);
        JsonObject root = ReadSettings();
        root["hooks"]!["PreToolUse"]![0]!["matcher"] = "AskUserQuestion"; // the 11C-1…11C-6 layout
        WriteSettings(root.ToJsonString());

        Assert.Equal(ClaudeHookState.Outdated, installer.GetStatus().State);
        Assert.True(installer.Install().Ok);
        JsonObject pre = (JsonObject)Assert.Single(ReadSettings()["hooks"]!["PreToolUse"]!.AsArray())!;
        Assert.Null(pre["matcher"]);
        Assert.Equal(ClaudeHookState.Installed, installer.GetStatus().State);
    }

    [Fact]
    public void Install_keeps_other_settings_and_hooks_and_backs_up_first()
    {
        const string original = """
            {
              "model": "opus",
              "permissions": { "allow": ["Bash(git *)"] },
              "hooks": {
                "PreToolUse": [
                  { "matcher": "Bash", "hooks": [ { "type": "command", "command": "echo hi" } ] }
                ],
                "Stop": [ { "hooks": [ { "type": "command", "command": "notify" } ] } ]
              }
            }
            """;
        WriteSettings(original);

        ClaudeHookChangeResult result = NewInstaller().Install();

        Assert.True(result.Ok);
        Assert.NotNull(result.BackupPath);
        Assert.Equal(original, File.ReadAllText(result.BackupPath!));
        JsonObject root = ReadSettings();
        Assert.Equal("opus", (string?)root["model"]);
        Assert.Equal("Bash(git *)", (string?)root["permissions"]!["allow"]![0]);
        JsonArray pre = (JsonArray)root["hooks"]!["PreToolUse"]!;
        Assert.Equal(2, pre.Count);
        Assert.Equal("Bash", (string?)pre[0]!["matcher"]);
        Assert.Equal("echo hi", (string?)pre[0]!["hooks"]![0]!["command"]);
        Assert.Equal("notify", (string?)root["hooks"]!["Stop"]![0]!["hooks"]![0]!["command"]);
    }

    [Fact]
    public void Install_twice_changes_nothing_the_second_time()
    {
        ClaudeHookInstaller installer = NewInstaller();
        installer.Install();
        string afterFirst = File.ReadAllText(SettingsPath);
        DateTime writtenAt = File.GetLastWriteTimeUtc(SettingsPath);

        ClaudeHookChangeResult second = installer.Install();

        Assert.True(second.Ok);
        Assert.Null(second.BackupPath);
        Assert.Equal(afterFirst, File.ReadAllText(SettingsPath));
        Assert.Equal(writtenAt, File.GetLastWriteTimeUtc(SettingsPath));
    }

    [Fact]
    public void Changed_port_shows_outdated_and_reinstall_replaces_without_duplicates()
    {
        NewInstaller(port: 47322).Install();
        ClaudeHookInstaller moved = NewInstaller(port: 47400);
        Assert.Equal(ClaudeHookState.Outdated, moved.GetStatus().State);

        Assert.True(moved.Install().Ok);

        Assert.Equal(ClaudeHookState.Installed, moved.GetStatus().State);
        JsonObject root = ReadSettings();
        Assert.Single((JsonArray)root["hooks"]!["PreToolUse"]!);
        Assert.Single((JsonArray)root["hooks"]!["PermissionRequest"]!);
        Assert.Contains(":47400/", (string?)root["hooks"]!["PreToolUse"]![0]!["hooks"]![0]!["url"], StringComparison.Ordinal);
    }

    [Fact]
    public void Our_entry_inside_a_shared_group_is_removed_without_touching_neighbours()
    {
        NewInstaller().Install();
        // The user moved one of their own hooks into FreeRein's AskUserQuestion group.
        JsonObject root = ReadSettings();
        ((JsonArray)root["hooks"]!["PreToolUse"]![0]!["hooks"]!).Add(new JsonObject { ["type"] = "command", ["command"] = "log-question" });
        WriteSettings(root.ToJsonString());

        Assert.True(NewInstaller().Uninstall().Ok);

        JsonObject after = ReadSettings();
        JsonArray group = (JsonArray)after["hooks"]!["PreToolUse"]![0]!["hooks"]!;
        Assert.Single(group);
        Assert.Equal("log-question", (string?)group[0]!["command"]);
        Assert.Null(after["hooks"]!["PermissionRequest"]);
    }

    [Fact]
    public void Uninstall_restores_the_original_structure()
    {
        const string original = """{"model":"opus","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo hi"}]}]}}""";
        WriteSettings(original);
        ClaudeHookInstaller installer = NewInstaller();
        installer.Install();

        ClaudeHookChangeResult result = installer.Uninstall();

        Assert.True(result.Ok);
        Assert.Equal(ClaudeHookState.NotInstalled, result.Status.State);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(original), ReadSettings()));
    }

    [Fact]
    public void Uninstall_removes_containers_it_emptied_and_is_a_no_op_when_not_installed()
    {
        WriteSettings("""{"model":"opus"}""");
        ClaudeHookInstaller installer = NewInstaller();
        installer.Install();
        installer.Uninstall();
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse("""{"model":"opus"}"""), ReadSettings()));

        DateTime writtenAt = File.GetLastWriteTimeUtc(SettingsPath);
        ClaudeHookChangeResult again = installer.Uninstall();
        Assert.True(again.Ok);
        Assert.Null(again.BackupPath);
        Assert.Equal(writtenAt, File.GetLastWriteTimeUtc(SettingsPath));
    }

    [Theory]
    [InlineData("{ // my notes\n \"model\": \"opus\" }")]
    [InlineData("{ \"model\": \"opus\", }")]
    [InlineData("[1, 2]")]
    [InlineData("{ not json")]
    public void Non_strict_or_non_object_files_are_refused_and_left_unchanged(string content)
    {
        WriteSettings(content);
        ClaudeHookInstaller installer = NewInstaller();

        Assert.Equal(ClaudeHookState.Unreadable, installer.GetStatus().State);
        ClaudeHookChangeResult install = installer.Install();
        ClaudeHookChangeResult uninstall = installer.Uninstall();

        Assert.False(install.Ok);
        Assert.False(uninstall.Ok);
        Assert.NotNull(install.Error);
        Assert.Equal(content, File.ReadAllText(SettingsPath));
        Assert.Single(Directory.GetFiles(Path.GetDirectoryName(SettingsPath)!));
    }

    // ---------- endpoints ----------

    [Fact]
    public async Task Hook_endpoints_require_the_secret()
    {
        await using var factory = new HookTestFactory(tempDir, SettingsPath);
        using HttpClient http = factory.CreateClient();

        using HttpResponseMessage none = await http.PostAsync(ClaudeHookInstaller.PreToolUsePath, Json(PreToolUseBody()));
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);

        using HttpResponseMessage wrong = await http.SendAsync(HookRequest(ClaudeHookInstaller.PreToolUsePath, PreToolUseBody(), "not-the-secret"));
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
    }

    [Fact]
    public async Task Hook_endpoints_answer_no_decision_and_record_only_metadata()
    {
        await using var factory = new HookTestFactory(tempDir, SettingsPath);
        using HttpClient http = factory.CreateClient();
        string secret = new ClaudeHookSecretStore(factory.DataDir).GetOrCreate();

        using HttpResponseMessage pre = await http.SendAsync(HookRequest(ClaudeHookInstaller.PreToolUsePath, PreToolUseBody(), secret));
        Assert.Equal(HttpStatusCode.OK, pre.StatusCode);
        Assert.Equal("{}", await pre.Content.ReadAsStringAsync());

        const string permBody = """{"hook_event_name":"PermissionRequest","session_id":"s-2","tool_name":"Bash","tool_input":{"command":"rm -rf build"}}""";
        using HttpResponseMessage perm = await http.SendAsync(HookRequest(ClaudeHookInstaller.PermissionRequestPath, permBody, secret));
        Assert.Equal(HttpStatusCode.OK, perm.StatusCode);
        Assert.Equal("{}", await perm.Content.ReadAsStringAsync());

        string status = await http.GetStringAsync("/api/hooks/claude");
        Assert.Contains("\"PermissionRequest\"", status, StringComparison.Ordinal);
        Assert.Contains("\"Bash\"", status, StringComparison.Ordinal);
        Assert.DoesNotContain("rm -rf", status, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, status, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Hook_endpoints_refuse_wrong_event_bad_json_and_oversized_bodies()
    {
        await using var factory = new HookTestFactory(tempDir, SettingsPath);
        using HttpClient http = factory.CreateClient();
        string secret = new ClaudeHookSecretStore(factory.DataDir).GetOrCreate();

        using HttpResponseMessage wrongEvent = await http.SendAsync(HookRequest(ClaudeHookInstaller.PermissionRequestPath, PreToolUseBody(), secret));
        Assert.Equal(HttpStatusCode.BadRequest, wrongEvent.StatusCode);

        using HttpResponseMessage badJson = await http.SendAsync(HookRequest(ClaudeHookInstaller.PreToolUsePath, "{ nope", secret));
        Assert.Equal(HttpStatusCode.BadRequest, badJson.StatusCode);

        string huge = "{\"hook_event_name\":\"PreToolUse\",\"pad\":\"" + new string('a', ClaudeHookGateway.MaxBodyBytes) + "\"}";
        using HttpResponseMessage tooBig = await http.SendAsync(HookRequest(ClaudeHookInstaller.PreToolUsePath, huge, secret));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, tooBig.StatusCode);
    }

    [Fact]
    public async Task Dashboard_api_installs_and_uninstalls_in_the_configured_file()
    {
        await using var factory = new HookTestFactory(tempDir, SettingsPath);
        using HttpClient http = factory.CreateClient();

        Assert.Contains("\"notInstalled\"", await http.GetStringAsync("/api/hooks/claude"), StringComparison.Ordinal);

        using HttpResponseMessage install = await http.PostAsync("/api/hooks/claude/install", content: null);
        Assert.Equal(HttpStatusCode.OK, install.StatusCode);
        Assert.Contains("\"installed\"", await install.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Contains(ClaudeHookInstaller.TokenHeader, File.ReadAllText(SettingsPath), StringComparison.Ordinal);

        using HttpResponseMessage uninstall = await http.PostAsync("/api/hooks/claude/uninstall", content: null);
        Assert.Equal(HttpStatusCode.OK, uninstall.StatusCode);
        Assert.DoesNotContain(ClaudeHookInstaller.TokenHeader, File.ReadAllText(SettingsPath), StringComparison.Ordinal);

        WriteSettings("{ // comment\n}");
        using HttpResponseMessage refused = await http.PostAsync("/api/hooks/claude/install", content: null);
        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
    }

    // ---------- 11C-3: Away switch, wait, dashboard API ----------

    [Fact]
    public void Forwarding_choices_are_remembered_and_the_wait_is_clamped()
    {
        string data = Path.Combine(tempDir, "data");
        var first = new ClaudeForwardingSwitch(data);
        Assert.False(first.IsAway);
        Assert.Equal(ClaudeForwardingSwitch.DefaultWaitMinutes, first.WaitMinutes);
        Assert.True(first.PcNotifications);
        var changes = new List<bool>();
        first.Changed += changes.Add;

        first.Set(true);
        first.SetWaitMinutes(1);
        first.SetPcNotifications(false);
        first.Set(true); // no change, no event

        Assert.Equal([true, true, true], changes);
        Assert.Equal(ClaudeForwardingSwitch.MinWaitMinutes, first.WaitMinutes);
        var second = new ClaudeForwardingSwitch(data);
        Assert.True(second.IsAway);
        Assert.Equal(ClaudeForwardingSwitch.MinWaitMinutes, second.WaitMinutes);
        Assert.False(second.PcNotifications);
        second.SetWaitMinutes(10_000);
        Assert.Equal(ClaudeForwardingSwitch.MaxWaitMinutes, second.WaitMinutes);
        Assert.Equal((ClaudeForwardingSwitch.MaxWaitMinutes * 60) + ClaudeForwardingSwitch.HookTimeoutMarginSeconds, second.HookTimeoutSeconds);
    }

    [Fact]
    public void A_damaged_choices_file_falls_back_to_away_off()
    {
        string data = Path.Combine(tempDir, "data");
        Directory.CreateDirectory(Path.Combine(data, "hooks"));
        File.WriteAllText(Path.Combine(data, "hooks", "claude-forwarding.json"), "{ not json");

        var sw = new ClaudeForwardingSwitch(data, defaultWaitMinutes: 30);

        Assert.False(sw.IsAway);
        Assert.Equal(30, sw.WaitMinutes);
    }

    [Fact]
    public void Changing_the_wait_marks_the_hooks_outdated_until_updated()
    {
        var sw = new ClaudeForwardingSwitch();
        var installer = new ClaudeHookInstaller(SettingsPath, 47322, new ClaudeHookSecretStore(Path.Combine(tempDir, "data")), () => sw.HookTimeoutSeconds);
        installer.Install();
        Assert.Equal(ClaudeHookState.Installed, installer.GetStatus().State);
        Assert.Equal(sw.HookTimeoutSeconds, (int)ReadSettings()["hooks"]!["PreToolUse"]![0]!["hooks"]![0]!["timeout"]!);

        sw.SetWaitMinutes(15);

        Assert.Equal(ClaudeHookState.Outdated, installer.GetStatus().State);
        installer.Install();
        Assert.Equal(ClaudeHookState.Installed, installer.GetStatus().State);
        Assert.Equal((15 * 60) + 60, (int)ReadSettings()["hooks"]!["PermissionRequest"]![0]!["hooks"]![0]!["timeout"]!);
    }

    [Fact]
    public void Toast_text_is_escaped_and_opens_the_dashboard()
    {
        string xml = WindowsToastAlert.BuildToastXml("<Next>", "Pick \"A\" & 'B' " + new string('x', 300), 47322);

        var doc = new System.Xml.XmlDocument();
        doc.LoadXml(xml); // well-formed despite the markup characters
        Assert.Equal("http://127.0.0.1:47322/#claude-questions", doc.DocumentElement!.GetAttribute("launch"));
        System.Xml.XmlNodeList texts = doc.GetElementsByTagName("text");
        Assert.Equal("Claude Code is waiting: <Next>", texts[0]!.InnerText);
        Assert.StartsWith("Pick \"A\" & 'B' ", texts[1]!.InnerText, StringComparison.Ordinal);
        Assert.EndsWith("…", texts[1]!.InnerText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Dashboard_api_saves_away_wait_and_notification_and_lists_no_questions()
    {
        await using (var factory = new HookTestFactory(tempDir, SettingsPath))
        {
            using HttpClient http = factory.CreateClient();
            JsonNode initial = JsonNode.Parse(await http.GetStringAsync("/api/hooks/claude/away"))!;
            Assert.False((bool)initial["away"]!);
            Assert.Equal(60, (int)initial["waitMinutes"]!);

            using HttpResponseMessage set = await http.PostAsync("/api/hooks/claude/away", Json("""{"away":true,"waitMinutes":20}"""));
            Assert.Equal(HttpStatusCode.OK, set.StatusCode);
            using HttpResponseMessage partial = await http.PostAsync("/api/hooks/claude/away", Json("""{"pcNotifications":false}"""));
            JsonNode after = JsonNode.Parse(await partial.Content.ReadAsStringAsync())!;
            Assert.True((bool)after["away"]!);
            Assert.Equal(20, (int)after["waitMinutes"]!);
            Assert.False((bool)after["pcNotifications"]!);

            Assert.Equal("[]", await http.GetStringAsync("/api/hooks/claude/questions"));
            using HttpResponseMessage release = await http.PostAsync("/api/hooks/claude/questions/cq-unknown/release", content: null);
            Assert.Equal(HttpStatusCode.NotFound, release.StatusCode);
        }

        // A restarted Companion remembers the choices.
        await using var restarted = new HookTestFactory(tempDir, SettingsPath);
        using HttpClient http2 = restarted.CreateClient();
        JsonNode remembered = JsonNode.Parse(await http2.GetStringAsync("/api/hooks/claude/away"))!;
        Assert.True((bool)remembered["away"]!);
        Assert.Equal(20, (int)remembered["waitMinutes"]!);
    }

    // ---------- helpers ----------

    private ClaudeHookInstaller NewInstaller(int port = 47322) =>
        new(SettingsPath, port, new ClaudeHookSecretStore(Path.Combine(tempDir, "data")), timeProvider: new FixedClock(new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero)));

    private string Secret() => new ClaudeHookSecretStore(Path.Combine(tempDir, "data")).GetOrCreate();

    private void WriteSettings(string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
        File.WriteAllText(SettingsPath, content);
    }

    private JsonObject ReadSettings() => (JsonObject)JsonNode.Parse(File.ReadAllText(SettingsPath))!;

    private static string PreToolUseBody() =>
        """{"hook_event_name":"PreToolUse","session_id":"s-1","tool_name":"AskUserQuestion","tool_input":{"questions":[]}}""";

    private static StringContent Json(string body) => new(body, Encoding.UTF8, "application/json");

    private static HttpRequestMessage HookRequest(string path, string body, string token)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, path) { Content = Json(body) };
        req.Headers.Add(ClaudeHookInstaller.TokenHeader, token);
        return req;
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class HookTestFactory(string root, string settingsPath) : WebApplicationFactory<Program>
    {
        public string DataDir { get; } = Path.Combine(root, "companion-data");

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_COMPANION:DataDir"] = DataDir,
                    ["FREEREIN_COMPANION:ClaudeSettingsPath"] = settingsPath,
                });
            });
        }
    }
}

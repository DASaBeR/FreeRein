using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using FreeRein.Companion.Hooks;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace FreeRein.Companion.Tests;

/// <summary>Phase 11C-6: the Codex approval hook (installer, forwarder script, endpoint).</summary>
public sealed class CodexHookTests : IDisposable
{
    private readonly string tempDir = Path.Combine(Path.GetTempPath(), "freerein-codex-" + Guid.NewGuid().ToString("N"));

    public CodexHookTests() => Directory.CreateDirectory(tempDir);

    private string HooksPath => Path.Combine(tempDir, "codex", "hooks.json");

    private string DataDir => Path.Combine(tempDir, "companion-data");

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

    // ---------- installer ----------

    [Fact]
    public void Install_writes_one_permission_hook_and_the_forwarder_without_the_secret_in_hooks_json()
    {
        var secret = new ClaudeHookSecretStore(DataDir);
        CodexHookInstaller installer = Installer(secret);

        ClaudeHookChangeResult result = installer.Install();

        Assert.True(result.Ok, result.Error);
        Assert.Equal(ClaudeHookState.Installed, result.Status.State);
        Assert.Null(result.BackupPath);
        JsonObject root = ReadHooks();
        JsonObject group = (JsonObject)Assert.Single(root["hooks"]!["PermissionRequest"]!.AsArray())!;
        Assert.Null(group["matcher"]);
        JsonObject hook = (JsonObject)Assert.Single(group["hooks"]!.AsArray())!;
        Assert.Equal("command", (string?)hook["type"]);
        Assert.Equal(installer.Command, (string?)hook["command"]);
        Assert.Contains(CodexHookInstaller.ScriptFileName, installer.Command, StringComparison.Ordinal);
        Assert.Equal(CodexHookInstaller.TimeoutSeconds, (int)hook["timeout"]!);
        Assert.Single(root["hooks"]!.AsObject());

        string script = File.ReadAllText(installer.ScriptPath);
        Assert.Contains("http://127.0.0.1:47322/hooks/codex/permission-request", script, StringComparison.Ordinal);
        Assert.Contains(secret.FilePath, script, StringComparison.Ordinal);
        Assert.DoesNotContain(secret.GetOrCreate(), script, StringComparison.Ordinal);
        Assert.DoesNotContain(secret.GetOrCreate(), File.ReadAllText(HooksPath), StringComparison.Ordinal);
        Assert.Equal([0xEF, 0xBB, 0xBF], File.ReadAllBytes(installer.ScriptPath)[..3]); // BOM for Windows PowerShell 5.1
    }

    [Fact]
    public void Install_keeps_other_hooks_backs_up_first_and_uninstall_restores_the_structure()
    {
        const string original = """
            {
              "hooks": {
                "PermissionRequest": [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": "my-guard.exe" } ] } ],
                "Stop": [ { "hooks": [ { "type": "command", "command": "notify.exe" } ] } ]
              }
            }
            """;
        WriteHooks(original);
        CodexHookInstaller installer = Installer(new ClaudeHookSecretStore(DataDir));

        ClaudeHookChangeResult install = installer.Install();
        Assert.True(install.Ok, install.Error);
        Assert.NotNull(install.BackupPath);
        Assert.Equal(original, File.ReadAllText(install.BackupPath!));
        Assert.Equal(2, ReadHooks()["hooks"]!["PermissionRequest"]!.AsArray().Count);

        ClaudeHookChangeResult again = installer.Install();
        Assert.Null(again.BackupPath); // nothing to change
        Assert.Equal(2, ReadHooks()["hooks"]!["PermissionRequest"]!.AsArray().Count);

        ClaudeHookChangeResult uninstall = installer.Uninstall();
        Assert.True(uninstall.Ok, uninstall.Error);
        Assert.Equal(ClaudeHookState.NotInstalled, uninstall.Status.State);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(original), ReadHooks()));
        Assert.False(File.Exists(installer.ScriptPath));
        Assert.Null(installer.Uninstall().BackupPath); // no-op when not installed
    }

    [Fact]
    public void Changed_port_or_edited_forwarder_shows_outdated_and_reinstall_fixes_it_without_duplicates()
    {
        var secret = new ClaudeHookSecretStore(DataDir);
        Assert.True(Installer(secret).Install().Ok);

        CodexHookInstaller other = Installer(secret, port: 47400);
        Assert.Equal(ClaudeHookState.Outdated, other.GetStatus().State);
        Assert.True(other.Install().Ok);
        Assert.Equal(ClaudeHookState.Installed, other.GetStatus().State);
        Assert.Single(ReadHooks()["hooks"]!["PermissionRequest"]!.AsArray());

        File.AppendAllText(other.ScriptPath, "Write-Output 'tampered'\n");
        Assert.Equal(ClaudeHookState.Outdated, other.GetStatus().State);
        Assert.True(other.Install().Ok);
        Assert.Equal(ClaudeHookState.Installed, other.GetStatus().State);
    }

    [Theory]
    [InlineData("{ // comment\n}")]
    [InlineData("[]")]
    public void Non_strict_or_non_object_files_are_refused_and_left_unchanged(string content)
    {
        WriteHooks(content);
        CodexHookInstaller installer = Installer(new ClaudeHookSecretStore(DataDir));

        Assert.Equal(ClaudeHookState.Unreadable, installer.GetStatus().State);
        ClaudeHookChangeResult result = installer.Install();
        Assert.False(result.Ok);
        Assert.Equal(content, File.ReadAllText(HooksPath));
        Assert.False(File.Exists(installer.ScriptPath));
    }

    // ---------- endpoint and dashboard API ----------

    [Fact]
    public async Task Codex_endpoint_requires_the_secret_answers_no_decision_and_is_shown_separately()
    {
        await using var factory = new CodexTestFactory(DataDir, HooksPath, Path.Combine(tempDir, "claude", "settings.json"));
        using HttpClient http = factory.CreateClient();
        string secret = new ClaudeHookSecretStore(DataDir).GetOrCreate();
        const string body = """{"hook_event_name":"PermissionRequest","session_id":"t-1","cwd":"C:\\x","tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch"}}""";

        using HttpResponseMessage none = await http.PostAsync(CodexHookInstaller.PermissionRequestPath, new StringContent(body, Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);

        using var req = new HttpRequestMessage(HttpMethod.Post, CodexHookInstaller.PermissionRequestPath) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        req.Headers.Add(ClaudeHookInstaller.TokenHeader, secret);
        using HttpResponseMessage ok = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal("{}", await ok.Content.ReadAsStringAsync());

        string codex = await http.GetStringAsync("/api/hooks/codex");
        Assert.Contains("\"apply_patch\"", codex, StringComparison.Ordinal);
        Assert.DoesNotContain("Begin Patch", codex, StringComparison.Ordinal);
        Assert.DoesNotContain("apply_patch", await http.GetStringAsync("/api/hooks/claude"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Dashboard_api_installs_and_uninstalls_in_the_configured_file()
    {
        await using var factory = new CodexTestFactory(DataDir, HooksPath, Path.Combine(tempDir, "claude", "settings.json"));
        using HttpClient http = factory.CreateClient();

        Assert.Contains("\"notInstalled\"", await http.GetStringAsync("/api/hooks/codex"), StringComparison.Ordinal);

        using HttpResponseMessage install = await http.PostAsync("/api/hooks/codex/install", content: null);
        Assert.Equal(HttpStatusCode.OK, install.StatusCode);
        Assert.Contains("\"installed\"", await install.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Contains(CodexHookInstaller.ScriptFileName, File.ReadAllText(HooksPath), StringComparison.Ordinal);

        using HttpResponseMessage uninstall = await http.PostAsync("/api/hooks/codex/uninstall", content: null);
        Assert.Equal(HttpStatusCode.OK, uninstall.StatusCode);
        Assert.DoesNotContain(CodexHookInstaller.ScriptFileName, File.ReadAllText(HooksPath), StringComparison.Ordinal);
    }

    // ---------- the forwarder itself (Windows PowerShell) ----------

    [Fact]
    public async Task Forwarder_posts_the_input_with_the_secret_and_prints_the_answer()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var secret = new ClaudeHookSecretStore(DataDir);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        CodexHookInstaller installer = Installer(secret, port);
        Assert.True(installer.Install().Ok);

        const string answer = """{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Nein – später"}}}""";
        Task<(string Headers, string Body)> server = ServeOnceAsync(listener, answer);
        const string input = """{"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"echo café"}}""";

        (int exit, string stdout) = await RunForwarderAsync(installer.ScriptPath, input);

        (string headers, string body) = await server.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(0, exit);
        Assert.Equal(answer, stdout);
        Assert.Equal(input, body);
        Assert.Contains($"{ClaudeHookInstaller.TokenHeader}: {secret.GetOrCreate()}", headers, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith("POST /hooks/codex/permission-request ", headers, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Forwarder_prints_nothing_and_exits_0_when_the_companion_is_not_there_or_has_no_decision()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var secret = new ClaudeHookSecretStore(DataDir);
        int closedPort;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            closedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        CodexHookInstaller down = Installer(secret, closedPort);
        Assert.True(down.Install().Ok);
        (int exit, string stdout) = await RunForwarderAsync(down.ScriptPath, "{}");
        Assert.Equal((0, string.Empty), (exit, stdout));

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        CodexHookInstaller up = Installer(secret, ((IPEndPoint)listener.LocalEndpoint).Port);
        Assert.True(up.Install().Ok);
        Task<(string, string)> server = ServeOnceAsync(listener, "{}");
        (exit, stdout) = await RunForwarderAsync(up.ScriptPath, "{}");
        await server.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal((0, string.Empty), (exit, stdout));
    }

    // ---------- helpers ----------

    private CodexHookInstaller Installer(ClaudeHookSecretStore secret, int port = 47322) =>
        new(HooksPath, DataDir, port, secret);

    private JsonObject ReadHooks() => (JsonObject)JsonNode.Parse(File.ReadAllText(HooksPath))!;

    private void WriteHooks(string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(HooksPath)!);
        File.WriteAllText(HooksPath, content);
    }

    private static async Task<(int Exit, string Stdout)> RunForwarderAsync(string scriptPath, string input)
    {
        var psi = new ProcessStartInfo("powershell.exe")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = new UTF8Encoding(false),
        };
        foreach (string arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath })
        {
            psi.ArgumentList.Add(arg);
        }

        using Process process = Process.Start(psi)!;
        await process.StandardInput.WriteAsync(input);
        process.StandardInput.Close();
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        Assert.Equal(string.Empty, (await stderr).Trim());
        return (process.ExitCode, await stdout);
    }

    // A minimal HTTP/1.1 server for one request: returns the request head and body, answers with JSON.
    private static async Task<(string Headers, string Body)> ServeOnceAsync(TcpListener listener, string responseJson)
    {
        using TcpClient client = await listener.AcceptTcpClientAsync();
        NetworkStream stream = client.GetStream();
        var buffer = new List<byte>();
        byte[] chunk = new byte[8192];
        int headerEnd = -1;
        while (headerEnd < 0)
        {
            int n = await stream.ReadAsync(chunk);
            if (n == 0)
            {
                break;
            }

            buffer.AddRange(chunk.AsSpan(0, n).ToArray());
            headerEnd = IndexOf(buffer, "\r\n\r\n"u8.ToArray());
        }

        string headers = Encoding.ASCII.GetString(buffer.GetRange(0, headerEnd).ToArray());
        int length = int.Parse(
            headers.Split("\r\n").First(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))["Content-Length:".Length..].Trim(),
            System.Globalization.CultureInfo.InvariantCulture);
        while (buffer.Count < headerEnd + 4 + length)
        {
            int n = await stream.ReadAsync(chunk);
            if (n == 0)
            {
                break;
            }

            buffer.AddRange(chunk.AsSpan(0, n).ToArray());
        }

        string body = Encoding.UTF8.GetString(buffer.GetRange(headerEnd + 4, length).ToArray());
        byte[] payload = Encoding.UTF8.GetBytes(responseJson);
        byte[] head = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(head);
        await stream.WriteAsync(payload);
        await stream.FlushAsync();
        return (headers, body);
    }

    private static int IndexOf(List<byte> haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.Count - needle.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < needle.Length && match; j++)
            {
                match = haystack[i + j] == needle[j];
            }

            if (match)
            {
                return i;
            }
        }

        return -1;
    }

    private sealed class CodexTestFactory(string dataDir, string hooksPath, string claudeSettingsPath) : WebApplicationFactory<Program>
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
                    ["FREEREIN_COMPANION:CodexHooksPath"] = hooksPath,
                });
            });
        }
    }
}

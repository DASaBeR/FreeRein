using System.Security.Cryptography;
using FreeRein.Connectivity.Security;
using FreeRein.Relay.Cli;
using FreeRein.Relay.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace FreeRein.Relay.Tests;

/// <summary>Relay CLI <c>setup</c> command (remote access plan 10A): the one-command install bootstrap.</summary>
public sealed class SetupCommandTests : IDisposable
{
    private const string PublicUrl = "wss://relay.example.com/ws";
    private readonly string tempDir;

    public SetupCommandTests()
    {
        tempDir = Path.Combine(Path.GetTempPath(), "freerein-setup-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(tempDir, recursive: true);
        }
        catch (IOException)
        {
            // Transient SQLite WAL lock on Windows teardown.
        }
    }

    [Fact]
    public async Task FirstRun_CreatesTenant_AndPrintsParseableSingleUseLink()
    {
        RelayRegistry registry = NewRegistry();

        (int code, string stdout, string stderr) = await RunAsync(registry, ["setup"], PublicUrl);

        Assert.Equal(0, code);
        Assert.Equal(string.Empty, stderr);
        Assert.Contains("Created tenant 'default'", stdout, StringComparison.Ordinal);
        Assert.Single(await registry.ListTenantsAsync(), t => t.Name == "default");

        ServerEnrollment enrollment = ExtractEnrollment(stdout);
        Assert.Equal(PublicUrl, enrollment.RelayUrl);
        Assert.Null(enrollment.SpkiPin);
        Assert.Contains('█', stdout); // terminal QR rendered

        // Single use: the first enrollment consumes it, the second is refused.
        Assert.NotNull(await EnrollAsync(registry, enrollment.InviteToken));
        Assert.Null(await EnrollAsync(registry, enrollment.InviteToken));
    }

    [Fact]
    public async Task SecondRun_ReusesTenant_AndIssuesADifferentCode()
    {
        RelayRegistry registry = NewRegistry();

        (int code1, string out1, _) = await RunAsync(registry, ["setup", "--no-qr"], PublicUrl);
        (int code2, string out2, _) = await RunAsync(registry, ["setup", "--no-qr"], PublicUrl);

        Assert.Equal(0, code1);
        Assert.Equal(0, code2);
        Assert.Contains("already exists", out2, StringComparison.Ordinal);
        Assert.Single(await registry.ListTenantsAsync());
        Assert.NotEqual(ExtractEnrollment(out1).InviteToken, ExtractEnrollment(out2).InviteToken);
        Assert.DoesNotContain('█', out1);
    }

    [Fact]
    public async Task Invite_ExpiresAfterTtl()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UtcNow);
        RelayRegistry registry = NewRegistry(clock);

        (int code, string stdout, _) = await RunAsync(registry, ["setup", "--ttl", "10m", "--no-qr"], PublicUrl);
        Assert.Equal(0, code);
        string token = ExtractEnrollment(stdout).InviteToken;

        clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Null(await EnrollAsync(registry, token));
    }

    [Fact]
    public async Task DefaultTtl_IsThirtyMinutes()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UtcNow);
        RelayRegistry registry = NewRegistry(clock);

        (_, string stdout, _) = await RunAsync(registry, ["setup", "--no-qr"], PublicUrl);
        string token = ExtractEnrollment(stdout).InviteToken;

        clock.Advance(TimeSpan.FromMinutes(31));
        Assert.Null(await EnrollAsync(registry, token));
    }

    [Fact]
    public async Task PinAndExplicitPublicUrl_AreCarriedInTheLink()
    {
        RelayRegistry registry = NewRegistry();
        string pin = "sha256/" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        (int code, string stdout, _) = await RunAsync(
            registry,
            ["setup", "--public-url", "wss://203.0.113.7/ws", "--pin", pin, "--tenant", "home", "--no-qr"],
            defaultPublicUrl: null);

        Assert.Equal(0, code);
        ServerEnrollment enrollment = ExtractEnrollment(stdout);
        Assert.Equal("wss://203.0.113.7/ws", enrollment.RelayUrl);
        Assert.Equal(pin, enrollment.SpkiPin);
        Assert.Single(await registry.ListTenantsAsync(), t => t.Name == "home");
    }

    [Theory]
    [InlineData(null, new[] { "setup" }, "FREEREIN_RELAY__PUBLICURL")]
    [InlineData("https://relay.example.com/ws", new[] { "setup" }, "wss://")]
    [InlineData("ws://relay.example.com/ws", new[] { "setup" }, "wss://")]
    [InlineData(PublicUrl, new[] { "setup", "--ttl", "25h" }, "at most 24h")]
    [InlineData(PublicUrl, new[] { "setup", "--ttl", "soon" }, "Invalid --ttl")]
    [InlineData(PublicUrl, new[] { "setup", "--pin", "sha256/short" }, "Invalid --pin")]
    [InlineData(PublicUrl, new[] { "setup", "--tenant", " " }, "Usage: setup")]
    public async Task InvalidInput_FailsWithoutCreatingAnything(string? publicUrl, string[] args, string expectedError)
    {
        RelayRegistry registry = NewRegistry();

        (int code, string stdout, string stderr) = await RunAsync(registry, args, publicUrl);

        Assert.Equal(1, code);
        Assert.Contains(expectedError, stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("freerein+server://", stdout, StringComparison.Ordinal);
        Assert.Empty(await registry.ListTenantsAsync());
    }

    [Fact]
    public async Task Token_AppearsOnlyOnStdout_NeverOnStderr()
    {
        RelayRegistry registry = NewRegistry();

        (_, string stdout, string stderr) = await RunAsync(registry, ["setup"], PublicUrl);

        string token = ExtractEnrollment(stdout).InviteToken;
        Assert.DoesNotContain(token, stderr, StringComparison.Ordinal);
        Assert.DoesNotContain(token, ExtractEnrollment(stdout).ToString(), StringComparison.Ordinal);
    }

    private RelayRegistry NewRegistry(TimeProvider? clock = null) =>
        new(Path.Combine(tempDir, Guid.NewGuid().ToString("N") + ".db"), clock);

    private static async Task<(int Code, string StdOut, string StdErr)> RunAsync(RelayRegistry registry, string[] args, string? defaultPublicUrl)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        int code = await RelayAdminCli.ExecuteAsync(args, registry, stdout, stderr, defaultPublicUrl: defaultPublicUrl);
        return (code, stdout.ToString(), stderr.ToString());
    }

    private static ServerEnrollment ExtractEnrollment(string stdout)
    {
        string line = stdout.Split('\n').Select(l => l.Trim()).Single(l => l.StartsWith("freerein+server://", StringComparison.Ordinal));
        Assert.True(EnrollmentLink.TryParse(line, out ServerEnrollment? enrollment, out string? error), error);
        return enrollment!;
    }

    private static Task<RelayDevice?> EnrollAsync(RelayRegistry registry, string token) =>
        registry.TryEnrollWithInviteAsync(token, RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32));

    private sealed class ManualTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset now = start;

        public override DateTimeOffset GetUtcNow() => now;

        public void Advance(TimeSpan by) => now += by;
    }
}

using System.Globalization;
using System.Net;
using FreeRein.Relay.Web;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace FreeRein.Relay.Tests;

/// <summary>Remote access plan 11: the Relay serves the browser app with a strict CSP, and nothing else.</summary>
public sealed class RelayWebAppTests : IDisposable
{
    private readonly string root = Path.Combine(Path.GetTempPath(), "freerein-relay-web-" + Guid.NewGuid().ToString("N"));
    private string DataDir => Path.Combine(root, "data");
    private string WebRoot => Path.Combine(root, "web");

    public RelayWebAppTests()
    {
        Directory.CreateDirectory(DataDir);
        Directory.CreateDirectory(Path.Combine(WebRoot, "assets"));
        File.WriteAllText(Path.Combine(WebRoot, "index.html"), "<!DOCTYPE html><title>FreeRein</title>");
        File.WriteAllText(Path.Combine(WebRoot, "assets", "index-AbC123.js"), "console.log(1)");
        File.WriteAllText(Path.Combine(WebRoot, "manifest.webmanifest"), "{}");
        File.WriteAllText(Path.Combine(WebRoot, "secret.unknownext"), "x");
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(root, recursive: true);
        }
        catch (IOException)
        {
            // Transient SQLite lock on Windows teardown.
        }
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/pair")]
    public async Task IndexAndPair_ServeTheApp_WithStrictSecurityHeaders(string path)
    {
        await using Factory factory = new(DataDir, WebRoot);
        using HttpClient http = factory.CreateClient();
        HttpResponseMessage resp = await http.GetAsync(new Uri(path, UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal("text/html", resp.Content.Headers.ContentType?.MediaType);
        Assert.Contains("<title>FreeRein</title>", await resp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        string csp = string.Join(';', resp.Headers.GetValues("Content-Security-Policy"));
        Assert.Contains("default-src 'none'", csp, StringComparison.Ordinal);
        Assert.Contains("script-src 'self';", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("unsafe-eval", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("script-src 'self' 'unsafe-inline'", csp, StringComparison.Ordinal);
        Assert.Contains("connect-src 'self' wss://localhost;", csp, StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", csp, StringComparison.Ordinal);
        Assert.Contains("base-uri 'none'", csp, StringComparison.Ordinal);
        Assert.Equal("nosniff", resp.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", resp.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-referrer", resp.Headers.GetValues("Referrer-Policy").Single());
        Assert.Equal("no-cache", resp.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task HashedAssets_AreImmutable_OtherFilesRevalidate()
    {
        await using Factory factory = new(DataDir, WebRoot);
        using HttpClient http = factory.CreateClient();

        HttpResponseMessage asset = await http.GetAsync(new Uri("/assets/index-AbC123.js", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, asset.StatusCode);
        Assert.Equal(RelayWebApp.ImmutableCacheControl, asset.Headers.CacheControl?.ToString());
        Assert.True(asset.Headers.Contains("Content-Security-Policy"));

        HttpResponseMessage manifest = await http.GetAsync(new Uri("/manifest.webmanifest", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, manifest.StatusCode);
        Assert.Equal("application/manifest+json", manifest.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no-cache", manifest.Headers.CacheControl?.ToString());
    }

    [Theory]
    [InlineData("/nope")]
    [InlineData("/pair/extra")]
    [InlineData("/secret.unknownext")]
    [InlineData("/assets/../../data/relay.db")]
    [InlineData("/%2e%2e/data/relay.db")]
    [InlineData("/proxy?url=http://127.0.0.1/")]
    public async Task EverythingElse_Is404(string path)
    {
        await using Factory factory = new(DataDir, WebRoot);
        using HttpClient http = factory.CreateClient();
        HttpResponseMessage resp = await http.GetAsync(new Uri(path, UriKind.Relative));
        Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
    }

    [Fact]
    public async Task WebSocketEndpoint_IsUnchanged()
    {
        await using Factory factory = new(DataDir, WebRoot);
        using HttpClient http = factory.CreateClient();
        HttpResponseMessage resp = await http.GetAsync(new Uri("/ws", UriKind.Relative));
        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
    }

    [Fact]
    public async Task WithoutTheApp_RootIs404()
    {
        await using Factory factory = new(DataDir, Path.Combine(root, "missing"));
        using HttpClient http = factory.CreateClient();
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync(new Uri("/", UriKind.Relative))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync(new Uri("/pair", UriKind.Relative))).StatusCode);
        Assert.Null(RelayWebApp.ResolveWebRoot(new RelayOptions { WebRoot = Path.Combine(root, "missing") }));
    }

    [Fact]
    public void Csp_AllowsWebSocketsOnlyToTheRequestHost()
    {
        string csp = RelayWebApp.BuildContentSecurityPolicy("relay.example.com:8443");
        Assert.Contains("connect-src 'self' wss://relay.example.com:8443;", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("*", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("http:", csp, StringComparison.Ordinal);
    }

    private sealed class Factory(string dataDir, string webRoot) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["FREEREIN_RELAY:DataDir"] = dataDir,
                ["FREEREIN_RELAY:PublicUrl"] = "wss://relay.test/ws",
                ["FREEREIN_RELAY:WebRoot"] = webRoot,
                ["FREEREIN_RELAY:Limits:FramesPerSecond"] = 200.ToString(CultureInfo.InvariantCulture),
            }));
        }
    }
}

using System.Net;
using FreeRein.Companion.Connectivity;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace FreeRein.Companion.Tests;

/// <summary>Phase 11C-0: the local dashboard/API refuses DNS-rebinding hosts and cross-site state changes.</summary>
public sealed class LocalApiGuardTests : IDisposable
{
    private readonly string tempDir = Path.Combine(Path.GetTempPath(), "freerein-guard-" + Guid.NewGuid().ToString("N"));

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

    [Theory]
    [InlineData("127.0.0.1:47322")]
    [InlineData("localhost:47322")]
    [InlineData("LOCALHOST:47322")]
    [InlineData("[::1]:47322")]
    [InlineData("localhost")]
    public void Loopback_host_names_are_allowed(string host)
    {
        Assert.Equal(
            LocalApiRefusal.None,
            LocalApiGuard.Evaluate(IPAddress.Loopback, "GET", new HostString(host), origin: null));
    }

    [Theory]
    [InlineData("evil.example:47322")]
    [InlineData("evil.example")]
    [InlineData("127.0.0.1.evil.example:47322")]
    [InlineData("localhost.evil.example")]
    [InlineData("192.168.1.10:47322")]
    [InlineData("0.0.0.0:47322")]
    public void Other_host_names_are_refused_even_from_loopback(string host)
    {
        Assert.Equal(
            LocalApiRefusal.ForeignHost,
            LocalApiGuard.Evaluate(IPAddress.Loopback, "GET", new HostString(host), origin: null));
    }

    [Fact]
    public void Missing_host_is_refused()
    {
        Assert.Equal(
            LocalApiRefusal.ForeignHost,
            LocalApiGuard.Evaluate(IPAddress.Loopback, "GET", default, origin: null));
    }

    [Fact]
    public void Remote_peer_is_refused()
    {
        Assert.Equal(
            LocalApiRefusal.RemotePeer,
            LocalApiGuard.Evaluate(IPAddress.Parse("192.168.1.20"), "GET", new HostString("localhost:47322"), origin: null));
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    [InlineData("PATCH")]
    public void Cross_origin_state_changes_are_refused(string method)
    {
        var host = new HostString("127.0.0.1:47322");
        Assert.Equal(LocalApiRefusal.ForeignOrigin, LocalApiGuard.Evaluate(IPAddress.Loopback, method, host, "https://evil.example"));
        Assert.Equal(LocalApiRefusal.ForeignOrigin, LocalApiGuard.Evaluate(IPAddress.Loopback, method, host, "null"));
        Assert.Equal(LocalApiRefusal.ForeignOrigin, LocalApiGuard.Evaluate(IPAddress.Loopback, method, host, "http://localhost:3000"));
        Assert.Equal(LocalApiRefusal.ForeignOrigin, LocalApiGuard.Evaluate(IPAddress.Loopback, method, host, "https://127.0.0.1:47322"));
    }

    [Fact]
    public void Same_origin_and_originless_state_changes_are_allowed()
    {
        var host = new HostString("127.0.0.1:47322");
        Assert.Equal(LocalApiRefusal.None, LocalApiGuard.Evaluate(IPAddress.Loopback, "POST", host, "http://127.0.0.1:47322"));
        Assert.Equal(LocalApiRefusal.None, LocalApiGuard.Evaluate(IPAddress.Loopback, "POST", host, origin: null));
        Assert.Equal(LocalApiRefusal.None, LocalApiGuard.Evaluate(IPAddress.Loopback, "POST", host, string.Empty));
    }

    [Fact]
    public void Reads_ignore_origin()
    {
        // Cross-origin reads are already blocked by the browser (no CORS headers); only the Host check applies.
        Assert.Equal(
            LocalApiRefusal.None,
            LocalApiGuard.Evaluate(IPAddress.Loopback, "GET", new HostString("localhost:47322"), "https://evil.example"));
    }

    [Fact]
    public async Task Pipeline_refuses_rebinding_host_before_static_files_and_api()
    {
        await using var factory = new GuardTestFactory(tempDir);
        using HttpClient http = factory.CreateClient();

        foreach (string path in new[] { "/", "/app.js", "/api/diagnostics", "/api/audit" })
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, path);
            req.Headers.Host = "evil.example:47322";
            using HttpResponseMessage resp = await http.SendAsync(req);
            Assert.Equal(HttpStatusCode.MisdirectedRequest, resp.StatusCode);
        }

        using HttpResponseMessage ok = await http.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
    }

    [Fact]
    public async Task Pipeline_refuses_cross_site_post_and_allows_same_origin_post()
    {
        await using var factory = new GuardTestFactory(tempDir);
        using HttpClient http = factory.CreateClient();

        // A body-less POST is what a cross-site page can send without a CORS preflight.
        using (var crossSite = new HttpRequestMessage(HttpMethod.Post, "/api/pairing/cancel"))
        {
            crossSite.Headers.Add("Origin", "https://evil.example");
            using HttpResponseMessage resp = await http.SendAsync(crossSite);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        }

        using (var sameOrigin = new HttpRequestMessage(HttpMethod.Post, "/api/pairing/cancel"))
        {
            sameOrigin.Headers.Add("Origin", "http://localhost");
            using HttpResponseMessage resp = await http.SendAsync(sameOrigin);
            Assert.NotEqual(HttpStatusCode.Forbidden, resp.StatusCode);
            Assert.NotEqual(HttpStatusCode.MisdirectedRequest, resp.StatusCode);
        }

        using (HttpResponseMessage resp = await http.PostAsync("/api/pairing/cancel", content: null))
        {
            Assert.NotEqual(HttpStatusCode.Forbidden, resp.StatusCode);
        }
    }

    private sealed class GuardTestFactory(string dataDir) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["FREEREIN_COMPANION:DataDir"] = dataDir,
                });
            });
        }
    }
}

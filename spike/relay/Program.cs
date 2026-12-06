// FreeRein connectivity spike — minimal Relay.
// Joins exactly two sockets (role=pc, role=mobile) per room code and forwards frames between them.
// Spike code: no device auth, no pair grants, no tenants. The production Relay is designed in docs/deployment.
//
//   freerein-relay                              run (HTTP :8080, plus HTTPS :8443 if a cert exists)
//   freerein-relay gen-cert --ip <ip> [--out p] create a self-signed cert for IP-only deployments, print pins

using System.Collections.Concurrent;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using FreeRein.Spike.Common;

if (args.Length > 0 && args[0] == "gen-cert") return CertTool.Generate(args[1..]);
if (args.Length > 0 && args[0] == "healthcheck") return await Health.CheckAsync();

var dataDir = Environment.GetEnvironmentVariable("RELAY_DATADIR") ?? "data";
var httpPort = int.Parse(Environment.GetEnvironmentVariable("RELAY_HTTP_PORT") ?? "8080");
var httpsPort = int.Parse(Environment.GetEnvironmentVariable("RELAY_HTTPS_PORT") ?? "8443");
var certPath = Environment.GetEnvironmentVariable("RELAY_CERT") ?? Path.Combine(dataDir, "relay.pfx");
var certPassword = Environment.GetEnvironmentVariable("RELAY_CERT_PASSWORD") ?? "";

var builder = WebApplication.CreateBuilder();
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(c => { c.SingleLine = true; c.TimestampFormat = "HH:mm:ss "; });
builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
builder.WebHost.ConfigureKestrel(k =>
{
    k.ListenAnyIP(httpPort);
    if (File.Exists(certPath))
        k.ListenAnyIP(httpsPort, l => l.UseHttps(X509CertificateLoader.LoadPkcs12FromFile(certPath, certPassword)));
});

var app = builder.Build();
var log = app.Logger;
var rooms = new ConcurrentDictionary<string, Room>();
var roomPattern = new Regex("^[A-Za-z0-9_-]{1,64}$");
const int MaxRooms = 1000;

app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(15) });
app.MapGet("/", () => Results.Text("FreeRein spike relay. WebSocket endpoint: /ws?room=<code>&role=pc|mobile\n"));
app.MapGet("/healthz", () => Results.Json(new { ok = true, rooms = rooms.Count }));

app.Map("/ws", async (HttpContext ctx) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest) { ctx.Response.StatusCode = 400; return; }
    var room = ctx.Request.Query["room"].ToString();
    var role = ctx.Request.Query["role"].ToString();
    if (!roomPattern.IsMatch(room) || role is not ("pc" or "mobile")) { ctx.Response.StatusCode = 400; return; }
    if (!rooms.ContainsKey(room) && rooms.Count >= MaxRooms) { ctx.Response.StatusCode = 503; return; }

    var peerIp = ctx.Connection.RemoteIpAddress;
    using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
    var me = new WsSender(ws);
    var r = rooms.GetOrAdd(room, _ => new Room());
    var ct = app.Lifetime.ApplicationStopping;

    var (old, other) = r.Join(role, me);
    if (old is not null)
    {
        log.LogInformation("room {Room}: {Role} superseded", room, role);
        await old.SendJsonAsync(new { t = "relay", @event = "superseded" }, ct);
        _ = old.Socket.CloseOutputAsync(WebSocketCloseStatus.PolicyViolation, "superseded", ct);
    }
    log.LogInformation("room {Room}: {Role} joined from {Ip}", room, role, peerIp);

    if (other is not null)
    {
        await me.SendJsonAsync(new { t = "relay", @event = "peer-joined" }, ct);
        await other.SendJsonAsync(new { t = "relay", @event = "peer-joined" }, ct);
    }
    else
    {
        await me.SendJsonAsync(new { t = "relay", @event = "waiting" }, ct);
    }

    try
    {
        while (await Ws.ReceiveAsync(ws, ct) is { } msg)
        {
            var dst = r.Other(role);
            if (dst is null)
            {
                await me.SendJsonAsync(new { t = "relay", @event = "peer-offline" }, ct);
                continue;
            }
            await dst.SendAsync(msg.Data, msg.Type, ct);
        }
    }
    catch (Exception ex) when (ex is WebSocketException or OperationCanceledException)
    {
        log.LogInformation("room {Room}: {Role} socket ended: {Error}", room, role, ex.Message);
    }
    finally
    {
        var (removed, remaining, empty) = r.Leave(role, me);
        if (removed && remaining is not null)
        {
            try { await remaining.SendJsonAsync(new { t = "relay", @event = "peer-left" }, CancellationToken.None); }
            catch (Exception) { /* peer may be gone too */ }
        }
        if (empty) rooms.TryRemove(new KeyValuePair<string, Room>(room, r));
        log.LogInformation("room {Room}: {Role} left", room, role);
    }
});

Console.WriteLine($"FreeRein spike relay: ws://0.0.0.0:{httpPort}/ws" +
                  (File.Exists(certPath) ? $" and wss://0.0.0.0:{httpsPort}/ws (cert {certPath})" : " (no TLS cert; run gen-cert for IP-only wss)"));
await app.RunAsync();
return 0;

internal sealed class Room
{
    private readonly Lock _lock = new();
    private WsSender? _pc, _mobile;

    /// <summary>Registers a socket for a role. Returns the superseded socket (if any) and the other peer.</summary>
    public (WsSender? Old, WsSender? Other) Join(string role, WsSender s)
    {
        lock (_lock)
        {
            WsSender? old;
            if (role == "pc") { old = _pc; _pc = s; return (old, _mobile); }
            old = _mobile; _mobile = s; return (old, _pc);
        }
    }

    public WsSender? Other(string role)
    {
        lock (_lock) return role == "pc" ? _mobile : _pc;
    }

    /// <summary>
    /// Removes the socket if it is still current. Returns whether it was removed,
    /// the peer still in the room (if any), and whether the room is now empty.
    /// A superseded socket leaving does not notify anyone.
    /// </summary>
    public (bool Removed, WsSender? Remaining, bool Empty) Leave(string role, WsSender s)
    {
        lock (_lock)
        {
            bool removed = false;
            if (role == "pc" && _pc == s) { _pc = null; removed = true; }
            if (role == "mobile" && _mobile == s) { _mobile = null; removed = true; }
            return (removed, role == "pc" ? _mobile : _pc, _pc is null && _mobile is null);
        }
    }
}

internal static class CertTool
{
    public static int Generate(string[] args)
    {
        string? ip = null, dns = null, outPath = Path.Combine("data", "relay.pfx");
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--ip": ip = args[++i]; break;
                case "--dns": dns = args[++i]; break;
                case "--out": outPath = args[++i]; break;
            }
        }
        if (ip is null && dns is null)
        {
            Console.Error.WriteLine("usage: gen-cert --ip <public ip> [--dns <name>] [--out data/relay.pfx]");
            return 2;
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={ip ?? dns}, O=FreeRein spike relay", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        if (ip is not null) san.AddIpAddress(IPAddress.Parse(ip));
        if (dns is not null) san.AddDnsName(dns);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));

        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
        File.WriteAllBytes(outPath, cert.Export(X509ContentType.Pfx, ""));
        File.WriteAllText(Path.ChangeExtension(outPath, ".crt"), cert.ExportCertificatePem());

        Console.WriteLine($"Wrote {outPath} (+ .crt). Pins for clients:");
        Console.WriteLine($"  SPKI pin : {CertPin.SpkiPin(cert)}");
        Console.WriteLine($"  Cert hash: {CertPin.CertSha256Hex(cert)}");
        return 0;
    }
}

internal static class Health
{
    public static async Task<int> CheckAsync()
    {
        var port = Environment.GetEnvironmentVariable("RELAY_HTTP_PORT") ?? "8080";
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
            var r = await http.GetAsync($"http://127.0.0.1:{port}/healthz");
            return r.IsSuccessStatusCode ? 0 : 1;
        }
        catch (Exception)
        {
            return 1;
        }
    }
}

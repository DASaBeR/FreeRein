// FreeRein connectivity spike — PC listener.
// Modes A/B: inbound WebSocket echo server bound to chosen local addresses (LAN, Tailscale, WireGuard, ...).
// Mode C:    optional outbound connection to a Relay, echoing messages from the mobile.
// Spike code: no pairing, no Noise, no auth. Do not expose to the internet.

using System.Net;
using System.Net.Sockets;
using FreeRein.Spike.Common;
using FreeRein.Spike.PcListener;

var opt = Cli.Parse(args);
if (opt is null) { Cli.PrintHelp(); return 2; }
if (opt.ListInterfaces) { NetInfo.Print(); return 0; }

var scan = NetInfo.Scan();
var bindAddresses = Cli.ResolveBind(opt.Bind, scan, out var bindAny);

var builder = WebApplication.CreateBuilder();
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(c => { c.SingleLine = true; c.TimestampFormat = "HH:mm:ss "; });
builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
builder.WebHost.ConfigureKestrel(k =>
{
    k.Limits.MaxRequestBodySize = Ws.MaxMessageBytes;
    if (opt.NoLan) { k.Listen(IPAddress.Loopback, opt.Port); return; }
    if (bindAny) { k.ListenAnyIP(opt.Port); return; }
    foreach (var a in bindAddresses) k.Listen(a, opt.Port);
});

var app = builder.Build();
var log = app.Logger;
var lifetime = app.Lifetime;

app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(15) });

app.MapGet("/", () => Results.Text("FreeRein spike PC listener. WebSocket endpoint: /ws\n"));
app.MapGet("/info", (HttpContext ctx) => Results.Json(new
{
    name = Environment.MachineName,
    port = opt.Port,
    localAddress = ctx.Connection.LocalIpAddress?.ToString(),
    remoteAddress = ctx.Connection.RemoteIpAddress?.ToString(),
    detectedVia = Cli.LabelFor(ctx.Connection.LocalIpAddress, scan),
}));

app.Map("/ws", async (HttpContext ctx) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest) { ctx.Response.StatusCode = 400; return; }
    var local = ctx.Connection.LocalIpAddress;
    var via = Cli.LabelFor(local, scan);
    var peer = $"{ctx.Connection.RemoteIpAddress}:{ctx.Connection.RemotePort}";
    log.LogInformation("[{Via}] accepted {Peer} on {Local}", via, peer, local);
    using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
    await EchoSession.RunAsync(ws, via, peer, log, lifetime.ApplicationStopping);
});

// Startup banner
Console.WriteLine();
Console.WriteLine($"FreeRein spike PC listener on {Environment.MachineName}");
if (opt.NoLan) Console.WriteLine("  Direct listener: loopback only (--no-lan)");
else if (bindAny) Console.WriteLine($"  Direct listener: ALL interfaces, port {opt.Port}");
else
{
    Console.WriteLine($"  Direct listener, port {opt.Port}:");
    foreach (var a in bindAddresses)
    {
        var label = Cli.LabelFor(a, scan);
        var host = a.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{a}]" : a.ToString();
        Console.WriteLine($"    ws://{host}:{opt.Port}/ws   ({label})");
    }
}
Console.WriteLine("  Note: Windows Firewall may prompt on first run; allow 'Private' networks for LAN/VPN tests.");
Console.WriteLine();

MdnsAdvertiser? mdns = null;
if (!opt.NoMdns && !opt.NoLan && OperatingSystem.IsWindows())
{
    try
    {
        var lanV4 = scan.FirstOrDefault(c => c.Kind == NetInfo.Kind.Lan && c.Address.AddressFamily == AddressFamily.InterNetwork
                                             && (bindAny || bindAddresses.Contains(c.Address)))?.Address;
        var instance = "FreeRein-" + Environment.MachineName;
        mdns = new MdnsAdvertiser(log, instance, (ushort)opt.Port, lanV4,
            new Dictionary<string, string> { ["v"] = "0", ["id"] = instance });
    }
    catch (Exception ex)
    {
        log.LogWarning("mDNS advertisement unavailable: {Error}", ex.Message);
    }
}

Task relayTask = Task.CompletedTask;
if (opt.Relay is not null)
    relayTask = RelayClient.RunAsync(opt.Relay, opt.Room, opt.Pin, opt.Insecure, log, lifetime.ApplicationStopping);

await app.RunAsync();
if (OperatingSystem.IsWindows()) mdns?.Dispose();
await relayTask;
return 0;

internal sealed record CliOptions
{
    public int Port { get; init; } = Ws.DefaultPort;
    public List<string> Bind { get; } = [];
    public bool NoLan { get; set; }
    public bool NoMdns { get; set; }
    public bool ListInterfaces { get; set; }
    public Uri? Relay { get; set; }
    public string Room { get; set; } = "spike";
    public string? Pin { get; set; }
    public bool Insecure { get; set; }
}

internal static class Cli
{
    public static CliOptions? Parse(string[] args)
    {
        var o = new CliOptions();
        int port = o.Port;
        for (int i = 0; i < args.Length; i++)
        {
            string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"missing value for {args[i]}");
            switch (args[i])
            {
                case "--port": port = int.Parse(Next()); break;
                case "--bind": o.Bind.AddRange(Next().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)); break;
                case "--no-lan": o.NoLan = true; break;
                case "--no-mdns": o.NoMdns = true; break;
                case "--interfaces": o.ListInterfaces = true; break;
                case "--relay": o.Relay = new Uri(Next()); break;
                case "--room": o.Room = Next(); break;
                case "--pin": o.Pin = Next(); break;
                case "--insecure": o.Insecure = true; break;
                case "-h" or "--help": return null;
                default: Console.Error.WriteLine($"unknown argument: {args[i]}"); return null;
            }
        }
        return o with { Port = port };
    }

    public static void PrintHelp() => Console.WriteLine("""
        FreeRein spike PC listener

          --interfaces             List network interfaces with detected labels, then exit
          --bind <spec>[,<spec>]   What to listen on (repeatable). Default: auto
                                     auto      = every non-loopback, non-virtual address found + loopback
                                     any       = all interfaces (0.0.0.0 / [::]), includes VPNs connected later
                                     lan | tailscale | wireguard | loopback = addresses with that label
                                     <ip>      = a specific IPv4/IPv6 address
          --port <n>               Port (default 47321)
          --no-lan                 Do not listen on the network (loopback only), e.g. relay-only test
          --no-mdns                Do not advertise _freerein._tcp
          --relay <url>            Also connect outbound to a Relay (ws://, wss://)
          --room <code>            Relay room code (default 'spike')
          --pin <pin>              Pin the Relay certificate: sha256/<base64 SPKI> or SHA-256 hex
          --insecure               Accept any Relay certificate (spike only)

        FreeRein only reads existing interfaces. It never installs or configures VPNs or routes.
        """);

    public static List<IPAddress> ResolveBind(List<string> specs, List<NetInfo.Candidate> scan, out bool any)
    {
        any = false;
        if (specs.Count == 0) specs = ["auto"];
        var result = new List<IPAddress>();
        foreach (var s in specs)
        {
            switch (s.ToLowerInvariant())
            {
                case "any": any = true; break;
                case "auto":
                    result.AddRange(scan.Where(c => c.Kind is not (NetInfo.Kind.Loopback or NetInfo.Kind.Virtual)).Select(c => c.Address));
                    result.Add(IPAddress.Loopback);
                    break;
                case "lan": result.AddRange(Of(scan, NetInfo.Kind.Lan)); break;
                case "tailscale": result.AddRange(Of(scan, NetInfo.Kind.Tailscale)); break;
                case "wireguard": result.AddRange(Of(scan, NetInfo.Kind.WireGuard)); break;
                case "loopback": result.AddRange(Of(scan, NetInfo.Kind.Loopback)); break;
                default: result.Add(IPAddress.Parse(s)); break;
            }
        }
        var distinct = result.Distinct().ToList();
        if (!any && distinct.Count == 0)
            throw new InvalidOperationException($"No addresses match --bind {string.Join(',', specs)}. Run --interfaces to see what is available.");
        return distinct;
    }

    private static IEnumerable<IPAddress> Of(List<NetInfo.Candidate> scan, NetInfo.Kind kind) =>
        scan.Where(c => c.Kind == kind).Select(c => c.Address);

    public static string LabelFor(IPAddress? local, List<NetInfo.Candidate> scan)
    {
        if (local is null) return "unknown";
        if (local.IsIPv4MappedToIPv6) local = local.MapToIPv4();
        var hit = scan.FirstOrDefault(c => c.Address.Equals(local));
        if (hit is not null) return hit.Kind.ToString().ToLowerInvariant();
        // Address not in the startup scan (e.g. VPN connected later, bind=any): rescan read-only.
        hit = NetInfo.Scan().FirstOrDefault(c => c.Address.Equals(local));
        return hit?.Kind.ToString().ToLowerInvariant() ?? "unknown";
    }
}

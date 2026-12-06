// FreeRein connectivity spike — probe client (a stand-in for the phone).
//   probe ws://192.168.1.20:47321/ws                 direct (Mode A/B)
//   probe wss://relay.example.com --relay --room x   via Relay (Mode C), connects as role=mobile
// Exit code 0 = all checks passed.

using System.Diagnostics;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;
using FreeRein.Spike.Common;

if (args.Length == 0 || args[0] is "-h" or "--help")
{
    Console.WriteLine("usage: probe <url> [--relay] [--room <code>] [--count 20] [--big 262144] [--pin <pin>] [--insecure]");
    return 2;
}

var url = new Uri(args[0]);
bool viaRelay = false, insecure = false;
string room = "spike";
string? pin = null;
int count = 20, big = 256 * 1024;
for (int i = 1; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--relay": viaRelay = true; break;
        case "--room": room = args[++i]; break;
        case "--count": count = int.Parse(args[++i]); break;
        case "--big": big = int.Parse(args[++i]); break;
        case "--pin": pin = args[++i]; break;
        case "--insecure": insecure = true; break;
        default: Console.Error.WriteLine($"unknown argument {args[i]}"); return 2;
    }
}

var target = viaRelay ? RelayUri.Build(url, room, "mobile") : url;
using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
var ct = cts.Token;
using var ws = new ClientWebSocket();
ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
if (pin is not null) ws.Options.RemoteCertificateValidationCallback = (_, cert, _, _) => CertPin.Matches(cert, pin);
else if (insecure) ws.Options.RemoteCertificateValidationCallback = (_, _, _, _) => true;

int failures = 0;
void Report(bool ok, string what) { Console.WriteLine($"  [{(ok ? "PASS" : "FAIL")}] {what}"); if (!ok) failures++; }

Console.WriteLine($"Connecting to {target}");
var connectSw = Stopwatch.StartNew();
try
{
    await ws.ConnectAsync(target, ct);
}
catch (Exception ex)
{
    Report(false, $"connect: {ex.GetBaseException().Message}");
    return 1;
}
Report(true, $"WebSocket open in {connectSw.ElapsedMilliseconds} ms");

// Wait for the PC greeting (via relay: after the relay reports the PC is present).
JsonElement hello = default;
while (true)
{
    var m = await Ws.ReceiveAsync(ws, ct);
    if (m is null) { Report(false, "closed before hello"); return 1; }
    var t = Ws.TypeOf(m, out var root);
    if (t == "relay") { Console.WriteLine($"  relay: {root.GetProperty("event").GetString()}"); continue; }
    if (t == "hello") { hello = root; break; }
}
Report(true, $"hello from PC '{hello.GetProperty("name").GetString()}' via {hello.GetProperty("via").GetString()}");

// Round-trip pings.
var rtts = new List<double>();
for (int seq = 0; seq < count; seq++)
{
    var sw = Stopwatch.StartNew();
    await ws.SendAsync(Ws.Json(new { t = "ping", seq }), WebSocketMessageType.Text, true, ct);
    var echo = await NextNonRelayAsync();
    if (echo is null || Ws.TypeOf(echo, out var r) != "ping" || r.GetProperty("seq").GetInt32() != seq)
    {
        Report(false, $"ping {seq} not echoed correctly");
        break;
    }
    rtts.Add(sw.Elapsed.TotalMilliseconds);
}
if (rtts.Count == count)
{
    rtts.Sort();
    Report(true, $"{count} pings: min {rtts[0]:F1} / median {rtts[count / 2]:F1} / p95 {rtts[Math.Clamp((int)Math.Ceiling(count * 0.95) - 1, 0, count - 1)]:F1} / max {rtts[^1]:F1} ms");
}

// Large binary frame.
var payload = RandomNumberGenerator.GetBytes(big);
var bigSw = Stopwatch.StartNew();
await ws.SendAsync(payload, WebSocketMessageType.Binary, true, ct);
var back = await NextNonRelayAsync();
var okBig = back is { Type: WebSocketMessageType.Binary } && back.Data.AsSpan().SequenceEqual(payload);
Report(okBig, $"{big / 1024} KiB binary echo {(okBig ? "intact" : "MISMATCH")} in {bigSw.ElapsedMilliseconds} ms");

await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "done", CancellationToken.None);
Console.WriteLine(failures == 0 ? "RESULT: PASS" : $"RESULT: FAIL ({failures})");
return failures == 0 ? 0 : 1;

async Task<Ws.Message?> NextNonRelayAsync()
{
    while (await Ws.ReceiveAsync(ws, ct) is { } m)
    {
        if (Ws.TypeOf(m, out var root) == "relay")
        {
            Console.WriteLine($"  relay: {root.GetProperty("event").GetString()}");
            continue;
        }
        return m;
    }
    return null;
}

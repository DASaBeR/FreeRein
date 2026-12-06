using System.Diagnostics;
using System.Net.WebSockets;
using FreeRein.Spike.Common;

namespace FreeRein.Spike.PcListener;

/// <summary>
/// The PC side of one spike connection: greet, then echo every non-relay message.
/// Used both for inbound LAN/VPN sockets and for the outbound Relay socket.
/// </summary>
public static class EchoSession
{
    public static async Task RunAsync(WebSocket ws, string via, string peer, ILogger log, CancellationToken ct)
    {
        var sender = new WsSender(ws);
        var sw = Stopwatch.StartNew();
        long messages = 0, bytes = 0;

        // Direct connections: the client is there, greet now. Relay: greet when the relay says the peer joined.
        if (via != "relay") await SendHelloAsync(sender, via, ct);

        try
        {
            while (await Ws.ReceiveAsync(ws, ct) is { } msg)
            {
                var type = Ws.TypeOf(msg, out var root);
                if (type == "relay")
                {
                    var evt = root.TryGetProperty("event", out var e) ? e.GetString() : "?";
                    log.LogInformation("[{Via}] relay event: {Event}", via, evt);
                    if (evt == "peer-joined") await SendHelloAsync(sender, via, ct);
                    continue;
                }
                messages++;
                bytes += msg.Data.Length;
                await sender.SendAsync(msg.Data, msg.Type, ct);
            }
        }
        catch (WebSocketException ex)
        {
            log.LogWarning("[{Via}] {Peer} socket error: {Error}", via, peer, ex.Message);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        finally
        {
            log.LogInformation("[{Via}] {Peer} closed after {Seconds:F1}s, echoed {Messages} msgs / {Bytes} bytes, state={State}",
                via, peer, sw.Elapsed.TotalSeconds, messages, bytes, ws.State);
        }
    }

    private static Task SendHelloAsync(WsSender sender, string via, CancellationToken ct) =>
        sender.SendJsonAsync(new { t = "hello", from = "pc", name = Environment.MachineName, via, ts = Ws.NowMs() }, ct);
}

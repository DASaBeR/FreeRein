using System.Net.WebSockets;
using FreeRein.Spike.Common;

namespace FreeRein.Spike.PcListener;

/// <summary>Outbound connection from the PC to a Relay (Mode C), with reconnect + backoff.</summary>
public static class RelayClient
{
    public static async Task RunAsync(Uri relay, string room, string? pin, bool insecure, ILogger log, CancellationToken ct)
    {
        var uri = RelayUri.Build(relay, room, "pc");
        var delay = TimeSpan.FromSeconds(1);

        while (!ct.IsCancellationRequested)
        {
            using var ws = new ClientWebSocket();
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
            if (pin is not null)
                ws.Options.RemoteCertificateValidationCallback = (_, cert, _, _) => CertPin.Matches(cert, pin);
            else if (insecure)
                ws.Options.RemoteCertificateValidationCallback = (_, _, _, _) => true;

            try
            {
                log.LogInformation("[relay] connecting to {Uri}", uri);
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connectCts.CancelAfter(TimeSpan.FromSeconds(10));
                await ws.ConnectAsync(uri, connectCts.Token);
                log.LogInformation("[relay] connected, waiting for mobile in room '{Room}'", room);
                delay = TimeSpan.FromSeconds(1);
                await EchoSession.RunAsync(ws, "relay", uri.Host, log, ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogWarning("[relay] connection failed: {Error}", ex.GetBaseException().Message);
            }

            if (ct.IsCancellationRequested) break;
            var wait = delay + TimeSpan.FromMilliseconds(Random.Shared.Next(0, 500));
            log.LogInformation("[relay] reconnecting in {Seconds:F1}s", wait.TotalSeconds);
            try { await Task.Delay(wait, ct); } catch (OperationCanceledException) { break; }
            delay = TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, 30));
        }
    }
}

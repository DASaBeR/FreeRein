using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace FreeRein.Spike.Common;

/// <summary>
/// Spike-only WebSocket helpers. Wire format for the spike:
/// - Text frames are small JSON objects with a "t" (type) field.
///   "relay" = control message from the relay (never echoed); everything else is echoed verbatim.
/// - Binary frames are echoed verbatim (used for large-frame tests).
/// This is NOT the production protocol (see docs/protocol).
/// </summary>
public static class Ws
{
    public const int MaxMessageBytes = 1024 * 1024; // 1 MiB, spike limit
    public const int DefaultPort = 47321;

    public sealed record Message(WebSocketMessageType Type, byte[] Data);

    /// <summary>Receives one full message. Returns null when the peer closes.</summary>
    public static async Task<Message?> ReceiveAsync(WebSocket ws, CancellationToken ct)
    {
        var buffer = new byte[64 * 1024];
        using var ms = new MemoryStream();
        while (true)
        {
            var r = await ws.ReceiveAsync(buffer.AsMemory(), ct);
            if (r.MessageType == WebSocketMessageType.Close)
            {
                if (ws.State == WebSocketState.CloseReceived)
                    await ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, ct);
                return null;
            }
            ms.Write(buffer, 0, r.Count);
            if (ms.Length > MaxMessageBytes)
            {
                await ws.CloseAsync(WebSocketCloseStatus.MessageTooBig, "too big", ct);
                return null;
            }
            if (r.EndOfMessage)
                return new Message(r.MessageType, ms.ToArray());
        }
    }

    public static byte[] Json(object o) => JsonSerializer.SerializeToUtf8Bytes(o);

    /// <summary>Returns the "t" field of a JSON text frame, or null if it is not one.</summary>
    public static string? TypeOf(Message m, out JsonElement root)
    {
        root = default;
        if (m.Type != WebSocketMessageType.Text) return null;
        try
        {
            using var doc = JsonDocument.Parse(m.Data);
            root = doc.RootElement.Clone();
            return root.ValueKind == JsonValueKind.Object && root.TryGetProperty("t", out var t)
                ? t.GetString()
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static long NowMs() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
}

/// <summary>Serialises sends on one WebSocket (WebSocket allows only one concurrent send).</summary>
public sealed class WsSender(WebSocket ws)
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    public WebSocket Socket => ws;

    public async Task SendAsync(ReadOnlyMemory<byte> data, WebSocketMessageType type, CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (ws.State == WebSocketState.Open)
                await ws.SendAsync(data, type, endOfMessage: true, ct);
        }
        finally
        {
            _lock.Release();
        }
    }

    public Task SendJsonAsync(object o, CancellationToken ct) =>
        SendAsync(Ws.Json(o), WebSocketMessageType.Text, ct);
}

/// <summary>
/// Certificate pinning for self-signed relays (spike variant 2).
/// Accepts "sha256/&lt;base64 SPKI hash&gt;" (OkHttp style) or a hex SHA-256 of the whole certificate.
/// </summary>
public static class CertPin
{
    public static string SpkiPin(X509Certificate2 cert) =>
        "sha256/" + Convert.ToBase64String(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));

    public static string CertSha256Hex(X509Certificate2 cert) =>
        Convert.ToHexString(SHA256.HashData(cert.RawData));

    public static bool Matches(X509Certificate? cert, string pin)
    {
        if (cert is null) return false;
        using var c2 = new X509Certificate2(cert);
        return pin.StartsWith("sha256/", StringComparison.Ordinal)
            ? string.Equals(SpkiPin(c2), pin, StringComparison.Ordinal)
            : string.Equals(CertSha256Hex(c2), pin.Replace(":", "", StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase);
    }
}

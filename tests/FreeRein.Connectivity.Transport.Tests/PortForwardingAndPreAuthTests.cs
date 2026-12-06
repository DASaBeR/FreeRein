using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Transport.Tests;

public sealed class PortForwardingAndPreAuthTests
{
    [Fact]
    public void PortForwardingExposure_Requires_Acknowledgment_And_Enforces_Strict_Limits()
    {
        Assert.Throws<InvalidOperationException>(() =>
            PortForwardingExposure.CreateHardenedOptions([IPAddress.Loopback], 47321, userAcknowledgedExposureRisk: false));

        WebSocketListenerOptions hardened = PortForwardingExposure.CreateHardenedOptions(
            [IPAddress.Loopback],
            47321,
            userAcknowledgedExposureRisk: true);

        Assert.False(hardened.AllowWildcardBinding);
        Assert.Equal(2048, hardened.PreHandshakeMaxFrameBytes);
        Assert.Equal(4, hardened.MaxPreHandshakeConnectionsPerIp);
        Assert.Equal(64, hardened.MaxPreHandshakeConnectionsTotal);
        Assert.Equal(0.5, hardened.PreHandshakeRateLimitPerSecond);
        Assert.Equal(2.0, hardened.PreHandshakeRateBurst);
        Assert.Equal(TimeSpan.FromSeconds(3), hardened.NoMessageTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), hardened.HandshakeTimeout);

        PortForwardingWarning warning = PortForwardingExposure.GetWarning();
        Assert.Contains("internet", warning.Title, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Relay", warning.RecommendedAlternatives, StringComparison.Ordinal);
        Assert.NotEmpty(warning.ActiveMitigations);
    }

    [Fact]
    public async Task PortForwarded_Listener_Refuses_Everything_Not_A_Valid_First_Handshake_Message()
    {
        using var pcId = DeviceIdentity.Generate();
        using var strangerId = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        using var pairing = new QrPairingService(pcId, pairStore);
        await using var host = new CompanionSessionHost(pcId, pairStore, pairing, new MessageRouter(), (_, _) => ValueTask.FromResult(true));

        // High rate limit here so we can run all probe types from loopback in one test; rate-limit flood is tested separately.
        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeMaxFrameBytes = PortForwardingExposure.StrictPreHandshakeMaxFrameBytes,
                PreHandshakeRateLimitPerSecond = 100,
                PreHandshakeRateBurst = 100,
            },
            host.HandleConnectionAsync);

        await listener.StartAsync(CancellationToken.None);
        int port = listener.ListeningEndpoints[0].Port;
        Uri wsUri = new($"ws://127.0.0.1:{port}/ws");

        // 1. Plain HTTP GET to /ws -> 400, no Server header; wrong path -> 404, no Server header
        using (var http = new HttpClient())
        {
            HttpResponseMessage badUpgrade = await http.GetAsync(new Uri($"http://127.0.0.1:{port}/ws"));
            Assert.Equal(HttpStatusCode.BadRequest, badUpgrade.StatusCode);
            Assert.False(badUpgrade.Headers.Contains("Server"));

            HttpResponseMessage notFound = await http.GetAsync(new Uri($"http://127.0.0.1:{port}/not-ws"));
            Assert.Equal(HttpStatusCode.NotFound, notFound.StatusCode);
            Assert.False(notFound.Headers.Contains("Server"));
        }

        // 2. Text WebSocket frame -> MALFORMED_FRAME
        Assert.Equal("MALFORMED_FRAME", await SendRawAndReadCloseDescriptionAsync(wsUri, Encoding.UTF8.GetBytes("hello"), WebSocketMessageType.Text));

        // 3. Garbage binary bytes -> MALFORMED_FRAME
        Assert.Equal("MALFORMED_FRAME", await SendRawAndReadCloseDescriptionAsync(wsUri, [0x00, 0x05, 0xFF, 0xFE, 0xFD], WebSocketMessageType.Binary));

        // 4. Data frame before handshake -> MALFORMED_FRAME
        byte[] dataFrame = EncodeFrame(FrameType.Data, new byte[48]);
        Assert.Equal("MALFORMED_FRAME", await SendRawAndReadCloseDescriptionAsync(wsUri, dataFrame, WebSocketMessageType.Binary));

        // 5. Ping frame before handshake -> MALFORMED_FRAME
        byte[] pingFrame = EncodeFrame(FrameType.Ping, []);
        Assert.Equal("MALFORMED_FRAME", await SendRawAndReadCloseDescriptionAsync(wsUri, pingFrame, WebSocketMessageType.Binary));

        // 6. Handshake frame with wrong body length (16 bytes) -> MALFORMED_FRAME
        byte[] shortHs = EncodeFrame(FrameType.Handshake, new byte[16]);
        Assert.Equal("MALFORMED_FRAME", await SendRawAndReadCloseDescriptionAsync(wsUri, shortHs, WebSocketMessageType.Binary));

        // 7. Handshake frame with 48 random bytes (not valid KK or XXpsk3) -> AUTH_FAILED
        byte[] random48 = EncodeFrame(FrameType.Handshake, RandomNumberGenerator.GetBytes(48));
        Assert.Equal("AUTH_FAILED", await SendRawAndReadCloseDescriptionAsync(wsUri, random48, WebSocketMessageType.Binary));

        // 8. Valid XXpsk3 msg1 when NO pairing window is open -> PAIRING_EXPIRED
        using var xxHs = new NoiseHandshake(new NoiseHandshakeOptions
        {
            Pattern = NoisePattern.XXpsk3,
            Initiator = true,
            Prologue = FreeReinNoise.Prologue(NoiseMode.Direct),
            LocalStatic = strangerId.StaticKeyPair,
            Psk = RandomNumberGenerator.GetBytes(32),
        });
        byte[] xxMsg1Frame = EncodeFrame(FrameType.Handshake, xxHs.WriteMessage([]));
        Assert.Equal("PAIRING_EXPIRED", await SendRawAndReadCloseDescriptionAsync(wsUri, xxMsg1Frame, WebSocketMessageType.Binary));

        Assert.Empty(host.ActiveDeviceIds);
    }

    [Fact]
    public async Task PreAuth_Oversized_Frame_Rejected_While_PostAuth_Large_Frame_Succeeds()
    {
        using var pcId = DeviceIdentity.Generate();
        using var mobileId = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        await pairStore.UpsertAsync(
            new PairedDeviceRecord(
                mobileId.DeviceId,
                mobileId.StaticPublicKey,
                mobileId.SigningPublicKey,
                "Redmi 9T",
                "android",
                DateTimeOffset.UtcNow),
            CancellationToken.None);

        var router = new MessageRouter();
        var receivedPrompt = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        router.Register("agent.prompt", (_, msg, _) =>
        {
            receivedPrompt.TrySetResult(msg.Body.GetProperty("text").GetString()!.Length);
            return ValueTask.FromResult(RouteOutcome.Handled);
        });

        using var pairing = new QrPairingService(pcId, pairStore);
        await using var host = new CompanionSessionHost(pcId, pairStore, pairing, router, (_, _) => ValueTask.FromResult(true));

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeMaxFrameBytes = 2048,
                MaxFrameBytes = ProtocolConstants.DefaultMaxFrameBytes,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            host.HandleConnectionAsync);

        await listener.StartAsync(CancellationToken.None);
        int port = listener.ListeningEndpoints[0].Port;
        Uri wsUri = new($"ws://127.0.0.1:{port}/ws");

        // 1. Pre-auth 4 KiB frame (> 2048 B PreHandshakeMaxFrameBytes) is closed immediately with FRAME_TOO_LARGE
        string? closeDesc = await SendRawAndReadCloseDescriptionAsync(wsUri, new byte[4096], WebSocketMessageType.Binary);
        Assert.Equal("FRAME_TOO_LARGE", closeDesc);

        // 2. Authenticated paired Mobile upgrades to full MaxFrameBytes (64 KiB) and sends a 16 KiB prompt cleanly
        var provider = new WebSocketConnectionProvider();
        await using ITransportConnection transport = await provider.ConnectAsync(new ConnectionEndpoint(EndpointKind.Lan, wsUri), CancellationToken.None);
        await using NoiseSecureChannel channel = await NoiseSecureChannel.EstablishAsync(
            transport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileId.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcId.StaticPublicKey, pcId.SigningPublicKey),
            },
            CancellationToken.None);

        string bigText = new('A', 16_000);
        using var bodyDoc = JsonDocument.Parse($"{{\"sessionId\":\"s1\",\"text\":\"{bigText}\"}}");
        await channel.SendAsync("agent.prompt", "big-1", bodyDoc.RootElement, CancellationToken.None);

        Assert.Equal(16_000, await receivedPrompt.Task.WaitAsync(TimeSpan.FromSeconds(3)));
    }

    [Fact]
    public async Task PreAuth_Flood_Hits_RateLimit_And_EndpointParser_Rejects_QueryStrings()
    {
        using var pcId = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        using var pairing = new QrPairingService(pcId, pairStore);
        await using var host = new CompanionSessionHost(pcId, pairStore, pairing, new MessageRouter(), (_, _) => ValueTask.FromResult(true));

        WebSocketListenerOptions hardened = PortForwardingExposure.CreateHardenedOptions(
            [IPAddress.Loopback],
            port: 0,
            userAcknowledgedExposureRisk: true);

        await using var listener = new KestrelWebSocketListener(hardened, host.HandleConnectionAsync);
        await listener.StartAsync(CancellationToken.None);
        Uri wsUri = new($"ws://127.0.0.1:{listener.ListeningEndpoints[0].Port}/ws");

        // Burst is 2, rate is 0.5/s -> 6 immediate connections must see at least 3 HTTP 429 rejections.
        int rejected429 = 0;
        for (int i = 0; i < 6; i++)
        {
            using var ws = new ClientWebSocket();
            try
            {
                await ws.ConnectAsync(wsUri, CancellationToken.None);
                await ws.SendAsync(new byte[] { 0x00, 0x01, 0xFF }, WebSocketMessageType.Binary, true, CancellationToken.None);
            }
            catch (WebSocketException)
            {
                rejected429++;
            }
        }

        Assert.True(rejected429 >= 3, $"Expected at least 3 rate-limited connections, got {rejected429}");

        // EndpointParser query-string parity with TypeScript
        Assert.False(EndpointParser.TryParse("ws://192.168.1.2:47321/ws?token=secret", EndpointKind.Lan, out _, out _));

        // Every DiagnosticMessages.UserMessage is non-empty constant text with no internal IPs or paths
        foreach (DiagnosticCode code in Enum.GetValues<DiagnosticCode>())
        {
            string msg = DiagnosticMessages.UserMessage(code);
            Assert.False(string.IsNullOrWhiteSpace(msg));
            Assert.DoesNotContain("127.0.0.1", msg, StringComparison.Ordinal);
            Assert.DoesNotContain("C:\\", msg, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static byte[] EncodeFrame(FrameType type, byte[] body)
    {
        var header = new OuterHeader
        {
            Type = type,
            Channel = type is FrameType.Handshake or FrameType.Data ? "ch-probe-1234567" : null,
            Id = type is FrameType.Handshake or FrameType.Data ? "AAAAAAAAAAAAAAAA" : null,
        };
        Assert.True(FrameCodec.TryEncode(header, body, FrameCodecOptions.Default, out byte[]? encoded, out _));
        return encoded!;
    }

    private static async Task<string?> SendRawAndReadCloseDescriptionAsync(Uri uri, byte[] payload, WebSocketMessageType type)
    {
        using var ws = new ClientWebSocket();
        await ws.ConnectAsync(uri, CancellationToken.None);
        await ws.SendAsync(payload, type, endOfMessage: true, CancellationToken.None);

        byte[] buf = new byte[256];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try
        {
            WebSocketReceiveResult res = await ws.ReceiveAsync(buf, cts.Token);
            if (res.MessageType == WebSocketMessageType.Close)
            {
                return ws.CloseStatusDescription;
            }

            return null;
        }
        catch (WebSocketException)
        {
            return ws.CloseStatusDescription;
        }
    }
}


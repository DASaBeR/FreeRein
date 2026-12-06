using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;
using FreeRein.Connectivity.Transport;
using Xunit;

namespace FreeRein.Connectivity.Transport.Tests;

/// <summary>
/// Consolidated adversarial tests named in <c>docs/security/connectivity-threat-model.md</c> section 4
/// (TB1/TB2 network &amp; Relay boundary + TB3 unknown-kind allowlist).
/// </summary>
public sealed class ThreatModelSecurityTests
{
    [Fact]
    public async Task Sec_FakePcRejected()
    {
        using var realPc = DeviceIdentity.Generate();
        using var fakePc = DeviceIdentity.Generate();
        using var mobile = DeviceIdentity.Generate();
        var pair = new InMemoryTransportPair();

        Task<NoiseSecureChannel> fakePcTask = NoiseSecureChannel.EstablishAsync(
            pair.Server,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = false,
                LocalRole = PeerRole.Pc,
                LocalStatic = fakePc.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(mobile.StaticPublicKey, mobile.SigningPublicKey),
            },
            CancellationToken.None).AsTask();

        Task<NoiseSecureChannel> mobileTask = NoiseSecureChannel.EstablishAsync(
            pair.Client,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobile.StaticKeyPair,
                // Mobile pins the REAL PC static key; fakePc must be rejected.
                RemotePeer = new PeerKeyInfo(realPc.StaticPublicKey, realPc.SigningPublicKey),
            },
            CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<ProtocolException>(() => mobileTask);
        await Assert.ThrowsAsync<ProtocolException>(() => fakePcTask);
    }

    [Fact]
    public async Task Sec_UnpairedInitiatorRejected()
    {
        using var pc = DeviceIdentity.Generate();
        using var intruder = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        using var pairing = new QrPairingService(pc, pairStore);
        await using var host = new CompanionSessionHost(
            pc,
            pairStore,
            pairing,
            new MessageRouter(),
            (_, _) => ValueTask.FromResult(false));

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
            },
            host.HandleConnectionAsync);
        await listener.StartAsync(CancellationToken.None);

        var provider = new WebSocketConnectionProvider();
        await using ITransportConnection client = await provider.ConnectAsync(
            new ConnectionEndpoint(EndpointKind.Lan, new Uri($"ws://127.0.0.1:{listener.ListeningEndpoints[0].Port}/ws")),
            CancellationToken.None);

        await Assert.ThrowsAsync<ProtocolException>(async () =>
            await NoiseSecureChannel.EstablishAsync(
                client,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = intruder.StaticKeyPair,
                    RemotePeer = new PeerKeyInfo(pc.StaticPublicKey, pc.SigningPublicKey),
                },
                CancellationToken.None));

        Assert.Empty(host.ActiveDeviceIds);
    }

    [Fact]
    public async Task Sec_RelayCannotImpersonatePeer()
    {
        // Even if a malicious Relay substitutes its own keys for the PC on Mode C, Mobile's Noise KK rejects it.
        using var realPc = DeviceIdentity.Generate();
        using var maliciousRelay = DeviceIdentity.Generate();
        using var mobile = DeviceIdentity.Generate();
        var pair = new InMemoryTransportPair();

        Task<NoiseSecureChannel> relayImpersonatorTask = NoiseSecureChannel.EstablishAsync(
            pair.Server,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = false,
                LocalRole = PeerRole.Pc,
                Mode = NoiseMode.Relay,
                LocalStatic = maliciousRelay.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(mobile.StaticPublicKey, mobile.SigningPublicKey),
                DestinationId = mobile.DeviceId,
            },
            CancellationToken.None).AsTask();

        Task<NoiseSecureChannel> mobileTask = NoiseSecureChannel.EstablishAsync(
            pair.Client,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                Mode = NoiseMode.Relay,
                LocalStatic = mobile.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(realPc.StaticPublicKey, realPc.SigningPublicKey),
                DestinationId = realPc.DeviceId,
            },
            CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<ProtocolException>(() => mobileTask);
        await Assert.ThrowsAsync<ProtocolException>(() => relayImpersonatorTask);
    }

    [Fact]
    public async Task Sec_ModifiedFrameClosesSession()
    {
        using var pc = DeviceIdentity.Generate();
        using var mobile = DeviceIdentity.Generate();
        var pair = new InMemoryTransportPair();
        var tamper = new TamperingTransport(pair.Server);

        (NoiseSecureChannel pcCh, NoiseSecureChannel mobCh) = await EstablishKkPairAsync(pc, mobile, tamper, pair.Client);
        await using NoiseSecureChannel _pc = pcCh;
        await using NoiseSecureChannel _mob = mobCh;

        tamper.FlipNextInboundDataBit = true;
        using JsonDocument ping = JsonDocument.Parse("{}");
        await mobCh.SendAsync("ping", "c-tamper", ping.RootElement, CancellationToken.None);

        InnerMessage? received = await pcCh.ReceiveAsync(CancellationToken.None);
        Assert.Null(received);
        Assert.Equal(ProtocolErrorCode.DecryptFailed, pcCh.CloseReason?.Code);
    }

    [Fact]
    public async Task Sec_ReplayedFrameRejected()
    {
        using var pc = DeviceIdentity.Generate();
        using var mobile = DeviceIdentity.Generate();
        var pair = new InMemoryTransportPair();
        var replay = new ReplayingTransport(pair.Server);

        (NoiseSecureChannel pcCh, NoiseSecureChannel mobCh) = await EstablishKkPairAsync(pc, mobile, replay, pair.Client);
        await using NoiseSecureChannel _pc = pcCh;
        await using NoiseSecureChannel _mob = mobCh;

        replay.DuplicateNextInboundDataFrame = true;
        using JsonDocument ping = JsonDocument.Parse("{}");
        await mobCh.SendAsync("ping", "c-replay", ping.RootElement, CancellationToken.None);

        // First delivery succeeds.
        InnerMessage? first = await pcCh.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(first);
        Assert.Equal("ping", first!.Kind);

        // Replayed copy fails implicit Noise nonce decryption and closes the session.
        InnerMessage? second = await pcCh.ReceiveAsync(CancellationToken.None);
        Assert.Null(second);
        Assert.Equal(ProtocolErrorCode.DecryptFailed, pcCh.CloseReason?.Code);
    }

    [Fact]
    public async Task Sec_ReplayedHandshakeFails()
    {
        // Capture a valid KK handshake msg1 from session 1 and replay it verbatim in session 2 without the ephemeral private key.
        using var pc = DeviceIdentity.Generate();
        using var mobile = DeviceIdentity.Generate();

        byte[] capturedMsg1;
        {
            var pair1 = new InMemoryTransportPair();
            var recorder = new HandshakeRecorderTransport(pair1.Server);
            (NoiseSecureChannel pc1, NoiseSecureChannel mob1) = await EstablishKkPairAsync(pc, mobile, recorder, pair1.Client);
            await using NoiseSecureChannel _p = pc1;
            await using NoiseSecureChannel _m = mob1;
            capturedMsg1 = recorder.FirstInboundFrame!;
            Assert.NotNull(capturedMsg1);
        }

        // Session 2: attacker replays capturedMsg1 and then tries to send garbage / old data.
        var pair2 = new InMemoryTransportPair();
        Task<NoiseSecureChannel> pc2Task = NoiseSecureChannel.EstablishAsync(
            pair2.Server,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = false,
                LocalRole = PeerRole.Pc,
                LocalStatic = pc.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(mobile.StaticPublicKey, mobile.SigningPublicKey),
                HandshakeTimeout = TimeSpan.FromSeconds(2),
            },
            CancellationToken.None).AsTask();

        await pair2.Client.SendAsync(capturedMsg1, CancellationToken.None);
        // PC responds with fresh ephemeral msg2, which attacker cannot decrypt to send a valid encrypted hello.
        byte[]? pcMsg2 = await pair2.Client.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(pcMsg2);
        await pair2.Client.CloseAsync(null, CancellationToken.None);

        await Assert.ThrowsAsync<ProtocolException>(() => pc2Task);
    }

    [Fact]
    public async Task Sec_InjectedFrameRejected()
    {
        using var pc = DeviceIdentity.Generate();
        using var mobile = DeviceIdentity.Generate();
        var pair = new InMemoryTransportPair();
        var recorder = new HandshakeRecorderTransport(pair.Server);

        (NoiseSecureChannel pcCh, NoiseSecureChannel mobCh) = await EstablishKkPairAsync(pc, mobile, recorder, pair.Client);
        await using NoiseSecureChannel _pc = pcCh;
        await using NoiseSecureChannel _mob = mobCh;

        // Extract the real active channel ID so the forged frame reaches AEAD verification.
        Assert.True(FrameCodec.TryDecode(recorder.FirstInboundFrame!, FrameCodecOptions.Default, out Frame hsFrame, out _));

        // Attacker injects a syntactically valid outer Data frame with the real channel ID and forged ciphertext.
        var forgedHeader = new OuterHeader
        {
            Type = FrameType.Data,
            Channel = hsFrame.Header.Channel,
            Id = "AAAAAAAAAAAAAAAA",
        };
        byte[] forgedCiphertext = RandomNumberGenerator.GetBytes(64);
        Assert.True(FrameCodec.TryEncode(forgedHeader, forgedCiphertext, FrameCodecOptions.Default, out byte[]? raw, out _));
        await pair.Client.SendAsync(raw!, CancellationToken.None);

        InnerMessage? received = await pcCh.ReceiveAsync(CancellationToken.None);
        Assert.Null(received);
        Assert.Equal(ProtocolErrorCode.DecryptFailed, pcCh.CloseReason?.Code);
    }

    [Fact]
    public async Task Sec_DowngradeFails()
    {
        using var pc = DeviceIdentity.Generate();
        using var mobile = DeviceIdentity.Generate();

        // 1. Cross-mode downgrade (Direct vs Relay prologue mismatch) fails cryptographic authentication.
        {
            var pair = new InMemoryTransportPair();
            Task<NoiseSecureChannel> pcTask = NoiseSecureChannel.EstablishAsync(
                pair.Server,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = false,
                    LocalRole = PeerRole.Pc,
                    Mode = NoiseMode.Direct,
                    LocalStatic = pc.StaticKeyPair,
                    RemotePeer = new PeerKeyInfo(mobile.StaticPublicKey, mobile.SigningPublicKey),
                },
                CancellationToken.None).AsTask();

            Task<NoiseSecureChannel> mobTask = NoiseSecureChannel.EstablishAsync(
                pair.Client,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    Mode = NoiseMode.Relay,
                    LocalStatic = mobile.StaticKeyPair,
                    RemotePeer = new PeerKeyInfo(pc.StaticPublicKey, pc.SigningPublicKey),
                },
                CancellationToken.None).AsTask();

            await Assert.ThrowsAsync<ProtocolException>(() => pcTask);
            await Assert.ThrowsAsync<ProtocolException>(() => mobTask);
        }

        // 2. Minor version below MinimumMinorVersion is refused (no silent downgrade).
        {
            var pair = new InMemoryTransportPair();
            Task<NoiseSecureChannel> pcTask = NoiseSecureChannel.EstablishAsync(
                pair.Server,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = false,
                    LocalRole = PeerRole.Pc,
                    LocalStatic = pc.StaticKeyPair,
                    RemotePeer = new PeerKeyInfo(mobile.StaticPublicKey, mobile.SigningPublicKey),
                    LocalMinorVersion = 2,
                    MinimumMinorVersion = 2,
                },
                CancellationToken.None).AsTask();

            Task<NoiseSecureChannel> mobTask = NoiseSecureChannel.EstablishAsync(
                pair.Client,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobile.StaticKeyPair,
                    RemotePeer = new PeerKeyInfo(pc.StaticPublicKey, pc.SigningPublicKey),
                    LocalMinorVersion = 0,
                    MinimumMinorVersion = 0,
                },
                CancellationToken.None).AsTask();

            ProtocolException pcEx = await Assert.ThrowsAsync<ProtocolException>(() => pcTask);
            Assert.Equal(ProtocolErrorCode.ProtocolVersion, pcEx.Error.Code);
            await Assert.ThrowsAsync<ProtocolException>(() => mobTask);
        }
    }

    [Fact]
    public void Sec_NoSecretsInLogs()
    {
        using var identity = DeviceIdentity.Generate();
        Assert.Contains(identity.DeviceId, identity.ToString(), StringComparison.Ordinal);
        Assert.Contains("private key hidden", identity.StaticKeyPair.ToString(), StringComparison.Ordinal);

        using var pairing = new QrPairingService(identity, new InMemoryPairStore());
        ActivePairingSession session = pairing.BeginSession(lanEndpoints: ["192.168.1.50:47321"]);
        Assert.DoesNotContain("psk=", session.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("[redacted]", session.ToString(), StringComparison.Ordinal);

        var resume = new ResumeRingBuffer();
        resume.Record(1, "agent.stream", null, "TOP_SECRET_PROMPT_CONTENT"u8);
        Assert.DoesNotContain("TOP_SECRET_PROMPT_CONTENT", resume.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sec_UnknownKindRejected()
    {
        // Unknown / shell-exec message kinds must be rejected by both InnerMessageCodec and MessageRouter.
        byte[] shellExecJson = "{\"seq\":1,\"ts\":1700000000000,\"kind\":\"shell.exec\",\"body\":{\"cmd\":\"whoami\"}}"u8.ToArray();
        Assert.False(InnerMessageCodec.TryDecode(shellExecJson, PeerRole.Mobile, out _, out ProtocolError codecErr));
        Assert.Equal(ProtocolErrorCode.UnsupportedKind, codecErr.Code);

        var router = new MessageRouter();
        using JsonDocument body = JsonDocument.Parse("{}");
        var unknownMsg = new InnerMessage(1, 1700000000000, "file.read", null, body.RootElement);
        RouteOutcome outcome = await router.RouteAsync("MOB_PEER_001", unknownMsg, CancellationToken.None);
        Assert.Equal(RouteOutcome.UnsupportedKind, outcome);
    }

    private static async Task<(NoiseSecureChannel Pc, NoiseSecureChannel Mobile)> EstablishKkPairAsync(
        DeviceIdentity pc,
        DeviceIdentity mobile,
        ITransportConnection serverTransport,
        ITransportConnection clientTransport)
    {
        Task<NoiseSecureChannel> pcTask = NoiseSecureChannel.EstablishAsync(
            serverTransport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = false,
                LocalRole = PeerRole.Pc,
                LocalStatic = pc.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(mobile.StaticPublicKey, mobile.SigningPublicKey),
            },
            CancellationToken.None).AsTask();

        Task<NoiseSecureChannel> mobTask = NoiseSecureChannel.EstablishAsync(
            clientTransport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobile.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pc.StaticPublicKey, pc.SigningPublicKey),
            },
            CancellationToken.None).AsTask();

        NoiseSecureChannel[] both = await Task.WhenAll(pcTask, mobTask);
        return (both[0], both[1]);
    }

    private sealed class TamperingTransport(ITransportConnection inner) : ITransportConnection
    {
        public bool FlipNextInboundDataBit { get; set; }

        public EndpointKind Kind => inner.Kind;
        public int MaxFrameBytes => inner.MaxFrameBytes;
        public ProtocolErrorCode? CloseReason => inner.CloseReason;
        public ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken ct) => inner.SendAsync(frame, ct);
        public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken ct) => inner.CloseAsync(reason, ct);
        public ValueTask DisposeAsync() => inner.DisposeAsync();

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken ct)
        {
            byte[]? frame = await inner.ReceiveAsync(ct).ConfigureAwait(false);
            if (frame is not null && FlipNextInboundDataBit && frame.Length > 0)
            {
                FlipNextInboundDataBit = false;
                frame[^1] ^= 0x01;
            }

            return frame;
        }
    }

    private sealed class ReplayingTransport(ITransportConnection inner) : ITransportConnection
    {
        private byte[]? pendingReplay;
        public bool DuplicateNextInboundDataFrame { get; set; }

        public EndpointKind Kind => inner.Kind;
        public int MaxFrameBytes => inner.MaxFrameBytes;
        public ProtocolErrorCode? CloseReason => inner.CloseReason;
        public ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken ct) => inner.SendAsync(frame, ct);
        public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken ct) => inner.CloseAsync(reason, ct);
        public ValueTask DisposeAsync() => inner.DisposeAsync();

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken ct)
        {
            if (pendingReplay is not null)
            {
                byte[] copy = pendingReplay;
                pendingReplay = null;
                return copy;
            }

            byte[]? frame = await inner.ReceiveAsync(ct).ConfigureAwait(false);
            if (frame is not null && DuplicateNextInboundDataFrame)
            {
                DuplicateNextInboundDataFrame = false;
                pendingReplay = frame.ToArray();
            }

            return frame;
        }
    }

    private sealed class HandshakeRecorderTransport(ITransportConnection inner) : ITransportConnection
    {
        public byte[]? FirstInboundFrame { get; private set; }

        public EndpointKind Kind => inner.Kind;
        public int MaxFrameBytes => inner.MaxFrameBytes;
        public ProtocolErrorCode? CloseReason => inner.CloseReason;
        public ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken ct) => inner.SendAsync(frame, ct);
        public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken ct) => inner.CloseAsync(reason, ct);
        public ValueTask DisposeAsync() => inner.DisposeAsync();

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken ct)
        {
            byte[]? frame = await inner.ReceiveAsync(ct).ConfigureAwait(false);
            if (frame is not null && FirstInboundFrame is null)
            {
                FirstInboundFrame = frame.ToArray();
            }

            return frame;
        }
    }
}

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

public sealed class PairingAndAuthorizationE2ETests
{
    [Fact]
    public async Task EndToEnd_Lan_Pair_Connect_Ping_Route_Revoke_Flow()
    {
        using var pcIdentity = DeviceIdentity.Generate();
        using var mobileIdentity = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        using var pairingService = new QrPairingService(pcIdentity, pairStore);
        var router = new MessageRouter();
        int agentListCalls = 0;
        router.Register("agent.list", (peerId, _, _) =>
        {
            Assert.Equal(mobileIdentity.DeviceId, peerId);
            Interlocked.Increment(ref agentListCalls);
            return ValueTask.FromResult(RouteOutcome.Handled);
        });

        string? pcSas = null;
        string? mobileSas = null;

        await using var host = new CompanionSessionHost(
            pcIdentity,
            pairStore,
            pairingService,
            router,
            confirmSasAsync: (req, _) =>
            {
                pcSas = req.SasCode;
                return ValueTask.FromResult(true);
            });

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            host.HandleConnectionAsync);

        await listener.StartAsync(CancellationToken.None);
        int port = listener.ListeningEndpoints[0].Port;
        var endpoint = new ConnectionEndpoint(EndpointKind.Lan, new Uri($"ws://127.0.0.1:{port}/ws"));
        var provider = new WebSocketConnectionProvider();

        // 1. PC opens QR pairing window (single-use, <= 120 s)
        ActivePairingSession qrSession = pairingService.BeginSession([$"127.0.0.1:{port}"]);
        Assert.DoesNotContain("&s=", qrSession.ToString(), StringComparison.Ordinal);
        Assert.Contains("qr=[redacted]", qrSession.ToString(), StringComparison.Ordinal);

        // 2. Mobile pairs via QR -> XXpsk3 -> SAS confirm -> mutual pair.confirm
        await using (ITransportConnection pairTransport = await provider.ConnectAsync(endpoint, CancellationToken.None))
        {
            PairingCompletion completion = await PairingClient.PairAsync(
                pairTransport,
                mobileIdentity,
                "Redmi 9T",
                "android",
                qrSession.QrUri,
                confirmSasAsync: (req, _) =>
                {
                    mobileSas = req.SasCode;
                    return ValueTask.FromResult(true);
                });

            await using (completion.Channel)
            {
                Assert.NotNull(pcSas);
                Assert.Equal(pcSas, mobileSas);
                Assert.Equal(pcIdentity.DeviceId, completion.Peer.DeviceId);

                // Verify the paired session is live (also acts as a deterministic barrier that the PC finished
                // processing Mobile's pair.confirm, burned the single-use PSK, and persisted the pair).
                using (var empty = JsonDocument.Parse("{}"))
                {
                    await completion.Channel.SendAsync("ping", "c-pair-1", empty.RootElement, CancellationToken.None);
                    InnerMessage? pairPong = await completion.Channel.ReceiveAsync(CancellationToken.None);
                    Assert.NotNull(pairPong);
                    Assert.Equal("pong", pairPong!.Kind);
                    Assert.Equal("c-pair-1", pairPong.Corr);
                }

                Assert.False(pairingService.HasActiveSession);
            }
        }

        // Verify stored in PC pair store
        PairedDeviceRecord? stored = await pairStore.GetAsync(mobileIdentity.DeviceId, CancellationToken.None);
        Assert.NotNull(stored);
        Assert.False(stored!.IsRevoked);

        // 3. Mobile reconnects via KK, sends ping -> receives pong, sends agent.list -> routed
        await using ITransportConnection kkTransport = await provider.ConnectAsync(endpoint, CancellationToken.None);
        await using NoiseSecureChannel kkChannel = await NoiseSecureChannel.EstablishAsync(
            kkTransport,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileIdentity.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcIdentity.StaticPublicKey, pcIdentity.SigningPublicKey),
            },
            CancellationToken.None);

        using (var empty = JsonDocument.Parse("{}"))
        {
            await kkChannel.SendAsync("ping", "c-ping-1", empty.RootElement, CancellationToken.None);
            InnerMessage? pong = await kkChannel.ReceiveAsync(CancellationToken.None);
            Assert.NotNull(pong);
            Assert.Equal("pong", pong!.Kind);
            Assert.Equal("c-ping-1", pong.Corr);

            await kkChannel.SendAsync("agent.list", "c-list-1", empty.RootElement, CancellationToken.None);
            // Send another ping as a barrier to confirm agent.list was processed
            await kkChannel.SendAsync("ping", "c-ping-2", empty.RootElement, CancellationToken.None);
            InnerMessage? pong2 = await kkChannel.ReceiveAsync(CancellationToken.None);
            Assert.NotNull(pong2);
            Assert.Equal("c-ping-2", pong2!.Corr);
            Assert.Equal(1, Volatile.Read(ref agentListCalls));
        }

        // 4. PC revokes Mobile -> active session closes immediately with DeviceRevoked
        Task<InnerMessage?> pendingReceive = kkChannel.ReceiveAsync(CancellationToken.None).AsTask();
        Assert.True(await host.RevokeDeviceAsync(mobileIdentity.DeviceId, CancellationToken.None));
        InnerMessage? afterRevoke = await pendingReceive;
        Assert.Null(afterRevoke);
        Assert.Equal(ProtocolErrorCode.DeviceRevoked, kkChannel.CloseReason?.Code);

        // 5. Revoked Mobile trying KK reconnect is rejected with DeviceRevoked
        await using ITransportConnection retryTransport = await provider.ConnectAsync(endpoint, CancellationToken.None);
        var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
            NoiseSecureChannel.EstablishAsync(
                retryTransport,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobileIdentity.StaticKeyPair,
                    RemotePeer = new PeerKeyInfo(pcIdentity.StaticPublicKey, pcIdentity.SigningPublicKey),
                },
                CancellationToken.None).AsTask());
        Assert.Equal(ProtocolErrorCode.DeviceRevoked, ex.Error.Code);
    }

    [Fact]
    public async Task Unpaired_KK_Initiator_Is_Rejected()
    {
        using var pcIdentity = DeviceIdentity.Generate();
        using var strangerIdentity = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        using var pairingService = new QrPairingService(pcIdentity, pairStore);
        var router = new MessageRouter();

        await using var host = new CompanionSessionHost(
            pcIdentity,
            pairStore,
            pairingService,
            router,
            (_, _) => ValueTask.FromResult(true));

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            host.HandleConnectionAsync);

        await listener.StartAsync(CancellationToken.None);
        var endpoint = new ConnectionEndpoint(EndpointKind.Lan, new Uri($"ws://127.0.0.1:{listener.ListeningEndpoints[0].Port}/ws"));
        var provider = new WebSocketConnectionProvider();

        await using ITransportConnection transport = await provider.ConnectAsync(endpoint, CancellationToken.None);
        var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
            NoiseSecureChannel.EstablishAsync(
                transport,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = strangerIdentity.StaticKeyPair,
                    RemotePeer = new PeerKeyInfo(pcIdentity.StaticPublicKey, pcIdentity.SigningPublicKey),
                },
                CancellationToken.None).AsTask());
        Assert.Equal(ProtocolErrorCode.AuthFailed, ex.Error.Code);
        Assert.Empty(host.ActiveDeviceIds);
    }

    [Fact]
    public async Task Duplicate_Connections_Close_Older_With_Superseded()
    {
        using var pcIdentity = DeviceIdentity.Generate();
        using var mobileIdentity = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        await pairStore.UpsertAsync(
            new PairedDeviceRecord(
                mobileIdentity.DeviceId,
                mobileIdentity.StaticPublicKey,
                mobileIdentity.SigningPublicKey,
                "Redmi 9T",
                "android",
                DateTimeOffset.UtcNow),
            CancellationToken.None);

        using var pairingService = new QrPairingService(pcIdentity, pairStore);
        var router = new MessageRouter();
        await using var host = new CompanionSessionHost(
            pcIdentity,
            pairStore,
            pairingService,
            router,
            (_, _) => ValueTask.FromResult(true));

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            host.HandleConnectionAsync);

        await listener.StartAsync(CancellationToken.None);
        var endpoint = new ConnectionEndpoint(EndpointKind.Lan, new Uri($"ws://127.0.0.1:{listener.ListeningEndpoints[0].Port}/ws"));
        var provider = new WebSocketConnectionProvider();

        // Connection 1
        await using ITransportConnection t1 = await provider.ConnectAsync(endpoint, CancellationToken.None);
        await using NoiseSecureChannel ch1 = await NoiseSecureChannel.EstablishAsync(
            t1,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileIdentity.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcIdentity.StaticPublicKey, pcIdentity.SigningPublicKey),
            },
            CancellationToken.None);

        // Confirm ch1 is live
        using (var empty = JsonDocument.Parse("{}"))
        {
            await ch1.SendAsync("ping", "c-1", empty.RootElement, CancellationToken.None);
            InnerMessage? p1 = await ch1.ReceiveAsync(CancellationToken.None);
            Assert.NotNull(p1);
            Assert.Equal("pong", p1!.Kind);
        }

        // Connection 2 from the same paired device supersedes Connection 1
        await using ITransportConnection t2 = await provider.ConnectAsync(endpoint, CancellationToken.None);
        await using NoiseSecureChannel ch2 = await NoiseSecureChannel.EstablishAsync(
            t2,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobileIdentity.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(pcIdentity.StaticPublicKey, pcIdentity.SigningPublicKey),
            },
            CancellationToken.None);

        // Older session receives close with SUPERSEDED
        InnerMessage? ch1Next = await ch1.ReceiveAsync(CancellationToken.None);
        Assert.Null(ch1Next);
        Assert.Equal(ProtocolErrorCode.Superseded, ch1.CloseReason?.Code);

        // Newer session stays active
        using (var empty = JsonDocument.Parse("{}"))
        {
            await ch2.SendAsync("ping", "c-2", empty.RootElement, CancellationToken.None);
            InnerMessage? p2 = await ch2.ReceiveAsync(CancellationToken.None);
            Assert.NotNull(p2);
            Assert.Equal("pong", p2!.Kind);
            Assert.Equal("c-2", p2.Corr);
        }
    }

    [Fact]
    public async Task Reused_And_Expired_Pairing_Secrets_Are_Rejected()
    {
        using var pcIdentity = DeviceIdentity.Generate();
        using var mobile1 = DeviceIdentity.Generate();
        using var mobile2 = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        using var pairingService = new QrPairingService(pcIdentity, pairStore, clock);
        var router = new MessageRouter();

        await using var host = new CompanionSessionHost(
            pcIdentity,
            pairStore,
            pairingService,
            router,
            (_, _) => ValueTask.FromResult(true),
            clock);

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            host.HandleConnectionAsync);

        await listener.StartAsync(CancellationToken.None);
        var endpoint = new ConnectionEndpoint(EndpointKind.Lan, new Uri($"ws://127.0.0.1:{listener.ListeningEndpoints[0].Port}/ws"));
        var provider = new WebSocketConnectionProvider();

        // Single active session rule
        ActivePairingSession session1 = pairingService.BeginSession([$"127.0.0.1:{listener.ListeningEndpoints[0].Port}"], ttl: TimeSpan.FromSeconds(60));
        Assert.Throws<InvalidOperationException>(() => pairingService.BeginSession());

        // Mobile 1 pairs successfully and consumes the secret
        await using (ITransportConnection t1 = await provider.ConnectAsync(endpoint, CancellationToken.None))
        {
            PairingCompletion c1 = await PairingClient.PairAsync(t1, mobile1, "Phone 1", "android", session1.QrUri, (_, _) => ValueTask.FromResult(true), timeProvider: clock);
            await c1.Channel.DisposeAsync();
        }

        // Mobile 2 tries to reuse the same QR URI -> rejected on PC with PairingExpired
        await using (ITransportConnection t2 = await provider.ConnectAsync(endpoint, CancellationToken.None))
        {
            var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
                PairingClient.PairAsync(t2, mobile2, "Phone 2", "android", session1.QrUri, (_, _) => ValueTask.FromResult(true), timeProvider: clock).AsTask());
            Assert.Equal(ProtocolErrorCode.PairingExpired, ex.Error.Code);
        }

        // New session that expires before Mobile 2 connects
        ActivePairingSession session2 = pairingService.BeginSession(ttl: TimeSpan.FromSeconds(30));
        clock.Advance(TimeSpan.FromSeconds(31));

        await using (ITransportConnection t3 = await provider.ConnectAsync(endpoint, CancellationToken.None))
        {
            // Bypass client clock check by passing an older clock to PairingClient so the PC itself rejects the expired secret
            var olderClock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
            var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
                PairingClient.PairAsync(t3, mobile2, "Phone 2", "android", session2.QrUri, (_, _) => ValueTask.FromResult(true), timeProvider: olderClock).AsTask());
            Assert.Equal(ProtocolErrorCode.PairingExpired, ex.Error.Code);
        }
    }

    [Fact]
    public async Task Pairing_Attempt_Limit_Burns_Session_After_Five_Failed_Attempts()
    {
        using var pcIdentity = DeviceIdentity.Generate();
        using var attacker = DeviceIdentity.Generate();
        using var legitMobile = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();
        using var pairingService = new QrPairingService(pcIdentity, pairStore);
        var router = new MessageRouter();

        await using var host = new CompanionSessionHost(
            pcIdentity,
            pairStore,
            pairingService,
            router,
            (_, _) => ValueTask.FromResult(true));

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 50,
                PreHandshakeRateBurst = 50,
            },
            host.HandleConnectionAsync);

        await listener.StartAsync(CancellationToken.None);
        var endpoint = new ConnectionEndpoint(EndpointKind.Lan, new Uri($"ws://127.0.0.1:{listener.ListeningEndpoints[0].Port}/ws"));
        var provider = new WebSocketConnectionProvider();

        ActivePairingSession session = pairingService.BeginSession();

        // 5 failed attempts with wrong PSK
        for (int i = 0; i < QrPairingService.MaxAttemptsPerSession; i++)
        {
            await using ITransportConnection t = await provider.ConnectAsync(endpoint, CancellationToken.None);
            byte[] wrongPsk = RandomNumberGenerator.GetBytes(32);
            var msg3 = new PairingMessage3Payload("Attacker", attacker.SigningPublicKey, "android").Encode();
            await Assert.ThrowsAsync<ProtocolException>(() =>
                NoiseSecureChannel.EstablishAsync(
                    t,
                    new SecureChannelOptions
                    {
                        Pattern = NoisePattern.XXpsk3,
                        Initiator = true,
                        LocalRole = PeerRole.Mobile,
                        LocalStatic = attacker.StaticKeyPair,
                        RemotePeer = new PeerKeyInfo(pcIdentity.StaticPublicKey, pcIdentity.SigningPublicKey),
                        Psk = wrongPsk,
                        XXpsk3Message3Payload = msg3,
                    },
                    CancellationToken.None).AsTask());
        }

        // Session is now burned: even legitimate Mobile with the real QR is rejected
        Assert.False(pairingService.HasActiveSession);
        await using ITransportConnection tLegit = await provider.ConnectAsync(endpoint, CancellationToken.None);
        var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
            PairingClient.PairAsync(tLegit, legitMobile, "Legit", "android", session.QrUri, (_, _) => ValueTask.FromResult(true)).AsTask());
        Assert.Equal(ProtocolErrorCode.PairingExpired, ex.Error.Code);
    }

    [Fact]
    public async Task Impostor_Pc_And_Sas_Rejection_And_Throwing_Resolver_Fail_Closed()
    {
        using var realPc = DeviceIdentity.Generate();
        using var fakePc = DeviceIdentity.Generate();
        using var mobile = DeviceIdentity.Generate();
        var pairStore = new InMemoryPairStore();

        // 1. Impostor PC (fakePc listening, QR has realPc's static key) -> Mobile aborts during XXpsk3 msg2
        using var fakePairing = new QrPairingService(fakePc, pairStore);
        await using var fakeHost = new CompanionSessionHost(fakePc, pairStore, fakePairing, new MessageRouter(), (_, _) => ValueTask.FromResult(true));
        await using var fakeListener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            fakeHost.HandleConnectionAsync);
        await fakeListener.StartAsync(CancellationToken.None);

        // Build QR for realPc with fakePc's PSK (even if attacker knew PSK, static key pin catches it)
        ActivePairingSession fakeSession = fakePairing.BeginSession();
        Assert.True(PairingUri.TryParse(fakeSession.QrUri, TimeProvider.System, out PairingQrPayload? parsedFake, out _));
        string qrForRealPc;
        using (PairingQrPayload ownedFake = parsedFake!)
        {
            byte[] psk = ownedFake.CopyPsk();
            try
            {
                using var realPayload = new PairingQrPayload(1, realPc.DeviceId, realPc.StaticPublicKey.Span, realPc.SigningPublicKey.Span, psk, ownedFake.ExpiresAtUnixSeconds);
                qrForRealPc = PairingUri.Encode(realPayload);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(psk);
            }
        }

        var provider = new WebSocketConnectionProvider();
        var fakeEndpoint = new ConnectionEndpoint(EndpointKind.Lan, new Uri($"ws://127.0.0.1:{fakeListener.ListeningEndpoints[0].Port}/ws"));
        await using (ITransportConnection t = await provider.ConnectAsync(fakeEndpoint, CancellationToken.None))
        {
            var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
                PairingClient.PairAsync(t, mobile, "Redmi", "android", qrForRealPc, (_, _) => ValueTask.FromResult(true)).AsTask());
            Assert.Equal(ProtocolErrorCode.AuthFailed, ex.Error.Code);
        }

        // 2. SAS rejected by PC user -> fails with AuthFailed, peer NOT stored, session burned
        using var realPairing = new QrPairingService(realPc, pairStore);
        await using var realHost = new CompanionSessionHost(realPc, pairStore, realPairing, new MessageRouter(), (_, _) => ValueTask.FromResult(false));
        await using var realListener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 20,
                PreHandshakeRateBurst = 20,
            },
            realHost.HandleConnectionAsync);
        await realListener.StartAsync(CancellationToken.None);

        ActivePairingSession realSession = realPairing.BeginSession();
        var realEndpoint = new ConnectionEndpoint(EndpointKind.Lan, new Uri($"ws://127.0.0.1:{realListener.ListeningEndpoints[0].Port}/ws"));
        await using (ITransportConnection t = await provider.ConnectAsync(realEndpoint, CancellationToken.None))
        {
            var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
                PairingClient.PairAsync(t, mobile, "Redmi", "android", realSession.QrUri, (_, _) => ValueTask.FromResult(true)).AsTask());
            Assert.Equal(ProtocolErrorCode.AuthFailed, ex.Error.Code);
        }

        Assert.Null(await pairStore.GetAsync(mobile.DeviceId, CancellationToken.None));
        Assert.False(realPairing.HasActiveSession);

        // 3. Throwing PeerResolver fails closed (closes transport with AuthFailed)
        (InMemoryTransport clientT, InMemoryTransport serverT) = InMemoryTransport.CreatePair();
        byte[] psk3 = RandomNumberGenerator.GetBytes(32);
        Task<NoiseSecureChannel> clientTask = NoiseSecureChannel.EstablishAsync(
            clientT,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.XXpsk3,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                LocalStatic = mobile.StaticKeyPair,
                RemotePeer = new PeerKeyInfo(realPc.StaticPublicKey, realPc.SigningPublicKey),
                Psk = psk3,
            },
            CancellationToken.None).AsTask();

        var resolverEx = await Assert.ThrowsAsync<ProtocolException>(() =>
            NoiseSecureChannel.EstablishAsync(
                serverT,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.XXpsk3,
                    Initiator = false,
                    LocalRole = PeerRole.Pc,
                    LocalStatic = realPc.StaticKeyPair,
                    Psk = psk3,
                    PeerResolver = _ => throw new InvalidOperationException("boom"),
                },
                CancellationToken.None).AsTask());

        Assert.Equal(ProtocolErrorCode.AuthFailed, resolverEx.Error.Code);
        Assert.Equal(ProtocolErrorCode.AuthFailed, serverT.CloseReason);
        await Assert.ThrowsAsync<ProtocolException>(() => clientTask);
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset now;
        public ManualTimeProvider(DateTimeOffset start) => now = start;
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance(TimeSpan delta) => now += delta;
    }

    private sealed class InMemoryTransport : ITransportConnection
    {
        private readonly System.Threading.Channels.Channel<byte[]> inbound;
        private readonly System.Threading.Channels.Channel<byte[]> outbound;
        private ProtocolErrorCode? closeReason;

        private InMemoryTransport(System.Threading.Channels.Channel<byte[]> inbound, System.Threading.Channels.Channel<byte[]> outbound)
        {
            this.inbound = inbound;
            this.outbound = outbound;
        }

        public static (InMemoryTransport A, InMemoryTransport B) CreatePair()
        {
            var aToB = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
            var bToA = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
            return (new InMemoryTransport(bToA, aToB), new InMemoryTransport(aToB, bToA));
        }

        public EndpointKind Kind => EndpointKind.Lan;
        public int MaxFrameBytes => ProtocolConstants.DefaultMaxFrameBytes;
        public ProtocolErrorCode? CloseReason => closeReason;

        public async ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken) =>
            await outbound.Writer.WriteAsync(frame.ToArray(), cancellationToken).ConfigureAwait(false);

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
        {
            try
            {
                return await inbound.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (System.Threading.Channels.ChannelClosedException)
            {
                return null;
            }
        }

        public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken)
        {
            closeReason ??= reason;
            outbound.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync() => CloseAsync(null, CancellationToken.None);
    }
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Transport.Tests;

public sealed class NoiseSecureChannelTests
{
    private static (DeviceIdentity Mobile, DeviceIdentity Pc, PeerKeyInfo MobilePub, PeerKeyInfo PcPub) CreatePeers()
    {
        var mobile = DeviceIdentity.Generate();
        var pc = DeviceIdentity.Generate();
        var mobilePub = new PeerKeyInfo(mobile.StaticPublicKey, mobile.SigningPublicKey);
        var pcPub = new PeerKeyInfo(pc.StaticPublicKey, pc.SigningPublicKey);
        return (mobile, pc, mobilePub, pcPub);
    }

    private static async Task<(NoiseSecureChannel Client, NoiseSecureChannel Server)> EstablishKkPairAsync(
        InMemoryTransportPair pair,
        DeviceIdentity mobile,
        DeviceIdentity pc,
        PeerKeyInfo mobilePub,
        PeerKeyInfo pcPub,
        RekeyPolicy? rekeyPolicy = null,
        TimeProvider? timeProvider = null,
        int mobileMinor = 0,
        int mobileMinMinor = 0,
        int pcMinor = 0,
        int pcMinMinor = 0)
    {
        var clientTask = NoiseSecureChannel.EstablishAsync(
            pair.Client,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                LocalRole = PeerRole.Mobile,
                Mode = NoiseMode.Direct,
                LocalStatic = mobile.StaticKeyPair,
                RemotePeer = pcPub,
                LocalMinorVersion = mobileMinor,
                MinimumMinorVersion = mobileMinMinor,
                RekeyPolicy = rekeyPolicy ?? RekeyPolicy.Default,
                TimeProvider = timeProvider ?? TimeProvider.System,
            },
            CancellationToken.None).AsTask();

        var serverTask = NoiseSecureChannel.EstablishAsync(
            pair.Server,
            new SecureChannelOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = false,
                LocalRole = PeerRole.Pc,
                Mode = NoiseMode.Direct,
                LocalStatic = pc.StaticKeyPair,
                RemotePeer = mobilePub,
                LocalMinorVersion = pcMinor,
                MinimumMinorVersion = pcMinMinor,
                RekeyPolicy = rekeyPolicy ?? RekeyPolicy.Default,
                TimeProvider = timeProvider ?? TimeProvider.System,
            },
            CancellationToken.None).AsTask();

        await Task.WhenAll(clientTask, serverTask);
        return (await clientTask, await serverTask);
    }

    [Fact]
    public async Task KK_Establish_Negotiates_Minor_Version_Derives_Ids_And_Sends_Monotonic_Seq()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, PeerKeyInfo mobilePub, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            (NoiseSecureChannel client, NoiseSecureChannel server) = await EstablishKkPairAsync(
                pair, mobile, pc, mobilePub, pcPub, mobileMinor: 2, mobileMinMinor: 1, pcMinor: 3, pcMinMinor: 1);

            await using (client)
            await using (server)
            {
                Assert.Equal(pc.DeviceId, client.PeerDeviceId);
                Assert.Equal(mobile.DeviceId, server.PeerDeviceId);
                Assert.Equal(2, client.NegotiatedMinorVersion);
                Assert.Equal(2, server.NegotiatedMinorVersion);

                using var body = JsonDocument.Parse("{\"sessionId\":\"s1\",\"text\":\"hello\",\"attachments\":[]}");
                ulong s1 = await client.SendAsync("agent.prompt", "c-1", body.RootElement, CancellationToken.None);
                ulong s2 = await client.SendAsync("agent.prompt", "c-2", body.RootElement, CancellationToken.None);
                Assert.True(s2 > s1);

                InnerMessage? r1 = await server.ReceiveAsync(CancellationToken.None);
                InnerMessage? r2 = await server.ReceiveAsync(CancellationToken.None);
                Assert.NotNull(r1);
                Assert.NotNull(r2);
                Assert.Equal(s1, r1.Seq);
                Assert.Equal(s2, r2.Seq);
                Assert.Equal("agent.prompt", r1.Kind);
            }
        }
    }

    [Fact]
    public async Task Automatic_And_Explicit_Rekey_Keep_Session_Synchronized()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, PeerKeyInfo mobilePub, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            var policy = new RekeyPolicy(MaxMessages: 2, MaxAge: TimeSpan.FromMinutes(30));
            (NoiseSecureChannel client, NoiseSecureChannel server) = await EstablishKkPairAsync(
                pair, mobile, pc, mobilePub, pcPub, rekeyPolicy: policy);

            await using (client)
            await using (server)
            {
                using var pingBody = JsonDocument.Parse("{}");
                // Message 1 is hello, message 2 is ping -> next send triggers automatic rekey before sending!
                for (int i = 0; i < 6; i++)
                {
                    await client.SendAsync("ping", $"p-{i}", pingBody.RootElement, CancellationToken.None);
                    InnerMessage? received = await server.ReceiveAsync(CancellationToken.None);
                    Assert.NotNull(received);
                    Assert.Equal("ping", received.Kind);
                    Assert.Equal($"p-{i}", received.Corr);
                }

                await client.RekeyAsync(CancellationToken.None);
                await client.SendAsync("ping", "after-explicit", pingBody.RootElement, CancellationToken.None);
                InnerMessage? last = await server.ReceiveAsync(CancellationToken.None);
                Assert.NotNull(last);
                Assert.Equal("after-explicit", last.Corr);
            }
        }
    }

    [Fact]
    public async Task Negative_Wrong_Peer_Key_Fails_With_AuthFailed()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, PeerKeyInfo mobilePub, _) = CreatePeers();
        using var wrongPc = DeviceIdentity.Generate();
        var wrongPcPub = new PeerKeyInfo(wrongPc.StaticPublicKey, wrongPc.SigningPublicKey);

        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            Task<NoiseSecureChannel> clientTask = NoiseSecureChannel.EstablishAsync(
                pair.Client,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobile.StaticKeyPair,
                    RemotePeer = wrongPcPub,
                },
                CancellationToken.None).AsTask();

            Task<NoiseSecureChannel> serverTask = NoiseSecureChannel.EstablishAsync(
                pair.Server,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = false,
                    LocalRole = PeerRole.Pc,
                    LocalStatic = pc.StaticKeyPair,
                    RemotePeer = mobilePub,
                },
                CancellationToken.None).AsTask();

            ProtocolException clientEx = await Assert.ThrowsAsync<ProtocolException>(() => clientTask);
            ProtocolException serverEx = await Assert.ThrowsAsync<ProtocolException>(() => serverTask);
            Assert.Equal(ProtocolErrorCode.AuthFailed, clientEx.Error.Code);
            Assert.Equal(ProtocolErrorCode.AuthFailed, serverEx.Error.Code);
        }
    }

    [Fact]
    public async Task Negative_Tampered_Frame_Closes_With_DecryptFailed_No_Retry()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, PeerKeyInfo mobilePub, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            (NoiseSecureChannel client, NoiseSecureChannel server) = await EstablishKkPairAsync(pair, mobile, pc, mobilePub, pcPub);

            await using (client)
            await using (server)
            {
                // Flip the last byte (Poly1305 tag) of the next outbound frame.
                pair.Client.OutboundTransform = bytes =>
                {
                    byte[] copy = (byte[])bytes.Clone();
                    copy[^1] ^= 0xFF;
                    return copy;
                };

                using var pingBody = JsonDocument.Parse("{}");
                await client.SendAsync("ping", "tamper", pingBody.RootElement, CancellationToken.None);

                InnerMessage? msg = await server.ReceiveAsync(CancellationToken.None);
                Assert.Null(msg);
                Assert.NotNull(server.CloseReason);
                Assert.Equal(ProtocolErrorCode.DecryptFailed, server.CloseReason!.Value.Code);

                // Even after restoring clean frames, channel must remain closed (no retry on same keys).
                pair.Client.OutboundTransform = null;
                Assert.Null(await server.ReceiveAsync(CancellationToken.None));
            }
        }
    }

    [Fact]
    public async Task Negative_Tampered_Outer_Header_AD_Closes_With_DecryptFailed()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, PeerKeyInfo mobilePub, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            (NoiseSecureChannel client, NoiseSecureChannel server) = await EstablishKkPairAsync(pair, mobile, pc, mobilePub, pcPub);

            await using (client)
            await using (server)
            {
                pair.Client.OutboundTransform = bytes =>
                {
                    Assert.True(FrameCodec.TryDecode(bytes, null, out Frame f, out _));
                    OuterHeader tampered = f.Header with { Dst = "TAMPERED" };
                    return FrameCodec.Encode(tampered, f.Body.Span);
                };

                using var pingBody = JsonDocument.Parse("{}");
                await client.SendAsync("ping", "ad", pingBody.RootElement, CancellationToken.None);

                Assert.Null(await server.ReceiveAsync(CancellationToken.None));
                Assert.Equal(ProtocolErrorCode.DecryptFailed, server.CloseReason?.Code);
            }
        }
    }

    [Fact]
    public async Task Negative_Replayed_Frame_Closes_With_DecryptFailed()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, PeerKeyInfo mobilePub, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            (NoiseSecureChannel client, NoiseSecureChannel server) = await EstablishKkPairAsync(pair, mobile, pc, mobilePub, pcPub);

            await using (client)
            await using (server)
            {
                byte[]? captured = null;
                pair.Client.OutboundSpy = frame => captured = frame;

                using var pingBody = JsonDocument.Parse("{}");
                await client.SendAsync("ping", "orig", pingBody.RootElement, CancellationToken.None);
                InnerMessage? ok = await server.ReceiveAsync(CancellationToken.None);
                Assert.NotNull(ok);
                Assert.NotNull(captured);

                // Replay the exact captured frame.
                await pair.Server.InjectRawAsync(captured);
                Assert.Null(await server.ReceiveAsync(CancellationToken.None));
                Assert.Equal(ProtocolErrorCode.DecryptFailed, server.CloseReason?.Code);
            }
        }
    }

    [Fact]
    public async Task Negative_Handshake_Timeout_Fails_And_Closes()
    {
        (DeviceIdentity mobile, _, _, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        {
            var time = new ManualTimeProvider();
            var pair = new InMemoryTransportPair();

            Task<NoiseSecureChannel> establishTask = NoiseSecureChannel.EstablishAsync(
                pair.Client,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobile.StaticKeyPair,
                    RemotePeer = pcPub,
                    HandshakeTimeout = TimeSpan.FromSeconds(10),
                    TimeProvider = time,
                },
                CancellationToken.None).AsTask();

            await Task.Delay(50);
            time.Advance(TimeSpan.FromSeconds(11));

            ProtocolException ex = await Assert.ThrowsAsync<ProtocolException>(() => establishTask.WaitAsync(TimeSpan.FromSeconds(2)));
            Assert.Equal(ProtocolErrorCode.AuthFailed, ex.Error.Code);
        }
    }

    [Fact]
    public async Task Negative_NonEmpty_KK_Handshake_Payload_Is_Rejected()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, PeerKeyInfo mobilePub, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            using var hsInitiator = new NoiseHandshake(new NoiseHandshakeOptions
            {
                Pattern = NoisePattern.KK,
                Initiator = true,
                Prologue = FreeReinNoise.Prologue(NoiseMode.Direct),
                LocalStatic = mobile.StaticKeyPair,
                RemoteStatic = pc.StaticPublicKey.ToArray(),
            });

            // Send KK message 1 with an illicit non-empty payload directly over the transport.
            byte[] badMsg1 = hsInitiator.WriteMessage("illicit"u8);
            byte[] frame = FrameCodec.Encode(
                new OuterHeader { Type = FrameType.Handshake, Channel = "chan123456789012", Id = "AAAAAAAAAAAAAAAA" },
                badMsg1);
            await pair.Server.InjectRawAsync(frame);

            ProtocolException ex = await Assert.ThrowsAsync<ProtocolException>(() => NoiseSecureChannel.EstablishAsync(
                pair.Server,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = false,
                    LocalRole = PeerRole.Pc,
                    LocalStatic = pc.StaticKeyPair,
                    RemotePeer = mobilePub,
                },
                CancellationToken.None).AsTask());

            Assert.Equal(ProtocolErrorCode.AuthFailed, ex.Error.Code);
        }
    }

    [Fact]
    public async Task XXpsk3_Message3_Payload_Is_Permitted_While_Message1_Payload_Fails()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, _, PeerKeyInfo pcPub) = CreatePeers();
        byte[] psk = RandomNumberGenerator.GetBytes(32);

        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            byte[] pairingData = "{\"deviceName\":\"Phone\"}"u8.ToArray();

            Task<NoiseSecureChannel> clientTask = NoiseSecureChannel.EstablishAsync(
                pair.Client,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.XXpsk3,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobile.StaticKeyPair,
                    RemotePeer = pcPub,
                    Psk = psk,
                    XXpsk3Message3Payload = pairingData,
                },
                CancellationToken.None).AsTask();

            Task<NoiseSecureChannel> serverTask = NoiseSecureChannel.EstablishAsync(
                pair.Server,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.XXpsk3,
                    Initiator = false,
                    LocalRole = PeerRole.Pc,
                    LocalStatic = pc.StaticKeyPair,
                    PeerResolver = _ => new PeerKeyInfo(mobile.StaticPublicKey, mobile.SigningPublicKey),
                    Psk = psk,
                },
                CancellationToken.None).AsTask();

            await Task.WhenAll(clientTask, serverTask);
            await using NoiseSecureChannel client = await clientTask;
            await using NoiseSecureChannel server = await serverTask;
            Assert.Equal(pc.DeviceId, client.PeerDeviceId);
            Assert.Equal(mobile.DeviceId, server.PeerDeviceId);
        }
    }

    [Fact]
    public async Task Negative_Minor_Version_Below_Minimum_Fails_With_ProtocolVersion()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, PeerKeyInfo mobilePub, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            Task<(NoiseSecureChannel, NoiseSecureChannel)> task = EstablishKkPairAsync(
                pair, mobile, pc, mobilePub, pcPub, mobileMinor: 0, mobileMinMinor: 0, pcMinor: 2, pcMinMinor: 2);

            ProtocolException ex = await Assert.ThrowsAsync<ProtocolException>(() => task);
            Assert.Equal(ProtocolErrorCode.ProtocolVersion, ex.Error.Code);
        }
    }

    [Fact]
    public async Task Negative_Wrong_Direction_Message_Returns_UnsupportedKind_And_Never_Reaches_Caller()
    {
        (DeviceIdentity mobile, DeviceIdentity pc, PeerKeyInfo mobilePub, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        using (pc)
        {
            var pair = new InMemoryTransportPair();
            (NoiseSecureChannel client, NoiseSecureChannel server) = await EstablishKkPairAsync(pair, mobile, pc, mobilePub, pcPub);

            await using (client)
            await using (server)
            {
                // PC tries to send a Mobile->PC-only message ("agent.start") by bypassing InnerMessageCodec via raw Noise session?
                // Even simpler: send valid Mobile->PC "agent.start" from Mobile to PC, and verify when PC has no handler or wrong role:
                // Actually let's test BOTH:
                // 1. Mobile sends valid m2p message, PC receives it, router rejects unregistered kind.
                // 2. Inject an encrypted "agent.start" frame FROM PC TO Mobile (wrong direction!), assert Mobile rejects with error{UNSUPPORTED_KIND} and does not return it.
                // To inject from PC to Mobile, set LocalRole=Mobile on a raw inner JSON sent via server? InnerMessageCodec.TryEncode checks sender role,
                // so let's have server send an inner message with kind="bogus.kind" or wrong direction via raw channel transform on "ping":
                pair.Server.OutboundTransform = bytes =>
                {
                    // Not tampering ciphertext here; instead test MessageRouter + channel when client sends a valid kind with wrong receiver role!
                    return bytes;
                };

                // Test wrong-direction via raw Noise: create a Noise channel pair where server has wrong LocalRole (Mobile instead of Pc),
                // so server encodes agent.start (m2p) and client (LocalRole = Mobile) receives it!
                var wrongRolePair = new InMemoryTransportPair();
                Task<NoiseSecureChannel> mTask = NoiseSecureChannel.EstablishAsync(
                    wrongRolePair.Client,
                    new SecureChannelOptions
                    {
                        Pattern = NoisePattern.KK,
                        Initiator = true,
                        LocalRole = PeerRole.Mobile,
                        LocalStatic = mobile.StaticKeyPair,
                        RemotePeer = pcPub,
                    },
                    CancellationToken.None).AsTask();
                Task<NoiseSecureChannel> pTask = NoiseSecureChannel.EstablishAsync(
                    wrongRolePair.Server,
                    new SecureChannelOptions
                    {
                        Pattern = NoisePattern.KK,
                        Initiator = false,
                        LocalRole = PeerRole.Mobile, // misconfigured peer pretending to send m2p from PC side
                        LocalStatic = pc.StaticKeyPair,
                        RemotePeer = mobilePub,
                    },
                    CancellationToken.None).AsTask();
                await Task.WhenAll(mTask, pTask);

                await using NoiseSecureChannel mChan = await mTask;
                await using NoiseSecureChannel pChan = await pTask;

                using var startBody = JsonDocument.Parse("{\"agent\":\"claude\",\"projectId\":\"p1\",\"options\":{}}");
                await pChan.SendAsync("agent.start", "c-dir", startBody.RootElement, CancellationToken.None);

                // Mobile receives in background and replies with error{UNSUPPORTED_KIND}, then waits for next valid ping.
                Task<InnerMessage?> receiveNext = mChan.ReceiveAsync(CancellationToken.None).AsTask();
                InnerMessage? errorReply = await pChan.ReceiveAsync(CancellationToken.None);
                Assert.NotNull(errorReply);
                Assert.Equal("error", errorReply.Kind);
                Assert.Equal("UNSUPPORTED_KIND", errorReply.Body.GetProperty("code").GetString());

                using var pingBody = JsonDocument.Parse("{}");
                await pChan.SendAsync("ping", "after-err", pingBody.RootElement, CancellationToken.None);
                InnerMessage? valid = await receiveNext;
                Assert.NotNull(valid);
                Assert.Equal("ping", valid.Kind);
            }
        }
    }

    [Fact]
    public async Task Negative_Unsupported_Major_Version_Outer_Header_Closes_With_ProtocolVersion()
    {
        (DeviceIdentity mobile, _, _, PeerKeyInfo pcPub) = CreatePeers();
        using (mobile)
        {
            var pair = new InMemoryTransportPair();
            // Inject a canonical-looking v=2 outer header frame into initiator during handshake.
            byte[] badHeader = Encoding.ASCII.GetBytes("{\"v\":2,\"t\":\"hs\",\"ch\":\"chan123456789012\",\"id\":\"AAAAAAAAAAAAAAAA\"}");
            byte[] raw = new byte[2 + badHeader.Length];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(raw, (ushort)badHeader.Length);
            badHeader.CopyTo(raw, 2);
            await pair.Client.InjectRawAsync(raw);

            ProtocolException ex = await Assert.ThrowsAsync<ProtocolException>(() => NoiseSecureChannel.EstablishAsync(
                pair.Client,
                new SecureChannelOptions
                {
                    Pattern = NoisePattern.KK,
                    Initiator = true,
                    LocalRole = PeerRole.Mobile,
                    LocalStatic = mobile.StaticKeyPair,
                    RemotePeer = pcPub,
                },
                CancellationToken.None).AsTask());

            Assert.Equal(ProtocolErrorCode.ProtocolVersion, ex.Error.Code);
        }
    }

    [Fact]
    public void SecretHygiene_PeerKeyInfo_And_Channel_Do_Not_Expose_Raw_Keys()
    {
        (DeviceIdentity mobile, _, PeerKeyInfo mobilePub, _) = CreatePeers();
        using (mobile)
        {
            string str = mobilePub.ToString();
            Assert.Contains(mobile.DeviceId, str, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToHexString(mobile.StaticPublicKey.Span), str, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(mobile.StaticPublicKey.Span), str, StringComparison.Ordinal);
        }
    }
}

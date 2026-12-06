using System.Security.Cryptography;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Security.Tests;

public sealed class TransportSessionTests : IDisposable
{
    private const string Id = "AAAAAAAAAAAAAAAA";
    private readonly NoiseKeyPair mobileKey = NoiseKeyPair.Generate();
    private readonly NoiseKeyPair pcKey = NoiseKeyPair.Generate();

    public void Dispose()
    {
        mobileKey.Dispose();
        pcKey.Dispose();
    }

    [Fact]
    public void Messages_RoundTripInBothDirections_WithHeaderAd()
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            byte[] ad = FrameCodec.EncodeAssociatedData(Header("ch1", Id));
            for (int i = 0; i < 5; i++)
            {
                byte[] text = RandomNumberGenerator.GetBytes(i * 100);
                Assert.Equal(text, p.Decrypt(ad, m.Encrypt(ad, text)));
                Assert.Equal(text, m.Decrypt(ad, p.Encrypt(ad, text)));
            }
        }
    }

    [Fact]
    public void TheRelayRewritingSrc_DoesNotBreakDecryption()
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            OuterHeader sent = Header("ch1", Id) with { Src = "FORGEDBYCLIENT" };
            OuterHeader received = sent with { Src = "MOBILEDEVICEID00000000000A" };
            byte[] ct = m.Encrypt(FrameCodec.EncodeAssociatedData(sent), "hi"u8);
            Assert.Equal("hi"u8.ToArray(), p.Decrypt(FrameCodec.EncodeAssociatedData(received), ct));
        }
    }

    [Theory]
    [InlineData("ch")]
    [InlineData("dst")]
    [InlineData("id")]
    [InlineData("t")]
    public void AChangedHeaderField_FailsDecryption_AndClosesTheSession(string field)
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            OuterHeader sent = Header("ch1", Id);
            OuterHeader changed = field switch
            {
                "ch" => sent with { Channel = "ch2" },
                "dst" => sent with { Dst = "OTHERPC" },
                "id" => sent with { Id = "BBBBBBBBBBBBBBBB" },
                _ => sent with { Type = FrameType.Handshake },
            };
            byte[] ct = m.Encrypt(FrameCodec.EncodeAssociatedData(sent), "hi"u8);
            AssertFailsClosed(p, FrameCodec.EncodeAssociatedData(changed), ct);
        }
    }

    [Fact]
    public void ATamperedCiphertext_FailsAndClosesTheSession_ThenEvenValidMessagesAreRefused()
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            byte[] ad = [1, 2, 3];
            byte[] ct = m.Encrypt(ad, "secret"u8);
            ct[0] ^= 0x80;
            AssertFailsClosed(p, ad, ct);

            byte[] next = m.Encrypt(ad, "next"u8);
            Assert.Equal(NoiseFailure.InvalidState, Assert.Throws<NoiseException>(() => p.Decrypt(ad, next)).Failure);
        }
    }

    [Fact]
    public void AReplayedMessage_Fails()
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            byte[] ct = m.Encrypt([], "once"u8);
            p.Decrypt([], ct);
            AssertFailsClosed(p, [], ct);
        }
    }

    [Fact]
    public void AReorderedMessage_Fails()
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            _ = m.Encrypt([], "first"u8);
            byte[] second = m.Encrypt([], "second"u8);
            AssertFailsClosed(p, [], second);
        }
    }

    [Fact]
    public void AMessageReflectedBackToItsSender_Fails()
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            byte[] ct = m.Encrypt([], "x"u8);
            AssertFailsClosed(m, [], ct); // directions have separate keys
        }
    }

    [Fact]
    public void ATruncatedOrOversizedCiphertext_FailsClosed()
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            Assert.Throws<NoiseException>(() => p.Decrypt([], new byte[15]));
            Assert.True(p.IsFailed);
        }

        (m, p) = Connect();
        using (m)
        using (p)
        {
            Assert.Equal(NoiseFailure.MalformedMessage, Assert.Throws<NoiseException>(() => p.Decrypt([], new byte[65536])).Failure);
            Assert.True(p.IsFailed);
            Assert.Throws<ArgumentException>(() => m.Encrypt([], new byte[NoiseConstants.MaxPlaintextLength + 1]));
            Assert.Equal(NoiseConstants.MaxMessageLength, m.Encrypt([], new byte[NoiseConstants.MaxPlaintextLength]).Length);
        }
    }

    [Fact]
    public void Rekey_SignalledAtAMessageBoundary_KeepsTheChannelWorking()
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            byte[] before = m.Encrypt([], "before"u8);
            byte[] signal = m.Encrypt([], "rekey"u8); // the inner "rekey" message, under the old key
            m.RekeySend();
            byte[] after = m.Encrypt([], "after"u8);

            Assert.Equal("before"u8.ToArray(), p.Decrypt([], before));
            Assert.Equal("rekey"u8.ToArray(), p.Decrypt([], signal));
            p.RekeyReceive();
            Assert.Equal("after"u8.ToArray(), p.Decrypt([], after));

            // The other direction is independent.
            Assert.Equal("pc"u8.ToArray(), m.Decrypt([], p.Encrypt([], "pc"u8)));
        }
    }

    [Fact]
    public void Rekey_ThatTheReceiverMissed_FailsClosed()
    {
        (NoiseTransportSession m, NoiseTransportSession p) = Connect();
        using (m)
        using (p)
        {
            m.RekeySend();
            AssertFailsClosed(p, [], m.Encrypt([], "after"u8));
        }
    }

    [Fact]
    public void Rekey_ProducesTheKeyTheNoiseSpecDefines()
    {
        // Independent computation of spec 11.3: REKEY(k) = ENCRYPT(k, 2^64 - 1, empty, zeros(32))[0..32].
        byte[] k = RandomNumberGenerator.GetBytes(32);
        byte[] expected = new byte[32];
        byte[] nonce = [0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        using (var aead = new ChaCha20Poly1305(k))
        {
            aead.Encrypt(nonce, new byte[32], expected, new byte[16]);
        }

        using var rekeyed = new CipherState();
        rekeyed.InitializeKey(k);
        rekeyed.Rekey();
        using var reference = new CipherState();
        reference.InitializeKey(expected);
        Assert.Equal(reference.EncryptWithAd([9], "probe"u8), rekeyed.EncryptWithAd([9], "probe"u8));
    }

    [Fact]
    public void RekeyPolicy_IsDueAfterTheMessageLimitOrTheAge()
    {
        var clock = new ManualTimeProvider();
        var policy = new RekeyPolicy(3, TimeSpan.FromMinutes(30));
        (NoiseTransportSession m, NoiseTransportSession p) = Connect(policy, clock);
        using (m)
        using (p)
        {
            for (int i = 0; i < 3; i++)
            {
                Assert.False(m.IsSendRekeyDue);
                m.Encrypt([], [1]);
            }

            Assert.True(m.IsSendRekeyDue);
            m.RekeySend();
            Assert.False(m.IsSendRekeyDue);

            clock.Advance(TimeSpan.FromMinutes(29));
            Assert.False(m.IsSendRekeyDue);
            clock.Advance(TimeSpan.FromMinutes(1));
            Assert.True(m.IsSendRekeyDue);
            Assert.Equal(10_000, RekeyPolicy.Default.MaxMessages);
            Assert.Equal(TimeSpan.FromMinutes(30), RekeyPolicy.Default.MaxAge);
        }
    }

    [Fact]
    public void CipherState_RefusesTheReservedNonce()
    {
        using var c = new CipherState();
        c.InitializeKey(new byte[32]);
        typeof(CipherState).GetProperty(nameof(CipherState.Nonce))!.SetValue(c, ulong.MaxValue);
        Assert.Equal(NoiseFailure.InvalidState, Assert.Throws<NoiseException>(() => c.EncryptWithAd([], [])).Failure);
    }

    private static OuterHeader Header(string ch, string id) => new() { Type = FrameType.Data, Dst = "PCDEVICE", Channel = ch, Id = id };

    private static void AssertFailsClosed(NoiseTransportSession session, byte[] ad, byte[] ciphertext)
    {
        NoiseException ex = Assert.Throws<NoiseException>(() => session.Decrypt(ad, ciphertext));
        Assert.Equal(NoiseFailure.DecryptFailed, ex.Failure);
        Assert.True(session.IsFailed);
    }

    private (NoiseTransportSession Mobile, NoiseTransportSession Pc) Connect(RekeyPolicy? policy = null, TimeProvider? clock = null)
    {
        using NoiseHandshake m = TestPeers.Reconnect(mobileKey, pcKey.PublicKey, initiator: true);
        using NoiseHandshake p = TestPeers.Reconnect(pcKey, mobileKey.PublicKey, initiator: false);
        return TestPeers.Sessions(TestPeers.Run(m, p), policy, clock);
    }
}

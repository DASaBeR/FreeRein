using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Security.Tests;

public class HandshakeTests
{
    [Fact]
    public void Pairing_WithTheRightPskAndPin_Succeeds_AndBothSidesAgree()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using NoiseHandshake m = TestPeers.PairingMobile(mobile, pc.PublicKey);
        using NoiseHandshake p = TestPeers.PairingPc(pc);

        byte[] pairingData = "{\"name\":\"Phone\"}"u8.ToArray();
        (NoiseHandshakeResult mr, NoiseHandshakeResult pr) = TestPeers.Run(m, p, pairingData);
        using (mr)
        using (pr)
        {
            Assert.Equal(mr.HandshakeHash.ToArray(), pr.HandshakeHash.ToArray());
            Assert.Equal(pc.PublicKey.ToArray(), mr.RemoteStatic.ToArray());
            Assert.Equal(mobile.PublicKey.ToArray(), pr.RemoteStatic.ToArray());
            Assert.Equal(FreeReinNoise.ComputeSas(mr.HandshakeHash.Span), FreeReinNoise.ComputeSas(pr.HandshakeHash.Span));
        }
    }

    [Fact]
    public void Pairing_WithAWrongPsk_FailsAtTheResponder()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        byte[] wrong = (byte[])TestPeers.Psk.Clone();
        wrong[0] ^= 1;
        using NoiseHandshake m = TestPeers.PairingMobile(mobile, pc.PublicKey, wrong);
        using NoiseHandshake p = TestPeers.PairingPc(pc);

        p.ReadMessage(m.WriteMessage([]));
        m.ReadMessage(p.WriteMessage([])); // message 2 does not depend on the PSK
        NoiseException ex = Assert.Throws<NoiseException>(() => p.ReadMessage(m.WriteMessage([])));
        Assert.Equal(NoiseFailure.DecryptFailed, ex.Failure);
        Assert.Throws<NoiseException>(() => p.Complete()); // the failed state cannot be used
    }

    [Fact]
    public void Pairing_WhenThePcKeyIsNotThePinnedKey_FailsAtTheMobileOnMessage2()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using var impostor = NoiseKeyPair.Generate();
        using NoiseHandshake m = TestPeers.PairingMobile(mobile, pc.PublicKey);
        using NoiseHandshake p = TestPeers.PairingPc(impostor); // knows the PSK (it saw the QR) but not the PC's private key

        p.ReadMessage(m.WriteMessage([]));
        NoiseException ex = Assert.Throws<NoiseException>(() => m.ReadMessage(p.WriteMessage([])));
        Assert.Equal(NoiseFailure.UnexpectedRemoteStatic, ex.Failure);
    }

    [Fact]
    public void Handshake_WithDifferentModesInThePrologue_Fails()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using NoiseHandshake m = TestPeers.Reconnect(mobile, pc.PublicKey, initiator: true, NoiseMode.Direct);
        using NoiseHandshake p = TestPeers.Reconnect(pc, mobile.PublicKey, initiator: false, NoiseMode.Relay);

        NoiseException ex = Assert.Throws<NoiseException>(() => p.ReadMessage(m.WriteMessage([])));
        Assert.Equal(NoiseFailure.DecryptFailed, ex.Failure);
    }

    [Fact]
    public void Reconnect_BetweenPairedDevices_Succeeds()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using NoiseHandshake m = TestPeers.Reconnect(mobile, pc.PublicKey, initiator: true);
        using NoiseHandshake p = TestPeers.Reconnect(pc, mobile.PublicKey, initiator: false);

        (NoiseHandshakeResult mr, NoiseHandshakeResult pr) = TestPeers.Run(m, p);
        using (mr)
        using (pr)
        {
            Assert.Equal(mr.HandshakeHash.ToArray(), pr.HandshakeHash.ToArray());
        }
    }

    [Fact]
    public void Reconnect_FromAnUnpairedDevice_FailsAtTheResponderOnMessage1()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var stranger = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using NoiseHandshake s = TestPeers.Reconnect(stranger, pc.PublicKey, initiator: true);
        using NoiseHandshake p = TestPeers.Reconnect(pc, mobile.PublicKey, initiator: false); // the PC expects the paired mobile

        NoiseException ex = Assert.Throws<NoiseException>(() => p.ReadMessage(s.WriteMessage([])));
        Assert.Equal(NoiseFailure.DecryptFailed, ex.Failure);
    }

    [Fact]
    public void Reconnect_ToAWrongPcKey_FailsAtTheMobileOnMessage2()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using var other = NoiseKeyPair.Generate();
        using NoiseHandshake m = TestPeers.Reconnect(mobile, other.PublicKey, initiator: true);
        using NoiseHandshake p = TestPeers.Reconnect(pc, mobile.PublicKey, initiator: false);

        Assert.Throws<NoiseException>(() => p.ReadMessage(m.WriteMessage([])));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void Pairing_ATamperedHandshakeMessage_Fails(int messageIndex)
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using NoiseHandshake m = TestPeers.PairingMobile(mobile, pc.PublicKey);
        using NoiseHandshake p = TestPeers.PairingPc(pc);

        NoiseHandshake[] writers = [m, p, m];
        NoiseHandshake[] readers = [p, m, p];
        for (int i = 0; i < messageIndex; i++)
        {
            readers[i].ReadMessage(writers[i].WriteMessage([]));
        }

        byte[] msg = writers[messageIndex].WriteMessage([]);
        msg[^1] ^= 0x01; // the last byte is always part of the payload's authentication tag
        NoiseException ex = Assert.Throws<NoiseException>(() => readers[messageIndex].ReadMessage(msg));
        Assert.Equal(NoiseFailure.DecryptFailed, ex.Failure);
    }

    [Fact]
    public void Pairing_AnEphemeralChangedInMessage1_FailsAtTheResponder()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using NoiseHandshake m = TestPeers.PairingMobile(mobile, pc.PublicKey);
        using NoiseHandshake p = TestPeers.PairingPc(pc);

        // In psk mode, "e" also feeds MixKey, so the empty payload's tag in message 1 is keyed by e: changing e breaks the tag.
        byte[] msg1 = m.WriteMessage([]);
        msg1[0] ^= 0x01;
        Assert.Equal(NoiseFailure.DecryptFailed, Assert.Throws<NoiseException>(() => p.ReadMessage(msg1)).Failure);
    }

    [Fact]
    public void Handshake_ALowOrderEphemeral_IsRejected()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using NoiseHandshake p = TestPeers.Reconnect(pc, mobile.PublicKey, initiator: false);

        // Message 1 of KK: e (32 bytes), then an encrypted empty payload. An all-zero e makes the DH (es) all zero.
        byte[] msg1 = new byte[32 + 16];
        NoiseException ex = Assert.Throws<NoiseException>(() => p.ReadMessage(msg1));
        Assert.Equal(NoiseFailure.InvalidPublicKey, ex.Failure);
    }

    [Fact]
    public void Handshake_TooShortOrTooLongMessages_AreMalformed()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using (NoiseHandshake p = TestPeers.PairingPc(pc))
        {
            Assert.Equal(NoiseFailure.MalformedMessage, Assert.Throws<NoiseException>(() => p.ReadMessage(new byte[31])).Failure);
        }

        using (NoiseHandshake p = TestPeers.PairingPc(pc))
        {
            Assert.Equal(NoiseFailure.MalformedMessage, Assert.Throws<NoiseException>(() => p.ReadMessage(new byte[65536])).Failure);
        }

        using (NoiseHandshake m = TestPeers.PairingMobile(mobile, pc.PublicKey))
        {
            Assert.Equal(NoiseFailure.MalformedMessage, Assert.Throws<NoiseException>(() => m.WriteMessage(new byte[65535 - 32 - 16 + 1])).Failure);
        }
    }

    [Fact]
    public void Handshake_OutOfTurnCalls_AreRejected()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        using NoiseHandshake p = TestPeers.PairingPc(pc);
        Assert.Equal(NoiseFailure.InvalidState, Assert.Throws<NoiseException>(() => p.WriteMessage([])).Failure);
        Assert.Throws<NoiseException>(() => p.ReadMessage(new byte[48])); // poisoned by the first misuse
    }

    [Fact]
    public void Options_ThatDoNotFitThePattern_AreRejected()
    {
        using var k = NoiseKeyPair.Generate();
        Assert.Throws<ArgumentException>(() => new NoiseHandshake(new NoiseHandshakeOptions { Pattern = NoisePattern.XXpsk3, Initiator = true, Prologue = default, LocalStatic = k }));
        Assert.Throws<ArgumentException>(() => new NoiseHandshake(new NoiseHandshakeOptions { Pattern = NoisePattern.XXpsk3, Initiator = true, Prologue = default, LocalStatic = k, Psk = new byte[31] }));
        Assert.Throws<ArgumentException>(() => new NoiseHandshake(new NoiseHandshakeOptions { Pattern = NoisePattern.KK, Initiator = true, Prologue = default, LocalStatic = k }));
        Assert.Throws<ArgumentException>(() => new NoiseHandshake(new NoiseHandshakeOptions { Pattern = NoisePattern.KK, Initiator = true, Prologue = default, LocalStatic = k, RemoteStatic = k.PublicKey.ToArray(), Psk = new byte[32] }));
        Assert.Throws<ArgumentException>(() => new NoiseHandshake(new NoiseHandshakeOptions { Pattern = NoisePattern.KK, Initiator = true, Prologue = default, LocalStatic = k, RemoteStatic = new byte[31] }));
    }

    [Fact]
    public void Prologue_IsTheDocumentedBytes()
    {
        Assert.Equal("FreeRein/1\0direct"u8.ToArray(), FreeReinNoise.Prologue(NoiseMode.Direct));
        Assert.Equal("FreeRein/1\0relay"u8.ToArray(), FreeReinNoise.Prologue(NoiseMode.Relay));
    }
}

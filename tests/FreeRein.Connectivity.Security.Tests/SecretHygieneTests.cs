using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Security.Tests;

/// <summary>
/// Secrets must never reach ToString, exception messages, or anything else that could end up in a log. The Security assembly has
/// no logger; these tests cover every string it produces.
/// </summary>
public class SecretHygieneTests
{
    [Fact]
    public async Task ToString_NeverContainsPrivateKeys_PskOrTransportKeys()
    {
        byte[] priv = Enumerable.Range(100, 32).Select(i => (byte)i).ToArray();
        using NoiseKeyPair key = NoiseKeyPair.FromPrivateKey(priv);
        using DeviceIdentity identity = DeviceIdentity.Generate();
        byte[] identitySecret = new byte[DeviceIdentity.SecretBlobLength];
        identity.ExportSecret(identitySecret);
        using var store = new InMemoryKeyStore();
        await store.SaveAsync(identity, default);

        using var pc = NoiseKeyPair.Generate();
        using NoiseHandshake m = TestPeers.PairingMobile(key, pc.PublicKey);
        using NoiseHandshake p = TestPeers.PairingPc(pc);
        string handshakeText = m.ToString();
        (NoiseHandshakeResult mr, NoiseHandshakeResult pr) = TestPeers.Run(m, p);
        using var session = new NoiseTransportSession(mr);
        pr.Dispose();

        string[] texts = [key.ToString(), identity.ToString(), store.ToString(), handshakeText, m.ToString(), mr.ToString(), session.ToString()];
        string[] secrets =
        [
            Convert.ToHexString(priv), Convert.ToBase64String(priv),
            Convert.ToHexString(TestPeers.Psk), Convert.ToBase64String(TestPeers.Psk),
            Convert.ToHexString(identitySecret.AsSpan(4, 32)), Convert.ToHexString(identitySecret.AsSpan(36, 32)),
        ];

        foreach (string text in texts)
        {
            Assert.Contains("hidden", text + identity.ToString(), StringComparison.Ordinal);
            foreach (string secret in secrets)
            {
                Assert.DoesNotContain(secret, text, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public void FailureMessages_AreConstant_AndCarryNoKeyMaterial()
    {
        using var mobile = NoiseKeyPair.Generate();
        using var pc = NoiseKeyPair.Generate();
        byte[] psk = Enumerable.Repeat((byte)0xAB, 32).ToArray();
        using NoiseHandshake m = TestPeers.PairingMobile(mobile, pc.PublicKey, psk);
        using NoiseHandshake p = TestPeers.PairingPc(pc);
        p.ReadMessage(m.WriteMessage([]));
        m.ReadMessage(p.WriteMessage([]));
        NoiseException ex = Assert.Throws<NoiseException>(() => p.ReadMessage(m.WriteMessage([])));

        Assert.Equal("decryption failed", ex.Message);
        Assert.DoesNotContain("ABABAB", ex.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToHexString(TestPeers.Psk), ex.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Dispose_ZeroesThePrivateKey()
    {
        byte[] priv = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        var key = NoiseKeyPair.FromPrivateKey(priv);
        byte[] field = (byte[])typeof(NoiseKeyPair).GetField("privateKey", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(key)!;
        Assert.Equal(priv, field);
        key.Dispose();
        Assert.All(field, b => Assert.Equal(0, b));
        Assert.Throws<ObjectDisposedException>(() => key.ExportPrivateKey(new byte[32]));
    }
}

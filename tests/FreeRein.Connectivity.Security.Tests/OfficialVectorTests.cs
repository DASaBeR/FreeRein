using System.Text.Json;
using FreeRein.Connectivity.Security.Noise;

namespace FreeRein.Connectivity.Security.Tests;

/// <summary>
/// The gating test of Phase 1B: the official Noise vectors (cacophony and snow) for exactly the two FreeRein suites. Every
/// handshake message, the handshake hash, and every transport message must match byte for byte.
/// </summary>
public class OfficialVectorTests
{
    public static TheoryData<string> VectorNames()
    {
        var data = new TheoryData<string>();
        foreach (JsonElement v in Fixtures.Official.GetProperty("vectors").EnumerateArray())
        {
            data.Add(Name(v));
        }

        return data;
    }

    [Fact]
    public void Fixture_ContainsBothPatternsFromBothSources()
    {
        string[] names = Fixtures.Official.GetProperty("vectors").EnumerateArray().Select(Name).ToArray();
        Assert.Contains("cacophony Noise_XXpsk3_25519_ChaChaPoly_SHA256", names);
        Assert.Contains("cacophony Noise_KK_25519_ChaChaPoly_SHA256", names);
        Assert.Contains("snow Noise_KK_25519_ChaChaPoly_SHA256", names);
    }

    [Theory]
    [MemberData(nameof(VectorNames))]
    public void OfficialVector_ReproducesEveryMessage(string name)
    {
        JsonElement v = Fixtures.Official.GetProperty("vectors").EnumerateArray().Single(x => Name(x) == name);
        NoisePattern pattern = v.GetProperty("protocol_name").GetString() switch
        {
            "Noise_XXpsk3_25519_ChaChaPoly_SHA256" => NoisePattern.XXpsk3,
            "Noise_KK_25519_ChaChaPoly_SHA256" => NoisePattern.KK,
            _ => throw new InvalidOperationException("unexpected vector"),
        };
        int handshakeMessages = pattern == NoisePattern.XXpsk3 ? 3 : 2;

        using NoiseKeyPair iStatic = NoiseKeyPair.FromPrivateKey(Hex(v, "init_static"));
        using NoiseKeyPair rStatic = NoiseKeyPair.FromPrivateKey(Hex(v, "resp_static"));
        using NoiseKeyPair iEph = NoiseKeyPair.FromPrivateKey(Hex(v, "init_ephemeral"));
        using NoiseKeyPair rEph = NoiseKeyPair.FromPrivateKey(Hex(v, "resp_ephemeral"));

        using var initiator = new NoiseHandshake(new NoiseHandshakeOptions
        {
            Pattern = pattern,
            Initiator = true,
            Prologue = Hex(v, "init_prologue"),
            LocalStatic = iStatic,
            RemoteStatic = OptionalHex(v, "init_remote_static"),
            Psk = FirstPsk(v, "init_psks"),
            FixedEphemeral = iEph,
        });
        using var responder = new NoiseHandshake(new NoiseHandshakeOptions
        {
            Pattern = pattern,
            Initiator = false,
            Prologue = Hex(v, "resp_prologue"),
            LocalStatic = rStatic,
            RemoteStatic = OptionalHex(v, "resp_remote_static"),
            Psk = FirstPsk(v, "resp_psks"),
            FixedEphemeral = rEph,
        });

        JsonElement[] messages = v.GetProperty("messages").EnumerateArray().ToArray();
        Assert.True(messages.Length > handshakeMessages);

        for (int i = 0; i < handshakeMessages; i++)
        {
            (NoiseHandshake writer, NoiseHandshake reader) = i % 2 == 0 ? (initiator, responder) : (responder, initiator);
            byte[] payload = Hex(messages[i], "payload");
            byte[] written = writer.WriteMessage(payload);
            Assert.Equal(Convert.ToHexStringLower(Hex(messages[i], "ciphertext")), Convert.ToHexStringLower(written));
            Assert.Equal(payload, reader.ReadMessage(written));
        }

        Assert.True(initiator.IsFinished);
        Assert.True(responder.IsFinished);

        using NoiseHandshakeResult iResult = initiator.Complete();
        using NoiseHandshakeResult rResult = responder.Complete();
        Assert.Equal(iResult.HandshakeHash.ToArray(), rResult.HandshakeHash.ToArray());
        if (v.TryGetProperty("handshake_hash", out JsonElement hh))
        {
            Assert.Equal(hh.GetString(), Convert.ToHexStringLower(iResult.HandshakeHash.Span));
        }

        Assert.Equal(rStatic.PublicKey.ToArray(), iResult.RemoteStatic.ToArray());
        Assert.Equal(iStatic.PublicKey.ToArray(), rResult.RemoteStatic.ToArray());

        // Transport messages continue the alternation: even index from the initiator, odd from the responder. No AD.
        for (int i = handshakeMessages; i < messages.Length; i++)
        {
            (NoiseHandshakeResult sender, NoiseHandshakeResult receiver) = i % 2 == 0 ? (iResult, rResult) : (rResult, iResult);
            byte[] payload = Hex(messages[i], "payload");
            byte[] ciphertext = sender.Send.EncryptWithAd([], payload);
            Assert.Equal(Convert.ToHexStringLower(Hex(messages[i], "ciphertext")), Convert.ToHexStringLower(ciphertext));
            Assert.Equal(payload, receiver.Receive.DecryptWithAd([], ciphertext));
        }
    }

    private static string Name(JsonElement v) => $"{v.GetProperty("source").GetString()} {v.GetProperty("protocol_name").GetString()}";

    private static byte[] Hex(JsonElement obj, string name) => Convert.FromHexString(obj.GetProperty(name).GetString()!);

    private static byte[]? OptionalHex(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement value) ? Convert.FromHexString(value.GetString()!) : null;

    private static byte[]? FirstPsk(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement psks) && psks.GetArrayLength() > 0 ? Convert.FromHexString(psks[0].GetString()!) : null;
}

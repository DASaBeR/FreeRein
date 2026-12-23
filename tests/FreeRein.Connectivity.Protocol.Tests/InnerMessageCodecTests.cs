using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace FreeRein.Connectivity.Protocol.Tests;

public class InnerMessageCodecTests
{
    private static byte[] Json(string s) => TestData.Utf8(s);

    private static JsonElement Obj(string json)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    [Fact]
    public void SharedVectors_Valid_AreAccepted_AndRoundTrip()
    {
        foreach (JsonElement v in TestData.Vectors.GetProperty("inner").GetProperty("valid").EnumerateArray())
        {
            string name = v.GetProperty("name").GetString()!;
            PeerRole receiver = TestData.Role(v.GetProperty("receiver").GetString()!);
            Assert.True(InnerMessageCodec.TryDecode(Json(v.GetProperty("json").GetString()!), receiver, out InnerMessage? message, out ProtocolError error), $"{name}: {error}");

            // Encode as the sender (the other role) and decode again: the content must survive unchanged.
            PeerRole sender = receiver == PeerRole.Pc ? PeerRole.Mobile : PeerRole.Pc;
            Assert.True(InnerMessageCodec.TryEncode(message, sender, out byte[]? bytes, out error), $"{name}: encode {error}");
            Assert.True(InnerMessageCodec.TryDecode(bytes, receiver, out InnerMessage? again, out error), $"{name}: re-decode {error}");
            Assert.Equal(message.Seq, again.Seq);
            Assert.Equal(message.Ts, again.Ts);
            Assert.Equal(message.Kind, again.Kind);
            Assert.Equal(message.Corr, again.Corr);
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(message.Body.GetRawText()), JsonNode.Parse(again.Body.GetRawText())), $"{name}: body changed");
        }
    }

    [Fact]
    public void SharedVectors_Invalid_AreRejectedWithTheExpectedCode()
    {
        int count = 0;
        foreach (JsonElement v in TestData.Vectors.GetProperty("inner").GetProperty("invalid").EnumerateArray())
        {
            string name = v.GetProperty("name").GetString()!;
            PeerRole receiver = TestData.Role(v.GetProperty("receiver").GetString()!);
            ProtocolErrorCode expected = TestData.CodeFromWire(v.GetProperty("error").GetString()!);
            byte[] bytes = v.TryGetProperty("jsonHex", out JsonElement hex) ? TestData.FromHex(hex.GetString()!) : Json(v.GetProperty("json").GetString()!);

            Assert.False(InnerMessageCodec.TryDecode(bytes, receiver, out _, out ProtocolError error), $"{name}: was accepted");
            Assert.True(expected == error.Code, $"{name}: expected {expected}, got {error}");
            count++;
        }

        Assert.True(count >= 45);
    }

    [Fact]
    public void Schema_ContainsExactlyTheKindsOfTheProtocolDocument()
    {
        string[] documented =
        [
            "hello", "hello.ack", "ping", "pong", "ack", "credit", "rekey", "resume", "agent.list", "agent.list.result", "agent.start",
            "agent.stop", "agent.prompt", "agent.response", "agent.stream", "agent.lifecycle", "permission.request", "permission.decision",
            "session.status", "session.read", "project.list", "claude.away", "pair.confirm", "identity.rotate", "error",
        ];

        Assert.Equal(documented.Order(StringComparer.Ordinal), MessageSchema.Default.KindNames.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Schema_HasNoShellFileOrPortForwardKinds()
    {
        // Protocol doc section 6: the protocol has no shell-exec, file-read, file-write or port-forward kind.
        foreach (string kind in MessageSchema.Default.KindNames)
        {
            Assert.DoesNotContain("shell", kind, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("exec", kind, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("file", kind, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("forward", kind, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void Schema_DirectionsFollowTheProtocolDocument()
    {
        MessageSchema s = MessageSchema.Default;
        foreach (string k in new[] { "resume", "agent.list", "agent.start", "agent.stop", "agent.prompt", "permission.decision", "session.read", "project.list" })
        {
            Assert.True(s.TryGetKind(k, out KindSpec spec));
            Assert.Equal(KindDirection.MobileToPc, spec.Direction);
        }

        foreach (string k in new[] { "agent.list.result", "agent.response", "agent.stream", "agent.lifecycle", "permission.request", "session.status" })
        {
            Assert.True(s.TryGetKind(k, out KindSpec spec));
            Assert.Equal(KindDirection.PcToMobile, spec.Direction);
        }

        foreach (string k in new[] { "hello", "hello.ack", "ping", "pong", "ack", "credit", "rekey", "pair.confirm", "identity.rotate", "error" })
        {
            Assert.True(s.TryGetKind(k, out KindSpec spec));
            Assert.Equal(KindDirection.Both, spec.Direction);
        }
    }

    [Fact]
    public void EveryKind_AcceptsAMinimalValidBody_ForItsReceiver()
    {
        foreach (string kind in MessageSchema.Default.KindNames)
        {
            MessageSchema.Default.TryGetKind(kind, out KindSpec spec);
            string body = MinimalBody(spec);
            PeerRole receiver = spec.Direction == KindDirection.PcToMobile ? PeerRole.Mobile : PeerRole.Pc;
            string json = $"{{\"seq\":1,\"ts\":1,\"kind\":\"{kind}\",\"body\":{body}}}";
            Assert.True(InnerMessageCodec.TryDecode(Json(json), receiver, out _, out ProtocolError error), $"{kind}: {error}");
        }
    }

    [Fact]
    public void EveryKind_RejectsAnEmptyBody_WhenItHasRequiredFields()
    {
        foreach (string kind in MessageSchema.Default.KindNames)
        {
            MessageSchema.Default.TryGetKind(kind, out KindSpec spec);
            if (!spec.Fields.Any(f => f.Required))
            {
                continue;
            }

            PeerRole receiver = spec.Direction == KindDirection.PcToMobile ? PeerRole.Mobile : PeerRole.Pc;
            string json = $"{{\"seq\":1,\"ts\":1,\"kind\":\"{kind}\",\"body\":{{}}}}";
            Assert.False(InnerMessageCodec.TryDecode(Json(json), receiver, out _, out ProtocolError error), kind);
            Assert.Equal(ProtocolErrorCode.InvalidMessage, error.Code);
        }
    }

    [Fact]
    public void UnknownKind_IsNeverAccepted_EvenWithAValidEnvelope()
    {
        foreach (string kind in new[] { "agent.exec", "file.read", "port.forward", "AGENT.LIST", "agent.list ", "", "ping\u0000" })
        {
            string json = $"{{\"seq\":1,\"ts\":1,\"kind\":{JsonSerializer.Serialize(kind)},\"body\":{{}}}}";
            Assert.False(InnerMessageCodec.TryDecode(Json(json), PeerRole.Pc, out _, out _), $"'{kind}'");
        }
    }

    [Fact]
    public void Encode_RefusesWhatADecoderWouldReject()
    {
        var okBody = Obj("{\"upTo\":1}");
        Assert.True(InnerMessageCodec.TryEncode(new InnerMessage(1, 1, "ack", null, okBody), PeerRole.Mobile, out _, out _));

        // wrong direction for the sender
        var promptBody = Obj("{\"sessionId\":\"s\",\"text\":\"x\"}");
        Assert.False(InnerMessageCodec.TryEncode(new InnerMessage(1, 1, "agent.prompt", null, promptBody), PeerRole.Pc, out _, out ProtocolError dir));
        Assert.Equal(ProtocolErrorCode.UnsupportedKind, dir.Code);
        Assert.True(InnerMessageCodec.TryEncode(new InnerMessage(1, 1, "agent.prompt", null, promptBody), PeerRole.Mobile, out _, out _));

        // seq too large, unknown kind, bad corr, body not an object, missing required field
        Assert.False(InnerMessageCodec.TryEncode(new InnerMessage(9007199254740992UL, 1, "ping", null, Obj("{}")), PeerRole.Mobile, out _, out _));
        Assert.False(InnerMessageCodec.TryEncode(new InnerMessage(1, 1, "shell.exec", null, Obj("{}")), PeerRole.Mobile, out _, out _));
        Assert.False(InnerMessageCodec.TryEncode(new InnerMessage(1, 1, "ping", "bad corr", Obj("{}")), PeerRole.Mobile, out _, out _));
        Assert.False(InnerMessageCodec.TryEncode(new InnerMessage(1, 1, "ping", null, Obj("[]")), PeerRole.Mobile, out _, out _));
        Assert.False(InnerMessageCodec.TryEncode(new InnerMessage(1, 1, "ack", null, Obj("{}")), PeerRole.Mobile, out _, out _));
        Assert.False(InnerMessageCodec.TryEncode(new InnerMessage(1, 1, "ping", null, default), PeerRole.Mobile, out _, out _));
    }

    [Fact]
    public void Decode_DoesNotThrow_OnArbitraryGarbage()
    {
        var rng = new Random(12345);
        for (int i = 0; i < 2000; i++)
        {
            byte[] junk = new byte[rng.Next(0, 200)];
            rng.NextBytes(junk);
            Assert.False(InnerMessageCodec.TryDecode(junk, PeerRole.Pc, out _, out _));
        }
    }

    [Fact]
    public void Decode_ErrorsNeverContainPeerSuppliedContent()
    {
        const string secret = "TOP-SECRET-MARKER-123";
        string[] inputs =
        [
            $"{{\"seq\":1,\"ts\":1,\"kind\":\"{secret}\",\"body\":{{}}}}",
            $"{{\"seq\":\"{secret}\",\"ts\":1,\"kind\":\"ping\",\"body\":{{}}}}",
            $"{{\"seq\":1,\"ts\":1,\"kind\":\"ping\",\"corr\":\"{secret} x\",\"body\":{{}}}}",
            $"{{\"seq\":1,\"ts\":1,\"kind\":\"ack\",\"body\":{{\"upTo\":\"{secret}\"}}}}",
            $"not json {secret}",
        ];
        foreach (string input in inputs)
        {
            Assert.False(InnerMessageCodec.TryDecode(Json(input), PeerRole.Pc, out _, out ProtocolError error));
            Assert.DoesNotContain(secret, error.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void StringCaps_CountUtf8Bytes_AtTheExactBoundary()
    {
        // agent.stop.sessionId is capped at 128 bytes.
        string ok = new('a', 128);
        string tooLong = new('a', 129);
        string twoByteOk = new('é', 64);     // 128 bytes
        string twoByteBad = new('é', 65);    // 130 bytes
        foreach ((string value, bool accepted) in new[] { (ok, true), (tooLong, false), (twoByteOk, true), (twoByteBad, false) })
        {
            string json = $"{{\"seq\":1,\"ts\":1,\"kind\":\"agent.stop\",\"body\":{{\"sessionId\":\"{value}\"}}}}";
            Assert.Equal(accepted, InnerMessageCodec.TryDecode(Json(json), PeerRole.Pc, out _, out _));
        }
    }

    [Fact]
    public void SeqBoundary_IsTheLargestSafeInteger()
    {
        Assert.True(InnerMessageCodec.TryDecode(Json("{\"seq\":9007199254740991,\"ts\":0,\"kind\":\"ping\",\"body\":{}}"), PeerRole.Pc, out InnerMessage? m, out _));
        Assert.Equal(9007199254740991UL, m.Seq);
        Assert.False(InnerMessageCodec.TryDecode(Json("{\"seq\":9007199254740992,\"ts\":0,\"kind\":\"ping\",\"body\":{}}"), PeerRole.Pc, out _, out _));
        Assert.False(InnerMessageCodec.TryDecode(Json("{\"seq\":18446744073709551615,\"ts\":0,\"kind\":\"ping\",\"body\":{}}"), PeerRole.Pc, out _, out _));
    }

    [Fact]
    public void Decode_RejectsOversizedInput()
    {
        byte[] huge = new byte[ProtocolConstants.HardMaxFrameBytes + 1];
        Assert.False(InnerMessageCodec.TryDecode(huge, PeerRole.Pc, out _, out ProtocolError error));
        Assert.Equal(ProtocolErrorCode.FrameTooLarge, error.Code);
    }

    private static string MinimalBody(KindSpec spec)
    {
        var parts = new List<string>();
        foreach (FieldSpec f in spec.Fields.Where(f => f.Required))
        {
            string value = f.Type switch
            {
                FieldType.UnsignedInteger => "0",
                FieldType.Text => "\"x\"",
                FieldType.Flag => "true",
                FieldType.Enum => $"\"{f.Values![0]}\"",
                FieldType.JsonObject => "{}",
                FieldType.JsonArray => "[]",
                FieldType.TextArray => "[]",
                _ => throw new InvalidOperationException(),
            };
            parts.Add($"\"{f.Name}\":{value}");
        }

        return "{" + string.Join(',', parts) + "}";
    }
}

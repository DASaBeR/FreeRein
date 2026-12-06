using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;
using Xunit;

namespace FreeRein.Connectivity.Protocol.Tests;

/// <summary>
/// Deterministic property-based and mutation fuzz tests for <see cref="FrameCodec"/> and
/// <see cref="InnerMessageCodec"/> (roadmap 5B). Asserts no unhandled exceptions, strict size bounds,
/// and exact encode/decode round-trip invariants across thousands of random and adversarial inputs.
/// </summary>
public sealed class ParserFuzzAndPropertyTests
{
    private const string IdentifierAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";

    [Fact]
    public void Fuzz_FrameCodec_RandomAndMutatedInputs_NeverThrows()
    {
        var rng = new Random(0x5B_F022_01);
        var opts = new FrameCodecOptions { MaxFrameBytes = 4096 };

        // 1. Completely random byte arrays of varying lengths (0..5000).
        for (int i = 0; i < 2_000; i++)
        {
            int len = i < 200 ? i : rng.Next(0, 5000);
            byte[] data = new byte[len];
            rng.NextBytes(data);

            bool ok = FrameCodec.TryDecode(data, opts, out Frame frame, out ProtocolError err);
            if (!ok)
            {
                Assert.NotEqual(default, err.Code);
            }
            else
            {
                Assert.Equal(ProtocolConstants.MajorVersion, frame.Header.Version);
            }
        }

        // 2. Valid header prefix + adversarial/corrupted JSON & length prefixes.
        string[] adversarialHeaders =
        [
            "{}",
            "{\"v\":1,\"t\":\"d\",\"v\":1}",
            "{\"v\":1,\"t\":\"d\",\"ch\":\"abc\",\"id\":\"AAAAAAAAAAAAAAAA\",\"extra\":1}",
            "{\"v\":1.0,\"t\":\"c\"}",
            "{\"v\":1,\"t\":\"d\",\"ch\":\"" + new string('a', 200) + "\",\"id\":\"AAAAAAAAAAAAAAAA\"}",
            "{\"v\":1,\"t\":\"c\",\"dst\":\"bad\\u0000id\"}",
            "{\"v\":1,\"t\":\"c\" /* comment */}",
            "{\"v\":1,\"t\":\"c\",}",
            new string('{', 200) + new string('}', 200),
            "[]",
            "null",
            "\"string\"",
        ];

        foreach (string hdr in adversarialHeaders)
        {
            byte[] hdrBytes = Encoding.UTF8.GetBytes(hdr);
            byte[] raw = new byte[2 + hdrBytes.Length + 8];
            BinaryPrimitives.WriteUInt16BigEndian(raw, (ushort)hdrBytes.Length);
            hdrBytes.CopyTo(raw.AsSpan(2));
            rng.NextBytes(raw.AsSpan(2 + hdrBytes.Length));

            bool ok = FrameCodec.TryDecode(raw, opts, out _, out ProtocolError err);
            Assert.False(ok, $"Adversarial header unexpectedly decoded: {hdr}");
            Assert.NotEqual(default, err.Code);
        }

        // 3. Declared header length exceeds buffer or exceeds MaxFrameBytes.
        for (int declaredLen = 0; declaredLen <= 65535; declaredLen += 511)
        {
            byte[] tiny = new byte[16];
            BinaryPrimitives.WriteUInt16BigEndian(tiny, (ushort)declaredLen);
            bool ok = FrameCodec.TryDecode(tiny, opts, out _, out ProtocolError err);
            Assert.False(ok);
            Assert.NotEqual(default, err.Code);
        }
    }

    [Fact]
    public void Property_FrameCodec_ValidRandomFrames_RoundTrip_And_MutationsDetected()
    {
        var rng = new Random(0x5B_F022_02);
        FrameType[] types = [FrameType.Handshake, FrameType.Data, FrameType.RelayControl, FrameType.Ping];

        for (int i = 0; i < 1_000; i++)
        {
            FrameType t = types[rng.Next(types.Length)];
            bool reqChId = HeaderRules.RequiresChannelAndId(t);
            var header = new OuterHeader
            {
                Version = ProtocolConstants.MajorVersion,
                Type = t,
                Dst = rng.Next(2) == 0 ? RandomId(rng, rng.Next(1, 33)) : null,
                Src = rng.Next(2) == 0 ? RandomId(rng, rng.Next(1, 33)) : null,
                Channel = reqChId ? RandomId(rng, rng.Next(1, 33)) : null,
                Id = reqChId ? RandomId(rng, ProtocolConstants.MessageIdLength) : null,
            };

            byte[] body = new byte[rng.Next(0, 512)];
            rng.NextBytes(body);

            Assert.True(FrameCodec.TryEncode(header, body, FrameCodecOptions.Default, out byte[]? encoded, out _));
            Assert.True(FrameCodec.TryDecode(encoded!, FrameCodecOptions.Default, out Frame decoded, out _));

            Assert.Equal(header, decoded.Header);
            Assert.Equal(body, decoded.Body.ToArray());

            // AD must be invariant to Src changes (Relay overwrites Src without breaking AEAD).
            byte[] adOriginal = FrameCodec.EncodeAssociatedData(header);
            byte[] adWithDifferentSrc = FrameCodec.EncodeAssociatedData(header with { Src = "DIFFERENT_SRC_ID" });
            Assert.Equal(adOriginal, adWithDifferentSrc);

            // Truncating any valid frame by 1+ bytes in the header must fail decode cleanly.
            int hdrLen = BinaryPrimitives.ReadUInt16BigEndian(encoded);
            if (hdrLen > 1)
            {
                int cut = rng.Next(0, 2 + hdrLen);
                Assert.False(FrameCodec.TryDecode(encoded.AsMemory(0, cut), FrameCodecOptions.Default, out _, out _));
            }
        }
    }

    [Fact]
    public void Fuzz_InnerMessageCodec_RandomAndAdversarialPayloads_NeverThrows()
    {
        var rng = new Random(0x5B_F022_03);

        // 1. Random bytes (invalid UTF-8, invalid JSON, arbitrary structures).
        for (int i = 0; i < 1_500; i++)
        {
            byte[] raw = new byte[rng.Next(0, 1024)];
            rng.NextBytes(raw);

            bool ok = InnerMessageCodec.TryDecode(raw, PeerRole.Mobile, out _, out ProtocolError err);
            Assert.False(ok);
            Assert.NotEqual(default, err.Code);
        }

        // 2. Deeply nested JSON objects and arrays (must reject without StackOverflow).
        string deepObj = string.Concat(Enumerable.Repeat("{\"a\":", 128)) + "1" + new string('}', 128);
        string deepJson = "{\"seq\":1,\"ts\":1,\"kind\":\"ping\",\"body\":" + deepObj + "}";
        Assert.False(InnerMessageCodec.TryDecode(Encoding.UTF8.GetBytes(deepJson), PeerRole.Mobile, out _, out ProtocolError depthErr));
        Assert.Equal(ProtocolErrorCode.MalformedFrame, depthErr.Code);

        // 3. Valid random ping/ack/credit/resume messages round-trip cleanly.
        for (int i = 0; i < 200; i++)
        {
            ulong seq = (ulong)rng.Next(1, 1_000_000);
            long ts = 1_700_000_000_000L + i;
            using JsonDocument body = JsonDocument.Parse($"{{\"upTo\":{seq}}}");
            var msg = new InnerMessage(seq, ts, "ack", i % 2 == 0 ? $"c-{i}" : null, body.RootElement);

            Assert.True(InnerMessageCodec.TryEncode(msg, PeerRole.Mobile, out byte[]? bytes, out _));
            Assert.True(InnerMessageCodec.TryDecode(bytes!, PeerRole.Mobile, out InnerMessage? decoded, out _));
            Assert.Equal(seq, decoded!.Seq);
            Assert.Equal("ack", decoded.Kind);
        }
    }

    private static string RandomId(Random rng, int length)
    {
        char[] chars = new char[length];
        for (int i = 0; i < length; i++)
        {
            chars[i] = IdentifierAlphabet[rng.Next(IdentifierAlphabet.Length)];
        }

        return new string(chars);
    }
}

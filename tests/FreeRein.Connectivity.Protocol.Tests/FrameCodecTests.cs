using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace FreeRein.Connectivity.Protocol.Tests;

public class FrameCodecTests
{
    private const string Id = "AAAAAAAAAAAAAAAA";

    [Fact]
    public void Encode_ProducesTheDocumentedLayout_AndCanonicalHeader()
    {
        var header = new OuterHeader { Type = FrameType.Data, Dst = "PC1", Src = "M1", Channel = "ch-1", Id = Id };
        byte[] body = [1, 2, 3];

        byte[] frame = FrameCodec.Encode(header, body);

        string expectedHeader = "{\"v\":1,\"t\":\"d\",\"dst\":\"PC1\",\"src\":\"M1\",\"ch\":\"ch-1\",\"id\":\"AAAAAAAAAAAAAAAA\"}";
        Assert.Equal(expectedHeader.Length, BinaryPrimitives.ReadUInt16BigEndian(frame));
        Assert.Equal(expectedHeader, Encoding.ASCII.GetString(frame, 2, expectedHeader.Length));
        Assert.Equal(body, frame[(2 + expectedHeader.Length)..]);
    }

    [Theory]
    [InlineData(FrameType.Handshake, "hs")]
    [InlineData(FrameType.Data, "d")]
    [InlineData(FrameType.RelayControl, "c")]
    [InlineData(FrameType.Ping, "p")]
    public void RoundTrip_EveryFrameType(FrameType type, string wire)
    {
        var header = new OuterHeader { Type = type, Channel = "ch", Id = Id, Dst = "dst-1" };
        byte[] body = [9, 8, 7, 6];

        byte[] bytes = FrameCodec.Encode(header, body);
        Assert.True(FrameCodec.TryDecode(bytes, null, out Frame frame, out ProtocolError error), error.ToString());

        Assert.Equal(header, frame.Header);
        Assert.Equal(body, frame.Body.ToArray());
        Assert.Contains($"\"t\":\"{wire}\"", Encoding.ASCII.GetString(frame.HeaderBytes.Span), StringComparison.Ordinal);
    }

    [Fact]
    public void Decode_ReturnsViewsIntoTheInput_AndHeaderBytesAreTheCanonicalBytes()
    {
        byte[] bytes = FrameCodec.Encode(TestData.DataHeader("PC1", "M1"), [5, 5]);
        Assert.True(FrameCodec.TryDecode(bytes, null, out Frame frame, out _));
        Assert.Equal(FrameCodec.EncodeHeader(frame.Header), frame.HeaderBytes.ToArray());
    }

    [Fact]
    public void EmptyBody_IsAllowedAtTheCodecLevel()
    {
        byte[] bytes = FrameCodec.Encode(TestData.DataHeader(), []);
        Assert.True(FrameCodec.TryDecode(bytes, null, out Frame frame, out _));
        Assert.Equal(0, frame.Body.Length);
    }

    [Fact]
    public void Encode_RejectsInvalidHeaders()
    {
        Assert.Throws<ProtocolException>(() => FrameCodec.Encode(new OuterHeader { Type = FrameType.Data, Id = Id }, []));                        // ch missing
        Assert.Throws<ProtocolException>(() => FrameCodec.Encode(new OuterHeader { Type = FrameType.Data, Channel = "c" }, []));                   // id missing
        Assert.Throws<ProtocolException>(() => FrameCodec.Encode(new OuterHeader { Type = FrameType.Data, Channel = "c", Id = "short" }, []));     // id length
        Assert.Throws<ProtocolException>(() => FrameCodec.Encode(new OuterHeader { Type = FrameType.Data, Channel = "a b", Id = Id }, []));        // alphabet
        Assert.Throws<ProtocolException>(() => FrameCodec.Encode(new OuterHeader { Type = FrameType.Data, Channel = "c\"x", Id = Id }, []));       // would need escaping
        Assert.Throws<ProtocolException>(() => FrameCodec.Encode(new OuterHeader { Type = FrameType.Data, Channel = "é", Id = Id }, []));          // non-ASCII
        Assert.Throws<ProtocolException>(() => FrameCodec.Encode(new OuterHeader { Type = FrameType.Data, Dst = new string('a', 65), Channel = "c", Id = Id }, []));
        Assert.Throws<ProtocolException>(() => FrameCodec.Encode(new OuterHeader { Type = (FrameType)99, Channel = "c", Id = Id }, []));
        Assert.Throws<ProtocolException>(() => FrameCodec.Encode(new OuterHeader { Type = FrameType.Data, Version = 2, Channel = "c", Id = Id }, []));
    }

    [Fact]
    public void Encode_ReportsProtocolVersionForAForeignMajor()
    {
        var header = new OuterHeader { Type = FrameType.Ping, Version = 2 };
        Assert.False(FrameCodec.TryEncode(header, [], null, out _, out ProtocolError error));
        Assert.Equal(ProtocolErrorCode.ProtocolVersion, error.Code);
    }

    [Fact]
    public void FrameSizeLimit_IsEnforcedExactlyOnEncodeAndDecode()
    {
        OuterHeader header = TestData.DataHeader();
        int headerLength = FrameCodec.EncodeHeader(header).Length;
        int max = FrameCodecOptions.Default.MaxFrameBytes;
        Assert.Equal(64 * 1024, max);

        byte[] atLimit = FrameCodec.Encode(header, new byte[max - 2 - headerLength]);
        Assert.Equal(max, atLimit.Length);
        Assert.True(FrameCodec.TryDecode(atLimit, null, out _, out _));

        Assert.False(FrameCodec.TryEncode(header, new byte[max - 2 - headerLength + 1], null, out _, out ProtocolError encodeError));
        Assert.Equal(ProtocolErrorCode.FrameTooLarge, encodeError.Code);

        byte[] over = new byte[max + 1];
        atLimit.CopyTo(over, 0);
        Assert.False(FrameCodec.TryDecode(over, null, out _, out ProtocolError decodeError));
        Assert.Equal(ProtocolErrorCode.FrameTooLarge, decodeError.Code);
    }

    [Fact]
    public void CustomLimit_IsHonoured_AndCannotExceedTheHardCeiling()
    {
        var small = new FrameCodecOptions { MaxFrameBytes = 100 };
        Assert.False(FrameCodec.TryEncode(TestData.DataHeader(), new byte[100], small, out _, out ProtocolError error));
        Assert.Equal(ProtocolErrorCode.FrameTooLarge, error.Code);

        Assert.Throws<ArgumentOutOfRangeException>(() => new FrameCodecOptions { MaxFrameBytes = ProtocolConstants.HardMaxFrameBytes + 1 });
        Assert.Throws<ArgumentOutOfRangeException>(() => new FrameCodecOptions { MaxFrameBytes = 2 });
        Assert.Equal(ProtocolConstants.HardMaxFrameBytes, new FrameCodecOptions { MaxFrameBytes = ProtocolConstants.HardMaxFrameBytes }.MaxFrameBytes);
    }

    [Fact]
    public void Decode_RejectsMalformedPrefixes()
    {
        AssertRejected([], ProtocolErrorCode.MalformedFrame);
        AssertRejected([0x00], ProtocolErrorCode.MalformedFrame);
        AssertRejected([0x00, 0x00, 0x01], ProtocolErrorCode.MalformedFrame);                        // header length zero
        AssertRejected([0x04, 0x01, .. new byte[2000]], ProtocolErrorCode.MalformedFrame);           // 1025 > 1024
        AssertRejected([0xFF, 0xFF, 0x7B, 0x7D], ProtocolErrorCode.MalformedFrame);                  // 65535 > frame
        AssertRejected([0x00, 0x05, 0x7B, 0x7D], ProtocolErrorCode.MalformedFrame);                  // shorter than its header length
    }

    [Fact]
    public void HeaderLengthLimit_IsEnforcedByLengthBeforeParsing_AtTheExactBoundary()
    {
        // A valid canonical header is far below 1024 bytes, so the limit is a defensive bound. Pin it by the reported reason.
        byte[] over = new byte[2 + 1025];
        BinaryPrimitives.WriteUInt16BigEndian(over, 1025);
        Assert.False(FrameCodec.TryDecode(over, null, out _, out ProtocolError overError));
        Assert.Contains("maximum header size", overError.Detail, StringComparison.Ordinal);

        byte[] atLimit = new byte[2 + 1024];
        BinaryPrimitives.WriteUInt16BigEndian(atLimit, 1024);
        Assert.False(FrameCodec.TryDecode(atLimit, null, out _, out ProtocolError atError));
        Assert.DoesNotContain("maximum header size", atError.Detail, StringComparison.Ordinal); // passes the length check, fails later
    }

    [Fact]
    public void Decode_DoesNotThrowOnAnyTruncationOfAValidFrame()
    {
        byte[] bytes = FrameCodec.Encode(TestData.DataHeader("PC1", "M1"), [1, 2, 3, 4]);
        int headerEnd = 2 + BinaryPrimitives.ReadUInt16BigEndian(bytes);
        for (int length = 0; length < headerEnd; length++)
        {
            Assert.False(FrameCodec.TryDecode(bytes.AsMemory(0, length), null, out _, out ProtocolError error));
            Assert.Equal(ProtocolErrorCode.MalformedFrame, error.Code);
        }
    }

    [Fact]
    public void Decode_DoesNotThrowOnAnySingleByteMutationOfAValidFrame()
    {
        byte[] original = FrameCodec.Encode(TestData.DataHeader("PC1", "M1"), [1, 2, 3, 4]);
        int headerEnd = 2 + BinaryPrimitives.ReadUInt16BigEndian(original);
        for (int i = 0; i < headerEnd; i++)
        {
            for (int bit = 0; bit < 8; bit++)
            {
                byte[] copy = (byte[])original.Clone();
                copy[i] ^= (byte)(1 << bit);
                // Must never throw. A flipped bit can only be accepted if the result is again a canonical valid header.
                if (FrameCodec.TryDecode(copy, null, out Frame frame, out _))
                {
                    Assert.Equal(frame.HeaderBytes.ToArray(), FrameCodec.EncodeHeader(frame.Header));
                }
            }
        }
    }

    [Fact]
    public void ClientSuppliedSrc_IsParsedButCarriesNoMeaning()
    {
        // The codec only transports `src`. The Relay must overwrite it from the authenticated connection (documented on OuterHeader.Src).
        byte[] bytes = FrameCodec.Encode(TestData.DataHeader(dst: "PC1", src: "SPOOFED"), []);
        Assert.True(FrameCodec.TryDecode(bytes, null, out Frame frame, out _));
        Assert.Equal("SPOOFED", frame.Header.Src);
    }

    [Fact]
    public void SharedVectors_ValidFrames_DecodeToTheExpectedHeaderAndBody_AndEncodeToTheSameBytes()
    {
        foreach (JsonElement v in TestData.Vectors.GetProperty("valid").EnumerateArray())
        {
            string name = v.GetProperty("name").GetString()!;
            byte[] frameBytes = TestData.FromHex(v.GetProperty("frameHex").GetString()!);
            byte[] bodyBytes = TestData.FromHex(v.GetProperty("bodyHex").GetString()!);
            JsonElement h = v.GetProperty("header");

            Assert.True(FrameCodec.TryDecode(frameBytes, null, out Frame frame, out ProtocolError error), $"{name}: {error}");
            Assert.Equal(bodyBytes, frame.Body.ToArray());
            Assert.Equal(v.GetProperty("canonicalHeader").GetString(), Encoding.ASCII.GetString(frame.HeaderBytes.Span));
            Assert.Equal(WireName(frame.Header.Type), h.GetProperty("t").GetString());
            Assert.Equal(Opt(h, "dst"), frame.Header.Dst);
            Assert.Equal(Opt(h, "src"), frame.Header.Src);
            Assert.Equal(Opt(h, "ch"), frame.Header.Channel);
            Assert.Equal(Opt(h, "id"), frame.Header.Id);

            // Encoding the decoded header must reproduce the vector byte for byte.
            Assert.Equal(frameBytes, FrameCodec.Encode(frame.Header, bodyBytes));
        }
    }

    [Fact]
    public void SharedVectors_InvalidFrames_AreRejectedWithTheExpectedCode()
    {
        int count = 0;
        foreach (JsonElement v in TestData.Vectors.GetProperty("invalid").EnumerateArray())
        {
            string name = v.GetProperty("name").GetString()!;
            byte[] bytes = TestData.FromHex(v.GetProperty("frameHex").GetString()!);
            ProtocolErrorCode expected = TestData.CodeFromWire(v.GetProperty("error").GetString()!);

            Assert.False(FrameCodec.TryDecode(bytes, null, out _, out ProtocolError error), $"{name}: was accepted");
            Assert.True(expected == error.Code, $"{name}: expected {expected}, got {error}");
            count++;
        }

        Assert.True(count >= 30);
    }

    [Fact]
    public void SharedVectors_FrameExactlyAtTheLimit_HasTheExpectedBytes()
    {
        JsonElement limit = TestData.Vectors.GetProperty("limit");
        int bodyLength = limit.GetProperty("bodyLength").GetInt32();
        var header = new OuterHeader { Type = FrameType.Data, Channel = "x", Id = Id };
        byte[] bytes = FrameCodec.Encode(header, Enumerable.Repeat((byte)0x41, bodyLength).ToArray());

        Assert.Equal(limit.GetProperty("frameLength").GetInt32(), bytes.Length);
        Assert.Equal(limit.GetProperty("frameSha256Hex").GetString(), Convert.ToHexStringLower(SHA256.HashData(bytes)));
    }

    [Fact]
    public void SharedVectors_AssociatedData_IsTheCanonicalHeaderWithoutSrc()
    {
        JsonElement entries = TestData.Vectors.GetProperty("associatedData");
        Assert.True(entries.GetArrayLength() >= 3);
        foreach (JsonElement v in entries.EnumerateArray())
        {
            JsonElement h = v.GetProperty("header");
            Assert.True(FrameTypeWire.TryParse(h.GetProperty("t").GetString(), out FrameType type));
            var header = new OuterHeader { Type = type, Dst = Opt(h, "dst"), Src = Opt(h, "src"), Channel = Opt(h, "ch"), Id = Opt(h, "id") };
            Assert.Equal(v.GetProperty("adHex").GetString(), Convert.ToHexStringLower(FrameCodec.EncodeAssociatedData(header)));
        }
    }

    [Fact]
    public void EncodeHeader_RefusesAnInvalidHeader_SoAValueCannotInjectJson()
    {
        var injected = new OuterHeader { Type = FrameType.Data, Channel = "x", Id = Id, Dst = "a\",\"src\":\"evil" };
        Assert.Throws<ProtocolException>(() => FrameCodec.EncodeHeader(injected));
        Assert.Throws<ProtocolException>(() => FrameCodec.EncodeAssociatedData(injected));
    }

    [Fact]
    public void IdentifierRules_MatchTheDocumentedAlphabet()
    {
        Assert.True(HeaderRules.IsValidIdentifier("Az09_-"));
        Assert.False(HeaderRules.IsValidIdentifier(""));
        Assert.False(HeaderRules.IsValidIdentifier(null));
        Assert.False(HeaderRules.IsValidIdentifier("a.b"));
        Assert.False(HeaderRules.IsValidIdentifier("a=b"));
        Assert.False(HeaderRules.IsValidIdentifier("a/b"));
        Assert.True(HeaderRules.IsValidIdentifier(new string('a', 64)));
        Assert.False(HeaderRules.IsValidIdentifier(new string('a', 65)));
        Assert.True(HeaderRules.IsValidMessageId(Id));
        Assert.False(HeaderRules.IsValidMessageId(Id[1..]));
    }

    private static void AssertRejected(byte[] bytes, ProtocolErrorCode expected)
    {
        Assert.False(FrameCodec.TryDecode(bytes, null, out _, out ProtocolError error));
        Assert.Equal(expected, error.Code);
    }

    private static string WireName(FrameType type) => FrameTypeWire.ToWire(type)!;

    private static string? Opt(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement value) ? value.GetString() : null;
}

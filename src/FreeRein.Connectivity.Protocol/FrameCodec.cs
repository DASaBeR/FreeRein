using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace FreeRein.Connectivity.Protocol;

/// <summary>
/// Encodes and decodes frames: <c>u16 BE hdrLen | OuterHeader JSON | Body</c> (protocol doc section 2).
/// <para>
/// The decoder is the pre-authentication attack surface, so it is strict and fails closed. The header must be exactly the
/// canonical encoding (ASCII, fixed field order <c>v,t,dst,src,ch,id</c>, no whitespace, absent fields omitted). Anything else is
/// rejected: duplicate keys, unknown fields, escapes, non-ASCII, nested values, trailing bytes. A given header therefore has
/// exactly one valid byte encoding, which makes the header bytes usable as associated data (Phase 1B) and keeps the .NET and
/// TypeScript implementations byte-identical.
/// </para>
/// </summary>
public static class FrameCodec
{
    private const byte Quote = (byte)'"';
    private const long MaxSafeInteger = (1L << 53) - 1;

    /// <summary>Encodes a frame. Returns <see langword="false"/> when the header is invalid or the frame would exceed the limit.</summary>
    public static bool TryEncode(
        OuterHeader header,
        ReadOnlySpan<byte> body,
        FrameCodecOptions? options,
        [NotNullWhen(true)] out byte[]? frame,
        out ProtocolError error)
    {
        ArgumentNullException.ThrowIfNull(header);
        options ??= FrameCodecOptions.Default;
        frame = null;

        if (!HeaderRules.TryValidate(header, out error))
        {
            return false;
        }

        byte[] headerBytes = EncodeValidatedHeader(header);
        if (headerBytes.Length > ProtocolConstants.MaxHeaderBytes)
        {
            // Unreachable with the identifier limits (max about 5 x 64 + overhead) but kept as a hard guarantee of the wire rule.
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "header exceeds the maximum header size");
            return false;
        }

        long total = (long)ProtocolConstants.LengthPrefixBytes + headerBytes.Length + body.Length;
        if (total > options.MaxFrameBytes)
        {
            error = new ProtocolError(ProtocolErrorCode.FrameTooLarge, "frame exceeds the maximum frame size");
            return false;
        }

        byte[] result = new byte[(int)total];
        BinaryPrimitives.WriteUInt16BigEndian(result, (ushort)headerBytes.Length);
        headerBytes.CopyTo(result, ProtocolConstants.LengthPrefixBytes);
        body.CopyTo(result.AsSpan(ProtocolConstants.LengthPrefixBytes + headerBytes.Length));
        frame = result;
        error = default;
        return true;
    }

    /// <summary>Encodes a frame with the default options, or throws <see cref="ProtocolException"/>.</summary>
    public static byte[] Encode(OuterHeader header, ReadOnlySpan<byte> body)
    {
        if (!TryEncode(header, body, null, out byte[]? frame, out ProtocolError error))
        {
            throw new ProtocolException(error);
        }

        return frame;
    }

    /// <summary>
    /// Encodes the canonical header JSON. Throws <see cref="ProtocolException"/> when the header is invalid, so a value can never
    /// inject JSON into the header.
    /// </summary>
    public static byte[] EncodeHeader(OuterHeader header)
    {
        ArgumentNullException.ThrowIfNull(header);
        if (!HeaderRules.TryValidate(header, out ProtocolError error))
        {
            throw new ProtocolException(error);
        }

        return EncodeValidatedHeader(header);
    }

    /// <summary>
    /// The associated data that binds a transport message to its routing header: the canonical header with <c>src</c> omitted.
    /// <c>src</c> is left out because the Relay rewrites it from the authenticated connection, so sender and receiver would see
    /// different bytes (protocol doc section 3). Both peers compute it from the header they send or receive, never from
    /// <see cref="Frame.HeaderBytes"/> directly.
    /// </summary>
    public static byte[] EncodeAssociatedData(OuterHeader header)
    {
        ArgumentNullException.ThrowIfNull(header);
        return EncodeHeader(header with { Src = null });
    }

    private static byte[] EncodeValidatedHeader(OuterHeader header)
    {
        // Every value is validated to the identifier alphabet or is a fixed token, so no JSON escaping is ever needed.
        using var stream = new MemoryStream(128);
        stream.WriteByte((byte)'{');
        WriteRaw(stream, "\"v\":"u8);
        WriteRaw(stream, System.Text.Encoding.ASCII.GetBytes(header.Version.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        WriteRaw(stream, ",\"t\":\""u8);
        WriteRaw(stream, System.Text.Encoding.ASCII.GetBytes(FrameTypeWire.ToWire(header.Type) ?? throw new ProtocolException("unknown frame type")));
        stream.WriteByte(Quote);
        WriteField(stream, "dst"u8, header.Dst);
        WriteField(stream, "src"u8, header.Src);
        WriteField(stream, "ch"u8, header.Channel);
        WriteField(stream, "id"u8, header.Id);
        stream.WriteByte((byte)'}');
        return stream.ToArray();
    }

    /// <summary>
    /// Decodes and validates a frame. The result views into <paramref name="frameBytes"/>, which must stay unchanged while the
    /// <see cref="Frame"/> is in use.
    /// </summary>
    public static bool TryDecode(
        ReadOnlyMemory<byte> frameBytes,
        FrameCodecOptions? options,
        out Frame frame,
        out ProtocolError error)
    {
        options ??= FrameCodecOptions.Default;
        frame = default;

        if (frameBytes.Length > options.MaxFrameBytes)
        {
            error = new ProtocolError(ProtocolErrorCode.FrameTooLarge, "frame exceeds the maximum frame size");
            return false;
        }

        if (frameBytes.Length < ProtocolConstants.LengthPrefixBytes)
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "frame shorter than the length prefix");
            return false;
        }

        int headerLength = BinaryPrimitives.ReadUInt16BigEndian(frameBytes.Span);
        if (headerLength == 0)
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "empty header");
            return false;
        }

        if (headerLength > ProtocolConstants.MaxHeaderBytes)
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "header length exceeds the maximum header size");
            return false;
        }

        if (ProtocolConstants.LengthPrefixBytes + headerLength > frameBytes.Length)
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "frame shorter than its header length");
            return false;
        }

        ReadOnlyMemory<byte> headerBytes = frameBytes.Slice(ProtocolConstants.LengthPrefixBytes, headerLength);
        if (!TryParseHeader(headerBytes.Span, out OuterHeader? header, out error))
        {
            return false;
        }

        frame = new Frame(header, headerBytes, frameBytes[(ProtocolConstants.LengthPrefixBytes + headerLength)..]);
        error = default;
        return true;
    }

    /// <summary>Parses header bytes strictly: only the canonical encoding of a valid header is accepted.</summary>
    public static bool TryParseHeader(ReadOnlySpan<byte> headerBytes, [NotNullWhen(true)] out OuterHeader? header, out ProtocolError error)
    {
        header = null;

        // The canonical header is printable ASCII. This rejects control bytes, non-ASCII and anything needing an escape.
        // A backslash is never part of a canonical header. Rejecting it here means key names and values are never unescaped, so
        // "{\"\\u0076\":2}" is malformed, not version 2 (same rule as the TypeScript parser, review finding 3 of Phase 1B).
        foreach (byte b in headerBytes)
        {
            if (b is < 0x20 or > 0x7E)
            {
                error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "header contains a byte outside printable ASCII");
                return false;
            }

            if (b == (byte)'\\')
            {
                return Fail(out error, "header contains an escape");
            }
        }

        long? version = null;
        string? type = null, dst = null, src = null, ch = null, id = null;
        bool unknownField = false;
        bool typeError = false; // reported only after the version check, so a future major version is reported as such
        int seen = 0;
        HashSet<string>? unknownNames = null;

        try
        {
            var reader = new Utf8JsonReader(headerBytes, new JsonReaderOptions { MaxDepth = 1, CommentHandling = JsonCommentHandling.Disallow, AllowTrailingCommas = false });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "header is not a JSON object");
                return false;
            }

            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                string name = reader.GetString() ?? string.Empty;
                reader.Read();
                int bit = name switch { "v" => 1, "t" => 2, "dst" => 4, "src" => 8, "ch" => 16, "id" => 32, _ => 0 };
                if ((bit != 0 && (seen & bit) != 0) || (bit == 0 && !(unknownNames ??= new HashSet<string>(StringComparer.Ordinal)).Add(name)))
                {
                    error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "duplicate header field");
                    return false;
                }

                seen |= bit;
                switch (name)
                {
                    case "v":
                        // Safe-integer range, as JavaScript sees it, so both implementations classify the same inputs.
                        if (reader.TokenType != JsonTokenType.Number || !reader.TryGetInt64(out long v) || v is > MaxSafeInteger or < -MaxSafeInteger)
                        {
                            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "v is not an integer");
                            return false;
                        }

                        version = v;
                        break;
                    case "t": type = ReadString(ref reader, out bool okT); typeError |= !okT; break;
                    case "dst": dst = ReadString(ref reader, out bool okD); typeError |= !okD; break;
                    case "src": src = ReadString(ref reader, out bool okS); typeError |= !okS; break;
                    case "ch": ch = ReadString(ref reader, out bool okC); typeError |= !okC; break;
                    case "id": id = ReadString(ref reader, out bool okI); typeError |= !okI; break;
                    default:
                        // Skipping an unknown value is only safe for scalars; nested values are impossible at MaxDepth = 1.
                        unknownField = true;
                        if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                        {
                            return Fail(out error, "nested header value");
                        }

                        break;
                }
            }

            if (reader.TokenType != JsonTokenType.EndObject)
            {
                return Fail(out error, "header object is not terminated");
            }

            if (reader.Read())
            {
                return Fail(out error, "trailing data after header object");
            }
        }
        catch (JsonException)
        {
            return Fail(out error, "header is not valid JSON");
        }
        catch (InvalidOperationException)
        {
            return Fail(out error, "header is not valid JSON");
        }

        // Version is checked before anything else so that a newer major version is reported as such, not as "malformed".
        if (version is null)
        {
            return Fail(out error, "v is missing");
        }

        if (version.Value != ProtocolConstants.MajorVersion)
        {
            error = new ProtocolError(ProtocolErrorCode.ProtocolVersion, "unsupported protocol major version");
            return false;
        }

        if (unknownField)
        {
            return Fail(out error, "unknown header field");
        }

        if (typeError)
        {
            return Fail(out error, "a header field has the wrong type");
        }

        if (!FrameTypeWire.TryParse(type, out FrameType frameType))
        {
            return Fail(out error, "unknown frame type");
        }

        var candidate = new OuterHeader { Version = (int)version.Value, Type = frameType, Dst = dst, Src = src, Channel = ch, Id = id };
        if (!HeaderRules.TryValidate(candidate, out error))
        {
            return false;
        }

        // Canonical form: re-encode and compare. This rejects reordered fields, whitespace, escapes and any other variant.
        if (!EncodeValidatedHeader(candidate).AsSpan().SequenceEqual(headerBytes))
        {
            return Fail(out error, "header is not in canonical form");
        }

        header = candidate;
        error = default;
        return true;
    }

    private static string? ReadString(ref Utf8JsonReader reader, out bool ok)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            ok = false;
            return null;
        }

        ok = true;
        return reader.GetString();
    }

    private static bool Fail(out ProtocolError error, string detail)
    {
        error = new ProtocolError(ProtocolErrorCode.MalformedFrame, detail);
        return false;
    }

    private static void WriteField(MemoryStream stream, ReadOnlySpan<byte> name, string? value)
    {
        if (value is null)
        {
            return;
        }

        stream.WriteByte((byte)',');
        stream.WriteByte(Quote);
        WriteRaw(stream, name);
        WriteRaw(stream, "\":\""u8);
        WriteRaw(stream, System.Text.Encoding.ASCII.GetBytes(value));
        stream.WriteByte(Quote);
    }

    private static void WriteRaw(MemoryStream stream, ReadOnlySpan<byte> bytes) => stream.Write(bytes);
}

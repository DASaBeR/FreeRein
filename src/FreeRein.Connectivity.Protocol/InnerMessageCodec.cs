using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json;

namespace FreeRein.Connectivity.Protocol;

/// <summary>
/// Encodes and validates inner messages (protocol doc sections 5 and 6): envelope, kind allowlist with direction, and the body
/// schema. Unknown kinds are never accepted. Unknown envelope and body fields are ignored (ADR-005: new optional fields are
/// minor-version changes), duplicate JSON keys are rejected, and size limits apply to strings, arrays, property names and depth.
/// <para>
/// Error messages carry constant descriptions only, never peer-supplied content.
/// </para>
/// </summary>
public static class InnerMessageCodec
{
    /// <summary>Decodes a message with the default schema. <paramref name="receiver"/> is the role of the device that received it.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> utf8Json, PeerRole receiver, [NotNullWhen(true)] out InnerMessage? message, out ProtocolError error) =>
        TryDecode(utf8Json, receiver, MessageSchema.Default, out message, out error);

    /// <summary>Decodes a message with an explicit schema.</summary>
    public static bool TryDecode(
        ReadOnlySpan<byte> utf8Json,
        PeerRole receiver,
        MessageSchema schema,
        [NotNullWhen(true)] out InnerMessage? message,
        out ProtocolError error)
    {
        ArgumentNullException.ThrowIfNull(schema);
        message = null;

        if (utf8Json.Length > ProtocolConstants.MaxInnerMessageBytes)
        {
            error = new ProtocolError(ProtocolErrorCode.FrameTooLarge, "inner message exceeds the maximum size");
            return false;
        }

        SchemaLimits limits = schema.Limits;

        // Text-level checks first, over the whole document, so the result does not depend on which fields are read later
        // (review findings 1 and 2 of Phase 1B). Same order as the TypeScript decoder: bytes, then structure, then schema.
        if (!TryValidateText(utf8Json, limits, out error))
        {
            return false;
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(
                utf8Json.ToArray(),
                new JsonDocumentOptions
                {
                    MaxDepth = limits.MaxJsonDepth,
                    CommentHandling = JsonCommentHandling.Disallow,
                    AllowTrailingCommas = false,
                    AllowDuplicateProperties = false,
                });
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            // InvalidOperationException: defence in depth. Duplicate detection reads property names during parsing.
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "inner message is not valid JSON");
            return false;
        }

        using (doc)
        {
            try
            {
                return TryValidate(doc.RootElement, receiver, isDecode: true, schema, out message, out error);
            }
            catch (InvalidOperationException)
            {
                // JsonElement.GetString throws on invalid UTF-16 such as an unpaired surrogate escape.
                message = null;
                error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "inner message contains an invalid string");
                return false;
            }
        }
    }

    /// <summary>Encodes a message after validating it exactly as a receiver would. <paramref name="sender"/> is the role of the sending device.</summary>
    public static bool TryEncode(InnerMessage message, PeerRole sender, [NotNullWhen(true)] out byte[]? utf8Json, out ProtocolError error) =>
        TryEncode(message, sender, MessageSchema.Default, out utf8Json, out error);

    /// <summary>Encodes a message with an explicit schema.</summary>
    public static bool TryEncode(
        InnerMessage message,
        PeerRole sender,
        MessageSchema schema,
        [NotNullWhen(true)] out byte[]? utf8Json,
        out ProtocolError error)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(schema);
        utf8Json = null;

        if (message.Body.ValueKind != JsonValueKind.Object)
        {
            error = new ProtocolError(ProtocolErrorCode.InvalidMessage, "body must be a JSON object");
            return false;
        }

        // The receiver of a message sent by `sender` is the other role.
        PeerRole receiver = sender == PeerRole.Mobile ? PeerRole.Pc : PeerRole.Mobile;

        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("seq", message.Seq);
            writer.WriteNumber("ts", message.Ts);
            writer.WriteString("kind", message.Kind);
            if (message.Corr is not null)
            {
                writer.WriteString("corr", message.Corr);
            }

            writer.WritePropertyName("body");
            message.Body.WriteTo(writer);
            writer.WriteEndObject();
        }

        byte[] bytes = buffer.WrittenSpan.ToArray();

        // Round-trip through the decoder so we never emit something a conforming receiver would reject.
        if (!TryDecode(bytes, receiver, schema, out _, out error))
        {
            return false;
        }

        utf8Json = bytes;
        error = default;
        return true;
    }

    /// <summary>
    /// Rejects, as <see cref="ProtocolErrorCode.MalformedFrame"/>: a BOM, invalid UTF-8 anywhere (including encoded surrogates and
    /// overlong forms), invalid JSON, nesting beyond the limit, an object with more than the allowed number of properties, and any escaped string or property name that does not decode to
    /// well-formed UTF-16 (a lone surrogate escape).
    /// </summary>
    private static bool TryValidateText(ReadOnlySpan<byte> utf8Json, SchemaLimits limits, out ProtocolError error)
    {
        if (utf8Json.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "inner message starts with a byte order mark");
            return false;
        }

        if (!System.Text.Unicode.Utf8.IsValid(utf8Json))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "inner message is not valid UTF-8");
            return false;
        }

        try
        {
            var reader = new Utf8JsonReader(utf8Json, new JsonReaderOptions { MaxDepth = limits.MaxJsonDepth, CommentHandling = JsonCommentHandling.Disallow, AllowTrailingCommas = false });

            // Property count per open object. The stack depth is bounded by MaxDepth; arrays push a placeholder.
            var counts = new Stack<int>();
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                    case JsonTokenType.StartArray:
                        counts.Push(0);
                        break;
                    case JsonTokenType.EndObject:
                    case JsonTokenType.EndArray:
                        counts.Pop();
                        break;
                    case JsonTokenType.PropertyName:
                        int count = counts.Pop() + 1;
                        if (count > limits.MaxObjectProperties)
                        {
                            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "a JSON object has too many properties");
                            return false;
                        }

                        counts.Push(count);
                        break;
                }

                if ((reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName) && reader.ValueIsEscaped)
                {
                    // GetString throws InvalidOperationException on an escape that is not well-formed UTF-16.
                    string value = reader.GetString() ?? string.Empty;
                    if (!IsWellFormedUtf16(value))
                    {
                        error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "inner message contains an invalid string");
                        return false;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "inner message is not valid JSON");
            return false;
        }

        error = default;
        return true;
    }

    private static bool IsWellFormedUtf16(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                {
                    return false;
                }

                i++;
            }
            else if (char.IsLowSurrogate(c))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryValidate(
        JsonElement root,
        PeerRole receiver,
        bool isDecode,
        MessageSchema schema,
        [NotNullWhen(true)] out InnerMessage? message,
        out ProtocolError error)
    {
        _ = isDecode;
        message = null;
        SchemaLimits limits = schema.Limits;

        if (root.ValueKind != JsonValueKind.Object)
        {
            return Invalid(out error, "message is not a JSON object");
        }

        if (!root.TryGetProperty("seq", out JsonElement seqEl) || !TryGetSafeInteger(seqEl, limits, out long seq))
        {
            return Invalid(out error, "seq is missing or not a safe non-negative integer");
        }

        if (!root.TryGetProperty("ts", out JsonElement tsEl) || !TryGetSafeInteger(tsEl, limits, out long ts))
        {
            return Invalid(out error, "ts is missing or not a safe non-negative integer");
        }

        if (!root.TryGetProperty("kind", out JsonElement kindEl) || kindEl.ValueKind != JsonValueKind.String)
        {
            return Invalid(out error, "kind is missing or not a string");
        }

        string kind = kindEl.GetString() ?? string.Empty;
        if (kind.Length == 0 || kind.Length > limits.MaxKindLength)
        {
            return Invalid(out error, "kind has an invalid length");
        }

        string? corr = null;
        if (root.TryGetProperty("corr", out JsonElement corrEl))
        {
            if (corrEl.ValueKind != JsonValueKind.String || corrEl.GetString() is not { } corrValue || !HeaderRules.IsValidIdentifier(corrValue, limits.MaxCorrLength))
            {
                return Invalid(out error, "corr is not a valid identifier");
            }

            corr = corrValue;
        }

        if (!schema.TryGetKind(kind, out KindSpec spec))
        {
            error = new ProtocolError(ProtocolErrorCode.UnsupportedKind, "message kind is not allowlisted");
            return false;
        }

        bool directionOk = spec.Direction switch
        {
            KindDirection.Both => true,
            KindDirection.MobileToPc => receiver == PeerRole.Pc,
            KindDirection.PcToMobile => receiver == PeerRole.Mobile,
            _ => false,
        };
        if (!directionOk)
        {
            error = new ProtocolError(ProtocolErrorCode.UnsupportedKind, "message kind is not allowed in this direction");
            return false;
        }

        if (!root.TryGetProperty("body", out JsonElement body) || body.ValueKind != JsonValueKind.Object)
        {
            return Invalid(out error, "body is missing or not a JSON object");
        }

        if (!TryValidateBody(spec, body, limits, out error))
        {
            return false;
        }

        message = new InnerMessage((ulong)seq, ts, kind, corr, body.Clone());
        error = default;
        return true;
    }

    private static bool TryValidateBody(KindSpec spec, JsonElement body, SchemaLimits limits, out ProtocolError error)
    {
        var declared = new HashSet<string>(StringComparer.Ordinal);
        foreach (FieldSpec field in spec.Fields)
        {
            declared.Add(field.Name);
            if (!body.TryGetProperty(field.Name, out JsonElement value))
            {
                if (field.Required)
                {
                    return Invalid(out error, "a required body field is missing");
                }

                continue;
            }

            if (!TryValidateField(field, value, limits))
            {
                return Invalid(out error, "a body field has the wrong type or exceeds its limit");
            }
        }

        // Generic limits for everything that is not a declared scalar field: unknown fields and nested content.
        foreach (JsonProperty property in body.EnumerateObject())
        {
            if (Encoding.UTF8.GetByteCount(property.Name) > limits.MaxPropertyNameBytes)
            {
                return Invalid(out error, "a property name exceeds the limit");
            }

            bool isDeclaredScalar = declared.Contains(property.Name) && IsScalarField(spec, property.Name);
            if (!isDeclaredScalar && !WalkGeneric(property.Value, limits, depth: 1))
            {
                return Invalid(out error, "a body value exceeds a generic limit");
            }
        }

        error = default;
        return true;
    }

    private static bool IsScalarField(KindSpec spec, string name)
    {
        foreach (FieldSpec f in spec.Fields)
        {
            if (string.Equals(f.Name, name, StringComparison.Ordinal))
            {
                return f.Type is FieldType.UnsignedInteger or FieldType.Text or FieldType.Flag or FieldType.Enum or FieldType.TextArray;
            }
        }

        return false;
    }

    private static bool TryValidateField(FieldSpec field, JsonElement value, SchemaLimits limits)
    {
        switch (field.Type)
        {
            case FieldType.UnsignedInteger:
                return TryGetSafeInteger(value, limits, out _);
            case FieldType.Flag:
                return value.ValueKind is JsonValueKind.True or JsonValueKind.False;
            case FieldType.Text:
                return value.ValueKind == JsonValueKind.String && Utf8Length(value) <= (field.MaxStringBytes ?? limits.MaxStringBytes);
            case FieldType.Enum:
                return value.ValueKind == JsonValueKind.String && field.Values is not null && field.Values.Contains(value.GetString()!, StringComparer.Ordinal);
            case FieldType.JsonObject:
                return value.ValueKind == JsonValueKind.Object && WalkGeneric(value, limits, depth: 1);
            case FieldType.JsonArray:
                return value.ValueKind == JsonValueKind.Array
                    && value.GetArrayLength() <= (field.MaxItems ?? limits.MaxArrayItems)
                    && WalkGeneric(value, limits, depth: 1);
            case FieldType.TextArray:
                if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > (field.MaxItems ?? limits.MaxArrayItems))
                {
                    return false;
                }

                foreach (JsonElement item in value.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String || Utf8Length(item) > (field.MaxStringBytes ?? limits.MaxStringBytes))
                    {
                        return false;
                    }
                }

                return true;
            default:
                return false;
        }
    }

    private static bool WalkGeneric(JsonElement value, SchemaLimits limits, int depth)
    {
        if (depth > limits.MaxJsonDepth)
        {
            return false;
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                return Utf8Length(value) <= limits.MaxStringBytes;
            case JsonValueKind.Array:
                if (value.GetArrayLength() > limits.MaxArrayItems)
                {
                    return false;
                }

                foreach (JsonElement item in value.EnumerateArray())
                {
                    if (!WalkGeneric(item, limits, depth + 1))
                    {
                        return false;
                    }
                }

                return true;
            case JsonValueKind.Object:
                foreach (JsonProperty p in value.EnumerateObject())
                {
                    if (Encoding.UTF8.GetByteCount(p.Name) > limits.MaxPropertyNameBytes || !WalkGeneric(p.Value, limits, depth + 1))
                    {
                        return false;
                    }
                }

                return true;
            default:
                return true;
        }
    }

    private static int Utf8Length(JsonElement stringValue) => Encoding.UTF8.GetByteCount(stringValue.GetString()!);

    private static bool TryGetSafeInteger(JsonElement value, SchemaLimits limits, out long result)
    {
        result = 0;
        return value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out result) && result >= 0 && result <= limits.MaxSafeInteger;
    }

    private static bool Invalid(out ProtocolError error, string detail)
    {
        error = new ProtocolError(ProtocolErrorCode.InvalidMessage, detail);
        return false;
    }
}

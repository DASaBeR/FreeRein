namespace FreeRein.Connectivity.Protocol;

/// <summary>
/// The relay-visible outer header of a frame (protocol doc section 2.1). It contains nothing derived from application content.
/// Create it with the object initializer; <see cref="FrameCodec"/> validates it on encode and decode.
/// </summary>
public sealed record OuterHeader
{
    /// <summary>Protocol major version (field <c>v</c>). Must equal <see cref="ProtocolConstants.MajorVersion"/>.</summary>
    public int Version { get; init; } = ProtocolConstants.MajorVersion;

    /// <summary>Frame type (field <c>t</c>).</summary>
    public required FrameType Type { get; init; }

    /// <summary>Destination device ID or rendezvous ID (field <c>dst</c>). Unused in direct modes.</summary>
    public string? Dst { get; init; }

    /// <summary>
    /// Source device ID (field <c>src</c>). <b>Set by the Relay</b> from the authenticated connection. A client-supplied value
    /// carries no meaning and must be ignored or overwritten by the Relay (it is excluded from the AEAD associated data).
    /// </summary>
    public string? Src { get; init; }

    /// <summary>Opaque random channel ID, the Noise session ID (field <c>ch</c>).</summary>
    public string? Channel { get; init; }

    /// <summary>Random 96-bit message ID as 16 unpadded base64url characters (field <c>id</c>).</summary>
    public string? Id { get; init; }
}

/// <summary>Validation rules for <see cref="OuterHeader"/> fields. The same rules are implemented in the TypeScript package.</summary>
public static class HeaderRules
{
    /// <summary>
    /// Identifier alphabet: <c>A-Z a-z 0-9 _ -</c>. It covers base32 device IDs and base64url values and needs no JSON escaping,
    /// which keeps the canonical header byte-identical across languages.
    /// </summary>
    public static bool IsIdentifierChar(char c) =>
        c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-';

    /// <summary>True when <paramref name="value"/> is 1 to <paramref name="maxLength"/> identifier characters.</summary>
    public static bool IsValidIdentifier(string? value, int maxLength = ProtocolConstants.MaxIdentifierLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength)
        {
            return false;
        }

        foreach (char c in value)
        {
            if (!IsIdentifierChar(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>True when <paramref name="value"/> is exactly <see cref="ProtocolConstants.MessageIdLength"/> identifier characters.</summary>
    public static bool IsValidMessageId(string? value) =>
        value is { Length: ProtocolConstants.MessageIdLength } && IsValidIdentifier(value, ProtocolConstants.MessageIdLength);

    /// <summary>
    /// Whether a frame type must carry <c>ch</c> and <c>id</c>. Handshake and data frames do; Relay control and ping frames do not.
    /// This is a Phase 1A choice that the protocol doc leaves open (to be confirmed in Phase 1B).
    /// </summary>
    public static bool RequiresChannelAndId(FrameType type) => type is FrameType.Handshake or FrameType.Data;

    /// <summary>Validates a header for encoding. Returns <see langword="true"/> when it is well formed.</summary>
    public static bool TryValidate(OuterHeader header, out ProtocolError error)
    {
        ArgumentNullException.ThrowIfNull(header);

        if (header.Version != ProtocolConstants.MajorVersion)
        {
            error = new ProtocolError(ProtocolErrorCode.ProtocolVersion, "unsupported protocol major version");
            return false;
        }

        if (FrameTypeWire.ToWire(header.Type) is null)
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "unknown frame type");
            return false;
        }

        if (header.Dst is not null && !IsValidIdentifier(header.Dst))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid dst");
            return false;
        }

        if (header.Src is not null && !IsValidIdentifier(header.Src))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid src");
            return false;
        }

        if (header.Channel is not null && !IsValidIdentifier(header.Channel))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid ch");
            return false;
        }

        if (header.Id is not null && !IsValidMessageId(header.Id))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid id");
            return false;
        }

        if (RequiresChannelAndId(header.Type) && (header.Channel is null || header.Id is null))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "ch and id are required for this frame type");
            return false;
        }

        error = default;
        return true;
    }
}

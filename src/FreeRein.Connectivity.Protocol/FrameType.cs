namespace FreeRein.Connectivity.Protocol;

/// <summary>Outer header frame type, field <c>t</c>.</summary>
public enum FrameType
{
    /// <summary>Noise handshake message (<c>hs</c>).</summary>
    Handshake = 1,

    /// <summary>Noise transport ciphertext (<c>d</c>).</summary>
    Data = 2,

    /// <summary>Relay control message, terminated at the Relay and not end-to-end encrypted (<c>c</c>).</summary>
    RelayControl = 3,

    /// <summary>Outer-level ping (<c>p</c>).</summary>
    Ping = 4,
}

/// <summary>Wire names of <see cref="FrameType"/>.</summary>
public static class FrameTypeWire
{
    /// <summary>Returns the wire name, or <see langword="null"/> for a value that is not a defined frame type.</summary>
    public static string? ToWire(FrameType type) => type switch
    {
        FrameType.Handshake => "hs",
        FrameType.Data => "d",
        FrameType.RelayControl => "c",
        FrameType.Ping => "p",
        _ => null,
    };

    /// <summary>Parses a wire name. Exact, case-sensitive match only.</summary>
    public static bool TryParse(string? wire, out FrameType type)
    {
        switch (wire)
        {
            case "hs": type = FrameType.Handshake; return true;
            case "d": type = FrameType.Data; return true;
            case "c": type = FrameType.RelayControl; return true;
            case "p": type = FrameType.Ping; return true;
            default: type = default; return false;
        }
    }
}

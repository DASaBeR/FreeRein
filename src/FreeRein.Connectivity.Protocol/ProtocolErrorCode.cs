namespace FreeRein.Connectivity.Protocol;

/// <summary>
/// Error codes that can cross the wire (in an <c>error</c> message or a Relay <c>error</c> control message) or that the codec
/// reports locally. User-facing diagnostics live in <c>FreeRein.Connectivity.Abstractions</c>.
/// </summary>
public enum ProtocolErrorCode
{
    /// <summary>The frame or message is structurally invalid. Added in Phase 1A: the protocol doc had no code for this.</summary>
    MalformedFrame = 1,

    /// <summary>A frame is larger than the configured maximum.</summary>
    FrameTooLarge,

    /// <summary>Unknown major version, or a peer below the configured minimum minor version.</summary>
    ProtocolVersion,

    /// <summary>The message kind is not on the allowlist, or is not allowed in this direction. Never executed.</summary>
    UnsupportedKind,

    /// <summary>The message envelope or body violates the schema. Added in Phase 1A.</summary>
    InvalidMessage,

    /// <summary>Relay or PC refused the operation.</summary>
    NotAuthorized,

    /// <summary>The Relay has no route to the destination.</summary>
    NoRoute,

    /// <summary>A rate limit was hit.</summary>
    RateLimited,

    /// <summary>A slow peer kept its queue full for too long.</summary>
    BackpressureTimeout,

    /// <summary>Noise transport decryption failed. The channel is closed; there is no retry on the same keys.</summary>
    DecryptFailed,

    /// <summary>Authentication failed.</summary>
    AuthFailed,

    /// <summary>Resume was requested from a point outside the buffer.</summary>
    ResumeGap,

    /// <summary>A newer authenticated session for the same pair and device replaced this one.</summary>
    Superseded,

    /// <summary>The device's access was revoked.</summary>
    DeviceRevoked,

    /// <summary>The pairing secret has expired.</summary>
    PairingExpired,
}

/// <summary>Wire names (<c>SCREAMING_SNAKE_CASE</c>) of <see cref="ProtocolErrorCode"/>.</summary>
public static class ProtocolErrorCodeWire
{
    /// <summary>Returns the wire name, or <see langword="null"/> for an undefined value.</summary>
    public static string? ToWire(ProtocolErrorCode code) => code switch
    {
        ProtocolErrorCode.MalformedFrame => "MALFORMED_FRAME",
        ProtocolErrorCode.FrameTooLarge => "FRAME_TOO_LARGE",
        ProtocolErrorCode.ProtocolVersion => "PROTOCOL_VERSION",
        ProtocolErrorCode.UnsupportedKind => "UNSUPPORTED_KIND",
        ProtocolErrorCode.InvalidMessage => "INVALID_MESSAGE",
        ProtocolErrorCode.NotAuthorized => "NOT_AUTHORIZED",
        ProtocolErrorCode.NoRoute => "NO_ROUTE",
        ProtocolErrorCode.RateLimited => "RATE_LIMITED",
        ProtocolErrorCode.BackpressureTimeout => "BACKPRESSURE_TIMEOUT",
        ProtocolErrorCode.DecryptFailed => "DECRYPT_FAILED",
        ProtocolErrorCode.AuthFailed => "AUTH_FAILED",
        ProtocolErrorCode.ResumeGap => "RESUME_GAP",
        ProtocolErrorCode.Superseded => "SUPERSEDED",
        ProtocolErrorCode.DeviceRevoked => "DEVICE_REVOKED",
        ProtocolErrorCode.PairingExpired => "PAIRING_EXPIRED",
        _ => null,
    };

    /// <summary>Parses a wire name. Unknown names return <see langword="false"/> (a peer may send codes added in a later minor version).</summary>
    public static bool TryParse(string? wire, out ProtocolErrorCode code)
    {
        foreach (ProtocolErrorCode candidate in Enum.GetValues<ProtocolErrorCode>())
        {
            if (string.Equals(ToWire(candidate), wire, StringComparison.Ordinal))
            {
                code = candidate;
                return true;
            }
        }

        code = default;
        return false;
    }
}

using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity;

/// <summary>User-facing diagnostic codes (protocol doc section 11). Local only: the user sees the message, never internals or secrets.</summary>
public enum DiagnosticCode
{
    /// <summary>LAN or direct endpoint did not answer in time.</summary>
    ConnectTimeout = 1,

    /// <summary>No network route to the PC.</summary>
    NoRoute,

    /// <summary>The Relay cannot be reached.</summary>
    RelayUnreachable,

    /// <summary>The PC is offline on the Relay.</summary>
    PeerOffline,

    /// <summary>Device identity mismatch or decryption failure.</summary>
    AuthFailed,

    /// <summary>Same user-facing meaning as <see cref="AuthFailed"/>, kept separate for the local debug log.</summary>
    DecryptFailed,

    /// <summary>The pairing secret has expired.</summary>
    PairingExpired,

    /// <summary>The device's access was revoked.</summary>
    DeviceRevoked,

    /// <summary>Incompatible protocol versions.</summary>
    ProtocolVersion,

    /// <summary>Connection refused, probably by the Windows Firewall.</summary>
    FirewallSuspected,

    /// <summary>Too many attempts.</summary>
    RateLimited,
}

/// <summary>Maps diagnostic codes to the user-facing messages of the protocol doc, and wire errors to diagnostics.</summary>
public static class DiagnosticMessages
{
    /// <summary>The user-facing message for a diagnostic code. Constant text: no internals, addresses or secrets.</summary>
    public static string UserMessage(DiagnosticCode code) => code switch
    {
        DiagnosticCode.ConnectTimeout => "Your PC didn't respond. Check that it's on and FreeRein is running.",
        DiagnosticCode.NoRoute => "No network route to your PC. Your VPN may block device-to-device traffic. Try the Relay.",
        DiagnosticCode.RelayUnreachable => "Can't reach your Relay server. Check the address and that it's running.",
        DiagnosticCode.PeerOffline => "Your PC is offline on the Relay.",
        DiagnosticCode.AuthFailed or DiagnosticCode.DecryptFailed => "Secure connection failed. The device identity didn't match.",
        DiagnosticCode.PairingExpired => "This pairing code has expired. Generate a new QR code on your PC.",
        DiagnosticCode.DeviceRevoked => "This device's access was revoked. Pair again from your PC.",
        DiagnosticCode.ProtocolVersion => "Your PC and phone run incompatible versions. Update FreeRein.",
        DiagnosticCode.FirewallSuspected => "Connection refused. The Windows Firewall may be blocking FreeRein.",
        DiagnosticCode.RateLimited => "Too many attempts. Wait a moment and try again.",
        _ => throw new ArgumentOutOfRangeException(nameof(code), code, "Unknown diagnostic code."),
    };

    /// <summary>Maps a wire-level error to the diagnostic shown to the user, or <see langword="null"/> when no user-facing hint exists.</summary>
    public static DiagnosticCode? FromProtocolError(ProtocolErrorCode code) => code switch
    {
        ProtocolErrorCode.NoRoute => DiagnosticCode.NoRoute,
        ProtocolErrorCode.RateLimited => DiagnosticCode.RateLimited,
        ProtocolErrorCode.DecryptFailed => DiagnosticCode.DecryptFailed,
        ProtocolErrorCode.AuthFailed => DiagnosticCode.AuthFailed,
        ProtocolErrorCode.ProtocolVersion => DiagnosticCode.ProtocolVersion,
        ProtocolErrorCode.DeviceRevoked => DiagnosticCode.DeviceRevoked,
        ProtocolErrorCode.PairingExpired => DiagnosticCode.PairingExpired,
        ProtocolErrorCode.NotAuthorized => DiagnosticCode.AuthFailed,
        _ => null,
    };
}

/// <summary>User-facing messages for <see cref="LinkQuality"/> (ADR-012, ADR-013, roadmap 3A).</summary>
public static class LinkQualityMessages
{
    /// <summary>Returns a user-facing status message for <paramref name="quality"/>.</summary>
    public static string UserMessage(LinkQuality quality) => quality switch
    {
        LinkQuality.Good => "Connected.",
        LinkQuality.SlowOrLossy => "Connected, but the network is losing packets.",
        LinkQuality.Unreachable => "Connection unreachable.",
        LinkQuality.Unknown => "Checking connection quality...",
        _ => throw new ArgumentOutOfRangeException(nameof(quality), quality, "Unknown link quality."),
    };
}

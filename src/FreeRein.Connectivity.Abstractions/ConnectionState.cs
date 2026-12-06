namespace FreeRein.Connectivity;

/// <summary>
/// The connection state model (overview section 7). A successful WebSocket connection does not mean the device is authenticated:
/// each stage is reported separately. Any failure in the authentication or crypto layers moves to <see cref="Failed"/>
/// (fail closed) with a diagnostic code. There is no downgrade path.
/// </summary>
public enum ConnectionState
{
    /// <summary>No connection and no attempt in progress.</summary>
    Disconnected = 0,

    /// <summary>The OS reports a usable network.</summary>
    NetworkAvailable,

    /// <summary>The transport (TCP and WebSocket) is open. Nothing is authenticated yet.</summary>
    TransportConnected,

    /// <summary>Relay mode only: the Relay challenge succeeded. Skipped in direct modes.</summary>
    DeviceAuthenticated,

    /// <summary>The Noise handshake completed.</summary>
    SecureChannelEstablished,

    /// <summary>The peer key is in the local pair store and not revoked.</summary>
    PairAuthorized,

    /// <summary>The PC reported agent sessions. The connection is fully usable.</summary>
    AgentSessionAvailable,

    /// <summary>A timeout or error occurred. Always followed by <see cref="Backoff"/> unless the manager is stopped.</summary>
    Failed,

    /// <summary>Waiting before the next attempt (exponential backoff with jitter).</summary>
    Backoff,
}

/// <summary>The kind of endpoint a connection uses, in the default order of attempts (ADR-013).</summary>
public enum EndpointKind
{
    /// <summary>Mode A: LAN direct.</summary>
    Lan = 1,

    /// <summary>Mode B: an address on a private network the user already runs (WireGuard, Tailscale, ZeroTier, corporate VPN, port forward).</summary>
    PrivateNetwork,

    /// <summary>Mode C: the self-hosted Relay.</summary>
    Relay,
}

/// <summary>How well a working connection performs. Reported honestly instead of "disconnected" (ADR-012, ADR-013).</summary>
public enum LinkQuality
{
    /// <summary>Not measured yet.</summary>
    Unknown = 0,

    /// <summary>Normal.</summary>
    Good,

    /// <summary>Connected, but slow or losing packets. Liveness is judged by any received bytes and timeouts are adaptive.</summary>
    SlowOrLossy,

    /// <summary>No bytes are arriving.</summary>
    Unreachable,
}

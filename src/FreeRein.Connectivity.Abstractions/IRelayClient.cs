using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity;

/// <summary>Online presence reported by the Relay for a granted peer (ADR-007, protocol doc section 7).</summary>
public enum RelayPeerPresence
{
    /// <summary>Peer is not currently connected to the Relay.</summary>
    Offline = 0,

    /// <summary>Peer is connected and authenticated on the Relay.</summary>
    Online,
}

/// <summary>Presence notification delivered by the Relay for one granted peer.</summary>
public sealed record RelayPresenceEvent(string PeerDeviceId, RelayPeerPresence Presence);

/// <summary>Connection state of an <see cref="IRelayClient"/>.</summary>
public enum RelayClientState
{
    /// <summary>Not connected to the Relay.</summary>
    Disconnected = 0,

    /// <summary>WebSocket connected; Relay authentication not yet complete.</summary>
    Connected,

    /// <summary>Authenticated to the Relay and ready to forward encrypted frames.</summary>
    Authenticated,

    /// <summary>Relay signalled graceful shutdown (<c>1001 Going Away</c>); client should reconnect with backoff.</summary>
    GoingAway,
}

/// <summary>
/// Client-side contract for Mode C (self-hosted Relay): Relay device authentication, enrollment, presence,
/// single-use pairing rendezvous, and encrypted frame forwarding (overview section 6, roadmap 4A/4B).
/// </summary>
public interface IRelayClient : IAsyncDisposable
{
    /// <summary>Current Relay client connection state.</summary>
    RelayClientState State { get; }

    /// <summary>Raised when the Relay reports a granted peer coming online or going offline.</summary>
    event EventHandler<RelayPresenceEvent>? PresenceChanged;

    /// <summary>Connects to the configured Relay and authenticates this device.</summary>
    ValueTask ConnectAsync(Uri relayUri, CancellationToken cancellationToken);

    /// <summary>Enrolls this device using a one-time operator-issued invite token.</summary>
    ValueTask EnrollAsync(string inviteToken, CancellationToken cancellationToken);

    /// <summary>Registers a single-use pairing rendezvous ID (PC side, Mode C).</summary>
    ValueTask OpenRendezvousAsync(string rendezvousId, DateTimeOffset expiresAt, CancellationToken cancellationToken);

    /// <summary>Forwards an opaque outer-framed encrypted message through the Relay.</summary>
    ValueTask SendFrameAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken);

    /// <summary>Receives the next opaque frame from the Relay, or <see langword="null"/> when closed.</summary>
    ValueTask<byte[]?> ReceiveFrameAsync(CancellationToken cancellationToken);

    /// <summary>Closes the Relay connection gracefully.</summary>
    ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken);
}


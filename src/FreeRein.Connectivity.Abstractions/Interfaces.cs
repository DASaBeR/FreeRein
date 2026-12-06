using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity;

/// <summary>
/// Moves opaque binary frames over one established transport (WebSocket over LAN, a private network, or the Relay), with bounded
/// queues and cancellation. It knows nothing about Noise or message kinds.
/// </summary>
public interface ITransportConnection : IAsyncDisposable
{
    /// <summary>The endpoint kind this connection uses.</summary>
    EndpointKind Kind { get; }

    /// <summary>
    /// The largest frame this connection accepts, in bytes. An implementation must stop reading and close with
    /// <see cref="ProtocolErrorCode.FrameTooLarge"/> as soon as an incoming message exceeds it (for example while reassembling
    /// WebSocket fragments). It must never buffer an oversized message completely first: that would be a pre-authentication
    /// memory exhaustion (Phase 1B review).
    /// </summary>
    int MaxFrameBytes { get; }

    /// <summary>Sends one frame. Waits (backpressure) when the bounded send queue is full, and fails when it stays full too long.</summary>
    ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken);

    /// <summary>Receives the next frame, at most <see cref="MaxFrameBytes"/> long, or <see langword="null"/> when the connection closed.</summary>
    ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Closes the connection. Cancelling pending sends is part of closing.
    /// </summary>
    /// <param name="reason">The protocol error that caused the close, or <see langword="null"/> for a normal close.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken);

    /// <summary>The protocol error that caused the connection to close, if known.</summary>
    ProtocolErrorCode? CloseReason => null;
}

/// <summary>Why a secure channel closed.</summary>
/// <param name="Code">The protocol error, or <see langword="null"/> for a normal close.</param>
/// <param name="ByPeer"><see langword="true"/> when the peer closed or reported the error, <see langword="false"/> when this side did.</param>
public readonly record struct ChannelCloseReason(ProtocolErrorCode? Code, bool ByPeer);

/// <summary>Produces an <see cref="ITransportConnection"/> for one endpoint kind.</summary>
public interface IConnectionProvider
{
    /// <summary>The endpoint kind this provider handles.</summary>
    EndpointKind Kind { get; }

    /// <summary>Opens a transport connection. Uses a short connect timeout (3 to 5 s, ADR-013) so a filtered endpoint fails fast.</summary>
    ValueTask<ITransportConnection> ConnectAsync(ConnectionEndpoint endpoint, CancellationToken cancellationToken);
}

/// <summary>
/// A Noise session over a transport: plaintext application messages in, plaintext application messages out. Any decryption
/// failure closes the channel (no retry on the same keys). The peer identity comes from the handshake, never from a message.
/// The Noise primitives live in <c>FreeRein.Connectivity.Security</c>; the channel over a transport arrives in Phase 2.
/// </summary>
public interface ISecureChannel : IAsyncDisposable
{
    /// <summary>The authenticated peer's device ID, derived from its static key proven in the handshake.</summary>
    string PeerDeviceId { get; }

    /// <summary>The minor protocol version agreed in <c>hello</c>, or <see langword="null"/> before the exchange completes.</summary>
    int? NegotiatedMinorVersion { get; }

    /// <summary>Why the channel closed, or <see langword="null"/> while it is open.</summary>
    ChannelCloseReason? CloseReason { get; }

    /// <summary>
    /// Encrypts and sends one application message. The channel assigns <c>seq</c> (strictly increasing) and <c>ts</c>, so a caller
    /// cannot break sequence monotonicity. Returns the assigned <c>seq</c>.
    /// </summary>
    ValueTask<ulong> SendAsync(string kind, string? corr, System.Text.Json.JsonElement body, CancellationToken cancellationToken);

    /// <summary>
    /// Receives and validates the next application message, or <see langword="null"/> when the channel closed; then
    /// <see cref="CloseReason"/> says why.
    /// </summary>
    ValueTask<InnerMessage?> ReceiveAsync(CancellationToken cancellationToken);

    /// <summary>Rekeys the send direction. Normally automatic (10,000 messages or 30 minutes).</summary>
    ValueTask RekeyAsync(CancellationToken cancellationToken);

    /// <summary>Closes the channel, telling the peer the reason when there is one.</summary>
    ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken);
}

/// <summary>Endpoint selection, the connection state machine, reconnects and diagnostics.</summary>
public interface IConnectionManager : IAsyncDisposable
{
    /// <summary>The current state.</summary>
    ConnectionState State { get; }

    /// <summary>The current measured link quality.</summary>
    LinkQuality Quality { get; }

    /// <summary>The most recent failure diagnostic, if any.</summary>
    DiagnosticCode? LastDiagnostic { get; }

    /// <summary>Raised on every state change.</summary>
    event EventHandler<ConnectionStateChange>? StateChanged;

    /// <summary>Starts connecting and keeps the connection alive until <see cref="StopAsync"/>.</summary>
    ValueTask StartAsync(CancellationToken cancellationToken);

    /// <summary>Stops connecting and closes the connection gracefully.</summary>
    ValueTask StopAsync(CancellationToken cancellationToken);
}

/// <summary>Outcome of routing one message.</summary>
public enum RouteOutcome
{
    /// <summary>A handler processed the message.</summary>
    Handled = 1,

    /// <summary>No handler is registered for the kind. The caller answers with <c>error{UNSUPPORTED_KIND}</c>.</summary>
    UnsupportedKind,

    /// <summary>The pair policy forbids the operation. The caller answers with <c>error{NOT_AUTHORIZED}</c>.</summary>
    NotAuthorized,

    /// <summary>The handler failed.</summary>
    Failed,
}

/// <summary>
/// Dispatches typed application messages to handlers (Agent Adapters) and enforces authorization. The boundary between
/// connectivity and agent execution: Agent Adapters only use the application protocol, through this interface.
/// </summary>
public interface IMessageRouter
{
    /// <summary>Routes one validated message received from an authenticated, authorized peer.</summary>
    /// <param name="peerDeviceId">The authenticated peer's device ID (never taken from the message itself).</param>
    /// <param name="message">The validated message.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    ValueTask<RouteOutcome> RouteAsync(string peerDeviceId, InnerMessage message, CancellationToken cancellationToken);
}

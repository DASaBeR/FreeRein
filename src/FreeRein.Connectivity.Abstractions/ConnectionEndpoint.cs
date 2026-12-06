namespace FreeRein.Connectivity;

/// <summary>One way to reach a peer: an endpoint kind plus a WebSocket URI (<c>ws://</c> for LAN and private networks, <c>wss://</c> for the Relay).</summary>
/// <param name="Kind">The endpoint kind.</param>
/// <param name="Uri">The WebSocket URI.</param>
public sealed record ConnectionEndpoint(EndpointKind Kind, Uri Uri);

/// <summary>A connection state change, published by <see cref="IConnectionManager"/>.</summary>
/// <param name="Previous">The state before the change.</param>
/// <param name="Current">The state after the change.</param>
/// <param name="Diagnostic">Why a connection failed, when <paramref name="Current"/> is <see cref="ConnectionState.Failed"/>.</param>
/// <param name="Endpoint">The endpoint in use, if any.</param>
/// <param name="Quality">The link quality, when known.</param>
public sealed record ConnectionStateChange(
    ConnectionState Previous,
    ConnectionState Current,
    DiagnosticCode? Diagnostic = null,
    ConnectionEndpoint? Endpoint = null,
    LinkQuality Quality = LinkQuality.Unknown);

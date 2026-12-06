using System.Net.WebSockets;

namespace FreeRein.Relay.Routing;

/// <summary>Handles accepted Relay WebSocket connections and graceful shutdown.</summary>
public interface IRelayConnectionRouter
{
    /// <summary>Handles one upgraded WebSocket connection until close or cancellation.</summary>
    Task HandleWebSocketAsync(HttpContext context, WebSocket socket, CancellationToken cancellationToken);

    /// <summary>Sends <c>1001 Going Away</c> to all connected clients during graceful shutdown.</summary>
    Task ShutdownGoingAwayAsync(CancellationToken cancellationToken);
}


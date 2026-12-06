using System.Net.WebSockets;

namespace FreeRein.Connectivity.Transport;

/// <summary>Configuration for <see cref="WebSocketConnectionProvider"/>.</summary>
public sealed class WebSocketProviderOptions
{
    /// <summary>Endpoint kind this provider serves. Default <see cref="EndpointKind.Lan"/>.</summary>
    public EndpointKind Kind { get; init; } = EndpointKind.Lan;

    /// <summary>Connect timeout (3 to 5 s recommended by ADR-013). Default 4 s.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(4);

    /// <summary>Transport options applied to opened connections.</summary>
    public WebSocketTransportOptions TransportOptions { get; init; } = new();

    /// <summary>Optional callback to customize <see cref="ClientWebSocketOptions"/> before connecting.</summary>
    public Action<ClientWebSocketOptions>? ConfigureSocket { get; init; }

    internal void Validate()
    {
        if (ConnectTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(ConnectTimeout), "ConnectTimeout must be positive");
        }

        TransportOptions.Validate();
    }
}

/// <summary>
/// <see cref="IConnectionProvider"/> opening <see cref="ClientWebSocket"/> connections with a short connect timeout
/// (3 to 5 s default per ADR-013) and returning <see cref="WebSocketTransportConnection"/>.
/// </summary>
public sealed class WebSocketConnectionProvider : IConnectionProvider
{
    private readonly WebSocketProviderOptions options;

    /// <summary>Creates a WebSocket connection provider.</summary>
    public WebSocketConnectionProvider(WebSocketProviderOptions? options = null)
    {
        this.options = options ?? new WebSocketProviderOptions();
        this.options.Validate();
    }

    /// <inheritdoc />
    public EndpointKind Kind => options.Kind;

    /// <inheritdoc />
    public async ValueTask<ITransportConnection> ConnectAsync(ConnectionEndpoint endpoint, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (endpoint.Uri.Scheme is not ("ws" or "wss"))
        {
            throw new ArgumentException("WebSocket endpoint URI must use ws:// or wss://", nameof(endpoint));
        }

        var client = new ClientWebSocket();
        options.ConfigureSocket?.Invoke(client.Options);

        using var timeoutCts = new CancellationTokenSource(options.ConnectTimeout, options.TransportOptions.TimeProvider);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        try
        {
            await client.ConnectAsync(endpoint.Uri, linkedCts.Token).ConfigureAwait(false);
            return new WebSocketTransportConnection(endpoint.Kind, client, options.TransportOptions);
        }
        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            client.Dispose();
            throw new TimeoutException($"WebSocket connect timed out after {options.ConnectTimeout.TotalSeconds:0.#} s");
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }
}

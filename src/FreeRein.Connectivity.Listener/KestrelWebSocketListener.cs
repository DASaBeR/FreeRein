using System.Net;
using System.Net.WebSockets;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Transport;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

using FreeRein.Connectivity.Security;

namespace FreeRein.Connectivity.Listener;

/// <summary>Configuration for <see cref="KestrelWebSocketListener"/>.</summary>
public sealed class WebSocketListenerOptions
{
    /// <summary>Explicit local IP addresses to bind. Must be non-empty; wildcard addresses require <see cref="AllowWildcardBinding"/>.</summary>
    public required IReadOnlyList<IPAddress> BindAddresses { get; init; }

    /// <summary>TCP port to listen on (0 selects an ephemeral port for tests). Default 47321.</summary>
    public int Port { get; init; } = 47321;

    /// <summary>WebSocket endpoint path. Default <c>/ws</c>.</summary>
    public string Path { get; init; } = "/ws";

    /// <summary>Must be explicitly set to <see langword="true"/> to permit <c>0.0.0.0</c> or <c>[::]</c> (ADR-004).</summary>
    public bool AllowWildcardBinding { get; init; }

    /// <summary>Maximum frame size in bytes after authentication (default 64 KiB, hard ceiling 256 KiB).</summary>
    public int MaxFrameBytes { get; init; } = ProtocolConstants.DefaultMaxFrameBytes;

    /// <summary>
    /// Strict maximum frame size in bytes accepted BEFORE <see cref="ListenerConnectionContext.CompleteHandshake"/> is called.
    /// Noise handshake messages and <c>hello</c> are well under 1 KiB, so capping pre-auth frames at 2 KiB prevents
    /// pre-authentication memory amplification on LAN and port-forwarded listeners (roadmap 3B).
    /// </summary>
    public int PreHandshakeMaxFrameBytes { get; init; } = 2048;

    /// <summary>Full pre-auth handshake timeout. Default 10 s (protocol doc section 3).</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Timeout if the peer sends no message after opening the transport. Default 5 s (protocol doc section 3).</summary>
    public TimeSpan NoMessageTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Maximum concurrent pre-handshake connections per source IP. Default 10.</summary>
    public int MaxPreHandshakeConnectionsPerIp { get; init; } = 10;

    /// <summary>Maximum concurrent pre-handshake connections from all sources together. Default 256.</summary>
    public int MaxPreHandshakeConnectionsTotal { get; init; } = 256;

    /// <summary>
    /// Time a new TCP connection has to deliver its complete HTTP upgrade request before Kestrel drops it. Defaults to
    /// <see cref="HandshakeTimeout"/>. This covers the window before the WebSocket exists, where the other pre-handshake limits cannot apply yet.
    /// </summary>
    public TimeSpan? HttpRequestTimeout { get; init; }

    /// <summary>Maximum concurrent TCP connections (pre-handshake and established). Default 512.</summary>
    public int MaxConcurrentConnections { get; init; } = 512;

    /// <summary>Maximum new pre-handshake connections per second per source IP. Default 1.</summary>
    public double PreHandshakeRateLimitPerSecond { get; init; } = 1.0;

    /// <summary>Burst tokens allowed per source IP before rate limiting applies. Default 2 (allows one quick 0.5 s KK reconnect).</summary>
    public double PreHandshakeRateBurst { get; init; } = 2.0;

    /// <summary>Send queue limits and timeouts applied to accepted connections.</summary>
    public WebSocketTransportOptions TransportOptions { get; init; } = new();

    /// <summary>Time provider for pre-handshake timeouts and rate limiting.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    internal void Validate()
    {
        if (BindAddresses is null || BindAddresses.Count == 0)
        {
            throw new ArgumentException("At least one explicit bind address is required (never 0.0.0.0 by default).", nameof(BindAddresses));
        }

        foreach (IPAddress address in BindAddresses)
        {
            if (address is null)
            {
                throw new ArgumentException("BindAddresses cannot contain null entries.", nameof(BindAddresses));
            }

            if (!AllowWildcardBinding && (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)))
            {
                throw new ArgumentException(
                    "Wildcard binding (0.0.0.0 or [::]) is disallowed by default (ADR-004). Pass explicit interface addresses or set AllowWildcardBinding.",
                    nameof(BindAddresses));
            }
        }

        if (Port is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(Port), "Port must be between 0 and 65535.");
        }

        if (string.IsNullOrWhiteSpace(Path) || !Path.StartsWith('/'))
        {
            throw new ArgumentException("Path must start with '/'.", nameof(Path));
        }

        if (MaxFrameBytes <= 0 || MaxFrameBytes > ProtocolConstants.HardMaxFrameBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxFrameBytes), $"MaxFrameBytes must be in 1..{ProtocolConstants.HardMaxFrameBytes}");
        }

        if (PreHandshakeMaxFrameBytes <= 0 || PreHandshakeMaxFrameBytes > MaxFrameBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(PreHandshakeMaxFrameBytes), $"PreHandshakeMaxFrameBytes must be in 1..{MaxFrameBytes}");
        }

        if (HandshakeTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout), "HandshakeTimeout must be positive.");
        }

        if (NoMessageTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(NoMessageTimeout), "NoMessageTimeout must be positive.");
        }

        if (HttpRequestTimeout is { } httpTimeout && httpTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(HttpRequestTimeout), "HttpRequestTimeout must be positive.");
        }

        if (MaxConcurrentConnections <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentConnections), "MaxConcurrentConnections must be positive.");
        }

        if (MaxPreHandshakeConnectionsTotal < MaxPreHandshakeConnectionsPerIp)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxPreHandshakeConnectionsTotal), "MaxPreHandshakeConnectionsTotal must be at least MaxPreHandshakeConnectionsPerIp.");
        }

        TransportOptions.Validate();
    }
}

/// <summary>Context passed to the connection handler for each accepted WebSocket connection.</summary>
public sealed class ListenerConnectionContext
{
    private readonly Action onHandshakeCompleted;

    internal ListenerConnectionContext(
        ITransportConnection connection,
        IPAddress? remoteAddress,
        IPAddress? localAddress,
        Action onHandshakeCompleted)
    {
        Connection = connection;
        RemoteAddress = remoteAddress;
        LocalAddress = localAddress;
        this.onHandshakeCompleted = onHandshakeCompleted;
    }

    /// <summary>
    /// Creates a context for a connection that did not come through the Kestrel listener, such as one peer's frames
    /// demultiplexed from a Relay connection (remote access plan 10B). <paramref name="mode"/> selects the Noise prologue
    /// and Relay addressing for this connection only.
    /// </summary>
    public ListenerConnectionContext(ITransportConnection connection, NoiseMode mode, Action? onHandshakeCompleted = null)
    {
        ArgumentNullException.ThrowIfNull(connection);
        Connection = connection;
        Mode = mode;
        this.onHandshakeCompleted = onHandshakeCompleted ?? (static () => { });
    }

    /// <summary>Noise mode for this connection, or <see langword="null"/> to use the session host's default.</summary>
    public NoiseMode? Mode { get; }

    /// <summary>The transport connection, enforcing pre-handshake timeouts until <see cref="CompleteHandshake"/> is called.</summary>
    public ITransportConnection Connection { get; }

    /// <summary>Remote peer IP address, if available.</summary>
    public IPAddress? RemoteAddress { get; }

    /// <summary>Local interface IP address that accepted the connection, if available.</summary>
    public IPAddress? LocalAddress { get; }

    /// <summary>Marks the pre-handshake phase complete, releasing the pre-handshake IP slot and disarming pre-handshake timeouts.</summary>
    public void CompleteHandshake() => onHandshakeCompleted();
}

/// <summary>
/// PC-side Kestrel WebSocket listener bound only to explicitly configured addresses, enforcing pre-handshake size,
/// no-message, handshake, per-IP concurrency, and per-IP rate limits (protocol doc section 3, ADR-004).
/// </summary>
public sealed class KestrelWebSocketListener : IAsyncDisposable
{
    private readonly WebSocketListenerOptions options;
    private readonly Func<ListenerConnectionContext, CancellationToken, Task> onConnectionAccepted;
    private readonly PreHandshakeGate preHandshakeGate;
    private readonly WebApplication app;
    private readonly List<IPEndPoint> listeningEndpoints = [];
    private bool started;
    private bool disposed;

    /// <summary>Creates a listener with explicit bind addresses and a session callback.</summary>
    public KestrelWebSocketListener(
        WebSocketListenerOptions options,
        Func<ListenerConnectionContext, CancellationToken, Task> onConnectionAccepted)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(onConnectionAccepted);
        options.Validate();

        this.options = options;
        this.onConnectionAccepted = onConnectionAccepted;
        preHandshakeGate = new PreHandshakeGate(
            options.MaxPreHandshakeConnectionsPerIp,
            options.PreHandshakeRateLimitPerSecond,
            options.PreHandshakeRateBurst,
            options.TimeProvider,
            options.MaxPreHandshakeConnectionsTotal);

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            // Pre-authentication hardening: say nothing about the server, accept only small HTTP upgrade requests, and drop a
            // connection that does not deliver one in time (slow-loris), before any WebSocket-level limit can apply.
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = options.MaxFrameBytes;
            kestrel.Limits.MaxRequestLineSize = 2 * 1024;
            kestrel.Limits.MaxRequestHeadersTotalSize = 8 * 1024;
            kestrel.Limits.MaxRequestHeaderCount = 32;
            // RequestHeadersTimeout only starts with the first byte; a connection that stays silent is governed by KeepAliveTimeout
            // (130 s by default), so both are set. KeepAliveTimeout stops mattering once the connection is upgraded to a WebSocket.
            TimeSpan httpTimeout = options.HttpRequestTimeout ?? options.HandshakeTimeout;
            kestrel.Limits.RequestHeadersTimeout = httpTimeout;
            kestrel.Limits.KeepAliveTimeout = httpTimeout;
            kestrel.Limits.MaxConcurrentConnections = options.MaxConcurrentConnections;
            var boundSeen = new HashSet<(IPAddress Address, int Port)>();
            foreach (IPAddress address in options.BindAddresses)
            {
                if (boundSeen.Add((address, options.Port)))
                {
                    kestrel.Listen(address, options.Port);
                }
            }
        });

        app = builder.Build();
        app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(15) });
        app.Map(options.Path, HandleWebSocketAsync);
    }

    /// <summary>The actual bound IP endpoints (available after <see cref="StartAsync"/>).</summary>
    public IReadOnlyList<IPEndPoint> ListeningEndpoints => listeningEndpoints;

    /// <summary>Starts listening on the configured addresses.</summary>
    public async ValueTask StartAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (started)
        {
            return;
        }

        await app.StartAsync(cancellationToken).ConfigureAwait(false);
        started = true;

        listeningEndpoints.Clear();
        IServer server = app.Services.GetRequiredService<IServer>();
        IServerAddressesFeature? addressesFeature = server.Features.Get<IServerAddressesFeature>();
        if (addressesFeature is not null)
        {
            foreach (string raw in addressesFeature.Addresses)
            {
                if (Uri.TryCreate(raw, UriKind.Absolute, out Uri? uri))
                {
                    string host = Uri.UnescapeDataString(uri.Host).Trim('[', ']');
                    if (IPAddress.TryParse(host, out IPAddress? ip))
                    {
                        listeningEndpoints.Add(new IPEndPoint(ip, uri.Port));
                    }
                }
            }
        }
    }

    /// <summary>Stops the listener gracefully.</summary>
    public async ValueTask StopAsync(CancellationToken cancellationToken)
    {
        if (!started)
        {
            return;
        }

        await app.StopAsync(cancellationToken).ConfigureAwait(false);
        started = false;
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        await StopAsync(CancellationToken.None).ConfigureAwait(false);
        await app.DisposeAsync().ConfigureAwait(false);
    }

    private async Task HandleWebSocketAsync(HttpContext context)
    {
        if (!context.WebSockets.IsWebSocketRequest)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        IPAddress remoteIp = context.Connection.RemoteIpAddress ?? IPAddress.Loopback;
        if (!preHandshakeGate.TryAcquire(remoteIp, out _))
        {
            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            return;
        }

        int slotReleased = 0;
        void ReleasePreHandshakeSlot()
        {
            if (Interlocked.Exchange(ref slotReleased, 1) == 0)
            {
                preHandshakeGate.Release(remoteIp);
            }
        }

        try
        {
            using WebSocket ws = await context.WebSockets.AcceptWebSocketAsync().ConfigureAwait(false);
            var transportOptions = new WebSocketTransportOptions
            {
                MaxFrameBytes = options.PreHandshakeMaxFrameBytes,
                SendQueueMaxFrames = options.TransportOptions.SendQueueMaxFrames,
                SendQueueMaxBytes = options.TransportOptions.SendQueueMaxBytes,
                BackpressureTimeout = options.TransportOptions.BackpressureTimeout,
                TimeProvider = options.TimeProvider,
                OnBytesReceived = options.TransportOptions.OnBytesReceived,
            };

            await using var rawTransport = new WebSocketTransportConnection(EndpointKind.Lan, ws, transportOptions);
            await using var guardedTransport = new PreHandshakeGuardedTransport(
                rawTransport,
                options.MaxFrameBytes,
                options.NoMessageTimeout,
                options.HandshakeTimeout,
                options.TimeProvider,
                ReleasePreHandshakeSlot);

            var connContext = new ListenerConnectionContext(
                guardedTransport,
                context.Connection.RemoteIpAddress,
                context.Connection.LocalIpAddress,
                guardedTransport.MarkHandshakeCompleted);

            await onConnectionAccepted(connContext, context.RequestAborted).ConfigureAwait(false);
        }
        finally
        {
            ReleasePreHandshakeSlot();
        }
    }

    /// <summary>
    /// Wraps an accepted <see cref="ITransportConnection"/> to enforce both the 5 s no-first-message timeout (from
    /// transport open) and the 10 s overall handshake timeout until <see cref="MarkHandshakeCompleted"/> is called.
    /// </summary>
    private sealed class PreHandshakeGuardedTransport : ITransportConnection
    {
        private readonly WebSocketTransportConnection inner;
        private readonly int postHandshakeMaxFrameBytes;
        private readonly Action releaseSlot;
        private readonly CancellationTokenSource noMessageTimeoutCts;
        private readonly CancellationTokenRegistration noMessageRegistration;
        private readonly CancellationTokenSource handshakeTimeoutCts;
        private readonly CancellationTokenRegistration handshakeRegistration;
        private volatile bool handshakeCompleted;
        private volatile bool firstMessageReceived;

        public PreHandshakeGuardedTransport(
            WebSocketTransportConnection inner,
            int postHandshakeMaxFrameBytes,
            TimeSpan noMessageTimeout,
            TimeSpan handshakeTimeout,
            TimeProvider timeProvider,
            Action releaseSlot)
        {
            this.inner = inner;
            this.postHandshakeMaxFrameBytes = postHandshakeMaxFrameBytes;
            this.releaseSlot = releaseSlot;

            noMessageTimeoutCts = new CancellationTokenSource(noMessageTimeout, timeProvider);
            noMessageRegistration = noMessageTimeoutCts.Token.Register(static state =>
            {
                var self = (PreHandshakeGuardedTransport)state!;
                if (!self.firstMessageReceived && !self.handshakeCompleted)
                {
                    CloseInBackground(self.inner);
                }
            }, this);

            handshakeTimeoutCts = new CancellationTokenSource(handshakeTimeout, timeProvider);
            handshakeRegistration = handshakeTimeoutCts.Token.Register(static state =>
            {
                var self = (PreHandshakeGuardedTransport)state!;
                if (!self.handshakeCompleted)
                {
                    CloseInBackground(self.inner);
                }
            }, this);
        }

        public EndpointKind Kind => inner.Kind;

        public int MaxFrameBytes => inner.MaxFrameBytes;

        public ProtocolErrorCode? CloseReason => inner.CloseReason;

        public void MarkHandshakeCompleted()
        {
            if (handshakeCompleted)
            {
                return;
            }

            handshakeCompleted = true;
            inner.SetMaxFrameBytes(postHandshakeMaxFrameBytes);
            noMessageRegistration.Dispose();
            handshakeRegistration.Dispose();
            releaseSlot();
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken) =>
            inner.SendAsync(frame, cancellationToken);

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
        {
            if (handshakeCompleted)
            {
                return await inner.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            }

            using CancellationTokenSource linked = !firstMessageReceived
                ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, handshakeTimeoutCts.Token, noMessageTimeoutCts.Token)
                : CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, handshakeTimeoutCts.Token);

            try
            {
                byte[]? frame = await inner.ReceiveAsync(linked.Token).ConfigureAwait(false);
                if (frame is not null && !firstMessageReceived)
                {
                    firstMessageReceived = true;
                    noMessageRegistration.Dispose();
                }

                return frame;
            }
            catch (OperationCanceledException) when ((!firstMessageReceived && noMessageTimeoutCts.IsCancellationRequested) ||
                                                   handshakeTimeoutCts.IsCancellationRequested)
            {
                await inner.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
                return null;
            }
        }

        public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken) =>
            inner.CloseAsync(reason, cancellationToken);

        public async ValueTask DisposeAsync()
        {
            await noMessageRegistration.DisposeAsync().ConfigureAwait(false);
            await handshakeRegistration.DisposeAsync().ConfigureAwait(false);
            noMessageTimeoutCts.Dispose();
            handshakeTimeoutCts.Dispose();
        }

        private static void CloseInBackground(WebSocketTransportConnection conn)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    await conn.CloseAsync(ProtocolErrorCode.AuthFailed, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Ignore teardown error on timeout.
                }
            });
        }
    }
}

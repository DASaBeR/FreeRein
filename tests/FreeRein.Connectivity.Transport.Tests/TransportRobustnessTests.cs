using System.Net.WebSockets;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport.Tests;

/// <summary>Claude review of 2A: failure paths of <see cref="WebSocketTransportConnection"/> that the happy-path tests did not reach.</summary>
public sealed class TransportRobustnessTests
{
    [Fact]
    public async Task SendLoop_Failure_Closes_The_Socket_Instead_Of_Deadlocking()
    {
        var socket = new ScriptedWebSocket { SendThrows = new WebSocketException(WebSocketError.ConnectionClosedPrematurely) };
        await using var transport = new WebSocketTransportConnection(EndpointKind.Lan, socket);

        await transport.SendAsync(new byte[] { 1, 2, 3 }, CancellationToken.None);

        // The send loop failed: the transport must tear the socket down on its own, and a pending receive must end.
        await socket.Closed.Task.WaitAsync(TimeSpan.FromSeconds(3));
        byte[]? received = await transport.ReceiveAsync(CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Null(received);
        await transport.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
    }

    [Fact]
    public async Task SendLoop_NonWebSocket_Exception_Also_Closes_The_Socket()
    {
        var socket = new ScriptedWebSocket { SendThrows = new InvalidOperationException("socket in wrong state") };
        await using var transport = new WebSocketTransportConnection(EndpointKind.Lan, socket);

        await transport.SendAsync(new byte[] { 1 }, CancellationToken.None);

        await socket.Closed.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Null(await transport.ReceiveAsync(CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
    }

    [Fact]
    public async Task Graceful_Close_Flushes_Queued_Frames_Before_Closing()
    {
        var socket = new ScriptedWebSocket { HoldSends = true };
        var transport = new WebSocketTransportConnection(EndpointKind.Lan, socket);

        await transport.SendAsync(new byte[] { 1 }, CancellationToken.None);
        await socket.FirstSendStarted.Task.WaitAsync(TimeSpan.FromSeconds(3));
        await transport.SendAsync(new byte[] { 2 }, CancellationToken.None);
        await transport.SendAsync(new byte[] { 3 }, CancellationToken.None);

        Task close = transport.CloseAsync(null, CancellationToken.None).AsTask();
        await Task.Delay(100);
        socket.ReleaseSends();
        await close.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(new byte[] { 1, 2, 3 }, socket.SentFrames.Select(f => f[0]).ToArray());
        await transport.DisposeAsync();
    }

    [Fact]
    public async Task Close_Does_Not_Wait_Forever_For_A_Stuck_Send()
    {
        var socket = new ScriptedWebSocket { HoldSends = true };
        var transport = new WebSocketTransportConnection(EndpointKind.Lan, socket, new WebSocketTransportOptions { CloseFlushTimeout = TimeSpan.FromMilliseconds(200) });

        await transport.SendAsync(new byte[] { 1 }, CancellationToken.None);
        await socket.FirstSendStarted.Task.WaitAsync(TimeSpan.FromSeconds(3));

        // The socket never completes the send (a dead peer). Close must give up after the flush timeout and abort.
        await transport.CloseAsync(null, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(socket.Closed.Task.IsCompleted);
        await transport.DisposeAsync();
    }

    [Fact]
    public async Task Send_After_Close_Fails_Fast()
    {
        var socket = new ScriptedWebSocket();
        await using var transport = new WebSocketTransportConnection(EndpointKind.Lan, socket);
        await transport.CloseAsync(null, CancellationToken.None);

        await Assert.ThrowsAnyAsync<Exception>(async () => await transport.SendAsync(new byte[] { 1 }, CancellationToken.None));
    }

    /// <summary>A <see cref="WebSocket"/> whose behaviour a test scripts. Receive blocks until cancelled.</summary>
    private sealed class ScriptedWebSocket : WebSocket
    {
        private readonly object gate = new();
        private readonly List<byte[]> sent = [];
        private readonly TaskCompletionSource releaseSends = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private WebSocketState state = WebSocketState.Open;

        public Exception? SendThrows { get; init; }

        public bool HoldSends { get; init; }

        public TaskCompletionSource Closed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource FirstSendStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public IReadOnlyList<byte[]> SentFrames
        {
            get
            {
                lock (gate)
                {
                    return sent.ToArray();
                }
            }
        }

        public void ReleaseSends() => releaseSends.TrySetResult();

        public override WebSocketCloseStatus? CloseStatus => null;

        public override string? CloseStatusDescription => null;

        public override WebSocketState State => state;

        public override string? SubProtocol => null;

        public override void Abort()
        {
            state = WebSocketState.Aborted;
            Closed.TrySetResult();
        }

        public override Task CloseAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken)
        {
            state = WebSocketState.Closed;
            Closed.TrySetResult();
            return Task.CompletedTask;
        }

        public override Task CloseOutputAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken) =>
            CloseAsync(closeStatus, statusDescription, cancellationToken);

        public override void Dispose()
        {
            state = WebSocketState.Closed;
            Closed.TrySetResult();
        }

        public override async Task<WebSocketReceiveResult> ReceiveAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            throw new InvalidOperationException("unreachable");
        }

        public override async Task SendAsync(ArraySegment<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken)
        {
            FirstSendStarted.TrySetResult();
            if (SendThrows is not null)
            {
                throw SendThrows;
            }

            if (HoldSends)
            {
                await releaseSends.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            lock (gate)
            {
                sent.Add(buffer.ToArray());
            }
        }
    }
}

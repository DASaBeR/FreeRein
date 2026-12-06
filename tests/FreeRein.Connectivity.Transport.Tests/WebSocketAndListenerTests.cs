using System.Net;
using System.Net.WebSockets;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport.Tests;

public sealed class WebSocketAndListenerTests
{
    [Fact]
    public void Listener_Rejects_Empty_Or_Wildcard_BindAddresses_By_Default()
    {
        Assert.Throws<ArgumentException>(() => new KestrelWebSocketListener(
            new WebSocketListenerOptions { BindAddresses = [] },
            (_, _) => Task.CompletedTask));

        Assert.Throws<ArgumentException>(() => new KestrelWebSocketListener(
            new WebSocketListenerOptions { BindAddresses = [IPAddress.Any] },
            (_, _) => Task.CompletedTask));

        Assert.Throws<ArgumentException>(() => new KestrelWebSocketListener(
            new WebSocketListenerOptions { BindAddresses = [IPAddress.IPv6Any] },
            (_, _) => Task.CompletedTask));
    }

    [Fact]
    public async Task Loopback_Listener_And_Provider_Exchange_Frames()
    {
        byte[]? serverReceived = null;
        var serverDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var clientReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
            },
            async (ctx, ct) =>
            {
                ctx.CompleteHandshake();
                serverReceived = await ctx.Connection.ReceiveAsync(ct);
                await ctx.Connection.SendAsync(new byte[] { 9, 8, 7 }, ct);
                serverDone.TrySetResult();
                await clientReceived.Task.WaitAsync(ct);
            });

        await listener.StartAsync(CancellationToken.None);
        IPEndPoint ep = Assert.Single(listener.ListeningEndpoints);
        ConnectionEndpoint endpoint = EndpointParser.FromAddress(ep.Address, ep.Port);

        var provider = new WebSocketConnectionProvider(new WebSocketProviderOptions
        {
            ConnectTimeout = TimeSpan.FromSeconds(4),
        });

        await using ITransportConnection conn = await provider.ConnectAsync(endpoint, CancellationToken.None);
        await conn.SendAsync(new byte[] { 1, 2, 3, 4 }, CancellationToken.None);
        byte[]? reply = await conn.ReceiveAsync(CancellationToken.None);
        clientReceived.TrySetResult();
        await serverDone.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal([1, 2, 3, 4], serverReceived);
        Assert.Equal([9, 8, 7], reply);
    }

    [Fact]
    public async Task Oversized_Fragmented_Message_Stops_While_Reading_With_FrameTooLarge()
    {
        const int maxFrame = 2048;
        var serverSawNull = new TaskCompletionSource<ProtocolErrorCode?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var chunksReceivedByServer = 0;

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                MaxFrameBytes = maxFrame,
                TransportOptions = new WebSocketTransportOptions
                {
                    MaxFrameBytes = maxFrame,
                    OnBytesReceived = count => Interlocked.Add(ref chunksReceivedByServer, count),
                },
            },
            async (ctx, ct) =>
            {
                byte[]? frame = await ctx.Connection.ReceiveAsync(ct);
                Assert.Null(frame);
                serverSawNull.TrySetResult(null);
            });

        await listener.StartAsync(CancellationToken.None);
        IPEndPoint ep = Assert.Single(listener.ListeningEndpoints);
        Uri uri = EndpointParser.FromAddress(ep.Address, ep.Port).Uri;

        using var rawClient = new ClientWebSocket();
        await rawClient.ConnectAsync(uri, CancellationToken.None);

        // Send 10 chunks of 1024 bytes (10 KiB > 2 KiB cap) without EndOfMessage until the end.
        byte[] chunk = new byte[1024];
        for (int i = 0; i < 10; i++)
        {
            try
            {
                await rawClient.SendAsync(chunk, WebSocketMessageType.Binary, endOfMessage: i == 9, CancellationToken.None);
            }
            catch
            {
                break;
            }
        }

        await serverSawNull.Task.WaitAsync(TimeSpan.FromSeconds(5));
        // Must have stopped reading near maxFrame, never buffering the full 10 KiB.
        Assert.True(chunksReceivedByServer <= maxFrame + 1024, $"Buffered too many bytes: {chunksReceivedByServer}");

        // Observe WebSocket close frame from server.
        var sink = new byte[128];
        try
        {
            WebSocketReceiveResult closeRes = await rawClient.ReceiveAsync(sink, CancellationToken.None);
            Assert.Equal(WebSocketMessageType.Close, closeRes.MessageType);
            Assert.Equal("FRAME_TOO_LARGE", closeRes.CloseStatusDescription);
        }
        catch (WebSocketException)
        {
            // Peer aborted cleanly after closing.
        }
    }

    [Fact]
    public async Task Listener_NoMessageTimeout_Closes_Silent_Peer()
    {
        var time = new ManualTimeProvider();
        var serverAccepted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var closedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                NoMessageTimeout = TimeSpan.FromSeconds(5),
                HandshakeTimeout = TimeSpan.FromSeconds(10),
                TimeProvider = time,
            },
            async (ctx, ct) =>
            {
                try
                {
                    serverAccepted.TrySetResult();
                    byte[]? frame = await ctx.Connection.ReceiveAsync(ct);
                    closedTcs.TrySetResult(frame is null);
                }
                catch (Exception ex)
                {
                    closedTcs.TrySetException(ex);
                }
            });

        await listener.StartAsync(CancellationToken.None);
        IPEndPoint ep = Assert.Single(listener.ListeningEndpoints);

        using var client = new ClientWebSocket();
        await client.ConnectAsync(EndpointParser.FromAddress(ep.Address, ep.Port).Uri, CancellationToken.None);
        await serverAccepted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        time.Advance(TimeSpan.FromSeconds(6));

        bool wasClosed = await closedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(wasClosed);
    }

    [Fact]
    public async Task Listener_HandshakeTimeout_Closes_Stalled_Handshake_After_First_Message()
    {
        var time = new ManualTimeProvider();
        var firstReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var closedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                NoMessageTimeout = TimeSpan.FromSeconds(5),
                HandshakeTimeout = TimeSpan.FromSeconds(10),
                TimeProvider = time,
            },
            async (ctx, ct) =>
            {
                try
                {
                    byte[]? msg1 = await ctx.Connection.ReceiveAsync(ct);
                    Assert.NotNull(msg1);
                    firstReceived.TrySetResult();
                    byte[]? msg2 = await ctx.Connection.ReceiveAsync(ct);
                    closedTcs.TrySetResult(msg2 is null);
                }
                catch (Exception ex)
                {
                    closedTcs.TrySetException(ex);
                }
            });

        await listener.StartAsync(CancellationToken.None);
        IPEndPoint ep = Assert.Single(listener.ListeningEndpoints);

        using var client = new ClientWebSocket();
        await client.ConnectAsync(EndpointParser.FromAddress(ep.Address, ep.Port).Uri, CancellationToken.None);
        await client.SendAsync(new byte[] { 1, 2, 3 }, WebSocketMessageType.Binary, true, CancellationToken.None);
        await firstReceived.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // 6 s passes (> 5 s NoMessageTimeout, which was disarmed by msg1, < 10 s HandshakeTimeout): still open!
        time.Advance(TimeSpan.FromSeconds(6));
        await Task.Delay(30);
        Assert.False(closedTcs.Task.IsCompleted);

        // Advance past 10 s HandshakeTimeout: closed!
        time.Advance(TimeSpan.FromSeconds(5));
        bool wasClosed = await closedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(wasClosed);
    }

    [Fact]
    public void PreHandshakeGate_Enforces_Concurrency_And_Rate_Limits()
    {
        var time = new ManualTimeProvider();
        var gate = new PreHandshakeGate(maxConcurrentPerIp: 10, ratePerSecond: 1.0, burstCapacity: 1.0, timeProvider: time);
        IPAddress ip = IPAddress.Parse("192.168.1.50");

        // First request passes immediately.
        Assert.True(gate.TryAcquire(ip, out PreHandshakeRejection rej));
        Assert.Equal(PreHandshakeRejection.None, rej);

        // Second request within the same second is rate-limited.
        Assert.False(gate.TryAcquire(ip, out rej));
        Assert.Equal(PreHandshakeRejection.RateLimited, rej);

        // Advance 1 s at a time to fill 10 concurrent slots.
        for (int i = 1; i < 10; i++)
        {
            time.Advance(TimeSpan.FromSeconds(1));
            Assert.True(gate.TryAcquire(ip, out _));
        }

        // 11th concurrent pre-handshake request after waiting 1 s hits concurrency limit.
        time.Advance(TimeSpan.FromSeconds(1));
        Assert.False(gate.TryAcquire(ip, out rej));
        Assert.Equal(PreHandshakeRejection.ConcurrencyLimitExceeded, rej);

        // Releasing one slot allows the next request once a token refills.
        gate.Release(ip);
        time.Advance(TimeSpan.FromSeconds(1));
        Assert.True(gate.TryAcquire(ip, out _));
    }

    [Fact]
    public async Task Listener_RateLimits_Rapid_Connections_From_Same_Ip()
    {
        var time = new ManualTimeProvider();
        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
                PreHandshakeRateLimitPerSecond = 1.0,
                PreHandshakeRateBurst = 1.0,
                TimeProvider = time,
            },
            async (ctx, ct) =>
            {
                await Task.Delay(200, ct);
            });

        await listener.StartAsync(CancellationToken.None);
        IPEndPoint ep = Assert.Single(listener.ListeningEndpoints);
        Uri uri = EndpointParser.FromAddress(ep.Address, ep.Port).Uri;

        using var first = new ClientWebSocket();
        await first.ConnectAsync(uri, CancellationToken.None);

        using var second = new ClientWebSocket();
        await Assert.ThrowsAsync<WebSocketException>(() => second.ConnectAsync(uri, CancellationToken.None));

        // Advancing 1 s allows the next connection.
        time.Advance(TimeSpan.FromSeconds(1));
        using var third = new ClientWebSocket();
        await third.ConnectAsync(uri, CancellationToken.None);
    }

    [Fact]
    public async Task BoundedFrameBuffer_Enforces_Frame_And_Byte_Limits_With_Backpressure()
    {
        var time = new ManualTimeProvider();
        using var buffer = new BoundedFrameBuffer(
            maxFrames: 2,
            maxBytes: 10,
            backpressureTimeout: TimeSpan.FromSeconds(3),
            timeProvider: time);

        await buffer.EnqueueAsync(new byte[4], CancellationToken.None);
        await buffer.EnqueueAsync(new byte[4], CancellationToken.None);
        Assert.Equal(2, buffer.QueuedCount);
        Assert.Equal(8, buffer.QueuedBytes);

        // Third enqueue blocks because maxFrames == 2.
        Task blockedEnqueue = buffer.EnqueueAsync(new byte[2], CancellationToken.None).AsTask();
        await Task.Delay(30);
        Assert.False(blockedEnqueue.IsCompleted);

        // Dequeue unblocks it.
        byte[]? first = await buffer.DequeueAsync(CancellationToken.None);
        Assert.NotNull(first);
        await blockedEnqueue.WaitAsync(TimeSpan.FromSeconds(2));

        // Now queue has 4 + 2 = 6 bytes; enqueuing 5 bytes blocks on byte cap (6 + 5 > 10) and times out via ManualTimeProvider.
        Task timedOutEnqueue = buffer.EnqueueAsync(new byte[5], CancellationToken.None).AsTask();
        await Task.Delay(30);
        Assert.False(timedOutEnqueue.IsCompleted);

        time.Advance(TimeSpan.FromSeconds(4));
        ProtocolException ex = await Assert.ThrowsAsync<ProtocolException>(() => timedOutEnqueue.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(ProtocolErrorCode.BackpressureTimeout, ex.Error.Code);
    }

    [Fact]
    public async Task Text_WebSocket_Frame_Closes_With_MalformedFrame()
    {
        var serverSawNull = new TaskCompletionSource<ProtocolErrorCode?>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = [IPAddress.Loopback],
                Port = 0,
            },
            async (ctx, ct) =>
            {
                byte[]? frame = await ctx.Connection.ReceiveAsync(ct);
                Assert.Null(frame);
                serverSawNull.TrySetResult(ctx.Connection.CloseReason);
            });

        await listener.StartAsync(CancellationToken.None);
        IPEndPoint ep = Assert.Single(listener.ListeningEndpoints);
        using var client = new ClientWebSocket();
        await client.ConnectAsync(EndpointParser.FromAddress(ep.Address, ep.Port).Uri, CancellationToken.None);
        await client.SendAsync("not-binary"u8.ToArray(), WebSocketMessageType.Text, true, CancellationToken.None);

        ProtocolErrorCode? reason = await serverSawNull.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(ProtocolErrorCode.MalformedFrame, reason);
    }

    [Fact]
    public async Task WebSocketConnectionProvider_ConnectTimeout_Throws_TimeoutException()
    {
        var time = new ManualTimeProvider();
        using var tcp = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        int port = ((IPEndPoint)tcp.LocalEndpoint).Port;

        // Accept TCP connection and stall the HTTP WebSocket upgrade indefinitely.
        Task<System.Net.Sockets.TcpClient> acceptTask = tcp.AcceptTcpClientAsync();

        var provider = new WebSocketConnectionProvider(new WebSocketProviderOptions
        {
            ConnectTimeout = TimeSpan.FromSeconds(4),
            TransportOptions = new WebSocketTransportOptions { TimeProvider = time },
        });

        Task<ITransportConnection> connectTask = provider.ConnectAsync(
            EndpointParser.FromAddress(IPAddress.Loopback, port),
            CancellationToken.None).AsTask();

        using System.Net.Sockets.TcpClient accepted = await acceptTask.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(30);
        time.Advance(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<TimeoutException>(() => connectTask.WaitAsync(TimeSpan.FromSeconds(5)));
    }
}

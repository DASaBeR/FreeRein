using System.Buffers;
using System.Net.WebSockets;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport;

/// <summary>Configuration for <see cref="WebSocketTransportConnection"/>.</summary>
public sealed class WebSocketTransportOptions
{
    /// <summary>Maximum accepted frame size in bytes. Default 64 KiB; hard ceiling 256 KiB.</summary>
    public int MaxFrameBytes { get; init; } = ProtocolConstants.DefaultMaxFrameBytes;

    /// <summary>Maximum number of queued outbound frames before backpressure applies. Default 64.</summary>
    public int SendQueueMaxFrames { get; init; } = 64;

    /// <summary>Maximum total queued outbound bytes before backpressure applies. Default 4 MiB.</summary>
    public int SendQueueMaxBytes { get; init; } = 4 * 1024 * 1024;

    /// <summary>How long an outbound send waits when the queue is full before failing with <see cref="ProtocolErrorCode.BackpressureTimeout"/>.</summary>
    public TimeSpan BackpressureTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>How long a graceful close waits for already queued frames to be written before it gives up and aborts. Default 2 s.</summary>
    public TimeSpan CloseFlushTimeout { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Time provider for timeouts.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Optional callback invoked whenever bytes are received on the socket (for liveness tracking, ADR-012).</summary>
    public Action<int>? OnBytesReceived { get; init; }

    /// <summary>Validates option ranges.</summary>
    public void Validate()
    {
        if (MaxFrameBytes <= 0 || MaxFrameBytes > ProtocolConstants.HardMaxFrameBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxFrameBytes), $"MaxFrameBytes must be in 1..{ProtocolConstants.HardMaxFrameBytes}");
        }

        if (CloseFlushTimeout < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(CloseFlushTimeout), "CloseFlushTimeout cannot be negative");
        }
    }
}

/// <summary>
/// <see cref="ITransportConnection"/> over a <see cref="WebSocket"/> (client or server).
/// Enforces <see cref="MaxFrameBytes"/> while reading fragments (never buffering an oversized message first) and uses a
/// bounded send queue with backpressure.
/// </summary>
public sealed class WebSocketTransportConnection : ITransportConnection
{
    private const int ReadChunkBytes = 4096;

    private readonly WebSocket socket;
    private readonly TimeProvider timeProvider;
    private readonly Action<int>? onBytesReceived;
    private readonly BoundedFrameBuffer sendQueue;
    private readonly TimeSpan closeFlushTimeout;
    private int currentMaxFrameBytes;
    private readonly CancellationTokenSource lifetimeCts = new();   // ends pending receives as soon as a close starts
    private readonly CancellationTokenSource sendCts = new();       // ends the send loop; cancelled only after the flush window
    private readonly TaskCompletionSource receiveEndedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Task sendLoopTask;
    private readonly object closeGate = new();
    private ProtocolErrorCode? closeReason;
    private bool closeInitiated;
    private volatile bool disposed;

    /// <summary>Wraps an already-open <see cref="WebSocket"/>.</summary>
    public WebSocketTransportConnection(EndpointKind kind, WebSocket socket, WebSocketTransportOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(socket);
        options ??= new WebSocketTransportOptions();
        options.Validate();

        Kind = kind;
        this.socket = socket;
        currentMaxFrameBytes = options.MaxFrameBytes;
        timeProvider = options.TimeProvider;
        onBytesReceived = options.OnBytesReceived;
        closeFlushTimeout = options.CloseFlushTimeout;
        sendQueue = new BoundedFrameBuffer(options.SendQueueMaxFrames, options.SendQueueMaxBytes, options.BackpressureTimeout, timeProvider);
        sendLoopTask = Task.Run(() => RunSendLoopAsync(sendCts.Token));
    }

    /// <inheritdoc />
    public EndpointKind Kind { get; }

    /// <inheritdoc />
    public int MaxFrameBytes => Volatile.Read(ref currentMaxFrameBytes);

    /// <summary>
    /// Adjusts the maximum accepted frame size (for example raising a strict pre-handshake cap to the full
    /// session limit once Noise handshake and authorization succeed).
    /// </summary>
    public void SetMaxFrameBytes(int maxFrameBytes)
    {
        if (maxFrameBytes <= 0 || maxFrameBytes > ProtocolConstants.HardMaxFrameBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxFrameBytes), $"MaxFrameBytes must be in 1..{ProtocolConstants.HardMaxFrameBytes}");
        }

        Volatile.Write(ref currentMaxFrameBytes, maxFrameBytes);
    }

    /// <summary>The protocol error that caused this transport to close, if any.</summary>
    public ProtocolErrorCode? CloseReason
    {
        get
        {
            lock (closeGate)
            {
                return closeReason;
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (frame.Length > MaxFrameBytes)
        {
            throw new ProtocolException(new ProtocolError(ProtocolErrorCode.FrameTooLarge, "outbound frame exceeds MaxFrameBytes"));
        }

        await sendQueue.EnqueueAsync(frame, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
    {
        if (disposed || IsCloseInitiated)
        {
            return null;
        }

        // Read fragments incrementally; never allocate or buffer beyond the active MaxFrameBytes limit.
        int maxAllowed = MaxFrameBytes;
        int chunkSize = Math.Min(ReadChunkBytes, maxAllowed);
        byte[] chunk = ArrayPool<byte>.Shared.Rent(chunkSize);
        byte[]? singleBuffer = null;
        int total = 0;

        try
        {
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, lifetimeCts.Token);

            while (true)
            {
                // Leave at most (maxAllowed - total + 1) bytes readable so any overflow beyond maxAllowed is detected immediately without reading more.
                int remainingAllowed = maxAllowed - total;
                int toRead = Math.Min(chunkSize, remainingAllowed + 1);
                if (toRead <= 0)
                {
                    await CloseAsync(ProtocolErrorCode.FrameTooLarge, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                ValueWebSocketReceiveResult result;
                try
                {
                    result = await socket.ReceiveAsync(chunk.AsMemory(0, toRead), linkedCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or ObjectDisposedException)
                {
                    // The connection broke (or a close started): nothing queued can still be delivered, so do not wait to flush.
                    // Abort only when this call started the close: a graceful CloseAsync on another thread may still be flushing.
                    if (await CloseFromPeerAsync(null).ConfigureAwait(false))
                    {
                        socket.Abort();
                    }

                    return null;
                }

                if (result.Count > 0)
                {
                    onBytesReceived?.Invoke(result.Count);
                }

                if (result.MessageType == WebSocketMessageType.Close)
                {
                    ProtocolErrorCode? peerReason = ProtocolErrorCodeWire.TryParse(socket.CloseStatusDescription, out ProtocolErrorCode parsed)
                        ? parsed
                        : null;
                    receiveEndedTcs.TrySetResult();
                    await CloseFromPeerAsync(peerReason).ConfigureAwait(false);
                    return null;
                }

                if (result.MessageType != WebSocketMessageType.Binary)
                {
                    await CloseAsync(ProtocolErrorCode.MalformedFrame, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                if (result.Count > remainingAllowed || (!result.EndOfMessage && total + result.Count >= maxAllowed))
                {
                    // Stop reading immediately; never buffer an oversized frame.
                    await CloseAsync(ProtocolErrorCode.FrameTooLarge, CancellationToken.None).ConfigureAwait(false);
                    return null;
                }

                if (result.EndOfMessage && total == 0)
                {
                    byte[] exact = new byte[result.Count];
                    chunk.AsSpan(0, result.Count).CopyTo(exact);
                    return exact;
                }

                singleBuffer ??= new byte[Math.Min(maxAllowed, Math.Max(chunkSize, total + result.Count))];
                if (total + result.Count > singleBuffer.Length)
                {
                    int newCapacity = Math.Min(maxAllowed, Math.Max(singleBuffer.Length * 2, total + result.Count));
                    Array.Resize(ref singleBuffer, newCapacity);
                }

                chunk.AsSpan(0, result.Count).CopyTo(singleBuffer.AsSpan(total));
                total += result.Count;

                if (result.EndOfMessage)
                {
                    if (total == singleBuffer.Length)
                    {
                        return singleBuffer;
                    }

                    byte[] exact = new byte[total];
                    singleBuffer.AsSpan(0, total).CopyTo(exact);
                    return exact;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }
    }

    /// <inheritdoc />
    public async ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken)
    {
        lock (closeGate)
        {
            if (closeInitiated)
            {
                return;
            }

            closeInitiated = true;
            closeReason ??= reason;
        }

        // Graceful: refuse new frames, let frames that were already accepted reach the socket (for example a final
        // error or unpair message) for at most CloseFlushTimeout, then send the WebSocket Close frame (with the
        // protocol close reason) BEFORE cancelling lifetimeCts — because cancelling a pending ReceiveAsync on
        // ManagedWebSocket aborts the socket immediately and prevents the close frame from being sent.
        sendQueue.Complete();
        await StopSendLoopAsync(cancellationToken).ConfigureAwait(false);

        if (socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
        {
            WebSocketCloseStatus status = reason is null ? WebSocketCloseStatus.NormalClosure : WebSocketCloseStatus.PolicyViolation;
            string? description = reason is null ? null : ProtocolErrorCodeWire.ToWire(reason.Value);
            using var closeTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, closeTimeout.Token);
            bool sentClose = false;
            try
            {
                await socket.CloseOutputAsync(status, description, linked.Token).ConfigureAwait(false);
                sentClose = true;
            }
            catch
            {
                socket.Abort();
            }

            if (sentClose && !receiveEndedTcs.Task.IsCompleted)
            {
                // Give the peer a brief window to receive the Close frame and echo it so cancelling lifetimeCts
                // does not race with a TCP RST (ManagedWebSocket aborts when ReceiveAsync is cancelled).
                await Task.WhenAny(receiveEndedTcs.Task, Task.Delay(TimeSpan.FromMilliseconds(200), CancellationToken.None)).ConfigureAwait(false);
            }
        }
        else if (socket.State != WebSocketState.Closed && socket.State != WebSocketState.Aborted)
        {
            socket.Abort();
        }

        await CancelQuietlyAsync(lifetimeCts).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        await CloseAsync(null, CancellationToken.None).ConfigureAwait(false);
        sendQueue.Dispose();
        lifetimeCts.Dispose();
        sendCts.Dispose();
        socket.Dispose();
    }

    /// <summary>
    /// Cancels <paramref name="cts"/> but tolerates a concurrent <see cref="DisposeAsync"/> having already disposed it
    /// (a graceful close can still be flushing when the owner disposes the connection; the cancel is then moot).
    /// </summary>
    private static async ValueTask CancelQuietlyAsync(CancellationTokenSource cts)
    {
        try
        {
            await cts.CancelAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private bool IsCloseInitiated
    {
        get
        {
            lock (closeGate)
            {
                return closeInitiated;
            }
        }
    }

    /// <summary>Closes after the peer closed or the connection broke. Returns <see langword="true"/> when this call started the close.</summary>
    private async ValueTask<bool> CloseFromPeerAsync(ProtocolErrorCode? peerReason)
    {
        lock (closeGate)
        {
            if (closeInitiated)
            {
                return false;
            }

            closeInitiated = true;
            closeReason ??= peerReason;
        }

        // The peer is gone: nothing queued can still be delivered, so do not wait for it.
        sendQueue.CompleteAndCancelPending();
        await CancelQuietlyAsync(lifetimeCts).ConfigureAwait(false);
        await CancelQuietlyAsync(sendCts).ConfigureAwait(false);
        await WaitForSendLoopAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);

        if (socket.State == WebSocketState.CloseReceived)
        {
            using var closeTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            try
            {
                await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, closeTimeout.Token).ConfigureAwait(false);
            }
            catch
            {
                socket.Abort();
            }
        }

        return true;
    }

    /// <summary>Gives the send loop <see cref="closeFlushTimeout"/> to write what is queued, then cancels it and aborts the socket.</summary>
    private async Task StopSendLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await sendLoopTask.WaitAsync(closeFlushTimeout, timeProvider, cancellationToken).ConfigureAwait(false);
            return;
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
            // The peer is not reading (or the caller gave up): stop waiting.
        }
        catch
        {
            return; // The send loop itself failed; it already tore the connection down.
        }

        sendQueue.CompleteAndCancelPending();
        await CancelQuietlyAsync(sendCts).ConfigureAwait(false);
        socket.Abort();
        await WaitForSendLoopAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
    }

    private async Task WaitForSendLoopAsync(TimeSpan limit)
    {
        try
        {
            await sendLoopTask.WaitAsync(limit, timeProvider, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // A send that does not honour cancellation is abandoned; the socket is aborted and disposed by the caller.
        }
    }

    private async Task RunSendLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                byte[]? frame = await sendQueue.DequeueAsync(cancellationToken).ConfigureAwait(false);
                if (frame is null)
                {
                    break;
                }

                await socket.SendAsync(frame, WebSocketMessageType.Binary, endOfMessage: true, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on close.
        }
        catch (Exception)
        {
            // Any socket failure ends the connection. Do NOT call CloseAsync from here: it waits for this very task (self-deadlock).
            FailFromSendLoop();
        }
    }

    private void FailFromSendLoop()
    {
        lock (closeGate)
        {
            if (closeInitiated)
            {
                return;
            }

            closeInitiated = true;
        }

        sendQueue.CompleteAndCancelPending();
        try
        {
            lifetimeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Disposed concurrently.
        }

        socket.Abort();
    }
}

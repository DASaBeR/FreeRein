using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport;

/// <summary>
/// Bounded FIFO send queue enforcing both a maximum frame count (default 64) and a maximum total byte budget
/// (default 4 MiB) per protocol doc section 10 and ADR-012. Applies async backpressure when full and fails with
/// <see cref="ProtocolErrorCode.BackpressureTimeout"/> if full longer than <see cref="BackpressureTimeout"/>.
/// </summary>
public sealed class BoundedFrameBuffer : IDisposable
{
    private readonly int maxFrames;
    private readonly int maxBytes;
    private readonly TimeSpan backpressureTimeout;
    private readonly TimeProvider timeProvider;
    private readonly object gate = new();
    private readonly Queue<byte[]> queue = new();
    private readonly Queue<TaskCompletionSource<bool>> spaceWaiters = new();
    private readonly Queue<TaskCompletionSource<byte[]?>> itemWaiters = new();
    private int queuedBytes;
    private bool completed;
    private bool disposed;

    /// <summary>Creates a bounded queue with protocol defaults (64 frames, 4 MiB, 10 s backpressure timeout).</summary>
    public BoundedFrameBuffer(
        int maxFrames = 64,
        int maxBytes = 4 * 1024 * 1024,
        TimeSpan? backpressureTimeout = null,
        TimeProvider? timeProvider = null)
    {
        if (maxFrames <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxFrames), "maxFrames must be positive");
        }

        if (maxBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxBytes), "maxBytes must be positive");
        }

        TimeSpan timeout = backpressureTimeout ?? TimeSpan.FromSeconds(10);
        if (timeout <= TimeSpan.Zero && timeout != Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(nameof(backpressureTimeout), "backpressureTimeout must be positive or infinite");
        }

        this.maxFrames = maxFrames;
        this.maxBytes = maxBytes;
        this.backpressureTimeout = timeout;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Maximum number of frames allowed in the queue.</summary>
    public int MaxFrames => maxFrames;

    /// <summary>Maximum total queued bytes allowed.</summary>
    public int MaxBytes => maxBytes;

    /// <summary>How long an enqueue waits when full before failing.</summary>
    public TimeSpan BackpressureTimeout => backpressureTimeout;

    /// <summary>Current number of queued frames.</summary>
    public int QueuedCount
    {
        get
        {
            lock (gate)
            {
                return queue.Count;
            }
        }
    }

    /// <summary>Current total queued bytes.</summary>
    public int QueuedBytes
    {
        get
        {
            lock (gate)
            {
                return queuedBytes;
            }
        }
    }

    /// <summary>Enqueues a copy of <paramref name="frame"/>, waiting under backpressure when the queue is full.</summary>
    public async ValueTask EnqueueAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken)
    {
        if (frame.Length > maxBytes)
        {
            throw new ProtocolException(new ProtocolError(ProtocolErrorCode.FrameTooLarge, "frame exceeds send queue byte budget"));
        }

        byte[] copy = frame.ToArray();
        using CancellationTokenSource? timeoutCts = backpressureTimeout == Timeout.InfiniteTimeSpan
            ? null
            : new CancellationTokenSource(backpressureTimeout, timeProvider);
        using CancellationTokenSource linkedCts = timeoutCts is null
            ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken)
            : CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        while (true)
        {
            TaskCompletionSource<bool>? waiter = null;

            lock (gate)
            {
                if (disposed || completed)
                {
                    throw new OperationCanceledException("send queue is closed");
                }

                if (queue.Count < maxFrames && queuedBytes + copy.Length <= maxBytes)
                {
                    if (itemWaiters.TryDequeue(out TaskCompletionSource<byte[]?>? consumer) && consumer.TrySetResult(copy))
                    {
                        return;
                    }

                    queue.Enqueue(copy);
                    queuedBytes += copy.Length;
                    return;
                }

                waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                spaceWaiters.Enqueue(waiter);
            }

            try
            {
                using CancellationTokenRegistration reg = linkedCts.Token.Register(
                    static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(),
                    waiter);

                bool canContinue = await waiter.Task.ConfigureAwait(false);
                if (!canContinue)
                {
                    throw new OperationCanceledException("send queue is closed");
                }
            }
            catch (OperationCanceledException) when (timeoutCts is not null && timeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.BackpressureTimeout, "send queue stayed full too long"));
            }
        }
    }

    /// <summary>Dequeues the next frame, or returns <see langword="null"/> when the queue is completed and empty.</summary>
    public async ValueTask<byte[]?> DequeueAsync(CancellationToken cancellationToken)
    {
        TaskCompletionSource<byte[]?> waiter;
        lock (gate)
        {
            if (disposed)
            {
                return null;
            }

            if (queue.TryDequeue(out byte[]? item))
            {
                queuedBytes -= item.Length;
                WakeSpaceWaitersLocked();
                return item;
            }

            if (completed)
            {
                return null;
            }

            waiter = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
            itemWaiters.Enqueue(waiter);
        }

        using CancellationTokenRegistration reg = cancellationToken.Register(
            static state => ((TaskCompletionSource<byte[]?>)state!).TrySetCanceled(),
            waiter);

        return await waiter.Task.ConfigureAwait(false);
    }

    /// <summary>
    /// Stops accepting new frames but keeps the frames already queued, so a consumer can drain them (graceful close).
    /// Producers waiting for space fail; consumers receive the remaining frames and then <see langword="null"/>.
    /// </summary>
    public void Complete()
    {
        lock (gate)
        {
            completed = true;
            WakeAllWaitersLocked();
        }
    }

    /// <summary>Completes the queue, discards every queued frame and cancels all pending enqueues and waiting consumers.</summary>
    public void CompleteAndCancelPending()
    {
        lock (gate)
        {
            completed = true;
            queue.Clear();
            queuedBytes = 0;
            WakeAllWaitersLocked();
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        lock (gate)
        {
            if (disposed)
            {
                return;
            }

            disposed = true;
        }

        CompleteAndCancelPending();
    }

    private void WakeAllWaitersLocked()
    {
        while (spaceWaiters.TryDequeue(out TaskCompletionSource<bool>? sw))
        {
            sw.TrySetResult(false);
        }

        // Consumers only wait while the queue is empty, so releasing them with null is correct for both completion modes.
        while (itemWaiters.TryDequeue(out TaskCompletionSource<byte[]?>? iw))
        {
            iw.TrySetResult(null);
        }
    }

    private void WakeSpaceWaitersLocked()
    {
        while (spaceWaiters.TryDequeue(out TaskCompletionSource<bool>? sw))
        {
            sw.TrySetResult(true);
        }
    }
}

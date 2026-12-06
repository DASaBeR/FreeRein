using System.Threading.Channels;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport.Tests;

/// <summary>
/// Deterministic <see cref="TimeProvider"/> for testing timers, delays, heartbeats, and backoff without real sleeping.
/// </summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private readonly object gate = new();
    private readonly List<ManualTimer> timers = [];
    private DateTimeOffset utcNow = new(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);
    private long timestampTicks;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override DateTimeOffset GetUtcNow()
    {
        lock (gate)
        {
            return utcNow;
        }
    }

    public override long GetTimestamp()
    {
        lock (gate)
        {
            return timestampTicks;
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new ManualTimer(this, callback, state, dueTime, period);
        lock (gate)
        {
            timers.Add(timer);
        }

        return timer;
    }

    public void Advance(TimeSpan delta)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(delta, TimeSpan.Zero);

        List<(TimerCallback Callback, object? State)> toFire = [];
        lock (gate)
        {
            long target = timestampTicks + delta.Ticks;
            utcNow = utcNow.Add(delta);
            timestampTicks = target;

            foreach (ManualTimer t in timers)
            {
                if (!t.Disposed && t.NextFireTicks is long next && next <= target)
                {
                    toFire.Add((t.Callback, t.State));
                    t.NextFireTicks = t.PeriodTicks is long p && p > 0 ? next + p : null;
                }
            }
        }

        foreach ((TimerCallback cb, object? state) in toFire)
        {
            cb(state);
        }
    }

    internal long CurrentTicks
    {
        get
        {
            lock (gate)
            {
                return timestampTicks;
            }
        }
    }

    internal void LockAndUpdate(Action action)
    {
        lock (gate)
        {
            action();
        }
    }

    internal void Remove(ManualTimer timer)
    {
        lock (gate)
        {
            timers.Remove(timer);
        }
    }

    internal sealed class ManualTimer : ITimer
    {
        private readonly ManualTimeProvider owner;

        public ManualTimer(
            ManualTimeProvider owner,
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period)
        {
            this.owner = owner;
            Callback = callback;
            State = state;
            UpdateSchedule(dueTime, period);
        }

        public TimerCallback Callback { get; }

        public object? State { get; }

        public long? NextFireTicks { get; set; }

        public long? PeriodTicks { get; private set; }

        public bool Disposed { get; private set; }

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            owner.LockAndUpdate(() =>
            {
                if (!Disposed)
                {
                    UpdateSchedule(dueTime, period);
                }
            });
            return !Disposed;
        }

        public void Dispose()
        {
            Disposed = true;
            owner.Remove(this);
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }

        private void UpdateSchedule(TimeSpan dueTime, TimeSpan period)
        {
            NextFireTicks = dueTime == Timeout.InfiniteTimeSpan
                ? null
                : owner.timestampTicks + Math.Max(0, dueTime.Ticks);
            PeriodTicks = period == Timeout.InfiniteTimeSpan || period <= TimeSpan.Zero
                ? null
                : period.Ticks;
        }
    }
}

/// <summary>
/// Paired in-memory <see cref="ITransportConnection"/> endpoints with optional wire-frame interception (tamper/replay/drop).
/// </summary>
internal sealed class InMemoryTransportPair
{
    public InMemoryTransportPair(int maxFrameBytes = ProtocolConstants.DefaultMaxFrameBytes)
    {
        var aToB = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64) { FullMode = BoundedChannelFullMode.Wait });
        var bToA = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64) { FullMode = BoundedChannelFullMode.Wait });
        Client = new InMemoryTransport(EndpointKind.Lan, maxFrameBytes, aToB.Writer, bToA.Reader, bToA.Writer);
        Server = new InMemoryTransport(EndpointKind.Lan, maxFrameBytes, bToA.Writer, aToB.Reader, aToB.Writer);
        Client.Peer = Server;
        Server.Peer = Client;
    }

    public InMemoryTransport Client { get; }

    public InMemoryTransport Server { get; }

    internal sealed class InMemoryTransport : ITransportConnection
    {
        private readonly ChannelWriter<byte[]> outbound;
        private readonly ChannelReader<byte[]> inbound;
        private readonly ChannelWriter<byte[]> inboundWriter;
        private bool closed;

        public InMemoryTransport(
            EndpointKind kind,
            int maxFrameBytes,
            ChannelWriter<byte[]> outbound,
            ChannelReader<byte[]> inbound,
            ChannelWriter<byte[]> inboundWriter)
        {
            Kind = kind;
            MaxFrameBytes = maxFrameBytes;
            this.outbound = outbound;
            this.inbound = inbound;
            this.inboundWriter = inboundWriter;
        }

        public InMemoryTransport? Peer { get; set; }

        public EndpointKind Kind { get; }

        public int MaxFrameBytes { get; }

        public ProtocolErrorCode? CloseReason { get; private set; }

        public Func<byte[], byte[]>? OutboundTransform { get; set; }

        public Action<byte[]>? OutboundSpy { get; set; }

        public ValueTask InjectRawAsync(byte[] raw, CancellationToken ct = default) =>
            inboundWriter.WriteAsync(raw, ct);

        public async ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken)
        {
            if (closed)
            {
                throw new OperationCanceledException("closed");
            }

            if (frame.Length > MaxFrameBytes)
            {
                throw new ProtocolException(new ProtocolError(ProtocolErrorCode.FrameTooLarge, "too large"));
            }

            byte[] data = frame.ToArray();
            OutboundSpy?.Invoke(data);
            if (OutboundTransform is not null)
            {
                data = OutboundTransform(data);
            }

            await outbound.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        }

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (await inbound.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (inbound.TryRead(out byte[]? frame))
                    {
                        if (frame.Length > MaxFrameBytes)
                        {
                            await CloseAsync(ProtocolErrorCode.FrameTooLarge, CancellationToken.None).ConfigureAwait(false);
                            return null;
                        }

                        return frame;
                    }
                }

                return null;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                return null;
            }
        }

        public ValueTask CloseAsync(ProtocolErrorCode? reason, CancellationToken cancellationToken)
        {
            if (!closed)
            {
                closed = true;
                CloseReason ??= reason;
                if (Peer is not null)
                {
                    Peer.CloseReason ??= reason;
                }

                outbound.TryComplete();
                inboundWriter.TryComplete();
            }

            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync() => CloseAsync(null, CancellationToken.None);
    }
}

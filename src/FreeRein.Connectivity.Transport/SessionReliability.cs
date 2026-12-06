using System.Security.Cryptography;

namespace FreeRein.Connectivity.Transport;

/// <summary>One buffered outbound message held in memory for session resume replay (protocol doc section 9).</summary>
public sealed record BufferedResumeMessage(
    ulong Seq,
    string Kind,
    string? Corr,
    ReadOnlyMemory<byte> BodyJsonUtf8,
    DateTimeOffset RecordedAt);

/// <summary>Outcome of a <see cref="ResumeRingBuffer.ReplayAfter"/> request.</summary>
public enum ResumeReplayStatus
{
    /// <summary>The peer is already caught up (no messages to replay).</summary>
    UpToDate = 0,

    /// <summary>All messages after <c>lastSeqReceived</c> were still in the buffer and are returned in order.</summary>
    Replayed,

    /// <summary>
    /// At least one message after <c>lastSeqReceived</c> was already evicted due to size (2 MiB) or age (5 min) bounds.
    /// The PC must send <c>error{RESUME_GAP}</c> so the Mobile refreshes <c>session.status</c>.
    /// </summary>
    ResumeGap,
}

/// <summary>Result of attempting to replay buffered messages after a client's <c>lastSeqReceived</c>.</summary>
public sealed record ResumeReplayResult(
    ResumeReplayStatus Status,
    IReadOnlyList<BufferedResumeMessage> Messages,
    ulong HighestRecordedSeq,
    ulong EvictedUpToSeq);

/// <summary>
/// Bounded, in-memory per-pair output ring buffer on the PC Companion (protocol doc sections 9 and 13).
/// Holds outbound messages up to <see cref="MaxBytes"/> (default 2 MiB) and <see cref="MaxAge"/> (default 5 min).
/// Never written to disk; buffers are zeroed on eviction and <see cref="Clear"/>.
/// </summary>
public sealed class ResumeRingBuffer
{
    /// <summary>Default maximum buffered payload bytes (2 MiB, protocol doc section 9).</summary>
    public const int DefaultMaxBytes = 2 * 1024 * 1024;

    /// <summary>Default maximum retention window (5 minutes, protocol doc section 9).</summary>
    public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromMinutes(5);

    private readonly int maxBytes;
    private readonly TimeSpan maxAge;
    private readonly TimeProvider timeProvider;
    private readonly object gate = new();
    private readonly LinkedList<Entry> entries = new();

    private long currentBytes;
    private ulong highestRecordedSeq;
    private ulong evictedUpToSeq;

    /// <summary>Creates a bounded resume ring buffer.</summary>
    public ResumeRingBuffer(
        int maxBytes = DefaultMaxBytes,
        TimeSpan? maxAge = null,
        TimeProvider? timeProvider = null)
    {
        if (maxBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxBytes), "MaxBytes must be positive.");
        }

        TimeSpan resolvedAge = maxAge ?? DefaultMaxAge;
        if (resolvedAge <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(maxAge), "MaxAge must be positive.");
        }

        this.maxBytes = maxBytes;
        this.maxAge = resolvedAge;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Maximum retained bytes before oldest entries are evicted.</summary>
    public int MaxBytes => maxBytes;

    /// <summary>Maximum retention age before oldest entries are evicted.</summary>
    public TimeSpan MaxAge => maxAge;

    /// <summary>Current retained byte count.</summary>
    public long CurrentBytes
    {
        get
        {
            lock (gate)
            {
                return currentBytes;
            }
        }
    }

    /// <summary>Current number of buffered entries.</summary>
    public int Count
    {
        get
        {
            lock (gate)
            {
                return entries.Count;
            }
        }
    }

    /// <summary>Highest sequence number recorded in this buffer, or 0 if none.</summary>
    public ulong HighestRecordedSeq
    {
        get
        {
            lock (gate)
            {
                return highestRecordedSeq;
            }
        }
    }

    /// <summary>Highest sequence number that has been evicted due to size or age limits, or 0 if none.</summary>
    public ulong EvictedUpToSeq
    {
        get
        {
            lock (gate)
            {
                return evictedUpToSeq;
            }
        }
    }

    /// <summary>
    /// Records an outbound message in strictly increasing <paramref name="seq"/> order.
    /// If the message alone exceeds <see cref="MaxBytes"/>, it is not retained and advances <see cref="EvictedUpToSeq"/>.
    /// </summary>
    public void Record(ulong seq, string kind, string? corr, ReadOnlySpan<byte> bodyJsonUtf8)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);
        DateTimeOffset now = timeProvider.GetUtcNow();

        lock (gate)
        {
            if (seq == 0 || seq <= highestRecordedSeq)
            {
                throw new ArgumentOutOfRangeException(nameof(seq), "Sequence numbers recorded in the resume buffer must be strictly increasing and positive.");
            }

            PruneExpiredLocked(now);
            highestRecordedSeq = seq;

            if (bodyJsonUtf8.Length > maxBytes)
            {
                ClearEntriesAndAdvanceEvictedLocked(seq);
                return;
            }

            byte[] copy = bodyJsonUtf8.ToArray();
            var entry = new Entry(seq, kind, corr, copy, now);
            entries.AddLast(entry);
            currentBytes += copy.Length;

            while (currentBytes > maxBytes && entries.First is not null)
            {
                EvictFirstLocked();
            }
        }
    }

    /// <summary>
    /// Computes the messages to replay after <paramref name="lastSeqReceived"/>, or reports
    /// <see cref="ResumeReplayStatus.ResumeGap"/> if any required message was already evicted.
    /// </summary>
    public ResumeReplayResult ReplayAfter(ulong lastSeqReceived)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        lock (gate)
        {
            PruneExpiredLocked(now);

            if (highestRecordedSeq == 0 || lastSeqReceived >= highestRecordedSeq)
            {
                return new ResumeReplayResult(ResumeReplayStatus.UpToDate, [], highestRecordedSeq, evictedUpToSeq);
            }

            // If anything after lastSeqReceived has already been evicted, we cannot provide a gapless replay.
            if (lastSeqReceived < evictedUpToSeq)
            {
                return new ResumeReplayResult(ResumeReplayStatus.ResumeGap, [], highestRecordedSeq, evictedUpToSeq);
            }

            List<BufferedResumeMessage> replay = [];
            foreach (Entry entry in entries)
            {
                if (entry.Seq > lastSeqReceived)
                {
                    replay.Add(new BufferedResumeMessage(
                        entry.Seq,
                        entry.Kind,
                        entry.Corr,
                        entry.Body.ToArray(),
                        entry.RecordedAt));
                }
            }

            return new ResumeReplayResult(ResumeReplayStatus.Replayed, replay, highestRecordedSeq, evictedUpToSeq);
        }
    }

    /// <summary>Drops all buffered entries with <c>seq &lt;= upToSeq</c> once acknowledged by the peer.</summary>
    public int TrimAcknowledged(ulong upToSeq)
    {
        int removed = 0;
        lock (gate)
        {
            while (entries.First is not null && entries.First.Value.Seq <= upToSeq)
            {
                Entry first = entries.First.Value;
                entries.RemoveFirst();
                currentBytes -= first.Body.Length;
                CryptographicOperations.ZeroMemory(first.Body);
                removed++;
            }
        }

        return removed;
    }

    /// <summary>Clears and zeroes all buffered plaintext in memory.</summary>
    public void Clear()
    {
        lock (gate)
        {
            while (entries.First is not null)
            {
                Entry first = entries.First.Value;
                entries.RemoveFirst();
                CryptographicOperations.ZeroMemory(first.Body);
            }

            currentBytes = 0;
            highestRecordedSeq = 0;
            evictedUpToSeq = 0;
        }
    }

    /// <inheritdoc />
    public override string ToString() => $"ResumeRingBuffer (count={Count}, bytes={CurrentBytes}/{maxBytes}, highestSeq={HighestRecordedSeq})";

    private void PruneExpiredLocked(DateTimeOffset now)
    {
        DateTimeOffset cutoff = now - maxAge;
        while (entries.First is not null && entries.First.Value.RecordedAt <= cutoff)
        {
            EvictFirstLocked();
        }
    }

    private void EvictFirstLocked()
    {
        Entry first = entries.First!.Value;
        entries.RemoveFirst();
        currentBytes -= first.Body.Length;
        if (first.Seq > evictedUpToSeq)
        {
            evictedUpToSeq = first.Seq;
        }

        CryptographicOperations.ZeroMemory(first.Body);
    }

    private void ClearEntriesAndAdvanceEvictedLocked(ulong newEvictedSeq)
    {
        while (entries.First is not null)
        {
            Entry first = entries.First.Value;
            entries.RemoveFirst();
            CryptographicOperations.ZeroMemory(first.Body);
        }

        currentBytes = 0;
        if (newEvictedSeq > evictedUpToSeq)
        {
            evictedUpToSeq = newEvictedSeq;
        }
    }

    private sealed record Entry(ulong Seq, string Kind, string? Corr, byte[] Body, DateTimeOffset RecordedAt);
}

/// <summary>
/// Tracks unacknowledged reliable commands (<c>agent.prompt</c>, <c>agent.start</c>, <c>permission.decision</c>)
/// so the sender can retry them after reconnect if not yet acknowledged by cumulative <c>ack{upTo}</c> (protocol doc section 9).
/// </summary>
public sealed class OutboundAckTracker
{
    private readonly int maxPendingMessages;
    private readonly object gate = new();
    private readonly Queue<BufferedResumeMessage> pending = new();
    private ulong highestAckedSeq;

    /// <summary>Creates a bounded outbound acknowledgment tracker.</summary>
    public OutboundAckTracker(int maxPendingMessages = 256)
    {
        if (maxPendingMessages <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxPendingMessages), "MaxPendingMessages must be positive.");
        }

        this.maxPendingMessages = maxPendingMessages;
    }

    /// <summary>Number of unacknowledged outbound commands currently retained.</summary>
    public int PendingCount
    {
        get
        {
            lock (gate)
            {
                return pending.Count;
            }
        }
    }

    /// <summary>Highest sequence number cumulatively acknowledged by the peer.</summary>
    public ulong HighestAckedSeq
    {
        get
        {
            lock (gate)
            {
                return highestAckedSeq;
            }
        }
    }

    /// <summary>Returns <see langword="true"/> for message kinds that require ack-backed retry per protocol doc section 9.</summary>
    public static bool RequiresAck(string kind) =>
        kind is "agent.prompt" or "agent.start" or "permission.decision";

    /// <summary>Tracks an outbound command until acknowledged.</summary>
    public bool TryTrack(ulong seq, string kind, string? corr, ReadOnlySpan<byte> bodyJsonUtf8, DateTimeOffset sentAt)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);
        lock (gate)
        {
            if (pending.Count >= maxPendingMessages)
            {
                return false;
            }

            pending.Enqueue(new BufferedResumeMessage(seq, kind, corr, bodyJsonUtf8.ToArray(), sentAt));
            return true;
        }
    }

    /// <summary>Applies a cumulative <c>ack{upTo}</c> from the peer, removing all tracked commands with <c>seq &lt;= upToSeq</c>.</summary>
    public int AcknowledgeUpTo(ulong upToSeq)
    {
        int removed = 0;
        lock (gate)
        {
            if (upToSeq > highestAckedSeq)
            {
                highestAckedSeq = upToSeq;
            }

            while (pending.Count > 0 && pending.Peek().Seq <= highestAckedSeq)
            {
                pending.Dequeue();
                removed++;
            }
        }

        return removed;
    }

    /// <summary>Returns a snapshot of all unacknowledged commands in send order for retry after reconnect.</summary>
    public IReadOnlyList<BufferedResumeMessage> GetPendingRetries()
    {
        lock (gate)
        {
            return pending.ToArray();
        }
    }
}

/// <summary>
/// Receiver-side cumulative <c>ack</c> scheduler (at least every 32 messages or 1 s) and bounded <c>seq</c>
/// deduplication window across reconnects/resumes so retried commands are idempotent (protocol doc section 9).
/// </summary>
public sealed class InboundAckAndDedupeTracker
{
    /// <summary>Default message interval before emitting a cumulative <c>ack</c> (32 messages).</summary>
    public const int DefaultAckEveryMessages = 32;

    /// <summary>Default time interval before emitting a cumulative <c>ack</c> (1 second).</summary>
    public static readonly TimeSpan DefaultAckMaxDelay = TimeSpan.FromSeconds(1);

    private readonly int ackEveryMessages;
    private readonly TimeSpan ackMaxDelay;
    private readonly int dedupeWindowSize;
    private readonly TimeProvider timeProvider;
    private readonly object gate = new();
    private readonly HashSet<ulong> seenWindow = [];
    private readonly Queue<ulong> seenOrder = new();

    private ulong highestAcceptedSeq;
    private ulong lastAckedSeq;
    private int unackedCount;
    private DateTimeOffset lastAckSentAt;

    /// <summary>Creates an inbound ack and deduplication tracker.</summary>
    public InboundAckAndDedupeTracker(
        int ackEveryMessages = DefaultAckEveryMessages,
        TimeSpan? ackMaxDelay = null,
        int dedupeWindowSize = 512,
        TimeProvider? timeProvider = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(ackEveryMessages);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(dedupeWindowSize);

        this.ackEveryMessages = ackEveryMessages;
        this.ackMaxDelay = ackMaxDelay ?? DefaultAckMaxDelay;
        this.dedupeWindowSize = dedupeWindowSize;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        lastAckSentAt = this.timeProvider.GetUtcNow();
    }

    /// <summary>Highest accepted sequence number (used as <c>lastSeqReceived</c> in <c>resume</c>).</summary>
    public ulong HighestAcceptedSeq
    {
        get
        {
            lock (gate)
            {
                return highestAcceptedSeq;
            }
        }
    }

    /// <summary>
    /// Checks whether <paramref name="seq"/> is new. Returns <see langword="false"/> if <paramref name="seq"/>
    /// was already processed (duplicate retry across resume/reconnect).
    /// </summary>
    public bool TryAccept(ulong seq)
    {
        if (seq == 0)
        {
            return false;
        }

        lock (gate)
        {
            if (seenWindow.Contains(seq))
            {
                return false;
            }

            if (highestAcceptedSeq > (ulong)dedupeWindowSize && seq <= highestAcceptedSeq - (ulong)dedupeWindowSize)
            {
                // Older than our bounded dedupe window: treat as already processed duplicate.
                return false;
            }

            seenWindow.Add(seq);
            seenOrder.Enqueue(seq);
            while (seenOrder.Count > dedupeWindowSize)
            {
                ulong evicted = seenOrder.Dequeue();
                seenWindow.Remove(evicted);
            }

            if (seq > highestAcceptedSeq)
            {
                highestAcceptedSeq = seq;
            }

            unackedCount++;
            return true;
        }
    }

    /// <summary>
    /// Returns <see langword="true"/> and outputs <paramref name="upToSeq"/> when a cumulative <c>ack</c>
    /// should be sent (at least every 32 messages or 1 second with unacked messages).
    /// </summary>
    public bool TryConsumePendingAck(out ulong upToSeq)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        lock (gate)
        {
            if (highestAcceptedSeq <= lastAckedSeq)
            {
                upToSeq = 0;
                return false;
            }

            bool countDue = unackedCount >= ackEveryMessages;
            bool timeDue = now - lastAckSentAt >= ackMaxDelay;
            if (!countDue && !timeDue)
            {
                upToSeq = 0;
                return false;
            }

            upToSeq = highestAcceptedSeq;
            lastAckedSeq = highestAcceptedSeq;
            unackedCount = 0;
            lastAckSentAt = now;
            return true;
        }
    }
}

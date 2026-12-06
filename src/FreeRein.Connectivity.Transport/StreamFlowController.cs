using System.Text;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport;

/// <summary>Scheduling priority for outbound inner messages (ADR-012: interactive never queued behind bulk).</summary>
public enum MessagePriority
{
    /// <summary>Control, heartbeats, acks, credits, prompts, and permission prompts/decisions.</summary>
    Interactive = 0,

    /// <summary>Bulk agent output streams and buffered history reads.</summary>
    Bulk = 1,
}

/// <summary>One scheduled outbound message ready to be sent over <see cref="ISecureChannel"/>.</summary>
public sealed record OutboundScheduledMessage(
    MessagePriority Priority,
    string Kind,
    string? Corr,
    string? SessionId,
    string? Stream,
    string? ChunkText,
    bool Eof,
    bool HadGap,
    long DroppedBytes,
    ReadOnlyMemory<byte> InteractiveBodyJsonUtf8);

/// <summary>UTF-8 boundary-safe chunker for large agent output payloads (ADR-012).</summary>
public static class StreamChunker
{
    /// <summary>Default target chunk size (16 KiB) so control frames interleave cleanly on slow mobile links.</summary>
    public const int DefaultChunkBytes = 16 * 1024;

    /// <summary>Hard ceiling matching protocol v1's 32 KiB inner string limit.</summary>
    public const int MaxChunkBytes = 32 * 1024;

    /// <summary>
    /// Splits <paramref name="text"/> into slices whose UTF-8 encodings are each at most <paramref name="maxChunkBytes"/>
    /// bytes, never splitting inside a multi-byte UTF-8 character or UTF-16 surrogate pair.
    /// </summary>
    public static IReadOnlyList<string> SplitUtf8(string text, int maxChunkBytes = DefaultChunkBytes)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (maxChunkBytes < 4 || maxChunkBytes > MaxChunkBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxChunkBytes), $"MaxChunkBytes must be between 4 and {MaxChunkBytes}.");
        }

        if (text.Length == 0)
        {
            return [string.Empty];
        }

        if (Encoding.UTF8.GetByteCount(text) <= maxChunkBytes)
        {
            return [text];
        }

        List<string> chunks = [];
        int start = 0;
        int currentBytes = 0;
        int i = 0;

        while (i < text.Length)
        {
            int charLen = char.IsHighSurrogate(text[i]) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]) ? 2 : 1;
            int runeBytes = Encoding.UTF8.GetByteCount(text.AsSpan(i, charLen));

            if (currentBytes + runeBytes > maxChunkBytes && i > start)
            {
                chunks.Add(text.Substring(start, i - start));
                start = i;
                currentBytes = 0;
            }

            currentBytes += runeBytes;
            i += charLen;
        }

        if (start < text.Length)
        {
            chunks.Add(text[start..]);
        }

        return chunks;
    }
}

/// <summary>
/// Credit-based stream flow controller and priority scheduler (ADR-012, protocol doc section 10):
/// <list type="bullet">
///   <item>Interactive and control messages are ALWAYS dequeued before bulk stream chunks.</item>
///   <item>Each stream starts with 256 KiB of credits; <see cref="GrantCredit"/> replenishes credits on <c>credit</c> messages.</item>
///   <item>When credits are exhausted, agent output is buffered and coalesced in a bounded per-stream ring; on overflow, the oldest bytes are dropped and a <c>gap</c> marker is emitted so memory never grows without bound.</item>
/// </list>
/// </summary>
public sealed class StreamFlowController
{
    /// <summary>Default initial credits per stream (256 KiB, protocol doc section 10).</summary>
    public const long DefaultInitialCreditsBytes = 256 * 1024;

    /// <summary>Default bounded coalescing buffer per stream (512 KiB).</summary>
    public const int DefaultMaxBufferedBytesPerStream = 512 * 1024;

    /// <summary>Default maximum interactive queue depth.</summary>
    public const int DefaultMaxInteractiveMessages = 256;

    private const long MaxCreditCeiling = long.MaxValue / 4;

    private readonly long initialCreditsBytes;
    private readonly int maxBufferedBytesPerStream;
    private readonly int maxChunkBytes;
    private readonly int maxInteractiveMessages;
    private readonly object gate = new();

    private readonly Queue<OutboundScheduledMessage> interactiveQueue = new();
    private readonly Dictionary<string, StreamState> streams = new(StringComparer.Ordinal);
    private readonly List<string> streamOrder = [];
    private int nextStreamIndex;

    /// <summary>Creates a credit-based flow controller and priority scheduler.</summary>
    public StreamFlowController(
        long initialCreditsBytes = DefaultInitialCreditsBytes,
        int maxBufferedBytesPerStream = DefaultMaxBufferedBytesPerStream,
        int maxChunkBytes = StreamChunker.DefaultChunkBytes,
        int maxInteractiveMessages = DefaultMaxInteractiveMessages)
    {
        if (initialCreditsBytes < 0 || initialCreditsBytes > MaxCreditCeiling)
        {
            throw new ArgumentOutOfRangeException(nameof(initialCreditsBytes));
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBufferedBytesPerStream);

        if (maxChunkBytes < 4 || maxChunkBytes > StreamChunker.MaxChunkBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(maxChunkBytes));
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxInteractiveMessages);

        this.initialCreditsBytes = initialCreditsBytes;
        this.maxBufferedBytesPerStream = maxBufferedBytesPerStream;
        this.maxChunkBytes = maxChunkBytes;
        this.maxInteractiveMessages = maxInteractiveMessages;
    }

    /// <summary>Classifies an inner message kind into <see cref="MessagePriority.Interactive"/> or <see cref="MessagePriority.Bulk"/>.</summary>
    public static MessagePriority ClassifyPriority(string kind) =>
        kind is "agent.stream" or "agent.response" or "session.read"
            ? MessagePriority.Bulk
            : MessagePriority.Interactive;

    /// <summary>Enqueues an interactive/control message that always jumps ahead of bulk streams.</summary>
    public bool TryEnqueueInteractive(string kind, string? corr, ReadOnlySpan<byte> bodyJsonUtf8)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);
        lock (gate)
        {
            if (interactiveQueue.Count >= maxInteractiveMessages)
            {
                return false;
            }

            interactiveQueue.Enqueue(new OutboundScheduledMessage(
                MessagePriority.Interactive,
                kind,
                corr,
                SessionId: null,
                Stream: null,
                ChunkText: null,
                Eof: false,
                HadGap: false,
                DroppedBytes: 0,
                InteractiveBodyJsonUtf8: bodyJsonUtf8.ToArray()));
            return true;
        }
    }

    /// <summary>
    /// Buffers stream output for <paramref name="stream"/>. Automatically splits oversized text on UTF-8 boundaries,
    /// coalesces queued chunks when credits are exhausted, and drops oldest bytes with a gap marker if the stream's
    /// bounded ring overflows.
    /// </summary>
    public void EnqueueStreamOutput(string sessionId, string stream, string text, bool eof = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentException.ThrowIfNullOrWhiteSpace(stream);
        ArgumentNullException.ThrowIfNull(text);

        IReadOnlyList<string> pieces = StreamChunker.SplitUtf8(text, maxChunkBytes);

        lock (gate)
        {
            StreamState state = GetOrCreateStreamLocked(stream, sessionId);
            state.SessionId = sessionId;

            for (int i = 0; i < pieces.Count; i++)
            {
                string piece = pieces[i];
                bool pieceEof = eof && i == pieces.Count - 1;
                int utf8Bytes = Encoding.UTF8.GetByteCount(piece);

                // Coalesce with the tail chunk if both are non-EOF and combined UTF-8 fits within maxChunkBytes.
                if (!pieceEof && utf8Bytes > 0 && state.Chunks.Count > 0)
                {
                    BufferedChunk last = state.Chunks[^1];
                    if (!last.Eof && last.Utf8Bytes + utf8Bytes <= maxChunkBytes)
                    {
                        state.Chunks[^1] = new BufferedChunk(last.Text + piece, last.Utf8Bytes + utf8Bytes, Eof: false);
                        state.BufferedBytes += utf8Bytes;
                        EnforceStreamRingCapLocked(state);
                        continue;
                    }
                }

                state.Chunks.Add(new BufferedChunk(piece, utf8Bytes, pieceEof));
                state.BufferedBytes += utf8Bytes;
                EnforceStreamRingCapLocked(state);
            }
        }
    }

    /// <summary>Replenishes flow-control credits for <paramref name="stream"/> (triggered by inbound <c>credit</c> message).</summary>
    public long GrantCredit(string stream, long bytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stream);
        if (bytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(bytes), "Credit grant must be positive.");
        }

        lock (gate)
        {
            StreamState state = GetOrCreateStreamLocked(stream, sessionId: string.Empty);
            long remainingRoom = MaxCreditCeiling - state.AvailableCredits;
            state.AvailableCredits += Math.Min(bytes, remainingRoom);
            return state.AvailableCredits;
        }
    }

    /// <summary>Returns the current available credits in bytes for <paramref name="stream"/>.</summary>
    public long GetAvailableCredits(string stream)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stream);
        lock (gate)
        {
            return streams.TryGetValue(stream, out StreamState? state) ? state.AvailableCredits : initialCreditsBytes;
        }
    }

    /// <summary>Returns the currently buffered byte count for <paramref name="stream"/>.</summary>
    public int GetBufferedBytes(string stream)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stream);
        lock (gate)
        {
            return streams.TryGetValue(stream, out StreamState? state) ? state.BufferedBytes : 0;
        }
    }

    /// <summary>
    /// Dequeues the next eligible outbound message:
    /// interactive messages ALWAYS take priority over bulk stream chunks; bulk chunks are emitted only when their
    /// stream has sufficient credits (or for a 0-byte EOF marker).
    /// </summary>
    public bool TryDequeueNext(out OutboundScheduledMessage? message)
    {
        lock (gate)
        {
            // 1. Interactive queue ALWAYS wins over bulk streams (ADR-012).
            if (interactiveQueue.Count > 0)
            {
                message = interactiveQueue.Dequeue();
                return true;
            }

            // 2. Round-robin across streams with buffered chunks and available credits.
            int count = streamOrder.Count;
            for (int offset = 0; offset < count; offset++)
            {
                int idx = (nextStreamIndex + offset) % count;
                string streamName = streamOrder[idx];
                StreamState state = streams[streamName];
                if (state.Chunks.Count == 0)
                {
                    continue;
                }

                BufferedChunk head = state.Chunks[0];
                if (head.Utf8Bytes > 0 && state.AvailableCredits < head.Utf8Bytes)
                {
                    // Credits exhausted for this stream; check if we can emit a partial prefix?
                    // Wait until peer replenishes credits (or another stream has credits).
                    continue;
                }

                state.Chunks.RemoveAt(0);
                state.BufferedBytes -= head.Utf8Bytes;
                state.AvailableCredits -= head.Utf8Bytes;

                bool hadGap = state.PendingGap;
                long dropped = state.PendingDroppedBytes;
                state.PendingGap = false;
                state.PendingDroppedBytes = 0;

                nextStreamIndex = (idx + 1) % count;
                message = new OutboundScheduledMessage(
                    MessagePriority.Bulk,
                    "agent.stream",
                    Corr: null,
                    SessionId: state.SessionId,
                    Stream: streamName,
                    ChunkText: head.Text,
                    Eof: head.Eof,
                    HadGap: hadGap,
                    DroppedBytes: dropped,
                    InteractiveBodyJsonUtf8: ReadOnlyMemory<byte>.Empty);
                return true;
            }

            message = null;
            return false;
        }
    }

    private StreamState GetOrCreateStreamLocked(string stream, string sessionId)
    {
        if (!streams.TryGetValue(stream, out StreamState? state))
        {
            state = new StreamState(sessionId, initialCreditsBytes);
            streams[stream] = state;
            streamOrder.Add(stream);
        }

        return state;
    }

    private void EnforceStreamRingCapLocked(StreamState state)
    {
        while (state.BufferedBytes > maxBufferedBytesPerStream && state.Chunks.Count > 1)
        {
            BufferedChunk evicted = state.Chunks[0];
            state.Chunks.RemoveAt(0);
            state.BufferedBytes -= evicted.Utf8Bytes;
            state.PendingGap = true;
            state.PendingDroppedBytes += evicted.Utf8Bytes;
        }
    }

    private sealed record BufferedChunk(string Text, int Utf8Bytes, bool Eof);

    private sealed class StreamState(string sessionId, long initialCredits)
    {
        public string SessionId { get; set; } = sessionId;
        public long AvailableCredits { get; set; } = initialCredits;
        public int BufferedBytes { get; set; }
        public bool PendingGap { get; set; }
        public long PendingDroppedBytes { get; set; }
        public List<BufferedChunk> Chunks { get; } = [];
    }
}

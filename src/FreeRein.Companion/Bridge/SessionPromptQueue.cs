using System.Collections.Concurrent;
using FreeRein.Companion.Models;

namespace FreeRein.Companion.Bridge;

/// <summary>Internal queued prompt record (prompt text stays strictly in-memory, never logged to disk).</summary>
public sealed record QueuedPromptEntry(
    string QueueId,
    string SessionId,
    string PeerDeviceId,
    string Text,
    string Preview,
    DateTimeOffset EnqueuedAtUtc,
    string Status = "queued")
{
    /// <summary>Converts to the bounded wire representation sent back to the authorized Mobile client.</summary>
    public QueuedPromptInfo ToInfo() =>
        new(QueueId, SessionId, PeerDeviceId, Preview, EnqueuedAtUtc, Status);
}

/// <summary>
/// Thread-safe, per-session Smart Prompt Scheduler used when a Mobile user submits a follow-up prompt
/// while an agent session is actively mid-turn on PC or FreeRein.
/// </summary>
public sealed class SessionPromptScheduler
{
    /// <summary>Maximum number of queued follow-up prompts allowed per session.</summary>
    public const int MaxQueuedPerSession = 16;

    private readonly ConcurrentDictionary<string, SessionQueueBucket> buckets = new(StringComparer.Ordinal);
    private readonly TimeProvider timeProvider;

    /// <summary>Creates a smart prompt scheduler.</summary>
    public SessionPromptScheduler(TimeProvider? timeProvider = null)
    {
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Enqueues a prompt for <paramref name="sessionId"/>. Returns <see langword="null"/> if the queue is full.</summary>
    public QueuedPromptEntry? TryEnqueue(string sessionId, string peerDeviceId, string text)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(text);

        SessionQueueBucket bucket = buckets.GetOrAdd(sessionId, _ => new SessionQueueBucket());
        lock (bucket.Gate)
        {
            if (bucket.Items.Count >= MaxQueuedPerSession)
            {
                return null;
            }

            string queueId = $"q-{Guid.NewGuid():N}"[..16];
            string preview = BuildPreview(text);
            var entry = new QueuedPromptEntry(queueId, sessionId, peerDeviceId, text, preview, timeProvider.GetUtcNow(), "queued");
            bucket.Items.Add(entry);
            return entry;
        }
    }

    /// <summary>Marks the head queued item as <c>dispatching</c> and returns it if nothing is currently dispatching.</summary>
    public QueuedPromptEntry? TryBeginNextDispatch(string sessionId)
    {
        if (!buckets.TryGetValue(sessionId, out SessionQueueBucket? bucket))
        {
            return null;
        }

        lock (bucket.Gate)
        {
            if (bucket.Items.Count == 0 || bucket.IsDispatching)
            {
                return null;
            }

            bucket.IsDispatching = true;
            QueuedPromptEntry head = bucket.Items[0] with { Status = "dispatching" };
            bucket.Items[0] = head;
            return head;
        }
    }

    /// <summary>Completes (removes) a dispatched head entry and releases the dispatch lock.</summary>
    public void CompleteDispatch(string sessionId, string queueId, bool requeueOnFailure = false)
    {
        if (!buckets.TryGetValue(sessionId, out SessionQueueBucket? bucket))
        {
            return;
        }

        lock (bucket.Gate)
        {
            int idx = bucket.Items.FindIndex(x => string.Equals(x.QueueId, queueId, StringComparison.Ordinal));
            if (idx >= 0)
            {
                if (requeueOnFailure)
                {
                    bucket.Items[idx] = bucket.Items[idx] with { Status = "queued" };
                }
                else
                {
                    bucket.Items.RemoveAt(idx);
                }
            }

            bucket.IsDispatching = false;
        }
    }

    /// <summary>Cancels a pending (not yet dispatching) queued prompt belonging to <paramref name="peerDeviceId"/>.</summary>
    public bool TryCancel(string sessionId, string queueId, string peerDeviceId)
    {
        if (!buckets.TryGetValue(sessionId, out SessionQueueBucket? bucket))
        {
            return false;
        }

        lock (bucket.Gate)
        {
            int idx = bucket.Items.FindIndex(x =>
                string.Equals(x.QueueId, queueId, StringComparison.Ordinal) &&
                string.Equals(x.PeerDeviceId, peerDeviceId, StringComparison.Ordinal) &&
                !string.Equals(x.Status, "dispatching", StringComparison.Ordinal));
            if (idx < 0)
            {
                return false;
            }

            bucket.Items.RemoveAt(idx);
            return true;
        }
    }

    /// <summary>Clears all non-dispatching queued prompts for a session.</summary>
    public int ClearPending(string sessionId)
    {
        if (!buckets.TryGetValue(sessionId, out SessionQueueBucket? bucket))
        {
            return 0;
        }

        lock (bucket.Gate)
        {
            int removed = bucket.Items.RemoveAll(x => !string.Equals(x.Status, "dispatching", StringComparison.Ordinal));
            return removed;
        }
    }

    /// <summary>Lists queued prompts for <paramref name="sessionId"/> in FIFO order.</summary>
    public IReadOnlyList<QueuedPromptInfo> List(string sessionId)
    {
        if (!buckets.TryGetValue(sessionId, out SessionQueueBucket? bucket))
        {
            return [];
        }

        lock (bucket.Gate)
        {
            return bucket.Items.Select(x => x.ToInfo()).ToArray();
        }
    }

    /// <summary>Returns the number of pending or dispatching prompts queued for <paramref name="sessionId"/>.</summary>
    public int Count(string sessionId)
    {
        if (!buckets.TryGetValue(sessionId, out SessionQueueBucket? bucket))
        {
            return 0;
        }

        lock (bucket.Gate)
        {
            return bucket.Items.Count;
        }
    }

    private static string BuildPreview(string text)
    {
        string normalized = text.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return normalized.Length <= 120 ? normalized : string.Concat(normalized.AsSpan(0, 117), "...");
    }

    private sealed class SessionQueueBucket
    {
        public object Gate { get; } = new();
        public List<QueuedPromptEntry> Items { get; } = [];
        public bool IsDispatching { get; set; }
    }
}

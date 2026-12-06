using System.Text;
using FreeRein.Connectivity.Transport;
using Xunit;

namespace FreeRein.Connectivity.Transport.Tests;

public sealed class ReliabilityAndFlowControlTests
{
    [Fact]
    public void ResumeRingBuffer_Replays_InOrder_And_Detects_Size_And_Age_Gaps()
    {
        var clock = new ManualTimeProvider();
        var buffer = new ResumeRingBuffer(maxBytes: 100, maxAge: TimeSpan.FromMinutes(5), timeProvider: clock);

        buffer.Record(1, "agent.stream", null, Encoding.UTF8.GetBytes(new string('A', 40)));
        buffer.Record(2, "agent.stream", null, Encoding.UTF8.GetBytes(new string('B', 40)));

        // Replaying after seq 1 returns seq 2.
        ResumeReplayResult r1 = buffer.ReplayAfter(1);
        Assert.Equal(ResumeReplayStatus.Replayed, r1.Status);
        Assert.Single(r1.Messages);
        Assert.Equal(2UL, r1.Messages[0].Seq);

        // Replaying after seq 2 is up to date.
        Assert.Equal(ResumeReplayStatus.UpToDate, buffer.ReplayAfter(2).Status);

        // Recording seq 3 (40 bytes) pushes total over 100 bytes -> evicts seq 1!
        buffer.Record(3, "agent.stream", null, Encoding.UTF8.GetBytes(new string('C', 40)));
        Assert.Equal(1UL, buffer.EvictedUpToSeq);
        Assert.Equal(80, buffer.CurrentBytes);

        // Replaying from 0 must report RESUME_GAP (seq 1 was evicted).
        ResumeReplayResult gapSize = buffer.ReplayAfter(0);
        Assert.Equal(ResumeReplayStatus.ResumeGap, gapSize.Status);
        Assert.Equal(1UL, gapSize.EvictedUpToSeq);

        // Replaying from 1 still succeeds (seq 2 and 3 are present).
        ResumeReplayResult r2 = buffer.ReplayAfter(1);
        Assert.Equal(ResumeReplayStatus.Replayed, r2.Status);
        Assert.Equal([2UL, 3UL], r2.Messages.Select(m => m.Seq).ToArray());

        // Advancing clock by 5 minutes expires seq 2 and 3 -> RESUME_GAP.
        clock.Advance(TimeSpan.FromMinutes(5));
        ResumeReplayResult gapAge = buffer.ReplayAfter(1);
        Assert.Equal(ResumeReplayStatus.ResumeGap, gapAge.Status);
        Assert.Equal(0, buffer.CurrentBytes);

        // ToString never leaks payload contents.
        Assert.DoesNotContain("AAAA", buffer.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void AckTrackers_RetryUnacked_DeduplicateAcrossResume_And_EmitEvery32Or1Second()
    {
        var clock = new ManualTimeProvider();
        var outbound = new OutboundAckTracker();
        var inbound = new InboundAckAndDedupeTracker(timeProvider: clock);

        Assert.True(OutboundAckTracker.RequiresAck("agent.prompt"));
        Assert.True(OutboundAckTracker.RequiresAck("agent.start"));
        Assert.True(OutboundAckTracker.RequiresAck("permission.decision"));
        Assert.False(OutboundAckTracker.RequiresAck("agent.stream"));

        Assert.True(outbound.TryTrack(1, "agent.prompt", "c1", "{\"text\":\"hi\"}"u8, clock.GetUtcNow()));
        Assert.True(outbound.TryTrack(2, "permission.decision", "c2", "{\"decision\":\"allow\"}"u8, clock.GetUtcNow()));

        // Receiver accepts seq 1 and rejects duplicate retry of seq 1.
        Assert.True(inbound.TryAccept(1));
        Assert.False(inbound.TryAccept(1));
        Assert.False(inbound.TryConsumePendingAck(out _));

        // After 1 second, cumulative ack fires for upTo=1.
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True(inbound.TryConsumePendingAck(out ulong ack1));
        Assert.Equal(1UL, ack1);

        // Sender applies ack{upTo:1} -> only seq 2 remains pending retry.
        Assert.Equal(1, outbound.AcknowledgeUpTo(ack1));
        IReadOnlyList<BufferedResumeMessage> retries = outbound.GetPendingRetries();
        Assert.Single(retries);
        Assert.Equal(2UL, retries[0].Seq);

        // 32 more messages trigger immediate count-based ack without waiting 1 s.
        for (ulong s = 2; s <= 33; s++)
        {
            Assert.True(inbound.TryAccept(s));
        }

        Assert.True(inbound.TryConsumePendingAck(out ulong ack33));
        Assert.Equal(33UL, ack33);
    }

    [Fact]
    public void StreamChunker_Preserves_MultiByteUtf8_And_SurrogatePairs()
    {
        // Mix of ASCII, 3-byte CJK, and 4-byte emoji surrogate pairs.
        string input = string.Concat(Enumerable.Repeat("hi-🚀-日本語-", 20));
        IReadOnlyList<string> chunks = StreamChunker.SplitUtf8(input, maxChunkBytes: 16);

        Assert.True(chunks.Count > 1);
        foreach (string chunk in chunks)
        {
            Assert.True(Encoding.UTF8.GetByteCount(chunk) <= 16);
        }

        Assert.Equal(input, string.Concat(chunks));
    }

    [Fact]
    public void StreamFlowController_InteractiveAlwaysPreemptsBulk_And_EnforcesCreditsAndBoundedGap()
    {
        var flow = new StreamFlowController(
            initialCreditsBytes: 32,
            maxBufferedBytesPerStream: 64,
            maxChunkBytes: 32);

        // Queue bulk output first.
        flow.EnqueueStreamOutput("sess-1", "stdout", new string('x', 32), eof: false);
        flow.EnqueueStreamOutput("sess-1", "stdout", new string('y', 32), eof: false);

        // Queue interactive permission prompt AFTER bulk -> MUST dequeue FIRST (ADR-012).
        Assert.True(flow.TryEnqueueInteractive("permission.request", "req-1", "{\"requestId\":\"r1\"}"u8));

        Assert.True(flow.TryDequeueNext(out OutboundScheduledMessage? first));
        Assert.Equal(MessagePriority.Interactive, first!.Priority);
        Assert.Equal("permission.request", first.Kind);

        // Next dequeue consumes the 32 bytes of initial credit.
        Assert.True(flow.TryDequeueNext(out OutboundScheduledMessage? second));
        Assert.Equal(MessagePriority.Bulk, second!.Priority);
        Assert.Equal(new string('x', 32), second.ChunkText);
        Assert.Equal(0, flow.GetAvailableCredits("stdout"));

        // Credits exhausted -> next bulk chunk does NOT dequeue yet.
        Assert.False(flow.TryDequeueNext(out _));

        // Interactive ping STILL preempts and dequeues even while stream credits are 0!
        Assert.True(flow.TryEnqueueInteractive("ping", "p-1", "{}"u8));
        Assert.True(flow.TryDequeueNext(out OutboundScheduledMessage? ping));
        Assert.Equal("ping", ping!.Kind);

        // Overflow the 64-byte bounded ring while credits are 0 -> oldest buffered chunk dropped with gap marker.
        flow.EnqueueStreamOutput("sess-1", "stdout", new string('z', 32), eof: false);
        flow.EnqueueStreamOutput("sess-1", "stdout", new string('w', 32), eof: true);
        Assert.True(flow.GetBufferedBytes("stdout") <= 64);

        // Replenish credits -> stream resumes and reports the gap!
        flow.GrantCredit("stdout", 64);
        Assert.True(flow.TryDequeueNext(out OutboundScheduledMessage? resumed));
        Assert.True(resumed!.HadGap);
        Assert.True(resumed.DroppedBytes >= 32);
    }
}

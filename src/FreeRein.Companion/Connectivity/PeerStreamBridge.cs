using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using FreeRein.Companion.Models;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Connectivity;

/// <summary>Configuration for <see cref="PeerStreamBridge"/> (roadmap 7B).</summary>
public sealed class PeerStreamBridgeOptions
{
    /// <summary>Initial stream credits per stream (default 256 KiB per protocol doc section 10).</summary>
    public long InitialStreamCreditsBytes { get; init; } = StreamFlowController.DefaultInitialCreditsBytes;

    /// <summary>Maximum bounded stream buffer per stream before coalesced overflow drops with a gap marker.</summary>
    public int MaxBufferedBytesPerStream { get; init; } = StreamFlowController.DefaultMaxBufferedBytesPerStream;

    /// <summary>Target UTF-8 chunk size (default 16 KiB per ADR-012).</summary>
    public int MaxChunkBytes { get; init; } = StreamChunker.DefaultChunkBytes;

    /// <summary>Maximum resume ring buffer size per peer (default 2 MiB per protocol doc section 9).</summary>
    public int ResumeBufferMaxBytes { get; init; } = ResumeRingBuffer.DefaultMaxBytes;

    /// <summary>Maximum resume ring retention age per peer (default 5 min per protocol doc section 9).</summary>
    public TimeSpan ResumeBufferMaxAge { get; init; } = ResumeRingBuffer.DefaultMaxAge;

    /// <summary>Time provider for resume buffer expiry.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>
/// Per-peer outbound streaming, credit-based flow control, and resume replay bridge (roadmap 7B):
/// connects local Agent Adapter output and structured <c>permission.request</c> events to each paired
/// device's live <see cref="NoiseSecureChannel"/> through <see cref="StreamFlowController"/> (interactive
/// always preempts bulk) and <see cref="ResumeRingBuffer"/> (replays missed messages on <c>resume</c> or
/// emits <c>error{RESUME_GAP}</c>).
/// </summary>
public sealed class PeerStreamBridge : IDisposable
{
    private static readonly JsonSerializerOptions CamelJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly PeerStreamBridgeOptions options;
    private readonly ConcurrentDictionary<string, PeerState> peers = new(StringComparer.Ordinal);
    private bool disposed;

    /// <summary>Creates a peer stream bridge.</summary>
    public PeerStreamBridge(PeerStreamBridgeOptions? options = null)
    {
        this.options = options ?? new PeerStreamBridgeOptions();
    }

    /// <summary>Attaches a live authenticated <see cref="NoiseSecureChannel"/> for its peer device.</summary>
    public void AttachChannel(NoiseSecureChannel channel)
    {
        ArgumentNullException.ThrowIfNull(channel);
        PeerState state = GetOrCreatePeer(channel.PeerDeviceId);
        state.ActiveChannel = channel;
    }

    /// <summary>Detaches the channel when the peer disconnects (retaining its <see cref="ResumeRingBuffer"/>).</summary>
    public void DetachChannel(string peerDeviceId)
    {
        if (peers.TryGetValue(peerDeviceId, out PeerState? state))
        {
            state.ActiveChannel = null;
        }
    }

    /// <summary>Enqueues bulk <c>agent.stream</c> output through <see cref="StreamFlowController"/> and pumps if connected.</summary>
    public async ValueTask EnqueueAgentOutputAsync(
        string peerDeviceId,
        string sessionId,
        string stream,
        string chunkText,
        bool eof,
        CancellationToken cancellationToken = default)
    {
        PeerState state = GetOrCreatePeer(peerDeviceId);
        state.Flow.EnqueueStreamOutput(sessionId, stream, chunkText, eof);
        await PumpAsync(state, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Enqueues an interactive <c>permission.request</c> (ALWAYS preempts bulk <c>agent.stream</c>, even at 0 credits)
    /// and pumps immediately to the live channel.
    /// </summary>
    public async ValueTask EnqueuePermissionRequestAsync(
        string peerDeviceId,
        string sessionId,
        string requestId,
        string tool,
        string summary,
        CancellationToken cancellationToken = default)
    {
        PeerState state = GetOrCreatePeer(peerDeviceId);
        string bodyJson = $"{{\"requestId\":{JsonSerializer.Serialize(requestId)},\"sessionId\":{JsonSerializer.Serialize(sessionId)},\"tool\":{JsonSerializer.Serialize(tool)},\"summary\":{JsonSerializer.Serialize(summary)}}}";
        state.Flow.TryEnqueueInteractive("permission.request", requestId, Encoding.UTF8.GetBytes(bodyJson));
        await PumpAsync(state, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Enqueues a normalized structured activity event over protocol v1 <c>agent.response</c>.</summary>
    public ValueTask EnqueueActivityEventAsync(
        string peerDeviceId,
        NormalizedActivityEvent activityEvent,
        CancellationToken cancellationToken = default)
    {
        object payload = new { type = "activity", @event = activityEvent };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.response", activityEvent.Id, payload, cancellationToken);
    }

    /// <summary>Enqueues an interactive agent question over protocol v1 <c>agent.response</c> (preempts bulk output).</summary>
    public ValueTask EnqueueAgentQuestionAsync(
        string peerDeviceId,
        AgentQuestion question,
        CancellationToken cancellationToken = default)
    {
        object payload = new { type = "question", question };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.response", question.QuestionId, payload, cancellationToken);
    }

    /// <summary>Enqueues a question state transition (<c>answered</c>, <c>expired</c>, <c>cancelled</c>, <c>error</c>).</summary>
    public ValueTask EnqueueQuestionStateAsync(
        string peerDeviceId,
        string questionId,
        string sessionId,
        string status,
        string? message = null,
        CancellationToken cancellationToken = default)
    {
        object payload = new { type = "question_state", questionId, sessionId, status, message };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.response", $"qs-{questionId}", payload, cancellationToken);
    }

    /// <summary>
    /// Enqueues the end of a forwarded approval (<c>allowed</c>, <c>denied</c>, <c>expired</c>, <c>cancelled</c>) over
    /// <c>agent.response</c>, so a device closes a card that was decided elsewhere (Phase 11C-4).
    /// </summary>
    public ValueTask EnqueuePermissionStateAsync(
        string peerDeviceId,
        string requestId,
        string sessionId,
        string status,
        string? message = null,
        CancellationToken cancellationToken = default)
    {
        object payload = new { type = "permission_state", requestId, sessionId, status, message };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.response", $"ps-{requestId}", payload, cancellationToken);
    }

    /// <summary>Enqueues the Claude Code Away state over <c>agent.response</c> (Phase 11C-5).</summary>
    public ValueTask EnqueueClaudeAwayStateAsync(
        string peerDeviceId,
        bool away,
        int waitMinutes,
        CancellationToken cancellationToken = default)
    {
        object payload = new { type = "claude_away", away, waitMinutes };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.response", "claude-away", payload, cancellationToken);
    }

    /// <summary>
    /// Enqueues how a Stop of a Claude Code session in VS Code went (Phase 11C-7b): <c>requested</c> (at its next step),
    /// <c>stopped</c>, or <c>expired</c> (no further step came).
    /// </summary>
    public ValueTask EnqueueClaudeStopStateAsync(
        string peerDeviceId,
        string sessionId,
        string status,
        string? message,
        CancellationToken cancellationToken = default)
    {
        object payload = new { type = "claude_stop", sessionId, status, message };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.response", "claude-stop", payload, cancellationToken);
    }

    /// <summary>Enqueues a protocol v1 <c>agent.lifecycle</c> state transition.</summary>
    public ValueTask EnqueueLifecycleAsync(
        string peerDeviceId,
        string sessionId,
        string state,
        string? agent = null,
        string? projectId = null,
        string? title = null,
        CancellationToken cancellationToken = default)
    {
        // Map extended UI states cleanly onto the v1 enum values ("started", "idle", "busy", "exited", "crashed")
        // while preserving rich UI state in the optional uiState field (ADR-005).
        string v1State = state switch
        {
            "started" => "started",
            "idle" => "idle",
            "busy" or "running" => "busy",
            "exited" or "completed" => "exited",
            "crashed" or "failed" => "crashed",
            "waiting_for_input" => "idle",
            _ => "busy",
        };
        object payload = new { sessionId, state = v1State, uiState = state, agent, projectId, title };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.lifecycle", $"lc-{sessionId}", payload, cancellationToken);
    }

    /// <summary>Enqueues a protocol v1 <c>agent.list.result</c> response.</summary>
    public ValueTask EnqueueAgentListResultAsync(
        string peerDeviceId,
        string? corr,
        object body,
        CancellationToken cancellationToken = default) =>
        EnqueueInteractiveJsonAsync(peerDeviceId, "agent.list.result", corr, body, cancellationToken);

    /// <summary>Enqueues a protocol v1 <c>session.status</c> snapshot or project list response.</summary>
    public ValueTask EnqueueSessionStatusAsync(
        string peerDeviceId,
        string? corr,
        object body,
        CancellationToken cancellationToken = default) =>
        EnqueueInteractiveJsonAsync(peerDeviceId, "session.status", corr, body, cancellationToken);

    /// <summary>
    /// Enqueues a <c>bridged_sessions</c> list over one or more <c>session.status</c> frames
    /// so large session lists never exceed <see cref="ProtocolConstants.MaxInnerMessageBytes"/>.
    /// </summary>
    public async ValueTask EnqueueBridgedSessionsAsync(
        string peerDeviceId,
        string? corr,
        string? projectId,
        IReadOnlyList<BridgedSessionSummary> sessions,
        IReadOnlyList<BridgeProviderInfo> providers,
        CancellationToken cancellationToken = default)
    {
        const int TargetChunkBytes = 38 * 1024;
        List<List<BridgedSessionSummary>> chunks = [];
        List<BridgedSessionSummary> current = [];
        int currentEstimate = 0;

        foreach (BridgedSessionSummary session in sessions)
        {
            BridgedSessionSummary bounded = session with
            {
                Title = BoundText(session.Title, 160),
                LastPreview = session.LastPreview is null ? null : BoundText(session.LastPreview, 160),
            };
            int itemBytes = JsonSerializer.SerializeToUtf8Bytes(bounded, CamelJson).Length;
            if (current.Count > 0 && currentEstimate + itemBytes > TargetChunkBytes)
            {
                chunks.Add(current);
                current = [];
                currentEstimate = 0;
            }

            current.Add(bounded);
            currentEstimate += itemBytes;
        }

        if (current.Count > 0 || chunks.Count == 0)
        {
            chunks.Add(current);
        }

        for (int i = 0; i < chunks.Count; i++)
        {
            object payload = new
            {
                type = "bridged_sessions",
                projectId,
                sessions = chunks[i],
                providers = i == 0 ? providers : Array.Empty<BridgeProviderInfo>(),
                chunkIndex = i,
                chunkCount = chunks.Count,
            };
            await EnqueueInteractiveJsonAsync(
                peerDeviceId,
                "session.status",
                i == 0 ? corr : null,
                payload,
                cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Enqueues a single bridged <see cref="ChatTranscriptItem"/> update over protocol v1 <c>agent.response</c>,
    /// bounding long strings safely under the protocol v1 32 KiB per-string cap.
    /// </summary>
    public ValueTask EnqueueChatItemAsync(
        string peerDeviceId,
        string sessionId,
        ChatTranscriptItem item,
        string? runState = null,
        CancellationToken cancellationToken = default)
    {
        ChatTranscriptItem bounded = BoundChatItemForWire(item);
        object payload = new { type = "chat_item", sessionId, item = bounded, runState };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.response", null, payload, cancellationToken);
    }

    /// <summary>
    /// Enqueues a bounded <see cref="BridgedSessionHistoryPage"/> over one or more <c>session.status</c>
    /// (<c>type = "chat_history"</c>) messages so every frame stays safely below <see cref="ProtocolConstants.MaxInnerMessageBytes"/>.
    /// </summary>
    public async ValueTask EnqueueChatHistoryAsync(
        string peerDeviceId,
        string? corr,
        BridgedSessionHistoryPage page,
        CancellationToken cancellationToken = default)
    {
        const int TargetChunkBytes = 40 * 1024;
        List<List<ChatTranscriptItem>> chunks = [];
        List<ChatTranscriptItem> current = [];
        int currentEstimate = 0;

        foreach (ChatTranscriptItem raw in page.Items)
        {
            ChatTranscriptItem bounded = BoundChatItemForWire(raw);
            int itemBytes = JsonSerializer.SerializeToUtf8Bytes(bounded, CamelJson).Length;
            if (current.Count > 0 && currentEstimate + itemBytes > TargetChunkBytes)
            {
                chunks.Add(current);
                current = [];
                currentEstimate = 0;
            }

            current.Add(bounded);
            currentEstimate += itemBytes;
        }

        if (current.Count > 0 || chunks.Count == 0)
        {
            chunks.Add(current);
        }

        for (int i = 0; i < chunks.Count; i++)
        {
            object payload = new
            {
                type = "chat_history",
                session = page.Session,
                items = chunks[i],
                hasMore = page.HasMore,
                totalCount = page.TotalCount,
                queuedPrompts = page.QueuedPrompts,
                chunkIndex = i,
                chunkCount = chunks.Count,
            };
            await EnqueueInteractiveJsonAsync(
                peerDeviceId,
                "session.status",
                i == 0 ? corr : null,
                payload,
                cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Enqueues a Smart Queue state transition over protocol v1 <c>agent.response</c>.</summary>
    public ValueTask EnqueueQueueStateAsync(
        string peerDeviceId,
        string sessionId,
        IReadOnlyList<QueuedPromptInfo> queuedPrompts,
        string runState,
        CancellationToken cancellationToken = default)
    {
        object payload = new { type = "queue_state", sessionId, queuedPrompts, runState };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.response", null, payload, cancellationToken);
    }

    /// <summary>Enqueues a bridged session summary update over protocol v1 <c>agent.response</c>.</summary>
    public ValueTask EnqueueSessionUpdatedAsync(
        string peerDeviceId,
        BridgedSessionSummary session,
        CancellationToken cancellationToken = default)
    {
        object payload = new { type = "session_updated", session };
        return EnqueueInteractiveJsonAsync(peerDeviceId, "agent.response", null, payload, cancellationToken);
    }

    /// <summary>Bounds individual chat item strings so JSON escaping never exceeds v1 limits.</summary>
    public static ChatTranscriptItem BoundChatItemForWire(ChatTranscriptItem item)
    {
        const int MaxMarkdownChars = 16_000;
        const int MaxToolFieldChars = 6_000;
        return item with
        {
            Markdown = BoundText(item.Markdown, MaxMarkdownChars),
            ToolInput = item.ToolInput is null ? null : BoundText(item.ToolInput, MaxToolFieldChars),
            ToolOutput = item.ToolOutput is null ? null : BoundText(item.ToolOutput, MaxToolFieldChars),
        };
    }

    private static string BoundText(string text, int maxChars)
    {
        if (text.Length <= maxChars)
        {
            return text;
        }

        return string.Concat(text.AsSpan(0, maxChars), "\n… [truncated for mobile stream]");
    }

    private async ValueTask EnqueueInteractiveJsonAsync(
        string peerDeviceId,
        string kind,
        string? corr,
        object payload,
        CancellationToken cancellationToken)
    {
        if (string.Equals(peerDeviceId, "LOCAL_COMPANION", StringComparison.Ordinal))
        {
            return;
        }

        PeerState state = GetOrCreatePeer(peerDeviceId);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(payload, CamelJson);
        if (bytes.Length > ProtocolConstants.MaxInnerMessageBytes - 512)
        {
            return;
        }

        string? safeCorr = corr is not null && HeaderRules.IsValidIdentifier(corr, 64) ? corr : null;
        state.Flow.TryEnqueueInteractive(kind, safeCorr, bytes);
        await PumpAsync(state, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Applies an inbound <c>credit{stream, bytes}</c> replenishment and pumps newly unblocked bulk chunks.</summary>
    public async ValueTask HandleCreditAsync(
        string peerDeviceId,
        string stream,
        long bytes,
        CancellationToken cancellationToken = default)
    {
        if (bytes <= 0)
        {
            return;
        }

        PeerState state = GetOrCreatePeer(peerDeviceId);
        state.Flow.GrantCredit(stream, bytes);
        await PumpAsync(state, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Applies an inbound cumulative <c>ack{upTo}</c>, trimming acknowledged entries from the resume ring.</summary>
    public void HandleAck(string peerDeviceId, ulong upToSeq)
    {
        if (peers.TryGetValue(peerDeviceId, out PeerState? state))
        {
            state.Resume.TrimAcknowledged(upToSeq);
        }
    }

    /// <summary>
    /// Handles an inbound <c>resume{lastSeqReceived}</c>: replays buffered messages in order or sends
    /// <c>error{RESUME_GAP}</c> if any requested sequence was already evicted.
    /// </summary>
    public async ValueTask HandleResumeAsync(
        string peerDeviceId,
        ulong lastSeqReceived,
        string? corr,
        CancellationToken cancellationToken = default)
    {
        PeerState state = GetOrCreatePeer(peerDeviceId);
        await state.PumpLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            NoiseSecureChannel? channel = state.ActiveChannel;
            if (channel is null)
            {
                return;
            }

            ResumeReplayResult replay = state.Resume.ReplayAfter(lastSeqReceived);
            if (replay.Status == ResumeReplayStatus.ResumeGap)
            {
                JsonElement errBody = MessageRouter.CreateErrorBody(ProtocolErrorCode.ResumeGap, corr, retryable: false);
                await channel.SendAsync("error", corr, errBody, cancellationToken).ConfigureAwait(false);
                return;
            }

            if (replay.Status == ResumeReplayStatus.Replayed)
            {
                foreach (BufferedResumeMessage msg in replay.Messages)
                {
                    using JsonDocument doc = JsonDocument.Parse(msg.BodyJsonUtf8);
                    await channel.SendAsync(msg.Kind, msg.Corr, doc.RootElement, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            state.PumpLock.Release();
        }

        await PumpAsync(state, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Returns the peer's resume buffer for diagnostics/testing.</summary>
    public ResumeRingBuffer GetResumeBuffer(string peerDeviceId) => GetOrCreatePeer(peerDeviceId).Resume;

    /// <summary>Returns the peer's flow controller for diagnostics/testing.</summary>
    public StreamFlowController GetFlowController(string peerDeviceId) => GetOrCreatePeer(peerDeviceId).Flow;

    /// <inheritdoc />
    public void Dispose()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        foreach (PeerState state in peers.Values)
        {
            state.Resume.Clear();
            state.PumpLock.Dispose();
        }
    }

    private static async ValueTask PumpAsync(PeerState state, CancellationToken cancellationToken)
    {
        await state.PumpLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (state.Flow.TryDequeueNext(out OutboundScheduledMessage? scheduled) && scheduled is not null)
            {
                byte[] bodyUtf8;
                if (scheduled.Priority == MessagePriority.Interactive)
                {
                    bodyUtf8 = scheduled.InteractiveBodyJsonUtf8.ToArray();
                }
                else
                {
                    string chunkPayload = scheduled.HadGap
                        ? $"[output truncated: {scheduled.DroppedBytes} bytes dropped]\n{scheduled.ChunkText}"
                        : (scheduled.ChunkText ?? string.Empty);

                    string streamJson = $"{{\"sessionId\":{JsonSerializer.Serialize(scheduled.SessionId ?? string.Empty)},\"stream\":{JsonSerializer.Serialize(scheduled.Stream ?? "stdout")},\"chunk\":{JsonSerializer.Serialize(chunkPayload)},\"eof\":{(scheduled.Eof ? "true" : "false")}}}";
                    bodyUtf8 = Encoding.UTF8.GetBytes(streamJson);
                }

                NoiseSecureChannel? channel = state.ActiveChannel;
                if (channel is not null && channel.CloseReason is null)
                {
                    try
                    {
                        using JsonDocument doc = JsonDocument.Parse(bodyUtf8);
                        ulong seq = await channel.SendAsync(scheduled.Kind, scheduled.Corr, doc.RootElement, cancellationToken).ConfigureAwait(false);
                        state.RecordResume(seq, scheduled.Kind, scheduled.Corr, bodyUtf8);
                        continue;
                    }
                    catch
                    {
                        // Peer disconnected mid-send; detach and retain in resume buffer below.
                        state.ActiveChannel = null;
                    }
                }

                // Offline/disconnected: record into bounded resume ring with the next monotonic sequence so resume replays it.
                ulong offlineSeq = state.NextOfflineSeq();
                state.RecordResume(offlineSeq, scheduled.Kind, scheduled.Corr, bodyUtf8);
            }
        }
        finally
        {
            state.PumpLock.Release();
        }
    }

    private PeerState GetOrCreatePeer(string peerDeviceId) =>
        peers.GetOrAdd(peerDeviceId, _ => new PeerState(options));

    private sealed class PeerState(PeerStreamBridgeOptions opts)
    {
        private ulong lastRecordedSeq;

        public StreamFlowController Flow { get; } = new(
            opts.InitialStreamCreditsBytes,
            opts.MaxBufferedBytesPerStream,
            opts.MaxChunkBytes);

        public ResumeRingBuffer Resume { get; } = new(
            opts.ResumeBufferMaxBytes,
            opts.ResumeBufferMaxAge,
            opts.TimeProvider);

        public SemaphoreSlim PumpLock { get; } = new(1, 1);

        public volatile NoiseSecureChannel? ActiveChannel;

        public ulong NextOfflineSeq() => lastRecordedSeq + 1;

        public void RecordResume(ulong seq, string kind, string? corr, ReadOnlySpan<byte> bodyUtf8)
        {
            ulong effective = seq > lastRecordedSeq ? seq : lastRecordedSeq + 1;
            lastRecordedSeq = effective;
            Resume.Record(effective, kind, corr, bodyUtf8);
        }
    }
}

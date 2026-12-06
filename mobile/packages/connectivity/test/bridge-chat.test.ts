import {describe, expect, it} from 'vitest';
import {
  BridgeChatStore,
  buildCancelQueuedPromptRequest,
  buildListBridgedSessionsRequest,
  buildSessionHistoryRequest,
  buildStartBridgedSessionRequest,
  buildSubscribeSessionRequest,
  buildUnsubscribeSessionRequest,
  parseBridgePayload,
  type BridgedSessionSummary,
  type ChatTranscriptItem,
} from '../src/index';

const sampleSession = (overrides: Partial<BridgedSessionSummary> = {}): BridgedSessionSummary => ({
  sessionId: 'conv-1',
  providerId: 'antigravity',
  providerDisplayName: 'Google Antigravity',
  projectId: 'freerein',
  title: 'Refactor Companion bridge',
  runState: 'idle',
  source: 'external',
  canSendPrompt: true,
  canStop: false,
  createdAtUtc: '2026-12-06T12:00:00Z',
  lastActivityUtc: '2026-12-06T12:05:00Z',
  itemCount: 2,
  queuedPromptCount: 0,
  ...overrides,
});

const sampleItem = (overrides: Partial<ChatTranscriptItem> = {}): ChatTranscriptItem => ({
  id: 'conv-1:s0:user',
  sessionId: 'conv-1',
  sequence: 0,
  timestampUtc: '2026-12-06T12:00:00Z',
  kind: 'user',
  role: 'user',
  markdown: 'Explain Phase 1',
  status: 'done',
  ...overrides,
});

describe('Bridge chat protocol helpers and BridgeChatStore', () => {
  it('builds well-formed v1 request bodies', () => {
    expect(buildListBridgedSessionsRequest('freerein', 'antigravity')).toEqual({
      action: 'list_sessions',
      projectId: 'freerein',
      providerId: 'antigravity',
    });
    expect(buildSubscribeSessionRequest('conv-1', {afterSequence: 50, limit: 40})).toEqual({
      action: 'subscribe',
      sessionId: 'conv-1',
      afterSequence: 50,
      limit: 40,
    });
    expect(buildUnsubscribeSessionRequest('conv-1')).toEqual({action: 'unsubscribe', sessionId: 'conv-1'});
    expect(buildSessionHistoryRequest('conv-1', {beforeSequence: 100, limit: 30})).toEqual({
      action: 'history',
      sessionId: 'conv-1',
      beforeSequence: 100,
      limit: 30,
    });
    expect(buildCancelQueuedPromptRequest('conv-1', 'q-123')).toEqual({
      action: 'cancel_queued',
      sessionId: 'conv-1',
      queueId: 'q-123',
    });
    expect(
      buildStartBridgedSessionRequest('antigravity', 'freerein', {prompt: 'Hello', title: 'New chat'}),
    ).toEqual({
      agent: 'antigravity',
      projectId: 'freerein',
      options: {sessionMode: 'bridge', prompt: 'Hello', title: 'New chat'},
    });
  });

  it('parses inbound payloads and maintains deduplicated ordered chat items with live updates', () => {
    const store = new BridgeChatStore();

    const listPayload = parseBridgePayload({
      type: 'bridged_sessions',
      projectId: 'freerein',
      sessions: [
        sampleSession({sessionId: 'conv-older', lastActivityUtc: '2026-12-06T11:00:00Z'}),
        sampleSession({sessionId: 'conv-1', lastActivityUtc: '2026-12-06T12:05:00Z'}),
      ],
      providers: [
        {
          providerId: 'antigravity',
          displayName: 'Google Antigravity',
          isAvailable: true,
          supportsDiscovery: true,
          supportsLiveTail: true,
          supportsResume: true,
          supportsCreate: true,
        },
      ],
    });
    expect(listPayload).not.toBeNull();
    store.applyPayload(listPayload!);
    expect(store.getSessions('freerein').map(s => s.sessionId)).toEqual(['conv-1', 'conv-older']);
    expect(store.getProviders()).toHaveLength(1);

    // Load history with an active tool call
    const histPayload = parseBridgePayload({
      type: 'chat_history',
      session: sampleSession({runState: 'running'}),
      items: [
        sampleItem({id: 'conv-1:s1:tool:0', sequence: 110, kind: 'tool_call', role: 'assistant', markdown: 'Read README.md', toolName: 'read_file', status: 'running'}),
        sampleItem({id: 'conv-1:s0:user', sequence: 0}),
      ],
      hasMore: true,
      totalCount: 10,
      queuedPrompts: [
        {
          queueId: 'q-1',
          sessionId: 'conv-1',
          preview: 'Next step please',
          enqueuedAtUtc: '2026-12-06T12:05:01Z',
          status: 'queued',
        },
      ],
    });
    expect(histPayload).not.toBeNull();
    store.applyPayload(histPayload!);
    expect(store.hasMoreHistory('conv-1')).toBe(true);
    expect(store.getItems('conv-1').map(i => i.id)).toEqual(['conv-1:s0:user', 'conv-1:s1:tool:0']);
    expect(store.getQueuedPrompts('conv-1')).toHaveLength(1);

    // Live delta updates the tool call in-place from running -> done with output
    const toolDone = parseBridgePayload({
      type: 'chat_item',
      sessionId: 'conv-1',
      runState: 'idle',
      item: sampleItem({
        id: 'conv-1:s1:tool:0',
        sequence: 110,
        kind: 'tool_call',
        role: 'assistant',
        markdown: 'Read README.md',
        toolName: 'read_file',
        toolOutput: '# FreeRein',
        status: 'done',
      }),
    });
    expect(toolDone).not.toBeNull();
    expect(store.applyPayload(toolDone!)).toBe(true);
    // Duplicate delivery is a no-op
    expect(store.applyPayload(toolDone!)).toBe(false);

    const items = store.getItems('conv-1');
    expect(items).toHaveLength(2);
    expect(items[1]!.status).toBe('done');
    expect(items[1]!.toolOutput).toBe('# FreeRein');
    expect(store.getSession('conv-1')?.runState).toBe('idle');

    // Queue state clears once dispatched
    const queueClear = parseBridgePayload({
      type: 'queue_state',
      sessionId: 'conv-1',
      queuedPrompts: [],
      runState: 'running',
    });
    store.applyPayload(queueClear!);
    expect(store.getQueuedPrompts('conv-1')).toHaveLength(0);
    expect(store.getSession('conv-1')?.runState).toBe('running');
  });
});


/**
 * Provider-agnostic bridged session & rich Markdown chat transcript models (Phase 1).
 * Shared between @freerein/connectivity (TypeScript) and FreeRein.Companion (.NET) over protocol v1.
 */

export type ChatItemKind = 'user' | 'thinking' | 'tool_call' | 'assistant' | 'status';

export type ChatItemRole = 'user' | 'assistant' | 'system';

export type BridgedRunState = 'idle' | 'running' | 'cancelling' | 'exited';

export interface ChatTranscriptItem {
  readonly id: string;
  readonly sessionId: string;
  readonly sequence: number;
  readonly timestampUtc: string;
  readonly kind: ChatItemKind;
  readonly role: ChatItemRole;
  readonly markdown: string;
  readonly toolName?: string | null;
  readonly toolSummary?: string | null;
  readonly toolInput?: string | null;
  readonly toolOutput?: string | null;
  readonly status?: string | null;
  readonly model?: string | null;
}

export interface QueuedPromptInfo {
  readonly queueId: string;
  readonly sessionId: string;
  readonly peerDeviceId?: string;
  readonly preview: string;
  readonly enqueuedAtUtc: string;
  readonly status: 'queued' | 'dispatching' | string;
}

export interface BridgeProviderInfo {
  readonly providerId: string;
  readonly displayName: string;
  readonly isAvailable: boolean;
  readonly detectedPath?: string | null;
  readonly supportsDiscovery: boolean;
  readonly supportsLiveTail: boolean;
  readonly supportsResume: boolean;
  readonly supportsCreate: boolean;
  readonly limitationsNote?: string | null;
}

export interface BridgedSessionSummary {
  readonly sessionId: string;
  readonly providerId: string;
  readonly providerDisplayName: string;
  readonly projectId?: string | null;
  readonly title: string;
  readonly runState: BridgedRunState;
  readonly source: 'external' | 'freerein' | string;
  readonly canSendPrompt: boolean;
  readonly canStop: boolean;
  readonly createdAtUtc: string;
  readonly lastActivityUtc: string;
  readonly itemCount: number;
  readonly queuedPromptCount: number;
  readonly lastPreview?: string | null;
  readonly subscribedPeerCount?: number;
}

export interface BridgedSessionsPayload {
  readonly type: 'bridged_sessions';
  readonly projectId?: string | null;
  readonly sessions: readonly BridgedSessionSummary[];
  readonly providers: readonly BridgeProviderInfo[];
  readonly chunkIndex?: number;
  readonly chunkCount?: number;
}

export interface ChatHistoryPayload {
  readonly type: 'chat_history';
  readonly session: BridgedSessionSummary;
  readonly items: readonly ChatTranscriptItem[];
  readonly hasMore: boolean;
  readonly totalCount: number;
  readonly queuedPrompts: readonly QueuedPromptInfo[];
  readonly chunkIndex?: number;
  readonly chunkCount?: number;
}

export interface ChatItemDeltaPayload {
  readonly type: 'chat_item';
  readonly sessionId: string;
  readonly item: ChatTranscriptItem;
  readonly runState?: BridgedRunState;
}

export interface ChatBatchDeltaPayload {
  readonly type: 'chat_batch';
  readonly sessionId: string;
  readonly items: readonly ChatTranscriptItem[];
  readonly hasMore?: boolean;
  readonly runState?: BridgedRunState;
}

export interface QueueStatePayload {
  readonly type: 'queue_state';
  readonly sessionId: string;
  readonly queuedPrompts: readonly QueuedPromptInfo[];
  readonly runState: BridgedRunState;
}

export interface SessionUpdatedPayload {
  readonly type: 'session_updated';
  readonly session: BridgedSessionSummary;
}

export type BridgeInboundPayload =
  | BridgedSessionsPayload
  | ChatHistoryPayload
  | ChatItemDeltaPayload
  | ChatBatchDeltaPayload
  | QueueStatePayload
  | SessionUpdatedPayload;

/** Builds a v1 `session.read` body to list discovered & active bridged sessions. */
export function buildListBridgedSessionsRequest(projectId?: string, providerId?: string): Record<string, unknown> {
  return {
    action: 'list_sessions',
    ...(projectId ? {projectId} : {}),
    ...(providerId ? {providerId} : {}),
  };
}

/** Builds a v1 `session.read` body to subscribe to live transcript updates for a bridged session. */
export function buildSubscribeSessionRequest(
  sessionId: string,
  options?: {afterSequence?: number; limit?: number},
): Record<string, unknown> {
  return {
    action: 'subscribe',
    sessionId,
    ...(options?.afterSequence !== undefined ? {afterSequence: options.afterSequence} : {}),
    ...(options?.limit !== undefined ? {limit: options.limit} : {}),
  };
}

/** Builds a v1 `session.read` body to unsubscribe from live transcript updates. */
export function buildUnsubscribeSessionRequest(sessionId: string): Record<string, unknown> {
  return {
    action: 'unsubscribe',
    sessionId,
  };
}

/** Builds a v1 `session.read` body to fetch older chat history items. */
export function buildSessionHistoryRequest(
  sessionId: string,
  options?: {beforeSequence?: number; limit?: number},
): Record<string, unknown> {
  return {
    action: 'history',
    sessionId,
    ...(options?.beforeSequence !== undefined ? {beforeSequence: options.beforeSequence} : {}),
    ...(options?.limit !== undefined ? {limit: options.limit} : {}),
  };
}

/** Builds a v1 `session.read` body to cancel a queued follow-up prompt. */
export function buildCancelQueuedPromptRequest(sessionId: string, queueId: string): Record<string, unknown> {
  return {
    action: 'cancel_queued',
    sessionId,
    queueId,
  };
}

/** Builds a v1 `agent.start` body to start a new bridged session in an approved project folder. */
export function buildStartBridgedSessionRequest(
  providerId: string,
  projectId: string,
  options?: {prompt?: string; title?: string; model?: string; mode?: string},
): {agent: string; projectId: string; options: Record<string, string>} {
  const opts: Record<string, string> = {sessionMode: 'bridge'};
  if (options?.prompt) opts.prompt = options.prompt;
  if (options?.title) opts.title = options.title;
  if (options?.model) opts.model = options.model;
  if (options?.mode) opts.mode = options.mode;
  return {agent: providerId, projectId, options: opts};
}

/** Type-guard parser for bridged session payloads arriving on `session.status` or `agent.response`. */
export function parseBridgePayload(body: Record<string, unknown>): BridgeInboundPayload | null {
  const type = body.type;
  if (typeof type !== 'string') {
    return null;
  }
  switch (type) {
    case 'bridged_sessions':
      if (!Array.isArray(body.sessions)) return null;
      return {
        type: 'bridged_sessions',
        projectId: typeof body.projectId === 'string' ? body.projectId : null,
        sessions: body.sessions as BridgedSessionSummary[],
        providers: Array.isArray(body.providers) ? (body.providers as BridgeProviderInfo[]) : [],
        ...(typeof body.chunkIndex === 'number' ? {chunkIndex: body.chunkIndex} : {}),
        ...(typeof body.chunkCount === 'number' ? {chunkCount: body.chunkCount} : {}),
      };
    case 'chat_history':
      if (!body.session || typeof body.session !== 'object' || !Array.isArray(body.items)) return null;
      return {
        type: 'chat_history',
        session: body.session as BridgedSessionSummary,
        items: body.items as ChatTranscriptItem[],
        hasMore: Boolean(body.hasMore),
        totalCount: typeof body.totalCount === 'number' ? body.totalCount : body.items.length,
        queuedPrompts: Array.isArray(body.queuedPrompts) ? (body.queuedPrompts as QueuedPromptInfo[]) : [],
        ...(typeof body.chunkIndex === 'number' ? {chunkIndex: body.chunkIndex} : {}),
        ...(typeof body.chunkCount === 'number' ? {chunkCount: body.chunkCount} : {}),
      };
    case 'chat_item':
      if (typeof body.sessionId !== 'string' || !body.item || typeof body.item !== 'object') return null;
      return {
        type: 'chat_item',
        sessionId: body.sessionId,
        item: body.item as ChatTranscriptItem,
        ...(typeof body.runState === 'string' ? {runState: body.runState as BridgedRunState} : {}),
      };
    case 'chat_batch':
      if (typeof body.sessionId !== 'string' || !Array.isArray(body.items)) return null;
      return {
        type: 'chat_batch',
        sessionId: body.sessionId,
        items: body.items as ChatTranscriptItem[],
        ...(typeof body.hasMore === 'boolean' ? {hasMore: body.hasMore} : {}),
        ...(typeof body.runState === 'string' ? {runState: body.runState as BridgedRunState} : {}),
      };
    case 'queue_state':
      if (typeof body.sessionId !== 'string' || !Array.isArray(body.queuedPrompts)) return null;
      return {
        type: 'queue_state',
        sessionId: body.sessionId,
        queuedPrompts: body.queuedPrompts as QueuedPromptInfo[],
        runState: (typeof body.runState === 'string' ? body.runState : 'idle') as BridgedRunState,
      };
    case 'session_updated':
      if (!body.session || typeof body.session !== 'object') return null;
      return {
        type: 'session_updated',
        session: body.session as BridgedSessionSummary,
      };
    default:
      return null;
  }
}

/**
 * Deduplicating, sequence-ordered client store for bridged sessions, live Markdown chat transcripts,
 * and Smart Queue states.
 */
export class BridgeChatStore {
  private readonly sessions = new Map<string, BridgedSessionSummary>();
  private readonly itemsBySession = new Map<string, Map<string, ChatTranscriptItem>>();
  private readonly queuesBySession = new Map<string, QueuedPromptInfo[]>();
  private readonly hasMoreBySession = new Map<string, boolean>();
  private providers: BridgeProviderInfo[] = [];

  constructor(private readonly maxItemsPerSession = 1000) {}

  applyPayload(payload: BridgeInboundPayload): boolean {
    switch (payload.type) {
      case 'bridged_sessions': {
        if (payload.providers.length > 0) {
          this.providers = [...payload.providers];
        }
        const isFirstChunk = (payload.chunkIndex ?? 0) === 0;
        if (isFirstChunk) {
          if (!payload.projectId) {
            this.sessions.clear();
          } else {
            for (const [id, existing] of this.sessions.entries()) {
              if (existing.projectId === payload.projectId) {
                this.sessions.delete(id);
              }
            }
          }
        }
        for (const s of payload.sessions) {
          this.sessions.set(s.sessionId, s);
        }
        return true;
      }
      case 'chat_history': {
        this.sessions.set(payload.session.sessionId, payload.session);
        this.queuesBySession.set(payload.session.sessionId, [...payload.queuedPrompts]);
        this.hasMoreBySession.set(payload.session.sessionId, payload.hasMore);
        return this.upsertItems(payload.session.sessionId, payload.items);
      }
      case 'chat_item': {
        if (payload.runState) {
          this.updateRunState(payload.sessionId, payload.runState);
        }
        return this.upsertItems(payload.sessionId, [payload.item]);
      }
      case 'chat_batch': {
        if (payload.runState) {
          this.updateRunState(payload.sessionId, payload.runState);
        }
        if (payload.hasMore !== undefined) {
          this.hasMoreBySession.set(payload.sessionId, payload.hasMore);
        }
        return this.upsertItems(payload.sessionId, payload.items);
      }
      case 'queue_state': {
        this.queuesBySession.set(payload.sessionId, [...payload.queuedPrompts]);
        this.updateRunState(payload.sessionId, payload.runState, payload.queuedPrompts.length);
        return true;
      }
      case 'session_updated': {
        this.sessions.set(payload.session.sessionId, payload.session);
        return true;
      }
    }
  }

  getProviders(): readonly BridgeProviderInfo[] {
    return this.providers;
  }

  getSessions(projectId?: string, providerId?: string): readonly BridgedSessionSummary[] {
    const list = Array.from(this.sessions.values()).filter(s => {
      if (projectId && s.projectId !== projectId) return false;
      if (providerId && s.providerId !== providerId) return false;
      return true;
    });
    list.sort((a, b) => b.lastActivityUtc.localeCompare(a.lastActivityUtc));
    return list;
  }

  getSession(sessionId: string): BridgedSessionSummary | undefined {
    return this.sessions.get(sessionId);
  }

  getItems(sessionId: string): readonly ChatTranscriptItem[] {
    const map = this.itemsBySession.get(sessionId);
    if (!map) return [];
    return Array.from(map.values()).sort(
      (a, b) => a.sequence - b.sequence || a.timestampUtc.localeCompare(b.timestampUtc) || a.id.localeCompare(b.id),
    );
  }

  getQueuedPrompts(sessionId: string): readonly QueuedPromptInfo[] {
    return this.queuesBySession.get(sessionId) ?? [];
  }

  hasMoreHistory(sessionId: string): boolean {
    return this.hasMoreBySession.get(sessionId) ?? false;
  }

  clearSession(sessionId: string): void {
    this.itemsBySession.delete(sessionId);
    this.queuesBySession.delete(sessionId);
    this.hasMoreBySession.delete(sessionId);
  }

  private upsertItems(sessionId: string, items: readonly ChatTranscriptItem[]): boolean {
    let map = this.itemsBySession.get(sessionId);
    if (!map) {
      map = new Map<string, ChatTranscriptItem>();
      this.itemsBySession.set(sessionId, map);
    }

    let changed = false;
    for (const item of items) {
      const prev = map.get(item.id);
      if (
        !prev ||
        prev.markdown !== item.markdown ||
        prev.status !== item.status ||
        prev.toolOutput !== item.toolOutput ||
        prev.toolInput !== item.toolInput ||
        prev.sequence !== item.sequence
      ) {
        map.set(item.id, item);
        changed = true;
      }
    }

    if (map.size > this.maxItemsPerSession) {
      const sorted = Array.from(map.values()).sort((a, b) => a.sequence - b.sequence);
      const excess = sorted.length - this.maxItemsPerSession;
      for (let i = 0; i < excess; i++) {
        map.delete(sorted[i]!.id);
      }
    }

    return changed;
  }

  private updateRunState(sessionId: string, runState: BridgedRunState, queuedPromptCount?: number): void {
    const existing = this.sessions.get(sessionId);
    if (!existing) return;
    this.sessions.set(sessionId, {
      ...existing,
      runState,
      ...(queuedPromptCount !== undefined ? {queuedPromptCount} : {}),
    });
  }
}


export type ActivityEventKind =
  | 'message'
  | 'progress'
  | 'terminal'
  | 'command'
  | 'tool_start'
  | 'tool_result'
  | 'file_change'
  | 'approval'
  | 'question'
  | 'error'
  | 'warning'
  | 'lifecycle';

export interface AgentActivityEvent {
  readonly id: string;
  readonly sessionId: string;
  readonly sequence: number;
  readonly timestampUtc: string;
  readonly kind: ActivityEventKind;
  readonly title: string;
  readonly summary: string;
  readonly detail?: string;
  readonly toolName?: string;
  readonly command?: string;
  readonly filePath?: string;
  readonly status?: string;
  readonly rawText?: string;
}

export interface AgentCapabilityInfo {
  readonly agentId: string;
  readonly displayName: string;
  readonly integrationType: string;
  readonly isAvailable: boolean;
  readonly detectedPath?: string | null;
  readonly streamingOutput: boolean;
  readonly structuredQuestions: boolean;
  readonly multipleChoice: boolean;
  readonly recommendedOptions: boolean;
  readonly customResponses: boolean;
  readonly toolEvents: boolean;
  readonly approvalRequests: boolean;
  readonly terminalOutput: boolean;
  readonly cancellation: boolean;
  readonly sessionResume: boolean;
  readonly isDemo?: boolean;
  readonly limitationsNote?: string | null;
}

export interface AgentSessionSummary {
  readonly sessionId: string;
  readonly agent: string;
  readonly agentDisplayName?: string;
  readonly projectId: string;
  readonly state: string;
  readonly startedAtUtc: string;
  readonly title: string;
  readonly lastActivityUtc?: string;
  readonly eventCount?: number;
  readonly lastSummary?: string | null;
  readonly pendingQuestionCount?: number;
  readonly pendingPermissionCount?: number;
}

export interface AnsiSegment {
  readonly text: string;
  readonly tone: 'default' | 'muted' | 'green' | 'red' | 'amber' | 'cyan' | 'lilac';
  readonly bold: boolean;
}

const ANSI_REGEX = /\u001b\[([0-9;]*)m/g;

/**
 * Parses common ANSI SGR color sequences into warm-graphite-friendly semantic segments
 * while stripping unsupported escape sequences safely.
 */
export function parseAnsiSegments(input: string): AnsiSegment[] {
  if (!input) {
    return [];
  }
  const segments: AnsiSegment[] = [];
  let tone: AnsiSegment['tone'] = 'default';
  let bold = false;
  let lastIndex = 0;

  for (const match of input.matchAll(ANSI_REGEX)) {
    const index = match.index ?? 0;
    if (index > lastIndex) {
      segments.push({text: input.slice(lastIndex, index), tone, bold});
    }
    const codes = (match[1] ?? '0')
      .split(';')
      .map(s => (s === '' ? 0 : Number.parseInt(s, 10)));
    for (const code of codes) {
      if (code === 0) {
        tone = 'default';
        bold = false;
      } else if (code === 1) {
        bold = true;
      } else if (code === 2 || code === 90) {
        tone = 'muted';
      } else if (code === 31 || code === 91) {
        tone = 'red';
      } else if (code === 32 || code === 92) {
        tone = 'green';
      } else if (code === 33 || code === 93) {
        tone = 'amber';
      } else if (code === 35 || code === 95) {
        tone = 'lilac';
      } else if (code === 34 || code === 36 || code === 94 || code === 96) {
        tone = 'cyan';
      } else if (code === 39) {
        tone = 'default';
      }
    }
    lastIndex = index + match[0].length;
  }

  if (lastIndex < input.length) {
    segments.push({text: input.slice(lastIndex), tone, bold});
  }

  return segments;
}

/** Strips ANSI escape codes for plain-text search and clipboard copy. */
export function stripAnsi(input: string): string {
  return input.replace(ANSI_REGEX, '');
}

/**
 * Deduplicating, sequence-ordered bounded activity store per session.
 * Handles duplicate deliveries and out-of-order arrivals cleanly.
 */
export class ActivityFeedStore {
  private readonly eventsBySession = new Map<string, AgentActivityEvent[]>();
  private readonly seenIds = new Map<string, Set<string>>();
  private readonly rawBySession = new Map<string, string>();

  constructor(
    private readonly maxEventsPerSession = 500,
    private readonly maxRawCharsPerSession = 128 * 1024,
  ) {}

  addEvent(event: AgentActivityEvent): boolean {
    let seen = this.seenIds.get(event.sessionId);
    if (!seen) {
      seen = new Set<string>();
      this.seenIds.set(event.sessionId, seen);
    }

    let list = this.eventsBySession.get(event.sessionId);
    if (!list) {
      list = [];
      this.eventsBySession.set(event.sessionId, list);
    }

    // If this is an updated snapshot of an existing streaming Agent message (same ID or consecutive streaming delta),
    // update/coalesce it in-place so token deltas form a single clean readable message card.
    const existingIdx = list.findIndex(e => e.id === event.id);
    if (existingIdx >= 0) {
      const prev = list[existingIdx]!;
      if (event.summary.length > prev.summary.length) {
        list[existingIdx] = event;
        if (event.rawText) {
          this.appendRaw(event.sessionId, event.rawText.slice(prev.rawText?.length ?? 0));
        }
        return true;
      }
      return false;
    }

    if (
      event.kind === 'message' &&
      event.title === 'Agent' &&
      event.status === 'running' &&
      list.length > 0
    ) {
      const last = list[list.length - 1]!;
      if (last.kind === 'message' && last.title === 'Agent' && last.status === 'running') {
        seen.add(event.id);
        list[list.length - 1] = {
          ...last,
          summary: last.summary + event.summary,
          timestampUtc: event.timestampUtc,
        };
        if (event.rawText) {
          this.appendRaw(event.sessionId, event.rawText);
        }
        return true;
      }
    }

    if (seen.has(event.id)) {
      return false;
    }
    seen.add(event.id);

    list.push(event);
    list.sort((a, b) => a.sequence - b.sequence || a.timestampUtc.localeCompare(b.timestampUtc));

    if (list.length > this.maxEventsPerSession) {
      const removed = list.splice(0, list.length - this.maxEventsPerSession);
      for (const r of removed) {
        seen.delete(r.id);
      }
    }

    if (event.rawText) {
      this.appendRaw(event.sessionId, event.rawText);
    }
    return true;
  }

  appendRaw(sessionId: string, chunk: string): void {
    if (!chunk) return;
    const next = (this.rawBySession.get(sessionId) ?? '') + chunk;
    const bounded =
      next.length > this.maxRawCharsPerSession
        ? next.slice(next.length - this.maxRawCharsPerSession)
        : next;
    this.rawBySession.set(sessionId, bounded);
  }

  /** Converts a legacy raw `agent.stream` text chunk into a structured event when no structured event preceded it. */
  ingestLegacyStreamChunk(
    sessionId: string,
    stream: string,
    chunk: string,
    seq: number,
    nowIso = new Date().toISOString(),
  ): AgentActivityEvent | null {
    this.appendRaw(sessionId, chunk);
    const trimmed = chunk.trim();
    if (!trimmed) {
      return null;
    }

    let kind: ActivityEventKind = stream === 'stderr' ? 'warning' : 'terminal';
    let title = stream === 'stderr' ? 'Warning output' : 'Terminal output';
    let toolName: string | undefined;

    if (trimmed.startsWith('[tool:')) {
      kind = 'tool_start';
      const end = trimmed.indexOf(']');
      toolName = end > 6 ? trimmed.slice(6, end) : 'tool';
      title = `Using ${toolName}`;
    } else if (trimmed.startsWith('[tool done:')) {
      kind = 'tool_result';
      const end = trimmed.indexOf(']');
      toolName = end > 11 ? trimmed.slice(11, end) : 'tool';
      title = `Finished ${toolName}`;
    } else if (trimmed.startsWith('[error]') || trimmed.startsWith('[error:')) {
      kind = 'error';
      title = 'Agent error';
    } else if (trimmed.startsWith('[done ') || trimmed.startsWith('[init]')) {
      kind = 'progress';
      title = trimmed.startsWith('[init]') ? 'Session initialized' : 'Turn complete';
    }

    const ev: AgentActivityEvent = {
      id: `${sessionId}-stream-${seq}`,
      sessionId,
      sequence: seq,
      timestampUtc: nowIso,
      kind,
      title,
      summary: stripAnsi(trimmed),
      ...(toolName !== undefined ? {toolName} : {}),
      rawText: chunk,
    };
    return this.addEvent(ev) ? ev : null;
  }

  getEvents(sessionId: string, query?: string, kindFilter?: ActivityEventKind | 'all'): readonly AgentActivityEvent[] {
    const list = this.eventsBySession.get(sessionId) ?? [];
    const q = query?.trim().toLowerCase() ?? '';
    return list.filter(ev => {
      if (kindFilter && kindFilter !== 'all' && ev.kind !== kindFilter) {
        return false;
      }
      if (!q) {
        return true;
      }
      const haystack = `${ev.title} ${ev.summary} ${ev.detail ?? ''} ${ev.toolName ?? ''} ${ev.command ?? ''} ${ev.filePath ?? ''}`.toLowerCase();
      return haystack.includes(q);
    });
  }

  getRawOutput(sessionId: string): string {
    return this.rawBySession.get(sessionId) ?? '';
  }

  clearSession(sessionId: string): void {
    this.eventsBySession.delete(sessionId);
    this.seenIds.delete(sessionId);
    this.rawBySession.delete(sessionId);
  }
}

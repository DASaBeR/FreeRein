/**
 * Mobile-side resume cursor, cumulative ack scheduler, and stream credit grantor
 * (protocol doc sections 9 and 10, ADR-012).
 */

export interface ResumeRequestPayload {
  readonly lastSeqReceived: number;
}

export interface AckPayload {
  readonly upTo: number;
}

export interface CreditPayload {
  readonly stream: string;
  readonly bytes: number;
}

export const DEFAULT_ACK_EVERY_MESSAGES = 32;
export const DEFAULT_ACK_MAX_DELAY_MS = 1_000;
export const DEFAULT_STREAM_WINDOW_BYTES = 256 * 1024;
export const DEFAULT_CREDIT_REPLENISH_THRESHOLD_BYTES = 64 * 1024;

/**
 * Tracks the highest received sequence number on the Mobile for `resume{lastSeqReceived}`,
 * deduplicates replayed messages across reconnects, and schedules cumulative `ack{upTo}`
 * at least every 32 messages or 1 s (protocol doc section 9).
 */
export class ResumeCursorTracker {
  private _lastSeqReceived = 0;
  private _lastAckedSeq = 0;
  private _unackedCount = 0;
  private _lastAckAtMs: number;
  private _needsSessionRefresh = false;

  constructor(
    nowMs = 0,
    private readonly ackEveryMessages = DEFAULT_ACK_EVERY_MESSAGES,
    private readonly ackMaxDelayMs = DEFAULT_ACK_MAX_DELAY_MS,
  ) {
    this._lastAckAtMs = nowMs;
  }

  get lastSeqReceived(): number {
    return this._lastSeqReceived;
  }

  get needsSessionRefresh(): boolean {
    return this._needsSessionRefresh;
  }

  /** Accepts an inbound sequence number; returns false if it is a duplicate already processed. */
  recordReceived(seq: number): boolean {
    if (!Number.isSafeInteger(seq) || seq <= 0 || seq <= this._lastSeqReceived) {
      return false;
    }
    this._lastSeqReceived = seq;
    this._unackedCount++;
    return true;
  }

  /** Builds the `resume` inner message body to send after reconnecting. */
  buildResumeRequest(): ResumeRequestPayload {
    return {lastSeqReceived: this._lastSeqReceived};
  }

  /** Called when the PC answers `resume` with `error{RESUME_GAP}`: Mobile must refresh `session.status`. */
  onResumeGap(): void {
    this._needsSessionRefresh = true;
  }

  /** Clears the refresh flag once `session.status` has been fetched. */
  onSessionRefreshed(): void {
    this._needsSessionRefresh = false;
  }

  /** Returns a cumulative `ack` payload when at least 32 messages or 1 s have elapsed with unacked messages. */
  pollAck(nowMs: number): AckPayload | undefined {
    if (this._lastSeqReceived <= this._lastAckedSeq) {
      return undefined;
    }
    const countDue = this._unackedCount >= this.ackEveryMessages;
    const timeDue = nowMs - this._lastAckAtMs >= this.ackMaxDelayMs;
    if (!countDue && !timeDue) {
      return undefined;
    }
    this._lastAckedSeq = this._lastSeqReceived;
    this._unackedCount = 0;
    this._lastAckAtMs = nowMs;
    return {upTo: this._lastAckedSeq};
  }
}

/**
 * Tracks bytes consumed per stream on the Mobile and emits `credit{stream, bytes}`
 * replenishments once consumed bytes reach the replenish threshold (default 64 KiB of 256 KiB).
 */
export class StreamCreditGrantor {
  private readonly consumedByStream = new Map<string, number>();

  constructor(private readonly replenishThresholdBytes = DEFAULT_CREDIT_REPLENISH_THRESHOLD_BYTES) {}

  /** Records bytes consumed from `stream`; returns a `credit` payload when replenishment is due. */
  onBytesConsumed(stream: string, bytes: number): CreditPayload | undefined {
    if (bytes <= 0) {
      return undefined;
    }
    const total = (this.consumedByStream.get(stream) ?? 0) + bytes;
    if (total >= this.replenishThresholdBytes) {
      this.consumedByStream.set(stream, 0);
      return {stream, bytes: total};
    }
    this.consumedByStream.set(stream, total);
    return undefined;
  }

  resetStream(stream: string): void {
    this.consumedByStream.delete(stream);
  }
}


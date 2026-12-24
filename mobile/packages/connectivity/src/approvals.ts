/**
 * Tool approvals waiting for the user (Phase 11C-4/11C-5). Several can wait at once (Claude Code sessions in parallel),
 * the Companion may send the same one again after a reconnect, and a card closes when it was decided elsewhere
 * (another device, the PC dashboard), expired, or moved back to VS Code. Approvals are never decided here.
 */
export interface PendingApproval {
  readonly requestId: string;
  readonly sessionId: string;
  readonly tool: string;
  readonly summary: string;
}

/** Outcome of an approval reported by the Companion (`agent.response` `{type: "permission_state"}`). */
export type ApprovalEndStatus = 'allowed' | 'denied' | 'expired' | 'cancelled';

export class PendingApprovalsStore {
  private readonly items: PendingApproval[] = [];
  private readonly ended = new Set<string>();

  /** Adds an approval; returns false for one already waiting or already ended (a late re-delivery). */
  upsert(approval: PendingApproval): boolean {
    if (!approval.requestId || this.ended.has(approval.requestId)) return false;
    const idx = this.items.findIndex(a => a.requestId === approval.requestId);
    if (idx >= 0) {
      this.items[idx] = approval;
      return false;
    }
    this.items.push(approval);
    return true;
  }

  /** Removes an approval that was decided here or ended elsewhere; later re-deliveries of it are ignored. */
  end(requestId: string): void {
    this.ended.add(requestId);
    const idx = this.items.findIndex(a => a.requestId === requestId);
    if (idx >= 0) this.items.splice(idx, 1);
  }

  /** Waiting approvals, oldest first. */
  list(): readonly PendingApproval[] {
    return [...this.items];
  }

  /** The approval to show now (the oldest), or null. */
  first(): PendingApproval | null {
    return this.items[0] ?? null;
  }

  /** Sessions that have an approval waiting. */
  sessionIds(): ReadonlySet<string> {
    return new Set(this.items.map(a => a.sessionId));
  }
}

/** Short text for an ended approval, shown as a status line. */
/**
 * Status line for a Stop of a Claude Code session running in VS Code (Phase 11C-7b): the PC reports `requested`
 * (it stops at Claude's next step), `stopped`, or `expired` (no further step came, so nothing was stopped).
 */
export function describeClaudeStop(status: string, message?: string | null): string {
  switch (status) {
    case 'requested':
      return message || 'Claude Code stops at its next step.';
    case 'stopped':
      return message || 'Claude Code stopped.';
    case 'expired':
      return message || 'Claude Code did not reach another step, so nothing was stopped.';
    default:
      return message || 'Stop sent.';
  }
}

export function describeApprovalEnd(status: string, message?: string | null): string {
  switch (status) {
    case 'allowed':
      return message || 'Allowed.';
    case 'denied':
      return message || 'Denied.';
    case 'expired':
      return message || 'Nobody decided in time; it was not run.';
    default:
      return message || 'Moved to VS Code.';
  }
}

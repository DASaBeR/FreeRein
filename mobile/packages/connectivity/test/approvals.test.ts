import {describe, expect, it} from 'vitest';
import {PendingApprovalsStore, describeApprovalEnd, describeClaudeStop} from '../src/approvals';

const a = (id: string, session = 's-1') => ({requestId: id, sessionId: session, tool: 'Bash', summary: `$ echo ${id}`});

describe('PendingApprovalsStore (11C-5)', () => {
  it('keeps several approvals in arrival order and shows the oldest first', () => {
    const store = new PendingApprovalsStore();
    expect(store.upsert(a('cp-1'))).toBe(true);
    expect(store.upsert(a('cp-2', 's-2'))).toBe(true);
    expect(store.first()?.requestId).toBe('cp-1');
    expect(store.list().map(x => x.requestId)).toEqual(['cp-1', 'cp-2']);
    expect([...store.sessionIds()].sort()).toEqual(['s-1', 's-2']);
  });

  it('ignores a re-delivered approval that is already waiting', () => {
    const store = new PendingApprovalsStore();
    store.upsert(a('cp-1'));
    expect(store.upsert(a('cp-1'))).toBe(false);
    expect(store.list()).toHaveLength(1);
  });

  it('closes an approval decided elsewhere and ignores a late re-delivery of it', () => {
    const store = new PendingApprovalsStore();
    store.upsert(a('cp-1'));
    store.upsert(a('cp-2'));
    store.end('cp-1');
    expect(store.first()?.requestId).toBe('cp-2');
    expect(store.upsert(a('cp-1'))).toBe(false);
    expect(store.list().map(x => x.requestId)).toEqual(['cp-2']);
    store.end('cp-unknown');
    expect(store.list()).toHaveLength(1);
  });

  it('refuses an approval without an id', () => {
    expect(new PendingApprovalsStore().upsert(a(''))).toBe(false);
  });

  it('describes how an approval ended', () => {
    expect(describeApprovalEnd('allowed')).toBe('Allowed.');
    expect(describeApprovalEnd('expired')).toMatch(/not run/);
    expect(describeApprovalEnd('cancelled')).toBe('Moved to VS Code.');
    expect(describeApprovalEnd('denied', 'Denied on the PC.')).toBe('Denied on the PC.');
  });
});

describe('describeClaudeStop', () => {
  it('describes each stop state and prefers the PC message', () => {
    expect(describeClaudeStop('requested')).toContain('next step');
    expect(describeClaudeStop('stopped')).toBe('Claude Code stopped.');
    expect(describeClaudeStop('expired')).toContain('nothing was stopped');
    expect(describeClaudeStop('stopped', 'Stopped from PC')).toBe('Stopped from PC');
  });
});

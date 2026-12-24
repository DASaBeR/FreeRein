import {describe, expect, it} from 'vitest';
import {
  ActivityFeedStore,
  DEFAULT_NOTIFICATION_PREFERENCES,
  DiagnosticCode,
  FREEREIN_COLORS,
  QuestionTabsStore,
  buildActionableNotification,
  contrastRatio,
  describeConnectionStatus,
  parseAnsiSegments,
  stripAnsi,
  type AgentQuestion,
} from '../src';

function makeDbQuestion(overrides: Partial<AgentQuestion> = {}): AgentQuestion {
  return {
    questionId: 'q-db',
    sessionId: 'sess-1',
    tabLabel: 'Database',
    prompt: 'Which database would you like to use?',
    inputMode: 'single',
    options: [
      {id: 'sqlite', label: 'SQLite'},
      {id: 'postgres', label: 'PostgreSQL', isRecommended: true},
      {id: 'mysql', label: 'MySQL'},
    ],
    allowOther: true,
    status: 'pending',
    createdAtUtc: '2026-12-06T10:00:00Z',
    ...overrides,
  };
}

function makeAuthQuestion(): AgentQuestion {
  return {
    questionId: 'q-auth',
    sessionId: 'sess-1',
    tabLabel: 'Authentication',
    prompt: 'Which sign-in methods should be enabled?',
    inputMode: 'multiple',
    options: [
      {id: 'passkey', label: 'Passkeys', isRecommended: true},
      {id: 'email', label: 'Email magic links'},
      {id: 'oauth', label: 'OAuth SSO'},
    ],
    allowOther: true,
    status: 'pending',
    createdAtUtc: '2026-12-06T10:00:01Z',
  };
}

function makeDeployQuestion(): AgentQuestion {
  return {
    questionId: 'q-deploy',
    sessionId: 'sess-1',
    tabLabel: 'Deployment',
    prompt: 'Any deployment environment notes?',
    inputMode: 'text',
    options: [],
    allowOther: false,
    required: true,
    status: 'pending',
    createdAtUtc: '2026-12-06T10:00:02Z',
  };
}

describe('Design System WCAG 2.2 AA Contrast Verification', () => {
  it('meets >= 4.5:1 contrast for all primary, semantic, and terminal text combinations', () => {
    const pairs: [string, string, string][] = [
      ['textPrimary on bgMain', FREEREIN_COLORS.textPrimary, FREEREIN_COLORS.bgMain],
      ['textPrimary on surfacePrimary', FREEREIN_COLORS.textPrimary, FREEREIN_COLORS.surfacePrimary],
      ['textPrimary on surfaceSecondary', FREEREIN_COLORS.textPrimary, FREEREIN_COLORS.surfaceSecondary],
      ['textSecondary on surfacePrimary', FREEREIN_COLORS.textSecondary, FREEREIN_COLORS.surfacePrimary],
      ['textSecondary on bgMain', FREEREIN_COLORS.textSecondary, FREEREIN_COLORS.bgMain],
      ['white on jade', FREEREIN_COLORS.jadeTextOnFill, FREEREIN_COLORS.jade],
      ['white on jadeHover', FREEREIN_COLORS.jadeTextOnFill, FREEREIN_COLORS.jadeHover],
      ['jade on jadeSoft', FREEREIN_COLORS.jade, FREEREIN_COLORS.jadeSoft],
      ['coralText on surfacePrimary', FREEREIN_COLORS.coralText, FREEREIN_COLORS.surfacePrimary],
      ['coralText on coralSoft', FREEREIN_COLORS.coralText, FREEREIN_COLORS.coralSoft],
      ['lilacText on surfacePrimary', FREEREIN_COLORS.lilacText, FREEREIN_COLORS.surfacePrimary],
      ['lilacText on lilacSoft', FREEREIN_COLORS.lilacText, FREEREIN_COLORS.lilacSoft],
      ['success on surfacePrimary', FREEREIN_COLORS.success, FREEREIN_COLORS.surfacePrimary],
      ['warning on surfacePrimary', FREEREIN_COLORS.warning, FREEREIN_COLORS.surfacePrimary],
      ['error on surfacePrimary', FREEREIN_COLORS.error, FREEREIN_COLORS.surfacePrimary],
      ['info on surfacePrimary', FREEREIN_COLORS.info, FREEREIN_COLORS.surfacePrimary],
      ['terminalTextPrimary on terminalBg', FREEREIN_COLORS.terminalTextPrimary, FREEREIN_COLORS.terminalBg],
      ['terminalTextSecondary on terminalBg', FREEREIN_COLORS.terminalTextSecondary, FREEREIN_COLORS.terminalBg],
      ['terminalJade on terminalBg', FREEREIN_COLORS.terminalJade, FREEREIN_COLORS.terminalBg],
      ['terminalCoral on terminalBg', FREEREIN_COLORS.terminalCoral, FREEREIN_COLORS.terminalBg],
      ['terminalAmber on terminalBg', FREEREIN_COLORS.terminalAmber, FREEREIN_COLORS.terminalBg],
      ['terminalCyan on terminalBg', FREEREIN_COLORS.terminalCyan, FREEREIN_COLORS.terminalBg],
      ['terminalError on terminalBg', FREEREIN_COLORS.terminalError, FREEREIN_COLORS.terminalBg],
    ];

    for (const [label, fg, bg] of pairs) {
      expect(contrastRatio(fg, bg), `${label} (${fg} on ${bg})`).toBeGreaterThanOrEqual(4.5);
    }
  });
});

describe('QuestionTabsStore interactive workflow', () => {
  it('maintains independent tabs, preserves drafts across switches, and never hijacks the active tab on new questions', () => {
    const store = new QuestionTabsStore();
    store.upsertQuestion(makeDbQuestion());
    expect(store.getActiveQuestionId('sess-1')).toBe('q-db');

    // User selects Other and begins typing a custom answer on Database tab
    store.toggleOther('q-db');
    store.setCustomText('q-db', 'CockroachDB');

    // Two new questions arrive while user is still editing Database
    store.upsertQuestion(makeAuthQuestion());
    store.upsertQuestion(makeDeployQuestion());

    // Active tab MUST NOT jump unexpectedly; unseen count notifies user
    expect(store.getActiveQuestionId('sess-1')).toBe('q-db');
    expect(store.getUnseenCount()).toBe(2);
    expect(store.getPendingCount('sess-1')).toBe(3);

    // Switch to Authentication tab, choose multiple + Other, switch back -> drafts preserved
    store.selectTab('q-auth');
    expect(store.getUnseenCount()).toBe(0);
    store.toggleOption('q-auth', 'passkey');
    store.toggleOption('q-auth', 'oauth');
    store.toggleOther('q-auth');
    store.setCustomText('q-auth', 'Hardware YubiKey');

    store.selectTab('q-db');
    expect(store.getDraft('q-db').otherSelected).toBe(true);
    expect(store.getDraft('q-db').customText).toBe('CockroachDB');

    store.selectTab('q-auth');
    expect(store.getDraft('q-auth').selectedOptionIds).toEqual(['passkey', 'oauth']);
    expect(store.getDraft('q-auth').customText).toBe('Hardware YubiKey');
  });

  it('validates single-choice, multiple-choice + Other, and free-text answers and prevents duplicate submissions', () => {
    const store = new QuestionTabsStore();
    store.upsertQuestion(makeDbQuestion());
    store.upsertQuestion(makeAuthQuestion());
    store.upsertQuestion(makeDeployQuestion());

    // Single choice without selection -> error (never auto-submits recommended option)
    expect(store.beginSubmit('q-db').ok).toBe(false);

    // Other selected with empty text -> error
    store.toggleOther('q-db');
    expect(store.beginSubmit('q-db').ok).toBe(false);

    // Select recommended option -> valid & locked against duplicate submit
    store.toggleOption('q-db', 'postgres');
    const first = store.beginSubmit('q-db');
    expect(first.ok).toBe(true);
    if (first.ok) {
      expect(first.payload.formattedSummary).toBe('PostgreSQL');
      expect(first.payload.selectedOptionIds).toEqual(['postgres']);
    }
    // Duplicate submission while in-flight is blocked
    expect(store.beginSubmit('q-db').ok).toBe(false);

    // Failure unlocks & preserves draft; retry reuses stable submissionId
    store.markSubmitFailed('q-db', 'Temporary network error');
    const retry = store.beginSubmit('q-db');
    expect(retry.ok).toBe(true);
    if (first.ok && retry.ok) {
      expect(retry.payload.submissionId).toBe(first.payload.submissionId);
    }
    store.markSubmitted('q-db', 'PostgreSQL');
    expect(store.getPendingCount('sess-1')).toBe(2);

    // Jump to next pending cycles cleanly
    expect(store.jumpToNextPending('sess-1')).toBe('q-auth');

    // Multiple-choice + Other
    store.toggleOption('q-auth', 'passkey');
    store.toggleOther('q-auth');
    store.setCustomText('q-auth', 'SAML');
    const authSub = store.beginSubmit('q-auth');
    expect(authSub.ok).toBe(true);
    if (authSub.ok) {
      expect(authSub.payload.formattedSummary).toBe('Passkeys, Other: SAML');
    }

    // Free-text validation
    expect(store.beginSubmit('q-deploy').ok).toBe(false);
    store.setCustomText('q-deploy', 'Docker behind Caddy');
    const deploySub = store.beginSubmit('q-deploy');
    expect(deploySub.ok).toBe(true);
    if (deploySub.ok) {
      expect(deploySub.payload.formattedSummary).toBe('Docker behind Caddy');
    }
  });

  it('handles expired and cancelled questions gracefully', () => {
    const store = new QuestionTabsStore();
    store.upsertQuestion(
      makeDbQuestion({
        expiresAtUtc: '2026-12-06T10:02:00Z',
      }),
    );
    store.toggleOption('q-db', 'sqlite');

    expect(store.sweepExpired(Date.parse('2026-12-06T10:03:00Z'))).toBe(1);
    expect(store.beginSubmit('q-db').ok).toBe(false);
    expect(store.listQuestions('sess-1')[0]!.status).toBe('expired');
  });
});

describe('ActivityFeedStore & ANSI parser', () => {
  it('deduplicates repeated events, orders out-of-order sequences, and supports search & kind filters', () => {
    const feed = new ActivityFeedStore();
    expect(
      feed.addEvent({
        id: 'ev-2',
        sessionId: 's1',
        sequence: 2,
        timestampUtc: '2026-12-06T10:00:02Z',
        kind: 'tool_result',
        title: 'Finished dotnet test',
        summary: 'All 248 tests passed',
        toolName: 'run_command',
      }),
    ).toBe(true);
    expect(
      feed.addEvent({
        id: 'ev-1',
        sessionId: 's1',
        sequence: 1,
        timestampUtc: '2026-12-06T10:00:01Z',
        kind: 'command',
        title: 'Running command',
        summary: 'dotnet test',
        command: 'dotnet test',
      }),
    ).toBe(true);
    // Duplicate ID ignored
    expect(
      feed.addEvent({
        id: 'ev-1',
        sessionId: 's1',
        sequence: 1,
        timestampUtc: '2026-12-06T10:00:01Z',
        kind: 'command',
        title: 'Duplicate',
        summary: 'Duplicate',
      }),
    ).toBe(false);

    const all = feed.getEvents('s1');
    expect(all.map(e => e.id)).toEqual(['ev-1', 'ev-2']);
    expect(feed.getEvents('s1', '248')).toHaveLength(1);
    expect(feed.getEvents('s1', undefined, 'command')).toHaveLength(1);
  });

  it('parses ANSI SGR colors cleanly and strips escape sequences for search/copy', () => {
    const raw = '\u001b[32m✓\u001b[0m \u001b[1;36mReady\u001b[0m';
    const segs = parseAnsiSegments(raw);
    expect(segs).toEqual([
      {text: '✓', tone: 'green', bold: false},
      {text: ' ', tone: 'default', bold: false},
      {text: 'Ready', tone: 'cyan', bold: true},
    ]);
    expect(stripAnsi(raw)).toBe('✓ Ready');
  });
});

describe('Human-friendly Connectivity UX & Actionable Notifications', () => {
  it('maps all key user-facing connection states without jargon', () => {
    expect(
      describeConnectionStatus({
        connected: true,
        hasPairedHost: true,
        networkAvailable: true,
        activeEndpointKind: 'lan',
        quality: 'good',
      }).state,
    ).toBe('connected');

    expect(
      describeConnectionStatus({
        connected: false,
        reconnecting: true,
        hasPairedHost: true,
        networkAvailable: true,
      }).state,
    ).toBe('reconnecting');

    expect(
      describeConnectionStatus({
        connected: false,
        hasPairedHost: true,
        networkAvailable: false,
      }).state,
    ).toBe('connection_interrupted');

    expect(
      describeConnectionStatus({
        connected: false,
        hasPairedHost: true,
        networkAvailable: true,
        lastDiagnostic: {code: DiagnosticCode.PairingExpired, message: 'Expired'},
      }).state,
    ).toBe('pairing_expired');

    expect(
      describeConnectionStatus({
        connected: false,
        hasPairedHost: true,
        networkAvailable: true,
        lastDiagnostic: {code: DiagnosticCode.DeviceRevoked, message: 'Revoked'},
      }).state,
    ).toBe('auth_required');

    expect(
      describeConnectionStatus({
        connected: false,
        hasPairedHost: true,
        networkAvailable: true,
        lastDiagnostic: {code: DiagnosticCode.FirewallSuspected, message: 'Blocked'},
      }).state,
    ).toBe('needs_attention');

    expect(
      describeConnectionStatus({
        connected: false,
        hasPairedHost: true,
        networkAvailable: true,
      }).state,
    ).toBe('host_offline');
  });

  it('respects notification privacy mode and builds exact session/question deep links', () => {
    const secretPrompt = 'Use production database key XYZ-999?';
    const hidden = buildActionableNotification(DEFAULT_NOTIFICATION_PREFERENCES, {
      id: 'n1',
      category: 'question',
      sessionId: 'sess-42',
      sessionTitle: 'Refactor API',
      questionId: 'q-db',
      questionTabLabel: 'Database',
      sensitiveDetail: secretPrompt,
    });
    expect(hidden).not.toBeNull();
    expect(hidden!.body).not.toContain(secretPrompt);
    expect(hidden!.deepLink).toBe('freerein://session/sess-42/question/q-db');

    const muted = buildActionableNotification(
      {...DEFAULT_NOTIFICATION_PREFERENCES, notifyOnQuestion: false},
      {id: 'n2', category: 'question', sessionId: 'sess-42', questionId: 'q-db'},
    );
    expect(muted).toBeNull();
  });
});


describe('QuestionTabsStore across sessions (11C-5)', () => {
  it('reports sessions with pending questions and whether any wait outside the open session', () => {
    const store = new QuestionTabsStore();
    store.upsertQuestion(makeDbQuestion({questionId: 'cq-1:q0', sessionId: 'claude-vscode'}));
    store.upsertQuestion(makeDbQuestion({questionId: 'q-local', sessionId: 'sess-1', status: 'answered'}));

    expect([...store.pendingSessionIds()]).toEqual(['claude-vscode']);
    expect(store.hasPendingOutside('sess-1')).toBe(true);
    expect(store.hasPendingOutside('claude-vscode')).toBe(false);
    expect(store.hasPendingOutside(null)).toBe(true);

    store.applyRemoteState('cq-1:q0', 'cancelled', 'Moved to VS Code.');
    expect(store.pendingSessionIds().size).toBe(0);
    expect(store.hasPendingOutside('sess-1')).toBe(false);
  });
});

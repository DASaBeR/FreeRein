(() => {
  'use strict';

  const state = {
    view: 'bridge',
    diag: null,
    pairs: [],
    policies: [],
    projects: [],
    bridgedSessions: [],
    bridgeProviders: [],
    sasList: [],
    audit: [],
    pairingSession: null, // { sessionId, qrUri, expiresAt, lastPoll, polling, pendingApprovals }
    onboardingDismissed: false,
    relay: null, // { state, relayUrl, pinned, connectedSince, activePhones, problem }
    relayBusy: false,
    claudeHooks: null,
    claudeHooksBusy: false,
    codexHooks: null,
    codexHooksBusy: false,
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('visible');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.remove('visible'), 3000);
  }

  function formatTime(iso) {
    if (!iso) return '';
    try {
      const d = new Date(iso);
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch {
      return '';
    }
  }

  function formatRelativeTime(iso) {
    if (!iso) return '—';
    try {
      const ms = Date.now() - new Date(iso).getTime();
      if (!Number.isFinite(ms) || ms < 0) return 'just now';
      const sec = Math.floor(ms / 1000);
      if (sec < 10) return 'just now';
      if (sec < 60) return `${sec}s ago`;
      const min = Math.floor(sec / 60);
      if (min < 60) return `${min}m ago`;
      const hr = Math.floor(min / 60);
      if (hr < 24) return `${hr}h ago`;
      return new Date(iso).toLocaleDateString();
    } catch {
      return '—';
    }
  }

  function switchView(view) {
    state.view = view;
    document.querySelectorAll('.view-panel').forEach(el => {
      el.classList.toggle('active', el.id === `view-${view}`);
    });
    document.querySelectorAll('.nav-btn').forEach(btn => {
      if (btn.dataset.view === view) {
        btn.setAttribute('aria-current', 'page');
      } else {
        btn.removeAttribute('aria-current');
      }
    });
  }

  function dismissOnboarding() {
    state.onboardingDismissed = true;
    const card = document.getElementById('onboardingCard');
    if (card) card.style.display = 'none';
  }

  async function fetchJson(url, opts) {
    const res = await fetch(url, opts);
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = { error: text }; }
    return { ok: res.ok, status: res.status, data };
  }

  async function refreshAll() {
    const [diagR, pairsR, polR, projR, bridgeSessR, bridgeProvR, sasR, auditR, relayR, hooksR, awayR, cqR, caR, codexR] = await Promise.all([
      fetchJson('/api/diagnostics'),
      fetchJson('/api/pairs'),
      fetchJson('/api/policies'),
      fetchJson('/api/projects'),
      fetchJson('/api/bridge/sessions'),
      fetchJson('/api/bridge/providers'),
      fetchJson('/api/pairing/sas'),
      fetchJson('/api/audit?limit=80'),
      fetchJson('/api/relay'),
      fetchJson('/api/hooks/claude'),
      fetchJson('/api/hooks/claude/away'),
      fetchJson('/api/hooks/claude/questions'),
      fetchJson('/api/hooks/claude/approvals'),
      fetchJson('/api/hooks/codex'),
    ]);

    if (diagR.ok) state.diag = diagR.data;
    if (pairsR.ok) state.pairs = pairsR.data || [];
    if (polR.ok) state.policies = polR.data || [];
    if (projR.ok) state.projects = projR.data || [];
    if (bridgeSessR.ok) state.bridgedSessions = bridgeSessR.data || [];
    if (bridgeProvR.ok) state.bridgeProviders = bridgeProvR.data || [];
    if (sasR.ok) state.sasList = sasR.data || [];
    if (auditR.ok) state.audit = auditR.data || [];
    if (relayR.ok) state.relay = relayR.data;
    if (hooksR.ok) state.claudeHooks = hooksR.data;
    if (awayR.ok) state.claudeAway = awayR.data;
    if (cqR.ok) state.claudeQuestions = cqR.data || [];
    if (caR.ok) state.claudeApprovals = caR.data || [];
    if (codexR.ok) state.codexHooks = codexR.data;

    renderTopBar();
    renderOnboarding();
    renderBridgedSessions();
    renderDevicesAndPolicy();
    renderRelay();
    renderClaudeHooks();
    renderCodexHooks();
    renderClaudeAway();
    renderClaudeQuestions();
    renderProjectsAndProviders();
    renderConnectivity();
    renderAudit();
  }

  function renderTopBar() {
    const diag = state.diag;
    if (!diag) return;

    const sub = document.getElementById('hostSubtitle');
    if (sub && diag.hostName) {
      sub.textContent = `Bridge on ${diag.hostName} · Self-hosted & end-to-end encrypted`;
    }

    const connPill = document.getElementById('topConnPill');
    if (connPill) {
      const ready = diag.hasUsableLan || diag.hasUsablePrivateNetwork || (diag.listeningEndpoints && diag.listeningEndpoints.length > 0);
      connPill.className = `pill ${ready ? 'success' : 'warning'}`;
      connPill.textContent = ready ? 'Ready for phone' : 'Check network';
    }

    const connectedCount = (diag.activeDeviceIds || []).length;
    const devPill = document.getElementById('topDevicesPill');
    if (devPill) {
      devPill.className = `pill ${connectedCount > 0 ? 'jade' : ''}`;
      devPill.textContent = connectedCount === 1 ? '1 phone connected' : `${connectedCount} phones connected`;
    }

    const approvedSessions = state.bridgedSessions.filter(s => Boolean(s.projectId));
    const mirroredNow = state.bridgedSessions.filter(s => (s.subscribedPeerCount || 0) > 0).length;

    const mirPill = document.getElementById('topMirroredPill');
    if (mirPill) {
      mirPill.className = `pill ${mirroredNow > 0 ? 'jade' : ''}`;
      mirPill.textContent = mirroredNow > 0
        ? `${mirroredNow} mirrored live`
        : `${approvedSessions.length} session${approvedSessions.length === 1 ? '' : 's'} bridged`;
    }

    const navMirror = document.getElementById('navMirrorBadge');
    if (navMirror) {
      navMirror.style.display = mirroredNow > 0 ? 'inline-flex' : 'none';
      navMirror.textContent = String(mirroredNow);
    }

    const navSas = document.getElementById('navSasBadge');
    if (navSas) {
      navSas.style.display = state.sasList.length > 0 ? 'inline-flex' : 'none';
    }
  }

  function renderOnboarding() {
    const card = document.getElementById('onboardingCard');
    const stepsEl = document.getElementById('onboardingSteps');
    if (!card || !stepsEl) return;

    const hasWorkspace = state.projects.length > 0;
    const hasPaired = state.pairs.some(p => !p.revoked);
    const hasPolicy = state.policies.some(p => (p.allowedProjects || []).length > 0);

    if (state.onboardingDismissed || (hasWorkspace && hasPaired && hasPolicy)) {
      card.style.display = 'none';
      return;
    }

    card.style.display = 'block';
    const steps = [
      {
        done: hasWorkspace,
        title: '1. Approve a project folder',
        desc: hasWorkspace
          ? `${state.projects.length} folder(s) approved for mobile mirroring.`
          : 'Pick the workspace folder (e.g. FreeRein) whose Antigravity chats you want on your phone.',
        action: hasWorkspace ? '' : `<button class="btn btn-secondary btn-sm" onclick="switchView('projects')">Add Folder</button>`,
      },
      {
        done: hasPaired,
        title: '2. Pair your phone',
        desc: hasPaired ? 'Phone paired securely.' : 'Scan a one-time QR code and verify the 6-digit code.',
        action: hasPaired ? '' : `<button class="btn btn-secondary btn-sm" onclick="switchView('devices')">Pair Phone</button>`,
      },
      {
        done: hasPolicy,
        title: '3. Grant folder access',
        desc: hasPolicy
          ? 'Phone can mirror & continue chats in approved folders.'
          : 'Select which approved folders your paired phone may access, then open FreeRein on mobile.',
        action: !hasPolicy && hasPaired ? `<button class="btn btn-sm" onclick="switchView('devices')">Set Access</button>` : '',
      },
    ];

    stepsEl.innerHTML = steps.map(s => `
      <div class="step-tile ${s.done ? 'done' : ''}">
        <div class="step-title"><span>${s.done ? '✓' : '○'}</span> ${esc(s.title)}</div>
        <div class="step-desc">${esc(s.desc)}</div>
        ${s.action ? `<div style="margin-top:6px;">${s.action}</div>` : ''}
      </div>
    `).join('');
  }

  /* ---------------- BRIDGED SESSIONS (READ-ONLY) ---------------- */

  function syncBridgeFilterOptions() {
    const projSel = document.getElementById('bridgeFilterProject');
    if (projSel) {
      const sig = state.projects.map(p => `${p.projectId}:${p.displayName || ''}`).join('|');
      if (projSel.dataset.sig !== sig) {
        const prev = projSel.value || 'all';
        projSel.dataset.sig = sig;
        const opts = [
          `<option value="all">All approved folders</option>`,
          ...state.projects.map(p => `<option value="${esc(p.projectId)}">${esc(p.displayName || p.projectId)} (${esc(p.projectId)})</option>`),
          `<option value="unassigned">Unassigned PC chats</option>`,
          `<option value="everything">All discovered (incl. unassigned)</option>`,
        ];
        projSel.innerHTML = opts.join('');
        if (Array.from(projSel.options).some(o => o.value === prev)) {
          projSel.value = prev;
        }
      }
    }

    const provSel = document.getElementById('bridgeFilterProvider');
    if (provSel) {
      const sig = state.bridgeProviders.map(p => p.providerId).join('|');
      if (provSel.dataset.sig !== sig) {
        const prev = provSel.value || 'all';
        provSel.dataset.sig = sig;
        provSel.innerHTML = `<option value="all">All agents</option>` + state.bridgeProviders.map(p =>
          `<option value="${esc(p.providerId)}">${esc(p.displayName)}</option>`
        ).join('');
        if (Array.from(provSel.options).some(o => o.value === prev)) {
          provSel.value = prev;
        }
      }
    }
  }

  function renderBridgedSessions() {
    syncBridgeFilterOptions();

    const approved = state.bridgedSessions.filter(s => Boolean(s.projectId));
    const unassigned = state.bridgedSessions.filter(s => !s.projectId);
    const mirrored = state.bridgedSessions.filter(s => (s.subscribedPeerCount || 0) > 0);
    const activeProviders = state.bridgeProviders.filter(p => p.isAvailable);

    const kpiMir = document.getElementById('kpiMirrored');
    const kpiMirSub = document.getElementById('kpiMirroredSub');
    const kpiSess = document.getElementById('kpiSessions');
    const kpiSessSub = document.getElementById('kpiSessionsSub');
    const kpiProv = document.getElementById('kpiProviders');
    const kpiProvSub = document.getElementById('kpiProvidersSub');

    if (kpiMir) kpiMir.textContent = String(mirrored.length);
    if (kpiMirSub) {
      kpiMirSub.textContent = mirrored.length > 0
        ? `Live transcript streaming to paired phone${mirrored.length > 1 ? 's' : ''}`
        : 'Open any session on your phone to mirror live';
    }
    if (kpiSess) kpiSess.textContent = String(approved.length);
    if (kpiSessSub) {
      kpiSessSub.textContent = unassigned.length > 0
        ? `${approved.length} in approved folders · ${unassigned.length} unassigned on PC`
        : 'Mapped to approved workspace folders';
    }
    if (kpiProv) kpiProv.textContent = String(activeProviders.length);
    if (kpiProvSub) {
      kpiProvSub.textContent = activeProviders.length > 0
        ? activeProviders.map(p => p.displayName).join(', ')
        : 'No local agent detected yet';
    }

    const tbody = document.getElementById('bridgedSessionsBody');
    const countPill = document.getElementById('bridgeCountPill');
    if (!tbody) return;

    const projFilter = document.getElementById('bridgeFilterProject')?.value || 'all';
    const provFilter = document.getElementById('bridgeFilterProvider')?.value || 'all';
    const search = (document.getElementById('bridgeSearchInput')?.value || '').trim().toLowerCase();

    const filtered = state.bridgedSessions.filter(s => {
      if (projFilter === 'all' && !s.projectId) return false;
      if (projFilter === 'unassigned' && s.projectId) return false;
      if (!['all', 'unassigned', 'everything'].includes(projFilter) && s.projectId !== projFilter) return false;
      if (provFilter !== 'all' && s.providerId !== provFilter) return false;
      if (search) {
        const hay = `${s.title} ${s.sessionId} ${s.providerDisplayName} ${s.projectId || ''}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    if (countPill) {
      countPill.textContent = `${filtered.length} session${filtered.length === 1 ? '' : 's'}`;
    }

    if (filtered.length === 0) {
      let emptyTitle = 'No bridged sessions found for this filter';
      let emptyHint = 'Open a conversation in Antigravity on your PC inside an approved folder and it will appear here automatically.';
      if (state.projects.length === 0) {
        emptyTitle = 'Approve a workspace folder first';
        emptyHint = 'Add your project folder (for example FreeRein) in Workspaces & Agents so FreeRein can match your Antigravity sessions.';
      } else if (projFilter === 'all' && unassigned.length > 0) {
        emptyTitle = 'No sessions matched an approved folder yet';
        emptyHint = `${unassigned.length} PC conversation(s) are currently unassigned. Switch the filter to "Unassigned PC chats" to link one to a folder.`;
      }
      tbody.innerHTML = `<tr><td colspan="6">
        <div class="empty-box" style="margin:6px 0;">
          <div style="font-weight:700;color:var(--text-primary);margin-bottom:4px;">${esc(emptyTitle)}</div>
          <div class="muted">${esc(emptyHint)}</div>
        </div>
      </td></tr>`;
      return;
    }

    const projectNameMap = new Map(state.projects.map(p => [p.projectId, p.displayName || p.projectId]));

    tbody.innerHTML = filtered.map(s => {
      const isRunning = s.runState === 'running';
      const runBadge = isRunning
        ? `<span class="pill success"><span class="pulse-dot" aria-hidden="true"></span>Running</span>`
        : `<span class="pill">Idle</span>`;
      const queuedBadge = (s.queuedPromptCount || 0) > 0
        ? `<div style="margin-top:4px;"><span class="pill coral">${s.queuedPromptCount} queued from phone</span></div>`
        : '';

      const mirrorBadge = (s.subscribedPeerCount || 0) > 0
        ? `<span class="pill jade">${s.subscribedPeerCount} phone${s.subscribedPeerCount > 1 ? 's' : ''} mirroring</span>`
        : `<span class="muted">Ready</span>`;

      const sourceBadge = s.source === 'freerein'
        ? `<span class="pill lilac">Started from phone</span>`
        : `<span class="pill">PC session</span>`;

      let folderCell = '';
      if (s.projectId) {
        const display = projectNameMap.get(s.projectId) || s.projectId;
        folderCell = `<div><strong>${esc(display)}</strong></div><div class="mono muted">${esc(s.projectId)}</div>`;
      } else if (state.projects.length > 0) {
        const selectId = `link-proj-${esc(s.sessionId)}`;
        const projOpts = state.projects.map(p =>
          `<option value="${esc(p.projectId)}">${esc(p.displayName || p.projectId)}</option>`
        ).join('');
        folderCell = `<div class="link-inline">
          <select class="select select-compact" id="${selectId}" aria-label="Choose workspace folder">${projOpts}</select>
          <button class="btn btn-secondary btn-sm" onclick="linkSessionToFolder('${esc(s.sessionId)}')">Link</button>
        </div>`;
      } else {
        folderCell = `<span class="pill warning">Unassigned</span>`;
      }

      return `<tr>
        <td>
          <div style="font-weight:700;color:var(--text-primary);">${esc(s.title || s.sessionId)}</div>
          <div class="session-meta-row">
            <span class="mono muted">${esc(s.sessionId.slice(0, 12))}</span>
            ${sourceBadge}
          </div>
        </td>
        <td><span class="pill info">${esc(s.providerDisplayName || s.providerId)}</span></td>
        <td>${folderCell}</td>
        <td>${runBadge}${queuedBadge}</td>
        <td>${mirrorBadge}</td>
        <td>
          <div>${esc(s.itemCount || 0)} event${(s.itemCount || 0) === 1 ? '' : 's'}</div>
          <div class="muted">${esc(formatRelativeTime(s.lastActivityUtc))}</div>
        </td>
      </tr>`;
    }).join('');
  }

  async function linkSessionToFolder(sessionId) {
    const sel = document.getElementById(`link-proj-${sessionId}`);
    const projectId = sel?.value;
    if (!projectId) return;

    const res = await fetchJson(`/api/bridge/sessions/${encodeURIComponent(sessionId)}/link`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ projectId }),
    });
    if (res.ok) {
      showToast(`Linked session to "${projectId}"`);
      await refreshAll();
    } else {
      showToast((res.data && res.data.error) || 'Could not link session');
    }
  }

  /* ---------------- DEVICES, PAIRING & POLICIES ---------------- */

  async function startPairing() {
    const res = await fetchJson('/api/pairing/start', { method: 'POST' });
    const box = document.getElementById('qrBox');
    if (!res.ok) {
      box.innerHTML = `<div class="q-feedback error">${esc((res.data && res.data.error) || 'Could not create a pairing code. Please try again.')}</div>`;
      return;
    }

    state.pairingSession = {
      sessionId: res.data.sessionId,
      qrUri: res.data.qrUri,
      expiresAt: new Date(res.data.expiresAt).getTime(),
      lastPoll: 0,
      polling: false,
      viaServer: !!res.data.viaServer,
      opensInBrowser: !!res.data.opensInBrowser,
    };
    document.getElementById('startPairingBtn').textContent = 'New QR';
    document.getElementById('copyPairingBtn').style.display = 'inline-flex';
    document.getElementById('cancelPairingBtn').style.display = 'inline-flex';
    renderQrCountdown();
    clearInterval(startPairing._timer);
    startPairing._timer = setInterval(renderQrCountdown, 1000);
  }

  /** Every QR is single-use: once a phone pairs, the PC closes the window. Detect that so we never show a dead QR. */
  async function pollPairingStatus() {
    const sess = state.pairingSession;
    if (!sess || sess.polling || Date.now() - sess.lastPoll < 2000) return;
    sess.polling = true;
    sess.lastPoll = Date.now();
    try {
      const res = await fetchJson('/api/pairing/status');
      if (!res.ok || state.pairingSession !== sess) return;
      sess.pendingApprovals = res.data.pendingApprovals || 0;
      if (!res.data.active || res.data.sessionId !== sess.sessionId) {
        clearInterval(startPairing._timer);
        state.pairingSession = null;
        document.getElementById('copyPairingBtn').style.display = 'none';
        document.getElementById('cancelPairingBtn').style.display = 'none';
        document.getElementById('startPairingBtn').textContent = 'Pair another phone';
        document.getElementById('qrBox').innerHTML = `<div class="q-feedback success">
          <strong>That QR code was used.</strong> Each code works for one phone only.
          To connect another phone, click <strong>Pair another phone</strong> to generate a new code.
        </div>`;
        await refreshAll();
      }
    } finally {
      sess.polling = false;
    }
  }

  function renderQrCountdown() {
    const box = document.getElementById('qrBox');
    if (!state.pairingSession || !box) return;
    const remSec = Math.max(0, Math.floor((state.pairingSession.expiresAt - Date.now()) / 1000));
    if (remSec <= 0) {
      clearInterval(startPairing._timer);
      state.pairingSession = null;
      document.getElementById('copyPairingBtn').style.display = 'none';
      document.getElementById('cancelPairingBtn').style.display = 'none';
      box.innerHTML = `<div class="q-feedback error">That pairing code expired for your security. Click <strong>New QR</strong> to generate a fresh code.</div>`;
      return;
    }
    pollPairingStatus();
    const svg = window.FreeReinQr.renderQrSvg(state.pairingSession.qrUri);
    const mins = Math.floor(remSec / 60);
    const secs = String(remSec % 60).padStart(2, '0');
    box.innerHTML = `<div class="qr-stage">
      <div>${svg}</div>
      <div><span class="pill jade">Expires in ${mins}:${secs}</span>${state.pairingSession.viaServer
        ? (state.pairingSession.opensInBrowser
          ? ' <span class="pill info" title="Phones on another network can pair through your FreeRein server. An iPhone (or any phone) camera opens this code in the browser app.">Works from anywhere · iPhone too</span>'
          : ' <span class="pill info" title="Phones on another network can pair through your FreeRein server">Works from anywhere</span>')
        : ' <span class="pill" title="Connect to a FreeRein server to pair from other networks">Same network only</span>'}</div>
      <div class="muted" style="text-align:center;">${state.pairingSession.pendingApprovals
        ? 'A phone just scanned this code. Compare the 6-digit number below and approve it.'
        : 'Open FreeRein on your phone and scan this code. Hold the phone about 20–30 cm away and keep this page at 100% zoom or larger. One code = one phone; click <strong>New QR</strong> for the next phone.'}</div>
    </div>`;
  }

  // ---- Connect to Server (self-hosted Relay) ----
  const RELAY_STATE_LABEL = {
    NotConfigured: ['Not connected', ''],
    Connecting: ['Connecting…', 'warning'],
    Connected: ['Connected', 'success'],
    Disconnected: ['Offline', 'error'],
  };

  function renderRelay() {
    const r = state.relay;
    const pill = document.getElementById('relayStatePill');
    const form = document.getElementById('relayConnectForm');
    const details = document.getElementById('relayDetails');
    if (!r || !pill || !form || !details) return;

    const [label, cls] = RELAY_STATE_LABEL[r.state] || [r.state, ''];
    pill.className = `pill ${cls}`;
    pill.textContent = label;

    const configured = r.state !== 'NotConfigured';
    form.style.display = configured ? 'none' : '';
    if (!configured) {
      details.innerHTML = '';
      return;
    }

    const since = r.connectedSince ? new Date(r.connectedSince).toLocaleString() : null;
    const problem = r.problem
      ? `<div class="q-feedback error" style="margin-top:10px;"><strong>${esc(r.problem.message)}</strong>${r.problem.hint ? `<br />${esc(r.problem.hint)}` : ''}</div>`
      : '';
    details.innerHTML = `
      <div class="muted">Server: <span class="mono">${esc(r.relayUrl || '')}</span>${r.pinned ? ' · <span title="This server uses a self-signed certificate; FreeRein trusts only its exact key">certificate pinned</span>' : ''}</div>
      ${since && r.state === 'Connected' ? `<div class="muted">Connected since ${esc(since)} · ${Number(r.activePhones || 0)} phone(s) online via server</div>` : ''}
      ${problem}
      <div class="btn-row" style="margin-top:10px;">
        <button class="btn btn-ghost" onclick="forgetRelay()" ${state.relayBusy ? 'disabled' : ''}>Disconnect from server</button>
      </div>`;
  }

  function setRelayFeedback(html) {
    const el = document.getElementById('relayFeedback');
    if (el) el.innerHTML = html;
  }

  const CLAUDE_HOOK_STATE_LABEL = {
    installed: ['Connected', 'success'],
    outdated: ['Needs update', 'warning'],
    notInstalled: ['Not connected', ''],
    unreadable: ['Settings file not readable', 'warning'],
  };

  function renderClaudeHooks() {
    const h = state.claudeHooks;
    const pill = document.getElementById('claudeHooksPill');
    const details = document.getElementById('claudeHooksDetails');
    if (!h || !pill || !details) return;

    const [label, cls] = CLAUDE_HOOK_STATE_LABEL[h.state] || [h.state, ''];
    pill.className = `pill ${cls}`;
    pill.textContent = label;

    const busy = state.claudeHooksBusy ? 'disabled' : '';
    const last = h.lastCall
      ? `<div class="muted">Last hook call: ${esc(h.lastCall.event)}${h.lastCall.toolName ? ` (${esc(h.lastCall.toolName)})` : ''} at ${esc(new Date(h.lastCall.atUtc).toLocaleTimeString())}</div>`
      : '';
    const error = h.error ? `<div class="q-feedback error" style="margin-top:10px;">${esc(h.error)}</div>` : '';
    const buttons = h.state === 'installed'
      ? `<button class="btn btn-ghost" onclick="uninstallClaudeHooks()" ${busy}>Disconnect Claude Code</button>`
      : `<button class="btn" onclick="installClaudeHooks()" ${busy}>${h.state === 'outdated' ? 'Update Claude Code connection' : 'Connect Claude Code'}</button>`
        + (h.state === 'outdated' ? ` <button class="btn btn-ghost" onclick="uninstallClaudeHooks()" ${busy}>Disconnect</button>` : '');
    details.innerHTML = `
      <div class="muted">Settings file: <span class="mono">${esc(h.settingsPath || '')}</span></div>
      ${last}
      ${error}
      <div class="btn-row" style="margin-top:10px;">${buttons}</div>`;
  }

  async function changeClaudeHooks(action) {
    if (state.claudeHooksBusy) return;
    state.claudeHooksBusy = true;
    renderClaudeHooks();
    const feedback = document.getElementById('claudeHooksFeedback');
    try {
      const res = await fetchJson(`/api/hooks/claude/${action}`, { method: 'POST' });
      const d = res.data || {};
      if (d.status) state.claudeHooks = d.status;
      if (!res.ok) {
        if (feedback) feedback.innerHTML = `<div class="q-feedback error"><strong>${esc(d.error || 'Could not change the Claude Code settings.')}</strong></div>`;
        return;
      }
      const backup = d.backupPath ? `<br />Backup of your previous settings: <span class="mono">${esc(d.backupPath)}</span>` : '';
      if (feedback) {
        feedback.innerHTML = action === 'install'
          ? `<div class="q-feedback success">Claude Code is connected. New and running sessions pick this up automatically.${backup}</div>`
          : `<div class="q-feedback success">Claude Code is disconnected. Questions and approvals stay in VS Code.${backup}</div>`;
      }
      showToast(action === 'install' ? 'Claude Code connected' : 'Claude Code disconnected');
    } finally {
      state.claudeHooksBusy = false;
      renderClaudeHooks();
    }
  }

  function installClaudeHooks() { return changeClaudeHooks('install'); }

  // ---- Codex approvals hook (Phase 11C-6) ----

  function renderCodexHooks() {
    const h = state.codexHooks;
    const pill = document.getElementById('codexHooksPill');
    const details = document.getElementById('codexHooksDetails');
    if (!h || !pill || !details) return;

    const [label, cls] = CLAUDE_HOOK_STATE_LABEL[h.state] || [h.state, ''];
    pill.className = `pill ${cls}`;
    pill.textContent = label;

    const busy = state.codexHooksBusy ? 'disabled' : '';
    const last = h.lastCall
      ? `<div class="muted">Last Codex hook call: ${h.lastCall.toolName ? esc(h.lastCall.toolName) : esc(h.lastCall.event)} at ${esc(new Date(h.lastCall.atUtc).toLocaleTimeString())}</div>`
      : (h.state === 'installed' ? '<div class="muted">No Codex hook call yet. If Codex asks for approval and nothing appears here, trust the hook in Codex first.</div>' : '');
    const error = h.error ? `<div class="q-feedback error" style="margin-top:10px;">${esc(h.error)}</div>` : '';
    const buttons = h.state === 'installed'
      ? `<button class="btn btn-ghost" onclick="changeCodexHooks('uninstall')" ${busy}>Disconnect Codex</button>`
      : `<button class="btn" onclick="changeCodexHooks('install')" ${busy}>${h.state === 'outdated' ? 'Update Codex connection' : 'Connect Codex'}</button>`
        + (h.state === 'outdated' ? ` <button class="btn btn-ghost" onclick="changeCodexHooks('uninstall')" ${busy}>Disconnect</button>` : '');
    details.innerHTML = `
      <div class="muted">Hooks file: <span class="mono">${esc(h.hooksPath || '')}</span></div>
      ${last}
      ${error}
      <div class="btn-row" style="margin-top:10px;">${buttons}</div>`;
  }

  async function changeCodexHooks(action) {
    if (state.codexHooksBusy) return;
    state.codexHooksBusy = true;
    renderCodexHooks();
    const feedback = document.getElementById('codexHooksFeedback');
    try {
      const res = await fetchJson(`/api/hooks/codex/${action}`, { method: 'POST' });
      const d = res.data || {};
      if (d.status) state.codexHooks = d.status;
      if (!res.ok) {
        if (feedback) feedback.innerHTML = `<div class="q-feedback error"><strong>${esc(d.error || 'Could not change the Codex hooks.')}</strong></div>`;
        return;
      }
      const backup = d.backupPath ? `<br />Backup of your previous hooks file: <span class="mono">${esc(d.backupPath)}</span>` : '';
      if (feedback) {
        feedback.innerHTML = action === 'install'
          ? `<div class="q-feedback success">Codex is connected. One more step in Codex: open <span class="mono">/hooks</span> (CLI) or Settings &gt; Hooks (app) and trust the FreeRein hook. Until then Codex skips it and asks as usual.${backup}</div>`
          : `<div class="q-feedback success">Codex is disconnected. Approvals stay in Codex.${backup}</div>`;
      }
      showToast(action === 'install' ? 'Codex connected: trust the hook in Codex' : 'Codex disconnected');
    } finally {
      state.codexHooksBusy = false;
      renderCodexHooks();
    }
  }

  // ---- Away switch and "Claude is waiting" panel (Phase 11C-3) ----

  // A value for an inline handler: a JSON string literal, entity-escaped for the attribute.
  function jsArg(value) { return esc(JSON.stringify(String(value))); }

  function renderClaudeAway() {
    const a = state.claudeAway;
    const el = document.getElementById('claudeAwayDetails');
    if (!a || !el) return;
    // Rebuild only on change, so a wait being typed is not wiped by the 3-second refresh.
    const signature = JSON.stringify([a, !!state.claudeAwayBusy, state.claudeHooks && state.claudeHooks.state]);
    if (signature === state.claudeAwaySignature) return;
    state.claudeAwaySignature = signature;
    const busy = state.claudeAwayBusy ? 'disabled' : '';
    const outdated = state.claudeHooks && state.claudeHooks.state === 'outdated'
      ? '<div class="q-feedback info">The wait changed: click "Update Claude Code connection" so Claude Code uses it.</div>'
      : '';
    el.innerHTML = `
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <strong>I'm away</strong>
        <span class="pill ${a.away ? 'coral' : ''}">${a.away ? 'On: questions go to your phone and this dashboard' : 'Off: VS Code asks as usual'}</span>
        <button class="btn ${a.away ? 'btn-ghost' : ''}" onclick="setClaudeAway({ away: ${a.away ? 'false' : 'true'} })" ${busy}>${a.away ? "I'm back" : "I'm away"}</button>
      </div>
      <div class="btn-row" style="margin-top:10px;align-items:center;flex-wrap:wrap;">
        <label for="claudeWaitMinutes">Wait for an answer</label>
        <input id="claudeWaitMinutes" type="number" min="${a.minWaitMinutes}" max="${a.maxWaitMinutes}" value="${a.waitMinutes}" style="width:80px;" ${busy} />
        <span class="muted">minutes, then Claude is told the question is still open and asks again on your next message.</span>
        <button class="btn btn-ghost btn-sm" onclick="saveClaudeWait()" ${busy}>Save</button>
      </div>
      <label style="display:flex;align-items:center;gap:8px;margin-top:10px;">
        <input type="checkbox" ${a.pcNotifications ? 'checked' : ''} onchange="setClaudeAway({ pcNotifications: this.checked })" ${busy} />
        Show a Windows notification on this PC when Claude asks while I'm away
      </label>
      ${outdated}`;
  }

  async function setClaudeAway(change) {
    if (state.claudeAwayBusy) return;
    state.claudeAwayBusy = true;
    renderClaudeAway();
    try {
      const res = await fetchJson('/api/hooks/claude/away', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(change),
      });
      if (res.ok) state.claudeAway = res.data;
      else showToast('Could not save the change');
    } finally {
      state.claudeAwayBusy = false;
      await refreshAll();
    }
  }

  function saveClaudeWait() {
    const input = document.getElementById('claudeWaitMinutes');
    const minutes = parseInt(input && input.value, 10);
    if (!Number.isFinite(minutes)) return;
    return setClaudeAway({ waitMinutes: minutes });
  }

  // Drafts survive the 3-second refresh; the panel is only rebuilt when the questions or a draft change.
  state.cqDrafts = state.cqDrafts || {};
  state.cqTabs = state.cqTabs || {};
  state.cqFeedback = state.cqFeedback || {};

  function cqDraft(questionId) {
    if (!state.cqDrafts[questionId]) state.cqDrafts[questionId] = { selected: [], other: false, text: '' };
    return state.cqDrafts[questionId];
  }

  function renderClaudeQuestions(force) {
    const card = document.getElementById('claude-questions');
    const list = document.getElementById('claudeQuestionsList');
    const pill = document.getElementById('claudeQuestionsPill');
    if (!card || !list) return;
    const sets = state.claudeQuestions || [];
    const approvals = state.claudeApprovals || [];
    const signature = JSON.stringify([sets.map(s => [s.setId, s.questions.map(q => q.status)]), approvals.map(a => a.requestId)]);
    if (!force && signature === state.cqSignature) return;
    state.cqSignature = signature;

    if (sets.length === 0 && approvals.length === 0) {
      card.style.display = 'none';
      list.innerHTML = '';
      return;
    }
    card.style.display = '';
    const open = sets.reduce((n, s) => n + s.questions.filter(q => q.status === 'pending').length, 0) + approvals.length;
    if (pill) pill.textContent = `${open} open`;

    list.innerHTML = approvals.map(renderClaudeApproval).join('') + sets.map(set => {
      const tabIdx = Math.min(state.cqTabs[set.setId] || 0, set.questions.length - 1);
      const tabs = set.questions.length > 1
        ? `<div class="question-tablist" role="tablist">${set.questions.map((q, i) => `
            <button class="q-tab" role="tab" aria-selected="${i === tabIdx}" onclick="selectClaudeTab(${jsArg(set.setId)}, ${i})">
              <span class="q-dot ${esc(q.status)}"></span>${esc(q.tabLabel)}
            </button>`).join('')}</div>`
        : '';
      const q = set.questions[tabIdx];
      const until = new Date(set.waitsUntil).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      return `
        <div style="padding:12px 0;border-top:1px solid var(--border);">
          <div class="muted" style="margin-bottom:8px;">Workspace <strong>${esc(set.projectId)}</strong> · waits until ${esc(until)}</div>
          ${tabs}
          ${renderClaudeQuestion(q)}
          <div class="btn-row" style="margin-top:10px;">
            <button class="btn btn-ghost btn-sm" onclick="releaseClaudeQuestions(${jsArg(set.setId)})">Answer in VS Code instead</button>
          </div>
        </div>`;
    }).join('');
  }

  function renderClaudeApproval(a) {
    const until = new Date(a.waitsUntil).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const id = jsArg(a.requestId);
    return `
      <div style="padding:12px 0;border-top:1px solid var(--border);">
        <div class="muted" style="margin-bottom:8px;">Workspace <strong>${esc(a.projectId)}</strong> · waits until ${esc(until)}, then it is denied</div>
        <p class="q-prompt">${a.agent === 'Codex' ? 'Codex' : 'Claude'} wants to use <span class="mono">${esc(a.tool)}</span></p>
        <pre class="mono" style="white-space:pre-wrap;max-height:240px;overflow:auto;background:var(--bg-main);border:1px solid var(--border);border-radius:var(--radius-md);padding:10px;">${esc(a.summary)}</pre>
        <div class="btn-row" style="margin-top:10px;">
          <button class="btn" onclick="decideClaudeApproval(${id}, 'allow')">Allow once</button>
          <button class="btn btn-ghost" onclick="decideClaudeApproval(${id}, 'deny')">Deny</button>
          <button class="btn btn-ghost btn-sm" onclick="releaseClaudeApproval(${id})">Decide in VS Code instead</button>
        </div>
      </div>`;
  }

  async function decideClaudeApproval(requestId, decision) {
    const a = (state.claudeApprovals || []).find(x => x.requestId === requestId);
    const who = a && a.agent === 'Codex' ? 'Codex' : 'Claude';
    if (decision === 'allow' && !window.confirm(`Allow ${who} to run ${a ? a.tool : 'this tool'} once?`)) return;
    const res = await fetchJson(`/api/hooks/claude/approvals/${encodeURIComponent(requestId)}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision }),
    });
    showToast(res.ok ? (decision === 'allow' ? 'Allowed once' : 'Denied') : ((res.data && res.data.error) || 'Could not send the decision'));
    await refreshAll();
  }

  async function releaseClaudeApproval(requestId) {
    const res = await fetchJson(`/api/hooks/claude/approvals/${encodeURIComponent(requestId)}/release`, { method: 'POST' });
    showToast(res.ok ? 'Moved to VS Code: decide it there' : ((res.data && res.data.error) || 'Could not move the approval'));
    await refreshAll();
  }

  function renderClaudeQuestion(q) {
    const qid = esc(q.questionId);
    const qa = jsArg(q.questionId);
    if (q.status !== 'pending') {
      return `<p class="q-prompt">${esc(q.prompt)}</p><div class="q-feedback success">Answered${q.answeredSummary ? `: ${esc(q.answeredSummary)}` : ''}</div>`;
    }
    const d = cqDraft(q.questionId);
    const multi = q.inputMode === 'multiple';
    const type = multi ? 'checkbox' : 'radio';
    const options = q.options.map(o => {
      const sel = d.selected.includes(o.id);
      return `
        <label class="q-option ${o.isRecommended ? 'recommended' : ''} ${sel ? 'selected' : ''}">
          <input type="${type}" name="cq-${qid}" ${sel ? 'checked' : ''} onchange="toggleClaudeOption(${qa}, ${jsArg(o.id)}, ${multi})" />
          <div class="q-option-main">
            <div class="q-option-head">${esc(o.label)}${o.isRecommended ? ' <span class="pill jade">Recommended</span>' : ''}</div>
            ${o.description ? `<div class="q-option-desc">${esc(o.description)}</div>` : ''}
          </div>
        </label>`;
    }).join('');
    const other = q.allowOther ? `
        <label class="q-option ${d.other ? 'selected' : ''}">
          <input type="${type}" name="cq-${qid}" ${d.other ? 'checked' : ''} onchange="toggleClaudeOther(${qa}, ${multi})" />
          <div class="q-option-main"><div class="q-option-head">${esc(q.otherLabel || 'Other')}</div>
            ${d.other ? `<div class="q-other-box"><input type="text" style="width:100%;" placeholder="Type your answer" value="${esc(d.text)}" oninput="setClaudeOtherText(${qa}, this.value)" /></div>` : ''}
          </div>
        </label>` : '';
    const fb = state.cqFeedback[q.questionId];
    return `
      <p class="q-prompt">${esc(q.prompt)}</p>
      <div class="muted">${multi ? 'Choose one or more.' : 'Choose one.'}</div>
      <div class="q-options">${options}${other}</div>
      <button class="btn" onclick="submitClaudeAnswer(${qa})">Send answer</button>
      ${fb ? `<div class="q-feedback ${fb.ok ? 'success' : 'error'}">${esc(fb.text)}</div>` : ''}`;
  }

  function selectClaudeTab(setId, idx) { state.cqTabs[setId] = idx; renderClaudeQuestions(true); }

  function toggleClaudeOption(questionId, optionId, multi) {
    const d = cqDraft(questionId);
    if (multi) {
      d.selected = d.selected.includes(optionId) ? d.selected.filter(x => x !== optionId) : [...d.selected, optionId];
    } else {
      d.selected = [optionId];
      d.other = false;
    }
    renderClaudeQuestions(true);
  }

  function toggleClaudeOther(questionId, multi) {
    const d = cqDraft(questionId);
    d.other = multi ? !d.other : true;
    if (!multi) d.selected = [];
    renderClaudeQuestions(true);
  }

  function setClaudeOtherText(questionId, text) { cqDraft(questionId).text = text; }

  async function submitClaudeAnswer(questionId) {
    const d = cqDraft(questionId);
    if (d.selected.length === 0 && !(d.other && d.text.trim())) {
      state.cqFeedback[questionId] = { ok: false, text: 'Choose an option or type your answer.' };
      renderClaudeQuestions(true);
      return;
    }
    const res = await fetchJson(`/api/questions/${encodeURIComponent(questionId)}/answer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ selectedOptionIds: d.selected, otherSelected: d.other, customText: d.other ? d.text : null }),
    });
    state.cqFeedback[questionId] = res.ok
      ? { ok: true, text: 'Sent to Claude.' }
      : { ok: false, text: (res.data && res.data.error) || 'Could not send the answer.' };
    if (res.ok) delete state.cqDrafts[questionId];
    await refreshAll();
    renderClaudeQuestions(true);
  }

  async function releaseClaudeQuestions(setId) {
    const res = await fetchJson(`/api/hooks/claude/questions/${encodeURIComponent(setId)}/release`, { method: 'POST' });
    showToast(res.ok ? 'Moved to VS Code: answer it there' : ((res.data && res.data.error) || 'Could not move the question'));
    await refreshAll();
  }

  async function uninstallClaudeHooks() {
    if (!window.confirm('Disconnect Claude Code? Its questions and tool approvals will only be asked in VS Code again.')) return;
    return changeClaudeHooks('uninstall');
  }

  async function connectRelay() {
    if (state.relayBusy) return;
    const input = document.getElementById('relayLinkInput');
    const link = (input && input.value || '').trim();
    if (!link) {
      setRelayFeedback('<div class="q-feedback error">Paste the <code>freerein+server://</code> link that the server install printed.</div>');
      return;
    }
    state.relayBusy = true;
    const btn = document.getElementById('relayConnectBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Connecting…'; }
    setRelayFeedback('');
    try {
      const res = await fetchJson('/api/relay/connect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ link }),
      });
      if (!res.ok) {
        const d = res.data || {};
        setRelayFeedback(`<div class="q-feedback error"><strong>${esc(d.error || 'Could not connect to the server.')}</strong>${d.hint ? `<br />${esc(d.hint)}` : ''}</div>`);
        return;
      }
      if (input) input.value = '';
      state.relay = res.data;
      setRelayFeedback('<div class="q-feedback success">Connected. New pairing QR codes now work from any network.</div>');
      showToast('Connected to your FreeRein server');
    } finally {
      state.relayBusy = false;
      if (btn) { btn.disabled = false; btn.textContent = 'Connect'; }
      renderRelay();
    }
  }

  async function forgetRelay() {
    if (state.relayBusy) return;
    if (!window.confirm('Disconnect from this server? Phones on other networks will stop reaching this PC until you connect again with a new server link. Phones on your local network keep working.')) return;
    state.relayBusy = true;
    try {
      const res = await fetchJson('/api/relay/forget', { method: 'POST' });
      if (res.ok) state.relay = res.data;
      setRelayFeedback(res.ok ? '' : '<div class="q-feedback error">Could not disconnect. Please try again.</div>');
    } finally {
      state.relayBusy = false;
      renderRelay();
    }
  }

  async function copyPairingLink() {
    if (!state.pairingSession) return;
    try {
      await navigator.clipboard.writeText(state.pairingSession.qrUri);
      showToast('One-time pairing link copied (expires in under 2 minutes)');
    } catch {
      showToast('Could not copy pairing link');
    }
  }

  async function cancelPairing() {
    clearInterval(startPairing._timer);
    state.pairingSession = null;
    await fetchJson('/api/pairing/cancel', { method: 'POST' });
    document.getElementById('qrBox').innerHTML = '';
    document.getElementById('copyPairingBtn').style.display = 'none';
    document.getElementById('cancelPairingBtn').style.display = 'none';
    document.getElementById('startPairingBtn').textContent = 'Show Pairing QR';
    showToast('Pairing window cancelled');
  }

  async function resolveSas(requestId, approved) {
    await fetchJson(`/api/pairing/sas/${encodeURIComponent(requestId)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ approved }),
    });
    showToast(approved ? 'Phone pairing approved! Set workspace access on the right.' : 'Pairing rejected');
    await refreshAll();
  }

  function renderDevicesAndPolicy() {
    const sasBox = document.getElementById('sasBox');
    if (sasBox) {
      sasBox.innerHTML = state.sasList.map(s => `
        <div class="sas-card">
          <div><strong>Verify 6-digit code with ${esc(s.peerDisplayName)} (${esc(s.peerPlatform)})</strong></div>
          <div class="sas-digits">${esc(s.sasCode)}</div>
          <div class="muted">Confirm this exact code appears on your phone before approving.</div>
          <div class="btn-row" style="margin-top:10px;">
            <button class="btn" onclick="resolveSas('${esc(s.requestId)}', true)">Codes Match — Approve</button>
            <button class="btn btn-danger" onclick="resolveSas('${esc(s.requestId)}', false)">Reject</button>
          </div>
        </div>
      `).join('');
    }

    const pairsBody = document.getElementById('pairsBody');
    const policyMap = new Map(state.policies.map(p => [p.peerDeviceId, p]));
    if (pairsBody) {
      if (state.pairs.length === 0) {
        pairsBody.innerHTML = `<tr><td colspan="5" class="muted">No phones paired yet. Click "Show Pairing QR" above to connect your first device.</td></tr>`;
      } else {
        pairsBody.innerHTML = state.pairs.map(p => {
          const status = p.revoked
            ? '<span class="pill error">Revoked</span>'
            : (p.connected ? '<span class="pill success">Connected</span>' : '<span class="pill">Paired (offline)</span>');
          const pol = policyMap.get(p.deviceId);
          const access = p.revoked
            ? '—'
            : (pol ? `${(pol.allowedProjects || []).length} workspace(s)` : '<span class="pill warning">Needs access setup</span>');
          const actions = p.revoked
            ? '—'
            : `<div class="btn-row">
                <button class="btn btn-secondary btn-sm" onclick="editDevicePolicy('${esc(p.deviceId)}')">Edit Access</button>
                <button class="btn btn-danger btn-sm" onclick="revokePair('${esc(p.deviceId)}')">Revoke</button>
              </div>`;
          return `<tr>
            <td><strong>${esc(p.displayName)}</strong><div class="mono muted">${esc(p.deviceId)}</div></td>
            <td>${esc(p.platform)}</td>
            <td>${status}</td>
            <td>${access}</td>
            <td>${actions}</td>
          </tr>`;
        }).join('');
      }
    }

    const sel = document.getElementById('polDeviceSelect');
    if (sel) {
      const prev = sel.value;
      const activePairs = state.pairs.filter(p => !p.revoked);
      sel.innerHTML = `<option value="">Select a paired phone…</option>` + activePairs.map(p =>
        `<option value="${esc(p.deviceId)}">${esc(p.displayName)} (${esc(p.deviceId.slice(0, 8))}…)</option>`
      ).join('');
      if (prev && activePairs.some(p => p.deviceId === prev)) {
        sel.value = prev;
      }
    }

    const projBox = document.getElementById('polProjectCheckboxes');
    const projSig = state.projects.map(p => p.projectId).join('|');
    if (projBox && projBox.dataset.sig !== projSig) {
      projBox.dataset.sig = projSig;
      if (state.projects.length === 0) {
        projBox.innerHTML = `<span class="muted">No workspaces registered yet. Add one in Workspaces &amp; Agents.</span>`;
      } else {
        projBox.innerHTML = state.projects.map(p => `
          <label class="check-row">
            <input type="checkbox" class="pol-proj-cb" value="${esc(p.projectId)}" />
            <span><strong>${esc(p.displayName || p.projectId)}</strong> <span class="muted">(${esc(p.projectId)})</span></span>
          </label>
        `).join('');
      }
    }
  }

  function editDevicePolicy(deviceId) {
    const sel = document.getElementById('polDeviceSelect');
    const man = document.getElementById('polDeviceManual');
    if (sel) sel.value = deviceId;
    if (man) man.value = deviceId;
    loadSelectedDevicePolicy();
    sel?.focus();
  }

  function loadSelectedDevicePolicy() {
    const id = document.getElementById('polDeviceSelect')?.value || '';
    const man = document.getElementById('polDeviceManual');
    if (man && id) man.value = id;
    const pol = state.policies.find(p => p.peerDeviceId === id);
    const allowed = new Set(pol?.allowedProjects || []);
    document.querySelectorAll('.pol-proj-cb').forEach(cb => {
      cb.checked = allowed.has(cb.value);
    });
    if (pol) {
      document.getElementById('polStart').checked = Boolean(pol.mayStartAgents);
      document.getElementById('polStop').checked = Boolean(pol.mayStopAgents);
      document.getElementById('polPrompt').checked = Boolean(pol.maySendPrompts);
      document.getElementById('polPerm').checked = Boolean(pol.mayApprovePermissions);
      document.getElementById('polRead').checked = Boolean(pol.mayReadSessions);
    }
  }

  async function savePolicy() {
    const id = (document.getElementById('polDeviceManual')?.value || document.getElementById('polDeviceSelect')?.value || '').trim();
    const statusEl = document.getElementById('polStatus');
    if (!id) {
      if (statusEl) statusEl.textContent = 'Select a paired phone first.';
      return;
    }
    const allowedProjects = Array.from(document.querySelectorAll('.pol-proj-cb:checked')).map(cb => cb.value);
    const res = await fetchJson(`/api/policies/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        allowedProjects,
        mayStartAgents: document.getElementById('polStart').checked,
        mayStopAgents: document.getElementById('polStop').checked,
        maySendPrompts: document.getElementById('polPrompt').checked,
        mayApprovePermissions: document.getElementById('polPerm').checked,
        mayReadSessions: document.getElementById('polRead').checked,
      }),
    });
    if (res.ok) {
      if (statusEl) statusEl.textContent = 'Access permissions saved.';
      showToast('Device permissions updated');
      await refreshAll();
    } else if (statusEl) {
      statusEl.textContent = 'Could not save permissions.';
    }
  }

  async function revokePair(deviceId) {
    if (!window.confirm('Revoke this phone? It will be disconnected immediately and must pair again to reconnect.')) return;
    await fetchJson(`/api/pairs/${encodeURIComponent(deviceId)}/revoke`, { method: 'POST' });
    showToast('Device access revoked');
    await refreshAll();
  }

  /* ---------------- WORKSPACES & BRIDGE PROVIDERS ---------------- */

  function renderProjectsAndProviders() {
    const tbody = document.getElementById('projTableBody');
    if (tbody) {
      if (state.projects.length === 0) {
        tbody.innerHTML = `<tr><td colspan="3" class="muted">No workspace folders registered yet. Add one above so FreeRein can bridge its chats to your phone.</td></tr>`;
      } else {
        tbody.innerHTML = state.projects.map(p => `
          <tr>
            <td><strong>${esc(p.displayName || p.projectId)}</strong><div class="mono muted">${esc(p.projectId)}</div></td>
            <td class="mono">${esc(p.workingDirectory)}</td>
            <td><button class="btn btn-secondary btn-sm" onclick="removeProject('${esc(p.projectId)}')">Remove</button></td>
          </tr>
        `).join('');
      }
    }

    const matrix = document.getElementById('providersMatrixBody');
    if (matrix) {
      const check = v => v ? '<span class="pill success">Yes</span>' : '<span class="pill">No</span>';
      const rows = [...state.bridgeProviders];

      matrix.innerHTML = rows.map(p => `
        <tr>
          <td>
            <strong>${esc(p.displayName)}</strong>
            <div class="mono muted">${esc(p.providerId)}</div>
          </td>
          <td>
            <span class="pill ${p.isAvailable ? 'success' : 'warning'}">
              ${p.isAvailable ? 'Ready' : (p.supportsDiscovery ? 'Not detected' : 'Planned')}
            </span>
          </td>
          <td>${check(p.supportsDiscovery)}</td>
          <td>${check(p.supportsLiveTail)}</td>
          <td>${check(p.supportsResume)}</td>
          <td>${check(p.supportsCreate)}</td>
          <td class="muted" style="max-width:280px;">${esc(p.limitationsNote || '—')}</td>
        </tr>
      `).join('');
    }
  }

  async function saveProject() {
    const id = document.getElementById('projId').value.trim();
    const displayName = document.getElementById('projName').value.trim();
    const workingDirectory = document.getElementById('projPath').value.trim();
    const statusEl = document.getElementById('projStatus');
    if (!id || !workingDirectory) {
      if (statusEl) statusEl.textContent = 'Enter both a workspace ID and a local folder path.';
      return;
    }
    const res = await fetchJson(`/api/projects/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workingDirectory, displayName: displayName || null }),
    });
    if (res.ok) {
      document.getElementById('projId').value = '';
      document.getElementById('projName').value = '';
      document.getElementById('projPath').value = '';
      if (statusEl) statusEl.textContent = 'Workspace added.';
      showToast(`Added workspace "${id}"`);
      await refreshAll();
    } else if (statusEl) {
      statusEl.textContent = (res.data && res.data.error) || 'Could not add workspace.';
    }
  }

  async function removeProject(projectId) {
    await fetchJson(`/api/projects/${encodeURIComponent(projectId)}`, { method: 'DELETE' });
    showToast(`Removed workspace "${projectId}"`);
    await refreshAll();
  }

  /* ---------------- CONNECTIVITY & DIAGNOSTICS ---------------- */

  function renderConnectivity() {
    const diag = state.diag;
    if (!diag) return;

    const cardsEl = document.getElementById('connectivityModeCards');
    const hintsEl = document.getElementById('connectivityHints');
    const techEl = document.getElementById('techDetailsBox');

    const privateList = diag.privateNetworks || [];
    const usablePrivate = privateList.filter(p => p.state === 'Usable');
    const lanReady = diag.hasUsableLan;

    if (cardsEl) {
      cardsEl.innerHTML = `
        <article class="card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <h3 style="margin:0;">Local Wi-Fi (Mode A)</h3>
            <span class="pill ${lanReady ? 'success' : 'warning'}">${lanReady ? 'Ready' : 'Not detected'}</span>
          </div>
          <p class="muted" style="margin:8px 0 0;">
            ${lanReady
              ? `Best when your phone and PC are on the same home or office Wi-Fi. Auto-discovery is ${diag.mdnsActive ? 'active' : 'standby'}.`
              : 'Connect this computer to Wi-Fi or Ethernet for zero-configuration local access.'}
          </p>
        </article>
        <article class="card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <h3 style="margin:0;">Private Network (Mode B)</h3>
            <span class="pill ${usablePrivate.length > 0 ? 'success' : ''}">${usablePrivate.length > 0 ? 'Detected' : 'Optional'}</span>
          </div>
          <p class="muted" style="margin:8px 0 0;">
            ${usablePrivate.length > 0
              ? `Detected ${esc(usablePrivate.map(p => p.kind).join(', '))}. Your phone can connect away from home over your private tunnel.`
              : 'Optional: works automatically with Tailscale, WireGuard, or ZeroTier when installed. Not needed for same-Wi-Fi use.'}
          </p>
        </article>
        <article class="card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <h3 style="margin:0;">Self-Hosted Relay (Mode C)</h3>
            <span class="pill ${diag.relayConfigured ? 'info' : ''}">${diag.relayConfigured ? esc(diag.relayState) : 'Not configured'}</span>
          </div>
          <p class="muted" style="margin:8px 0 0;">
            ${diag.relayConfigured
              ? 'Encrypted blind relay configured for connecting over cellular or strict firewalls.'
              : 'Optional: deploy your own Docker Relay container if you want cellular access without a VPN. FreeRein never uses a mandatory cloud.'}
          </p>
        </article>
      `;
    }

    if (hintsEl) {
      const hints = diag.firewallHints || [];
      if (hints.length === 0) {
        hintsEl.innerHTML = `<div class="q-feedback success">Everything looks healthy! Your computer is listening for paired phones.</div>`;
      } else {
        hintsEl.innerHTML = hints.map(h => `
          <div class="q-feedback ${h.code.includes('FIREWALL') ? 'error' : 'info'}" style="margin-bottom:8px;">
            <div><strong>${esc(h.title)}</strong></div>
            <div style="font-weight:400;margin-top:2px;">${esc(h.message)}</div>
            ${h.suggestedAction ? `<div style="font-weight:600;margin-top:4px;">Suggested next step: ${esc(h.suggestedAction)}</div>` : ''}
          </div>
        `).join('');
      }
    }

    if (techEl) {
      const fwRows = (diag.boundFirewall || []).map(b => `
        <div style="margin-bottom:8px;">
          <span class="mono"><strong>${esc(b.endpoint)}</strong></span> (${esc(b.interfaceName || b.adapterKind || 'local')}) —
          <span class="pill ${b.firewallStatus === 'Allowed' ? 'success' : 'warning'}">${esc(b.firewallStatus || 'Unknown')}</span>
          <div class="muted">${esc(b.firewallSummary || '')}</div>
          ${b.optionA ? `<div class="ev-cmd" style="margin-top:4px;">${esc(b.optionA)}</div>` : ''}
        </div>
      `).join('');

      techEl.innerHTML = `
        <div style="margin-bottom:6px;"><strong>Computer Device ID:</strong> <span class="mono">${esc(diag.deviceId)}</span></div>
        <div style="margin-bottom:6px;"><strong>Security Fingerprint:</strong> <span class="mono">${esc(diag.fingerprint)}</span></div>
        <div style="margin-bottom:10px;"><strong>Listening Endpoints:</strong> <span class="mono">${esc((diag.listeningEndpoints || []).join(', ') || 'none')}</span></div>
        ${fwRows || '<div class="muted">No bound firewall diagnostics available.</div>'}
      `;
    }
  }

  async function runSelfTest() {
    const out = document.getElementById('selfTestResults');
    if (out) out.innerHTML = '<div class="muted">Running local reachability self-test…</div>';
    const res = await fetchJson('/api/diagnostics/selftest', { method: 'POST' });
    if (!res.ok || !out) return;
    const rows = res.data || [];
    if (rows.length === 0) {
      out.innerHTML = '<div class="q-feedback info">No network endpoints were available to probe.</div>';
      return;
    }
    out.innerHTML = rows.map(r => `
      <div class="q-feedback ${r.reachable ? 'success' : 'error'}" style="margin-bottom:6px;">
        ${r.reachable ? '✓ Reachable' : '✕ Blocked/Unreachable'} — <span class="mono">${esc(r.endpoint)}</span> (${esc(r.elapsedMs)} ms)
        ${r.error ? ` · ${esc(r.error)}` : ''}
      </div>
    `).join('');
  }

  async function copySupportDiagnostics() {
    const res = await fetchJson('/api/diagnostics/export');
    if (!res.ok) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(res.data, null, 2));
      showToast('Sanitized diagnostics copied (no secrets or prompts included)');
    } catch {
      showToast('Could not copy diagnostics');
    }
  }

  /* ---------------- SETTINGS & AUDIT ---------------- */

  async function loadNotificationPrefs() {
    const res = await fetchJson('/api/notifications/preferences');
    if (!res.ok || !res.data) return;
    document.getElementById('notifQuestion').checked = Boolean(res.data.notifyOnQuestion);
    document.getElementById('notifApproval').checked = Boolean(res.data.notifyOnApproval);
    document.getElementById('notifComplete').checked = Boolean(res.data.notifyOnCompletion);
    document.getElementById('notifError').checked = Boolean(res.data.notifyOnError);
    document.getElementById('notifDisconnect').checked = Boolean(res.data.notifyOnDisconnect);
    document.getElementById('notifHideSensitive').checked = Boolean(res.data.hideSensitiveContent);
  }

  async function saveNotificationPrefs() {
    const res = await fetchJson('/api/notifications/preferences', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        notifyOnQuestion: document.getElementById('notifQuestion').checked,
        notifyOnApproval: document.getElementById('notifApproval').checked,
        notifyOnCompletion: document.getElementById('notifComplete').checked,
        notifyOnError: document.getElementById('notifError').checked,
        notifyOnDisconnect: document.getElementById('notifDisconnect').checked,
        hideSensitiveContent: document.getElementById('notifHideSensitive').checked,
        unansweredReminderSeconds: 120,
      }),
    });
    const el = document.getElementById('notifStatus');
    if (el) el.textContent = res.ok ? 'Notification preferences saved.' : 'Failed to save preferences.';
    if (res.ok) showToast('Preferences saved');
  }

  function renderAudit() {
    const body = document.getElementById('auditBody');
    if (!body) return;
    if (state.audit.length === 0) {
      body.innerHTML = '<tr><td colspan="6" class="muted">No remote actions recorded yet.</td></tr>';
      return;
    }
    body.innerHTML = state.audit.slice().reverse().map(e => {
      const ok = e.outcome === 1 || e.outcome === 'Handled';
      return `<tr>
        <td class="mono">${esc(formatTime(e.timestampUtc))}</td>
        <td class="mono">${esc((e.peerDeviceId || '').slice(0, 12))}</td>
        <td><strong>${esc(e.kind)}</strong></td>
        <td>${esc(e.projectId || '—')}</td>
        <td><span class="pill ${ok ? 'success' : 'error'}">${ok ? 'Allowed' : 'Blocked'}</span></td>
        <td class="muted">${esc(e.reason || '—')}</td>
      </tr>`;
    }).join('');
  }

  document.addEventListener('DOMContentLoaded', () => {
    loadNotificationPrefs();
    refreshAll();
    setInterval(refreshAll, 3000);
  });

  // Expose handlers for inline HTML attributes
  Object.assign(window, {
    switchView,
    dismissOnboarding,
    refreshAll,
    renderBridgedSessions,
    linkSessionToFolder,
    startPairing,
    copyPairingLink,
    cancelPairing,
    connectRelay,
    forgetRelay,
    installClaudeHooks,
    uninstallClaudeHooks,
    changeCodexHooks,
    setClaudeAway,
    saveClaudeWait,
    selectClaudeTab,
    toggleClaudeOption,
    toggleClaudeOther,
    setClaudeOtherText,
    submitClaudeAnswer,
    releaseClaudeQuestions,
    decideClaudeApproval,
    releaseClaudeApproval,
    resolveSas,
    editDevicePolicy,
    loadSelectedDevicePolicy,
    savePolicy,
    revokePair,
    runSelfTest,
    copySupportDiagnostics,
    saveProject,
    removeProject,
    saveNotificationPrefs,
  });
})();

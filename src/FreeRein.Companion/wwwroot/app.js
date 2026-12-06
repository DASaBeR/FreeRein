(() => {
  'use strict';

  const state = {
    view: 'workspace',
    diag: null,
    pairs: [],
    policies: [],
    projects: [],
    sessions: [],
    questions: [],
    permissions: [],
    sasList: [],
    audit: [],
    selectedSessionId: null,
    activeQuestionId: null,
    knownQuestionIds: new Set(),
    hasNewUnseenQuestion: false,
    questionDrafts: new Map(), // questionId -> { selectedOptionIds: [], otherSelected: false, customText: '', submitting: false, submissionId: null, feedback: null, feedbackTone: 'info' }
    activityEvents: [],
    rawOutput: '',
    showRaw: false,
    autoScrollPinned: true,
    pairingSession: null, // { qrUri, expiresAt, timer }
    onboardingDismissed: false,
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

  function getDraft(questionId) {
    if (!state.questionDrafts.has(questionId)) {
      state.questionDrafts.set(questionId, {
        selectedOptionIds: [],
        otherSelected: false,
        customText: '',
        submitting: false,
        submissionId: null,
        feedback: null,
        feedbackTone: 'info',
      });
    }
    return state.questionDrafts.get(questionId);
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

  function renderAnsiHtml(text) {
    const raw = String(text ?? '');
    const regex = /\u001b\[([0-9;]*)m/g;
    let tone = '';
    let bold = false;
    let last = 0;
    let out = '';
    for (const m of raw.matchAll(regex)) {
      const idx = m.index ?? 0;
      if (idx > last) {
        const chunk = esc(raw.slice(last, idx));
        const cls = [tone, bold ? 'ansi-bold' : ''].filter(Boolean).join(' ');
        out += cls ? `<span class="${cls}">${chunk}</span>` : chunk;
      }
      const codes = (m[1] || '0').split(';').map(s => (s === '' ? 0 : parseInt(s, 10)));
      for (const c of codes) {
        if (c === 0) { tone = ''; bold = false; }
        else if (c === 1) bold = true;
        else if (c === 2 || c === 90) tone = 'ansi-muted';
        else if (c === 31 || c === 91) tone = 'ansi-red';
        else if (c === 32 || c === 92) tone = 'ansi-green';
        else if (c === 33 || c === 93) tone = 'ansi-amber';
        else if (c === 35 || c === 95) tone = 'ansi-lilac';
        else if (c === 34 || c === 36 || c === 94 || c === 96) tone = 'ansi-cyan';
        else if (c === 39) tone = '';
      }
      last = idx + m[0].length;
    }
    if (last < raw.length) {
      const chunk = esc(raw.slice(last));
      const cls = [tone, bold ? 'ansi-bold' : ''].filter(Boolean).join(' ');
      out += cls ? `<span class="${cls}">${chunk}</span>` : chunk;
    }
    return out;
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
    const [diagR, pairsR, polR, projR, sessR, qR, permR, sasR, auditR] = await Promise.all([
      fetchJson('/api/diagnostics'),
      fetchJson('/api/pairs'),
      fetchJson('/api/policies'),
      fetchJson('/api/projects'),
      fetchJson('/api/sessions'),
      fetchJson('/api/questions'),
      fetchJson('/api/permissions'),
      fetchJson('/api/pairing/sas'),
      fetchJson('/api/audit?limit=80'),
    ]);

    if (diagR.ok) state.diag = diagR.data;
    if (pairsR.ok) state.pairs = pairsR.data || [];
    if (polR.ok) state.policies = polR.data || [];
    if (projR.ok) state.projects = projR.data || [];
    if (sessR.ok) state.sessions = sessR.data || [];
    if (permR.ok) state.permissions = permR.data || [];
    if (sasR.ok) state.sasList = sasR.data || [];
    if (auditR.ok) state.audit = auditR.data || [];

    if (qR.ok) {
      const nextQs = qR.data || [];
      for (const q of nextQs) {
        if (!state.knownQuestionIds.has(q.questionId)) {
          state.knownQuestionIds.add(q.questionId);
          if (state.activeQuestionId !== null && q.status === 'pending') {
            state.hasNewUnseenQuestion = true;
          }
        }
      }
      state.questions = nextQs;
    }

    if (!state.selectedSessionId && state.sessions.length > 0) {
      state.selectedSessionId = state.sessions[0].sessionId;
    } else if (state.selectedSessionId && !state.sessions.some(s => s.sessionId === state.selectedSessionId)) {
      state.selectedSessionId = state.sessions.length > 0 ? state.sessions[0].sessionId : null;
    }

    if (state.selectedSessionId) {
      const actR = await fetchJson(`/api/sessions/${encodeURIComponent(state.selectedSessionId)}/activity`);
      if (actR.ok && actR.data) {
        state.activityEvents = actR.data.events || [];
        state.rawOutput = actR.data.rawOutput || '';
      }
    } else {
      state.activityEvents = [];
      state.rawOutput = '';
    }

    renderTopBar();
    renderOnboarding();
    renderSessions();
    renderQuestions();
    renderPermissions();
    renderActivity();
    renderDevicesAndPolicy();
    renderConnectivity();
    renderProjectsAndAgents();
    renderAudit();
  }

  function renderTopBar() {
    const diag = state.diag;
    if (!diag) return;

    const sub = document.getElementById('hostSubtitle');
    if (sub && diag.hostName) {
      sub.textContent = `Running on ${diag.hostName} · Self-hosted & end-to-end encrypted`;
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

    const pendingQCount = state.questions.filter(q => q.status === 'pending').length;
    const qPill = document.getElementById('topQuestionsPill');
    const navQ = document.getElementById('navQBadge');
    if (qPill) {
      qPill.style.display = pendingQCount > 0 ? 'inline-flex' : 'none';
      qPill.textContent = pendingQCount === 1 ? '1 question waiting' : `${pendingQCount} questions waiting`;
    }
    if (navQ) {
      navQ.style.display = pendingQCount > 0 ? 'inline-flex' : 'none';
      navQ.textContent = String(pendingQCount);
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
    const hasPolicy = state.policies.length > 0;
    const hasSession = state.sessions.length > 0;

    if (state.onboardingDismissed || (hasWorkspace && hasPaired && hasPolicy && hasSession)) {
      card.style.display = 'none';
      return;
    }

    card.style.display = 'block';
    const steps = [
      {
        done: hasWorkspace,
        title: '1. Add a workspace folder',
        desc: hasWorkspace ? `${state.projects.length} folder(s) approved.` : 'Choose which project folder your agent can work in.',
        action: hasWorkspace ? '' : `<button class="btn btn-secondary btn-sm" onclick="switchView('projects')">Add Folder</button>`,
      },
      {
        done: hasPaired,
        title: '2. Pair your phone',
        desc: hasPaired ? 'Phone paired securely.' : 'Scan a 2-minute QR code and match the 6-digit code.',
        action: hasPaired ? '' : `<button class="btn btn-secondary btn-sm" onclick="switchView('devices')">Pair Phone</button>`,
      },
      {
        done: hasPolicy,
        title: '3. Approve phone access',
        desc: hasPolicy ? 'Access permissions saved.' : 'Pick which workspaces your paired phone can control.',
        action: !hasPolicy && hasPaired ? `<button class="btn btn-secondary btn-sm" onclick="switchView('devices')">Grant Access</button>` : '',
      },
      {
        done: hasSession,
        title: '4. Start or try a demo',
        desc: hasSession ? 'Active session ready.' : 'Launch an agent or run the local interactive walkthrough.',
        action: hasSession ? '' : `<button class="btn btn-sm" onclick="startGuidedDemo()">Run Demo</button>`,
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

  function renderSessions() {
    const listEl = document.getElementById('sessionList');
    const countPill = document.getElementById('sessionCountPill');
    const search = (document.getElementById('sessionSearchInput')?.value || '').trim().toLowerCase();
    if (!listEl) return;

    const filtered = state.sessions.filter(s => {
      if (!search) return true;
      return `${s.title} ${s.agentDisplayName || s.agent} ${s.projectId} ${s.state}`.toLowerCase().includes(search);
    });

    if (countPill) countPill.textContent = String(state.sessions.length);

    if (filtered.length === 0) {
      listEl.innerHTML = `<div class="empty-box" style="padding:18px 12px;">
        <div style="font-weight:700;color:var(--text-primary);margin-bottom:4px;">${state.sessions.length === 0 ? 'No agent sessions yet' : 'No matching sessions'}</div>
        <div class="muted" style="margin-bottom:10px;">Start a real coding agent or try the safe Interactive Demo.</div>
        <button class="btn btn-sm" onclick="startGuidedDemo()">Try Interactive Demo</button>
      </div>`;
    } else {
      listEl.innerHTML = filtered.map(s => {
        const selected = s.sessionId === state.selectedSessionId;
        const statusInfo = mapSessionState(s.state, s.pendingQuestionCount || 0);
        return `<button class="session-item ${selected ? 'selected' : ''}" role="listitem" onclick="selectSession('${esc(s.sessionId)}')">
          <div class="session-item-top">
            <span class="session-item-title">${esc(s.title || s.sessionId)}</span>
            <span class="pill ${statusInfo.tone}">${esc(statusInfo.label)}</span>
          </div>
          <div class="muted" style="font-size:12px;">${esc(s.agentDisplayName || s.agent)} &middot; ${esc(s.projectId)}</div>
          ${s.pendingQuestionCount > 0 ? `<div style="margin-top:2px;"><span class="pill coral">${s.pendingQuestionCount} question${s.pendingQuestionCount > 1 ? 's' : ''} waiting</span></div>` : ''}
        </button>`;
      }).join('');
    }

    const active = state.sessions.find(s => s.sessionId === state.selectedSessionId);
    const titleEl = document.getElementById('activeSessionTitle');
    const metaEl = document.getElementById('activeSessionMeta');
    const pillEl = document.getElementById('activeSessionStatusPill');
    const actionsEl = document.getElementById('activeSessionActions');
    const composerInput = document.getElementById('composerInput');
    const composerSend = document.getElementById('composerSendBtn');
    const stopBtn = document.getElementById('stopSessionBtn');

    if (active) {
      const statusInfo = mapSessionState(active.state, active.pendingQuestionCount || 0);
      titleEl.textContent = active.title || active.sessionId;
      metaEl.textContent = `${active.agentDisplayName || active.agent} · Workspace: ${active.projectId} · Started ${formatTime(active.startedAtUtc)}`;
      pillEl.className = `pill ${statusInfo.tone}`;
      pillEl.textContent = statusInfo.label;
      actionsEl.style.display = 'flex';
      const activeAlive = active.state !== 'exited' && active.state !== 'crashed';
      composerInput.disabled = !activeAlive;
      composerSend.disabled = !activeAlive;
      stopBtn.disabled = !activeAlive;
    } else {
      titleEl.textContent = 'No session selected';
      metaEl.textContent = 'Start a coding agent or click "Try Interactive Demo" to explore.';
      pillEl.className = 'pill';
      pillEl.textContent = 'Idle';
      actionsEl.style.display = 'none';
      composerInput.disabled = true;
      composerSend.disabled = true;
    }
  }

  function mapSessionState(raw, pendingQ) {
    if (raw === 'exited' || raw === 'completed') return { label: 'Completed', tone: '' };
    if (raw === 'crashed' || raw === 'failed') return { label: 'Failed', tone: 'error' };
    if (raw === 'waiting_for_input' || pendingQ > 0) return { label: 'Waiting for you', tone: 'coral' };
    return { label: 'Running', tone: 'success' };
  }

  function selectSession(sessionId) {
    state.selectedSessionId = sessionId;
    state.autoScrollPinned = true;
    refreshAll();
  }

  /* ---------------- DEDICATED AGENT QUESTION TABS ---------------- */

  function getSessionQuestions() {
    if (!state.selectedSessionId) return state.questions;
    return state.questions.filter(q => q.sessionId === state.selectedSessionId);
  }

  function renderQuestions() {
    const card = document.getElementById('questionsCard');
    const tablist = document.getElementById('questionTablist');
    const panel = document.getElementById('questionTabpanel');
    const badge = document.getElementById('pendingQuestionsBadge');
    const notice = document.getElementById('newQuestionNotice');
    const nextBtn = document.getElementById('nextPendingBtn');
    if (!card || !tablist || !panel) return;

    const scoped = getSessionQuestions();
    if (scoped.length === 0) {
      card.style.display = 'none';
      return;
    }

    card.style.display = 'block';
    const pending = scoped.filter(q => q.status === 'pending');
    badge.textContent = pending.length === 0 ? 'All answered' : `${pending.length} pending`;
    badge.className = `pill ${pending.length > 0 ? 'coral' : 'success'}`;
    notice.style.display = state.hasNewUnseenQuestion ? 'inline-flex' : 'none';
    nextBtn.style.display = pending.length > 1 ? 'inline-flex' : 'none';

    // Never disrupt active tab if it still exists in scoped questions!
    if (!state.activeQuestionId || !scoped.some(q => q.questionId === state.activeQuestionId)) {
      state.activeQuestionId = (pending[0] || scoped[0]).questionId;
    }

    tablist.innerHTML = scoped.map((q, idx) => {
      const isSelected = q.questionId === state.activeQuestionId;
      const statusText = q.status === 'pending' ? 'pending' : q.status;
      return `<button
        type="button"
        class="q-tab"
        role="tab"
        id="qtab-${esc(q.questionId)}"
        aria-selected="${isSelected ? 'true' : 'false'}"
        aria-controls="questionTabpanel"
        tabindex="${isSelected ? '0' : '-1'}"
        data-qid="${esc(q.questionId)}"
        data-index="${idx}"
        onclick="selectQuestionTab('${esc(q.questionId)}')"
        onkeydown="onQuestionTabKeyDown(event, ${idx})">
        <span class="q-dot ${esc(statusText)}" aria-hidden="true"></span>
        <span>${esc(q.tabLabel)}</span>
        <span class="sr-only">(${esc(statusText)})</span>
      </button>`;
    }).join('');

    const activeQ = scoped.find(q => q.questionId === state.activeQuestionId) || scoped[0];
    panel.setAttribute('aria-labelledby', `qtab-${activeQ.questionId}`);
    renderQuestionBody(panel, activeQ);
  }

  function renderQuestionBody(panel, q) {
    const draft = getDraft(q.questionId);
    const isPending = q.status === 'pending';

    // Preserve active textarea focus/selection if user is typing in the exact same question!
    const activeEl = document.activeElement;
    const isTypingInThisQuestion = activeEl && activeEl.id === `q-custom-${q.questionId}`;
    if (isTypingInThisQuestion) {
      return;
    }

    let inputHtml = '';
    if (q.inputMode === 'text') {
      inputHtml = `
        <div class="field" style="margin-top:12px;">
          <label for="q-custom-${esc(q.questionId)}">Your answer</label>
          <textarea
            class="textarea"
            id="q-custom-${esc(q.questionId)}"
            placeholder="${esc(q.otherPlaceholder || 'Type your answer…')}"
            ${!isPending || draft.submitting ? 'disabled' : ''}
            oninput="onQuestionCustomInput('${esc(q.questionId)}', this.value)">${esc(draft.customText)}</textarea>
        </div>`;
    } else {
      const inputType = q.inputMode === 'multiple' ? 'checkbox' : 'radio';
      const groupRole = q.inputMode === 'multiple' ? 'group' : 'radiogroup';
      const optionsHtml = (q.options || []).map(opt => {
        const checked = draft.selectedOptionIds.includes(opt.id);
        return `
          <label class="q-option ${opt.isRecommended ? 'recommended' : ''} ${checked ? 'selected' : ''}">
            <input
              type="${inputType}"
              name="qgroup-${esc(q.questionId)}"
              value="${esc(opt.id)}"
              ${checked ? 'checked' : ''}
              ${!isPending || draft.submitting ? 'disabled' : ''}
              onchange="onQuestionOptionToggle('${esc(q.questionId)}', '${esc(opt.id)}')" />
            <div class="q-option-main">
              <div class="q-option-head">
                <span>${esc(opt.label)}</span>
                ${opt.isRecommended ? '<span class="pill jade">Recommended</span>' : ''}
              </div>
              ${opt.description ? `<div class="q-option-desc">${esc(opt.description)}</div>` : ''}
            </div>
          </label>`;
      }).join('');

      let otherHtml = '';
      if (q.allowOther) {
        otherHtml = `
          <div class="q-option ${draft.otherSelected ? 'selected' : ''}" style="flex-direction:column;">
            <label style="display:flex;align-items:flex-start;gap:10px;width:100%;cursor:pointer;">
              <input
                type="${inputType}"
                name="qgroup-${esc(q.questionId)}"
                value="__other__"
                ${draft.otherSelected ? 'checked' : ''}
                ${!isPending || draft.submitting ? 'disabled' : ''}
                onchange="onQuestionOtherToggle('${esc(q.questionId)}')" />
              <div class="q-option-main">
                <div class="q-option-head">${esc(q.otherLabel || 'Other…')}</div>
                <div class="q-option-desc">Provide your own custom answer</div>
              </div>
            </label>
            ${draft.otherSelected ? `
              <div class="q-other-box" style="width:100%;">
                <label for="q-custom-${esc(q.questionId)}" class="sr-only">Custom answer</label>
                <textarea
                  class="textarea"
                  id="q-custom-${esc(q.questionId)}"
                  placeholder="${esc(q.otherPlaceholder || 'Enter your custom answer…')}"
                  ${!isPending || draft.submitting ? 'disabled' : ''}
                  oninput="onQuestionCustomInput('${esc(q.questionId)}', this.value)">${esc(draft.customText)}</textarea>
              </div>` : ''}
          </div>`;
      }

      inputHtml = `<div class="q-options" role="${groupRole}" aria-label="${esc(q.prompt)}">${optionsHtml}${otherHtml}</div>`;
    }

    let statusBanner = '';
    if (q.status === 'answered') {
      statusBanner = `<div class="q-feedback success">✓ Answered: ${esc(q.answeredSummary || 'Submitted')}</div>`;
    } else if (q.status === 'expired') {
      statusBanner = `<div class="q-feedback error">This question expired before an answer was submitted.</div>`;
    } else if (q.status === 'cancelled') {
      statusBanner = `<div class="q-feedback info">This question was cancelled when the session stopped.</div>`;
    } else if (draft.feedback) {
      statusBanner = `<div class="q-feedback ${esc(draft.feedbackTone)}">${esc(draft.feedback)}</div>`;
    }

    panel.innerHTML = `
      <div>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
          <h4 class="q-prompt">${esc(q.prompt)}</h4>
          <span class="pill ${q.inputMode === 'multiple' ? 'lilac' : ''}">${q.inputMode === 'multiple' ? 'Select all that apply' : q.inputMode === 'text' ? 'Written response' : 'Choose one'}</span>
        </div>
        ${q.description ? `<p class="muted" style="margin:4px 0 0;">${esc(q.description)}</p>` : ''}
        ${inputHtml}
        ${statusBanner}
        ${isPending ? `
          <div class="btn-row" style="margin-top:12px;">
            <button type="button" class="btn" ${draft.submitting ? 'disabled' : ''} onclick="submitQuestionAnswer('${esc(q.questionId)}')">
              ${draft.submitting ? 'Submitting…' : 'Submit Answer'}
            </button>
            <span class="muted">Switching tabs keeps your draft safe and never submits automatically.</span>
          </div>` : ''}
      </div>`;
  }

  function selectQuestionTab(questionId) {
    state.activeQuestionId = questionId;
    state.hasNewUnseenQuestion = false;
    renderQuestions();
  }

  function onQuestionTabKeyDown(event, index) {
    const scoped = getSessionQuestions();
    if (!scoped.length) return;
    let nextIdx = null;
    if (event.key === 'ArrowRight') nextIdx = (index + 1) % scoped.length;
    else if (event.key === 'ArrowLeft') nextIdx = (index - 1 + scoped.length) % scoped.length;
    else if (event.key === 'Home') nextIdx = 0;
    else if (event.key === 'End') nextIdx = scoped.length - 1;
    if (nextIdx !== null) {
      event.preventDefault();
      const target = scoped[nextIdx];
      selectQuestionTab(target.questionId);
      const btn = document.getElementById(`qtab-${target.questionId}`);
      if (btn) btn.focus();
    }
  }

  function jumpToNextPendingQuestion() {
    const pending = getSessionQuestions().filter(q => q.status === 'pending');
    if (!pending.length) return;
    const idx = pending.findIndex(q => q.questionId === state.activeQuestionId);
    const next = pending[(idx + 1) % pending.length];
    selectQuestionTab(next.questionId);
  }

  function onQuestionOptionToggle(questionId, optionId) {
    const q = state.questions.find(item => item.questionId === questionId);
    if (!q || q.status !== 'pending') return;
    const draft = getDraft(questionId);
    if (q.inputMode === 'single') {
      draft.selectedOptionIds = [optionId];
      draft.otherSelected = false;
    } else {
      const idx = draft.selectedOptionIds.indexOf(optionId);
      if (idx >= 0) draft.selectedOptionIds.splice(idx, 1);
      else draft.selectedOptionIds.push(optionId);
    }
    draft.feedback = null;
    renderQuestions();
  }

  function onQuestionOtherToggle(questionId) {
    const q = state.questions.find(item => item.questionId === questionId);
    if (!q || q.status !== 'pending') return;
    const draft = getDraft(questionId);
    if (q.inputMode === 'single') {
      draft.selectedOptionIds = [];
      draft.otherSelected = true;
    } else {
      draft.otherSelected = !draft.otherSelected;
    }
    draft.feedback = null;
    renderQuestions();
    if (draft.otherSelected) {
      const box = document.getElementById(`q-custom-${questionId}`);
      if (box) box.focus();
    }
  }

  function onQuestionCustomInput(questionId, value) {
    const draft = getDraft(questionId);
    draft.customText = value;
    draft.feedback = null;
  }

  async function submitQuestionAnswer(questionId) {
    const q = state.questions.find(item => item.questionId === questionId);
    if (!q || q.status !== 'pending') return;
    const draft = getDraft(questionId);
    if (draft.submitting) return;

    const trimmed = (draft.customText || '').trim();
    if (q.inputMode === 'text' && q.required !== false && !trimmed) {
      draft.feedback = 'Please enter an answer before submitting.';
      draft.feedbackTone = 'error';
      renderQuestions();
      return;
    }
    if (draft.otherSelected && !trimmed) {
      draft.feedback = 'Please type your custom answer for "Other" before submitting.';
      draft.feedbackTone = 'error';
      renderQuestions();
      return;
    }
    if (q.inputMode === 'single' && draft.selectedOptionIds.length === 0 && !draft.otherSelected) {
      draft.feedback = 'Please select an option before submitting.';
      draft.feedbackTone = 'error';
      renderQuestions();
      return;
    }
    if (q.inputMode === 'multiple' && draft.selectedOptionIds.length === 0 && !draft.otherSelected) {
      draft.feedback = 'Please select at least one option before submitting.';
      draft.feedbackTone = 'error';
      renderQuestions();
      return;
    }

    draft.submitting = true;
    draft.submissionId = draft.submissionId || `web-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    draft.feedback = null;
    renderQuestions();

    const res = await fetchJson(`/api/questions/${encodeURIComponent(questionId)}/answer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        selectedOptionIds: draft.selectedOptionIds,
        otherSelected: draft.otherSelected,
        customText: trimmed,
        submissionId: draft.submissionId,
      }),
    });

    draft.submitting = false;
    if (res.ok) {
      showToast(`Answer submitted for "${q.tabLabel}"`);
      await refreshAll();
    } else {
      draft.feedback = (res.data && res.data.error) || 'Could not submit answer. Your draft has been kept — please try again.';
      draft.feedbackTone = 'error';
      renderQuestions();
    }
  }

  /* ---------------- PERMISSIONS ---------------- */

  function renderPermissions() {
    const banner = document.getElementById('permissionsBanner');
    const list = document.getElementById('permissionsList');
    if (!banner || !list) return;

    const scoped = state.permissions.filter(p =>
      p.status === 'pending' && (!state.selectedSessionId || p.sessionId === state.selectedSessionId)
    );
    if (scoped.length === 0) {
      banner.style.display = 'none';
      return;
    }

    banner.style.display = 'block';
    list.innerHTML = scoped.map(p => `
      <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:8px 0;border-top:1px solid #E8CFA4;">
        <div>
          <div><strong>${esc(p.tool)}</strong></div>
          <div style="font-size:13.5px;">${esc(p.summary)}</div>
        </div>
        <div class="btn-row">
          <button class="btn btn-sm" onclick="resolvePermission('${esc(p.requestId)}', 'allow')">Allow Once</button>
          <button class="btn btn-danger btn-sm" onclick="resolvePermission('${esc(p.requestId)}', 'deny')">Deny</button>
        </div>
      </div>
    `).join('');
  }

  async function resolvePermission(requestId, decision) {
    const res = await fetchJson(`/api/permissions/${encodeURIComponent(requestId)}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision, scope: 'once' }),
    });
    if (res.ok) {
      showToast(decision === 'allow' ? 'Permission allowed once' : 'Permission denied');
      await refreshAll();
    } else {
      showToast((res.data && res.data.error) || 'Could not update permission');
    }
  }

  /* ---------------- LIVE ACTIVITY & TERMINAL ---------------- */

  function renderActivity() {
    const streamEl = document.getElementById('activityStream');
    const jumpBtn = document.getElementById('jumpLatestBtn');
    const toggleBtn = document.getElementById('toggleRawBtn');
    if (!streamEl) return;

    toggleBtn.textContent = state.showRaw ? 'Structured view' : 'Raw terminal';

    const wasNearBottom = (streamEl.scrollHeight - streamEl.scrollTop - streamEl.clientHeight) < 42;
    const query = (document.getElementById('activitySearch')?.value || '').trim().toLowerCase();
    const filter = document.getElementById('activityFilter')?.value || 'all';

    if (state.showRaw) {
      streamEl.innerHTML = state.rawOutput
        ? `<pre class="raw-pre">${renderAnsiHtml(state.rawOutput)}</pre>`
        : `<div class="empty-box" style="background:rgba(255,255,255,0.04);border-color:var(--term-border);color:var(--term-muted);">No raw terminal output recorded for this session yet.</div>`;
    } else {
      const items = state.activityEvents.filter(ev => {
        if (filter === 'tool' && !['tool_start', 'tool_result'].includes(ev.kind)) return false;
        if (filter === 'error' && !['error', 'warning'].includes(ev.kind)) return false;
        if (!['all', 'tool', 'error'].includes(filter) && ev.kind !== filter) return false;
        if (!query) return true;
        return `${ev.title} ${ev.summary} ${ev.detail || ''} ${ev.toolName || ''} ${ev.command || ''} ${ev.filePath || ''}`.toLowerCase().includes(query);
      });

      if (items.length === 0) {
        streamEl.innerHTML = `<div class="empty-box" style="background:rgba(255,255,255,0.04);border-color:var(--term-border);color:var(--term-muted);">
          ${state.selectedSessionId ? 'No matching activity events.' : 'Start a session or try the Interactive Demo to view live agent activity here.'}
        </div>`;
      } else {
        streamEl.innerHTML = items.map(ev => {
          const kindLabel = {
            message: 'Message',
            progress: 'Status',
            command: 'Command',
            tool_start: 'Tool',
            tool_result: 'Tool Result',
            file_change: 'File',
            approval: 'Approval',
            question: 'Question',
            terminal: 'Terminal',
            warning: 'Warning',
            error: 'Error',
            lifecycle: 'Session',
          }[ev.kind] || ev.kind;

          const bodyHtml = ev.kind === 'terminal' && ev.rawText
            ? `<pre class="raw-pre" style="margin-top:4px;">${renderAnsiHtml(ev.rawText)}</pre>`
            : `<div class="ev-summary">${esc(ev.summary)}</div>`;

          return `<article class="ev-card kind-${esc(ev.kind)}">
            <div class="ev-head">
              <div class="ev-title">
                <span style="opacity:.75;font-size:11px;text-transform:uppercase;letter-spacing:.04em;">${esc(kindLabel)}</span>
                <span>${esc(ev.title)}</span>
                ${ev.filePath ? `<span class="mono" style="color:var(--term-cyan);">${esc(ev.filePath)}</span>` : ''}
              </div>
              <span class="ev-time">${esc(formatTime(ev.timestampUtc))}</span>
            </div>
            ${ev.command ? `<div class="ev-cmd">$ ${esc(ev.command)}</div>` : ''}
            ${bodyHtml}
            ${ev.detail ? `<details class="ev-details"><summary>View details</summary><pre>${esc(ev.detail)}</pre></details>` : ''}
          </article>`;
        }).join('');
      }
    }

    if (state.autoScrollPinned && wasNearBottom) {
      streamEl.scrollTop = streamEl.scrollHeight;
      jumpBtn.classList.remove('visible');
    } else if (!state.autoScrollPinned) {
      jumpBtn.classList.add('visible');
    }
  }

  function scrollActivityToBottom() {
    const streamEl = document.getElementById('activityStream');
    const jumpBtn = document.getElementById('jumpLatestBtn');
    if (streamEl) {
      streamEl.scrollTop = streamEl.scrollHeight;
      state.autoScrollPinned = true;
    }
    if (jumpBtn) jumpBtn.classList.remove('visible');
  }

  function toggleRawView() {
    state.showRaw = !state.showRaw;
    renderActivity();
  }

  async function copyActivityOutput() {
    const text = state.showRaw
      ? state.rawOutput
      : state.activityEvents.map(e => `[${formatTime(e.timestampUtc)}] ${e.title}: ${e.summary}`).join('\n');
    if (!text) {
      showToast('Nothing to copy yet');
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      showToast('Session output copied to clipboard');
    } catch {
      showToast('Could not access clipboard');
    }
  }

  /* ---------------- SESSION ACTIONS ---------------- */

  function toggleStartForm(force) {
    const card = document.getElementById('startSessionCard');
    if (!card) return;
    const show = typeof force === 'boolean' ? force : card.style.display === 'none';
    card.style.display = show ? 'block' : 'none';
    if (show) populateStartDropdowns();
  }

  function populateStartDropdowns() {
    const agentSel = document.getElementById('startAgentSelect');
    const projSel = document.getElementById('startProjectSelect');
    if (agentSel && state.diag && state.diag.adapters) {
      agentSel.innerHTML = state.diag.adapters.map(a =>
        `<option value="${esc(a.agentId)}">${esc(a.displayName)}${a.isAvailable ? '' : ' (not installed on PATH)'}</option>`
      ).join('');
    }
    if (projSel) {
      const opts = state.projects.map(p =>
        `<option value="${esc(p.projectId)}">${esc(p.displayName || p.projectId)} (${esc(p.projectId)})</option>`
      );
      if (opts.length === 0) {
        opts.push('<option value="">No workspaces registered yet (use Interactive Demo)</option>');
      }
      projSel.innerHTML = opts.join('');
    }
  }

  async function startSelectedSession() {
    const agent = document.getElementById('startAgentSelect')?.value;
    const projectId = document.getElementById('startProjectSelect')?.value;
    const title = document.getElementById('startTitleInput')?.value?.trim() || null;
    const statusEl = document.getElementById('startSessionStatus');
    const res = await fetchJson('/api/sessions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agent, projectId, title }),
    });
    if (res.ok && res.data) {
      state.selectedSessionId = res.data.sessionId;
      toggleStartForm(false);
      showToast('Agent session started');
      await refreshAll();
    } else if (statusEl) {
      statusEl.textContent = (res.data && res.data.error) || 'Could not start session.';
    }
  }

  async function startGuidedDemo() {
    const res = await fetchJson('/api/sessions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agent: 'guided-demo', projectId: 'demo-workspace', title: 'Guided Walkthrough' }),
    });
    if (res.ok && res.data) {
      state.selectedSessionId = res.data.sessionId;
      state.activeQuestionId = null;
      switchView('workspace');
      showToast('Interactive walkthrough started — try the Question Tabs!');
      await refreshAll();
    } else {
      showToast('Could not start demo session');
    }
  }

  async function renameActiveSession() {
    if (!state.selectedSessionId) return;
    const active = state.sessions.find(s => s.sessionId === state.selectedSessionId);
    const next = window.prompt('Rename session:', active ? active.title : '');
    if (!next || !next.trim()) return;
    const res = await fetchJson(`/api/sessions/${encodeURIComponent(state.selectedSessionId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: next.trim() }),
    });
    if (res.ok) {
      showToast('Session renamed');
      await refreshAll();
    }
  }

  async function stopActiveSession() {
    if (!state.selectedSessionId) return;
    const res = await fetchJson(`/api/sessions/${encodeURIComponent(state.selectedSessionId)}/stop`, { method: 'POST' });
    if (res.ok) {
      showToast('Session stopped');
      await refreshAll();
    }
  }

  async function sendSessionMessage(event) {
    event.preventDefault();
    const input = document.getElementById('composerInput');
    const text = (input?.value || '').trim();
    if (!text || !state.selectedSessionId) return;
    input.value = '';
    const res = await fetchJson(`/api/sessions/${encodeURIComponent(state.selectedSessionId)}/prompt`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    if (res.ok) {
      state.autoScrollPinned = true;
      await refreshAll();
    } else {
      input.value = text;
      showToast((res.data && res.data.error) || 'Could not send message');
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
        // Window closed on the PC while we still had a countdown running -> a phone just paired (or it was replaced).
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
      <div><span class="pill jade">Expires in ${mins}:${secs}</span></div>
      <div class="muted" style="text-align:center;">${state.pairingSession.pendingApprovals
        ? 'A phone just scanned this code. Compare the 6-digit number below and approve it.'
        : 'Open FreeRein on your phone and scan this code. Hold the phone about 20–30 cm away and keep this page at 100% zoom or larger. One code = one phone; click <strong>New QR</strong> for the next phone.'}</div>
    </div>`;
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
    // Live SAS cards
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

    // Paired devices table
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

    // Populate device dropdown without overwriting current user selection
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

    // Render workspace checkboxes once project list changes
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

  /* ---------------- WORKSPACES & AGENT MATRIX ---------------- */

  function renderProjectsAndAgents() {
    const tbody = document.getElementById('projTableBody');
    if (tbody) {
      if (state.projects.length === 0) {
        tbody.innerHTML = `<tr><td colspan="3" class="muted">No workspace folders registered yet. Add one above to allow agents to work in it.</td></tr>`;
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

    const matrix = document.getElementById('agentsMatrixBody');
    if (matrix && state.diag && state.diag.adapters) {
      const check = v => v ? '<span class="pill success">Yes</span>' : '<span class="pill">Fallback</span>';
      matrix.innerHTML = state.diag.adapters.map(a => `
        <tr>
          <td>
            <strong>${esc(a.displayName)}</strong>
            <div class="muted" style="font-size:12px;">${esc(a.integrationType)}</div>
          </td>
          <td>
            <span class="pill ${a.isAvailable ? (a.isDemo ? 'lilac' : 'success') : 'warning'}">
              ${a.isDemo ? 'Built-in Demo' : (a.isAvailable ? 'Ready' : 'Not installed')}
            </span>
          </td>
          <td>${check(a.streamingOutput)}</td>
          <td>${check(a.structuredQuestions)}</td>
          <td>${check(a.toolEvents)}</td>
          <td>${check(a.approvalRequests)}</td>
          <td class="muted" style="max-width:280px;">${esc(a.limitationsNote || '—')}</td>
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

  // Respect manual scroll in the live activity terminal
  document.addEventListener('DOMContentLoaded', () => {
    const streamEl = document.getElementById('activityStream');
    if (streamEl) {
      streamEl.addEventListener('scroll', () => {
        const atBottom = (streamEl.scrollHeight - streamEl.scrollTop - streamEl.clientHeight) < 36;
        state.autoScrollPinned = atBottom;
        const jumpBtn = document.getElementById('jumpLatestBtn');
        if (jumpBtn) jumpBtn.classList.toggle('visible', !atBottom);
      });
    }
    loadNotificationPrefs();
    refreshAll();
    setInterval(refreshAll, 2500);
  });

  // Expose handlers for inline HTML attributes
  Object.assign(window, {
    switchView,
    dismissOnboarding,
    toggleStartForm,
    startSelectedSession,
    startGuidedDemo,
    selectSession,
    renameActiveSession,
    stopActiveSession,
    sendSessionMessage,
    selectQuestionTab,
    onQuestionTabKeyDown,
    jumpToNextPendingQuestion,
    onQuestionOptionToggle,
    onQuestionOtherToggle,
    onQuestionCustomInput,
    submitQuestionAnswer,
    resolvePermission,
    toggleRawView,
    copyActivityOutput,
    scrollActivityToBottom,
    renderSessions,
    renderActivity,
    startPairing,
    copyPairingLink,
    cancelPairing,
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


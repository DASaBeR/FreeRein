export type QuestionInputMode = 'single' | 'multiple' | 'text';
export type QuestionStatus = 'pending' | 'answered' | 'expired' | 'cancelled';

export interface QuestionOption {
  readonly id: string;
  readonly label: string;
  readonly description?: string | null;
  readonly isRecommended?: boolean;
}

export interface AgentQuestion {
  readonly questionId: string;
  readonly sessionId: string;
  readonly tabLabel: string;
  readonly prompt: string;
  readonly description?: string | null;
  readonly inputMode: QuestionInputMode;
  readonly options: readonly QuestionOption[];
  readonly allowOther: boolean;
  readonly otherLabel?: string | null;
  readonly otherPlaceholder?: string | null;
  readonly required?: boolean;
  readonly status: QuestionStatus;
  readonly createdAtUtc: string;
  readonly expiresAtUtc?: string | null;
  readonly answeredSummary?: string | null;
}

export interface QuestionDraft {
  readonly selectedOptionIds: readonly string[];
  readonly otherSelected: boolean;
  readonly customText: string;
  readonly submitting: boolean;
  readonly submissionId: string | null;
  readonly errorMessage: string | null;
}

export interface QuestionSubmissionPayload {
  readonly questionId: string;
  readonly sessionId: string;
  readonly submissionId: string;
  readonly selectedOptionIds: readonly string[];
  readonly otherSelected: boolean;
  readonly customText: string;
  readonly formattedSummary: string;
}

export interface QuestionValidationResult {
  readonly valid: boolean;
  readonly error?: string;
}

const EMPTY_DRAFT: QuestionDraft = {
  selectedOptionIds: [],
  otherSelected: false,
  customText: '',
  submitting: false,
  submissionId: null,
  errorMessage: null,
};

/**
 * State machine for FreeRein's dedicated Agent Question Tabs UI:
 * - Every pending/answered question gets its own independent tab and isolated draft state.
 * - New incoming questions NEVER hijack or switch the user's currently active tab.
 * - Recommended options are preserved from the agent (never invented, never auto-submitted).
 * - Drafts survive tab switches, network hiccups, and failed submissions until accepted.
 * - Prevents accidental duplicate submissions via an in-flight lock and stable submission ID.
 */
export class QuestionTabsStore {
  private readonly questions = new Map<string, AgentQuestion>();
  private readonly order: string[] = [];
  private readonly drafts = new Map<string, QuestionDraft>();
  private activeQuestionId: string | null = null;
  private unseenCount = 0;
  private submissionSeq = 0;

  /** Adds or updates a question without disrupting the user's active tab or in-progress draft. */
  upsertQuestion(question: AgentQuestion): {added: boolean} {
    const existing = this.questions.get(question.questionId);
    this.questions.set(question.questionId, question);
    if (!existing) {
      this.order.push(question.questionId);
      if (!this.drafts.has(question.questionId)) {
        this.drafts.set(question.questionId, {...EMPTY_DRAFT});
      }
      if (this.activeQuestionId === null) {
        this.activeQuestionId = question.questionId;
      } else if (question.status === 'pending') {
        this.unseenCount++;
      }
      return {added: true};
    }
    return {added: false};
  }

  /** Lists all questions (optionally scoped to a session) in stable arrival order. */
  listQuestions(sessionId?: string | null): readonly AgentQuestion[] {
    const all = this.order
      .map(id => this.questions.get(id))
      .filter((q): q is AgentQuestion => q !== undefined);
    return sessionId ? all.filter(q => q.sessionId === sessionId) : all;
  }

  /** Count of currently pending questions (optionally scoped to a session). */
  getPendingCount(sessionId?: string | null): number {
    return this.listQuestions(sessionId).filter(q => q.status === 'pending').length;
  }

  /** Sessions with at least one pending question, for "waiting for you" badges. */
  pendingSessionIds(): ReadonlySet<string> {
    return new Set(this.listQuestions().filter(q => q.status === 'pending').map(q => q.sessionId));
  }

  /** True when a question is pending in a session other than <c>sessionId</c> (so the UI shows every session's). */
  hasPendingOutside(sessionId?: string | null): boolean {
    return this.listQuestions().some(q => q.status === 'pending' && q.sessionId !== sessionId);
  }

  /** Number of newly arrived questions the user has not switched to yet. */
  getUnseenCount(): number {
    return this.unseenCount;
  }

  getActiveQuestionId(sessionId?: string | null): string | null {
    const scoped = this.listQuestions(sessionId);
    if (scoped.length === 0) {
      return null;
    }
    if (this.activeQuestionId && scoped.some(q => q.questionId === this.activeQuestionId)) {
      return this.activeQuestionId;
    }
    const firstPending = scoped.find(q => q.status === 'pending');
    return firstPending?.questionId ?? scoped[0]!.questionId;
  }

  /** Switches active tab without submitting or clearing any draft state. */
  selectTab(questionId: string): void {
    if (this.questions.has(questionId)) {
      this.activeQuestionId = questionId;
      this.unseenCount = 0;
    }
  }

  /** Jumps to the next unanswered pending question (wrapping around). */
  jumpToNextPending(sessionId?: string | null): string | null {
    const scoped = this.listQuestions(sessionId);
    const pending = scoped.filter(q => q.status === 'pending');
    if (pending.length === 0) {
      return null;
    }
    const currentIdx = pending.findIndex(q => q.questionId === this.activeQuestionId);
    const next = pending[(currentIdx + 1) % pending.length]!;
    this.activeQuestionId = next.questionId;
    this.unseenCount = 0;
    return next.questionId;
  }

  getDraft(questionId: string): QuestionDraft {
    return this.drafts.get(questionId) ?? EMPTY_DRAFT;
  }

  /** Toggles or selects an option according to the question's single vs multiple semantics. */
  toggleOption(questionId: string, optionId: string): void {
    const q = this.questions.get(questionId);
    if (!q || q.status !== 'pending') return;
    const draft = this.getDraft(questionId);
    if (draft.submitting) return;

    if (q.inputMode === 'single') {
      this.drafts.set(questionId, {
        ...draft,
        selectedOptionIds: [optionId],
        otherSelected: false,
        errorMessage: null,
      });
      return;
    }

    if (q.inputMode === 'multiple') {
      const exists = draft.selectedOptionIds.includes(optionId);
      const next = exists
        ? draft.selectedOptionIds.filter(id => id !== optionId)
        : [...draft.selectedOptionIds, optionId];
      this.drafts.set(questionId, {
        ...draft,
        selectedOptionIds: next,
        errorMessage: null,
      });
    }
  }

  /** Toggles the "Other..." option while preserving any previously typed custom text. */
  toggleOther(questionId: string): void {
    const q = this.questions.get(questionId);
    if (!q || q.status !== 'pending' || !q.allowOther) return;
    const draft = this.getDraft(questionId);
    if (draft.submitting) return;

    if (q.inputMode === 'single') {
      this.drafts.set(questionId, {
        ...draft,
        selectedOptionIds: [],
        otherSelected: true,
        errorMessage: null,
      });
    } else if (q.inputMode === 'multiple') {
      this.drafts.set(questionId, {
        ...draft,
        otherSelected: !draft.otherSelected,
        errorMessage: null,
      });
    }
  }

  /** Updates custom/free-text input for a question tab without affecting any other tab. */
  setCustomText(questionId: string, text: string): void {
    const q = this.questions.get(questionId);
    if (!q || q.status !== 'pending') return;
    const draft = this.getDraft(questionId);
    if (draft.submitting) return;

    this.drafts.set(questionId, {
      ...draft,
      customText: text,
      errorMessage: null,
    });
  }

  /** Validates whether the current draft can be submitted. */
  validateDraft(questionId: string): QuestionValidationResult {
    const q = this.questions.get(questionId);
    if (!q) {
      return {valid: false, error: 'Question not found.'};
    }
    if (q.status === 'expired') {
      return {valid: false, error: 'This question has expired.'};
    }
    if (q.status !== 'pending') {
      return {valid: false, error: `This question is already ${q.status}.`};
    }

    const draft = this.getDraft(questionId);
    const trimmed = draft.customText.trim();

    if (q.inputMode === 'text') {
      if (q.required !== false && !trimmed) {
        return {valid: false, error: 'Please enter an answer before submitting.'};
      }
      return {valid: true};
    }

    if (draft.otherSelected && !trimmed) {
      return {valid: false, error: 'Please type your custom answer for "Other".'};
    }

    if (q.inputMode === 'single') {
      const total = draft.selectedOptionIds.length + (draft.otherSelected ? 1 : 0);
      if (total !== 1) {
        return {valid: false, error: 'Please select one option.'};
      }
      return {valid: true};
    }

    if (q.inputMode === 'multiple') {
      if (draft.selectedOptionIds.length === 0 && !draft.otherSelected) {
        return {valid: false, error: 'Please select at least one option.'};
      }
      return {valid: true};
    }

    return {valid: false, error: 'Unsupported question type.'};
  }

  /**
   * Begins submission for a question tab: validates input, locks against duplicate submissions,
   * and returns the normalized submission payload. Never auto-submits on tab switch.
   */
  beginSubmit(questionId: string): {ok: true; payload: QuestionSubmissionPayload} | {ok: false; error: string} {
    const q = this.questions.get(questionId);
    if (!q) {
      return {ok: false, error: 'Question not found.'};
    }
    const draft = this.getDraft(questionId);
    if (draft.submitting) {
      return {ok: false, error: 'Already submitting this answer.'};
    }

    const validation = this.validateDraft(questionId);
    if (!validation.valid) {
      this.drafts.set(questionId, {...draft, errorMessage: validation.error ?? 'Invalid answer.'});
      return {ok: false, error: validation.error ?? 'Invalid answer.'};
    }

    const submissionId = draft.submissionId ?? `sub-${++this.submissionSeq}-${questionId.slice(0, 12)}`;
    const optionMap = new Map(q.options.map(o => [o.id, o.label]));
    const trimmed = draft.customText.trim();

    let formattedSummary: string;
    if (q.inputMode === 'text') {
      formattedSummary = trimmed;
    } else if (q.inputMode === 'single') {
      formattedSummary = draft.otherSelected
        ? trimmed
        : (optionMap.get(draft.selectedOptionIds[0]!) ?? draft.selectedOptionIds[0]!);
    } else {
      const labels = draft.selectedOptionIds.map(id => optionMap.get(id) ?? id);
      if (draft.otherSelected) {
        labels.push(`Other: ${trimmed}`);
      }
      formattedSummary = labels.join(', ');
    }

    this.drafts.set(questionId, {
      ...draft,
      submitting: true,
      submissionId,
      errorMessage: null,
    });

    return {
      ok: true,
      payload: {
        questionId: q.questionId,
        sessionId: q.sessionId,
        submissionId,
        selectedOptionIds: [...draft.selectedOptionIds],
        otherSelected: draft.otherSelected,
        customText: trimmed,
        formattedSummary,
      },
    };
  }

  /** Marks submission succeeded and preserves answered summary for review. */
  markSubmitted(questionId: string, summary?: string): void {
    const q = this.questions.get(questionId);
    if (!q) return;
    this.questions.set(questionId, {
      ...q,
      status: 'answered',
      answeredSummary: summary ?? q.answeredSummary ?? null,
    });
    const draft = this.getDraft(questionId);
    this.drafts.set(questionId, {...draft, submitting: false, errorMessage: null});
  }

  /** Unlocks submission on transient/network failure while preserving the user's draft intact. */
  markSubmitFailed(questionId: string, errorMessage: string): void {
    const draft = this.getDraft(questionId);
    this.drafts.set(questionId, {
      ...draft,
      submitting: false,
      errorMessage,
    });
  }

  /** Applies an asynchronous status update from the PC Companion (answered, expired, cancelled, error). */
  applyRemoteState(questionId: string, status: QuestionStatus | 'error', message?: string | null): void {
    const q = this.questions.get(questionId);
    if (!q) return;
    if (status === 'error') {
      this.markSubmitFailed(questionId, message || 'The agent could not process your answer.');
      return;
    }
    this.questions.set(questionId, {
      ...q,
      status,
      answeredSummary: status === 'answered' ? (message ?? q.answeredSummary ?? null) : (q.answeredSummary ?? null),
    });
    const draft = this.getDraft(questionId);
    this.drafts.set(questionId, {
      ...draft,
      submitting: false,
      errorMessage: status === 'expired' ? (message || 'This question expired.') : null,
    });
  }

  /** Checks timestamps and expires any overdue pending questions locally. */
  sweepExpired(nowMs = Date.now()): number {
    let expiredCount = 0;
    for (const [id, q] of this.questions.entries()) {
      if (q.status === 'pending' && q.expiresAtUtc) {
        const expMs = Date.parse(q.expiresAtUtc);
        if (!Number.isNaN(expMs) && nowMs >= expMs) {
          this.questions.set(id, {...q, status: 'expired'});
          const draft = this.getDraft(id);
          this.drafts.set(id, {...draft, submitting: false, errorMessage: 'This question expired.'});
          expiredCount++;
        }
      }
    }
    return expiredCount;
  }
}

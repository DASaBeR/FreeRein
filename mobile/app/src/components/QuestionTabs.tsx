import React from 'react';
import {ScrollView, StyleSheet, Text, TextInput, TouchableOpacity, View} from 'react-native';
import {
  FREEREIN_COLORS as C,
  FREEREIN_RADIUS as R,
  type AgentQuestion,
  type QuestionDraft,
} from '@freerein/connectivity';

interface QuestionTabsProps {
  questions: readonly AgentQuestion[];
  activeQuestionId: string | null;
  activeDraft: QuestionDraft | null;
  pendingCount: number;
  unseenCount: number;
  onSelectTab: (questionId: string) => void;
  onNextPending: () => void;
  onToggleOption: (questionId: string, optionId: string) => void;
  onToggleOther: (questionId: string) => void;
  onChangeCustomText: (questionId: string, text: string) => void;
  onSubmit: (questionId: string) => void;
}

/** Claude Code marks its suggestion with "(Recommended)" in the label; the badge already says so, so drop the suffix. */
function displayLabel(label: string, isRecommended?: boolean): string {
  return isRecommended ? label.replace(/\s*\(Recommended\)\s*$/i, '') || label : label;
}

export function QuestionTabs({
  questions,
  activeQuestionId,
  activeDraft,
  pendingCount,
  unseenCount,
  onSelectTab,
  onNextPending,
  onToggleOption,
  onToggleOther,
  onChangeCustomText,
  onSubmit,
}: QuestionTabsProps) {
  if (questions.length === 0) {
    return null;
  }

  const active = questions.find(q => q.questionId === activeQuestionId) ?? questions[0]!;
  const isPending = active.status === 'pending';
  const draft: QuestionDraft = activeDraft ?? {
    selectedOptionIds: [],
    otherSelected: false,
    customText: '',
    submitting: false,
    submissionId: null,
    errorMessage: null,
  };

  return (
    <View style={styles.container} accessibilityLabel="Agent questions requiring your response">
      <View style={styles.headerRow}>
        <View style={styles.headerLeft}>
          <Text style={styles.heading}>Questions</Text>
          <View style={[styles.badge, pendingCount > 0 ? styles.badgeCoral : styles.badgeSuccess]}>
            <Text style={[styles.badgeText, pendingCount > 0 ? styles.badgeCoralText : styles.badgeSuccessText]}>
              {pendingCount > 0 ? `${pendingCount} pending` : 'All answered'}
            </Text>
          </View>
          {unseenCount > 0 && (
            <View style={[styles.badge, styles.badgeInfo]}>
              <Text style={styles.badgeInfoText}>+{unseenCount} new</Text>
            </View>
          )}
        </View>
        {pendingCount > 1 && (
          <TouchableOpacity
            style={styles.jumpBtn}
            onPress={onNextPending}
            accessibilityRole="button"
            accessibilityLabel="Jump to next unanswered question">
            <Text style={styles.jumpBtnText}>Next unanswered</Text>
          </TouchableOpacity>
        )}
      </View>

      {/* Horizontally scrollable individual tabs */}
      <ScrollView
        horizontal
        showsHorizontalScrollIndicator={false}
        contentContainerStyle={styles.tabRow}
        accessibilityRole="tablist">
        {questions.map(q => {
          const selected = q.questionId === active.questionId;
          return (
            <TouchableOpacity
              key={q.questionId}
              style={[styles.tab, selected && styles.tabSelected]}
              onPress={() => onSelectTab(q.questionId)}
              accessibilityRole="tab"
              accessibilityState={{selected}}
              accessibilityLabel={`${q.tabLabel}, ${q.status}`}>
              <View
                style={[
                  styles.dot,
                  q.status === 'pending'
                    ? selected
                      ? styles.dotPendingOnSelected
                      : styles.dotPending
                    : q.status === 'answered'
                      ? selected
                        ? styles.dotAnsweredOnSelected
                        : styles.dotAnswered
                      : styles.dotMuted,
                ]}
              />
              <Text style={[styles.tabText, selected && styles.tabTextSelected]}>{q.tabLabel}</Text>
            </TouchableOpacity>
          );
        })}
      </ScrollView>

      {/* Active question panel */}
      <View style={styles.panel}>
        <View style={styles.promptHead}>
          <Text style={styles.prompt}>{active.prompt}</Text>
          <Text style={styles.modeTag}>
            {active.inputMode === 'multiple'
              ? 'Select all that apply'
              : active.inputMode === 'text'
                ? 'Written answer'
                : 'Choose one'}
          </Text>
        </View>
        {active.description ? <Text style={styles.desc}>{active.description}</Text> : null}

        {active.inputMode === 'text' ? (
          <TextInput
            style={styles.textArea}
            multiline
            editable={isPending && !draft.submitting}
            placeholder={active.otherPlaceholder ?? 'Type your answer…'}
            placeholderTextColor={C.textSecondary}
            value={draft.customText}
            onChangeText={t => onChangeCustomText(active.questionId, t)}
            accessibilityLabel={active.prompt}
          />
        ) : (
          <View style={styles.optionsList}>
            {active.options.map(opt => {
              const checked = draft.selectedOptionIds.includes(opt.id);
              const isMulti = active.inputMode === 'multiple';
              return (
                <TouchableOpacity
                  key={opt.id}
                  style={[
                    styles.optionCard,
                    opt.isRecommended && styles.optionRecommended,
                    checked && styles.optionSelected,
                  ]}
                  disabled={!isPending || draft.submitting}
                  onPress={() => onToggleOption(active.questionId, opt.id)}
                  accessibilityRole={isMulti ? 'checkbox' : 'radio'}
                  accessibilityState={{checked, disabled: !isPending || draft.submitting}}>
                  <View style={[isMulti ? styles.checkBox : styles.radioOuter, checked && styles.indicatorActive]}>
                    {checked ? <View style={isMulti ? styles.checkInner : styles.radioInner} /> : null}
                  </View>
                  <View style={styles.optionBody}>
                    <View style={styles.optionLabelRow}>
                      <Text style={styles.optionLabel}>{displayLabel(opt.label, opt.isRecommended)}</Text>
                      {opt.isRecommended ? (
                        <View style={styles.recPill}>
                          <Text style={styles.recPillText}>Recommended</Text>
                        </View>
                      ) : null}
                    </View>
                    {opt.description ? <Text style={styles.optionDesc}>{opt.description}</Text> : null}
                  </View>
                </TouchableOpacity>
              );
            })}

            {active.allowOther ? (
              <View style={[styles.optionCard, styles.otherWrap, draft.otherSelected && styles.optionSelected]}>
                <TouchableOpacity
                  style={styles.otherHeader}
                  disabled={!isPending || draft.submitting}
                  onPress={() => onToggleOther(active.questionId)}
                  accessibilityRole={active.inputMode === 'multiple' ? 'checkbox' : 'radio'}
                  accessibilityState={{checked: draft.otherSelected, disabled: !isPending || draft.submitting}}>
                  <View
                    style={[
                      active.inputMode === 'multiple' ? styles.checkBox : styles.radioOuter,
                      draft.otherSelected && styles.indicatorActive,
                    ]}>
                    {draft.otherSelected ? (
                      <View style={active.inputMode === 'multiple' ? styles.checkInner : styles.radioInner} />
                    ) : null}
                  </View>
                  <View style={styles.optionBody}>
                    <Text style={styles.optionLabel}>{active.otherLabel ?? 'Other…'}</Text>
                    <Text style={styles.optionDesc}>Enter your own custom answer</Text>
                  </View>
                </TouchableOpacity>

                {draft.otherSelected ? (
                  <TextInput
                    style={[styles.textArea, {marginTop: 8}]}
                    multiline
                    editable={isPending && !draft.submitting}
                    placeholder={active.otherPlaceholder ?? 'Type your custom answer…'}
                    placeholderTextColor={C.textSecondary}
                    value={draft.customText}
                    onChangeText={t => onChangeCustomText(active.questionId, t)}
                    accessibilityLabel="Custom answer"
                  />
                ) : null}
              </View>
            ) : null}
          </View>
        )}

        {active.status === 'answered' ? (
          <View style={[styles.feedbackBox, styles.feedbackSuccess]}>
            <Text style={styles.feedbackSuccessText}>✓ Answered: {active.answeredSummary ?? 'Submitted'}</Text>
          </View>
        ) : active.status === 'expired' ? (
          <View style={[styles.feedbackBox, styles.feedbackError]}>
            <Text style={styles.feedbackErrorText}>This question expired before an answer was submitted.</Text>
          </View>
        ) : active.status === 'cancelled' ? (
          <View style={[styles.feedbackBox, styles.feedbackInfo]}>
            <Text style={styles.feedbackInfoText}>This question was cancelled.</Text>
          </View>
        ) : draft.errorMessage ? (
          <View style={[styles.feedbackBox, styles.feedbackError]}>
            <Text style={styles.feedbackErrorText}>{draft.errorMessage}</Text>
          </View>
        ) : null}

        {isPending ? (
          <TouchableOpacity
            style={[styles.submitBtn, draft.submitting && styles.submitBtnDisabled]}
            disabled={draft.submitting}
            onPress={() => onSubmit(active.questionId)}
            accessibilityRole="button"
            accessibilityLabel={`Submit answer for ${active.tabLabel}`}>
            <Text style={styles.submitBtnText}>{draft.submitting ? 'Submitting…' : 'Submit Answer'}</Text>
          </TouchableOpacity>
        ) : null}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    backgroundColor: C.surfacePrimary,
    borderRadius: R.lg,
    borderWidth: 1,
    borderColor: '#E2CBC3',
    borderLeftWidth: 4,
    borderLeftColor: C.coral,
    padding: 14,
    gap: 10,
  },
  headerRow: {flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8},
  headerLeft: {flexDirection: 'row', alignItems: 'center', gap: 8, flexWrap: 'wrap'},
  heading: {fontSize: 16, fontWeight: '700', color: C.textPrimary},
  badge: {paddingHorizontal: 9, paddingVertical: 3, borderRadius: R.pill},
  badgeCoral: {backgroundColor: C.coralSoft},
  badgeCoralText: {color: C.coralText, fontSize: 12, fontWeight: '700'},
  badgeSuccess: {backgroundColor: C.successSoft},
  badgeSuccessText: {color: C.success, fontSize: 12, fontWeight: '700'},
  badgeInfo: {backgroundColor: C.infoSoft},
  badgeInfoText: {color: C.info, fontSize: 12, fontWeight: '700'},
  badgeText: {fontSize: 12, fontWeight: '700'},
  jumpBtn: {
    backgroundColor: C.surfaceSecondary,
    borderColor: C.borderStrong,
    borderWidth: 1,
    borderRadius: R.md,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  jumpBtnText: {fontSize: 12, fontWeight: '600', color: C.textPrimary},
  tabRow: {flexDirection: 'row', gap: 8, paddingBottom: 4},
  tab: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    minHeight: 38,
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderRadius: R.md,
    backgroundColor: C.bgMain,
    borderWidth: 1,
    borderColor: C.border,
  },
  tabSelected: {backgroundColor: C.jade, borderColor: C.jade},
  tabText: {fontSize: 13, fontWeight: '600', color: C.textPrimary},
  tabTextSelected: {color: C.jadeTextOnFill},
  dot: {width: 8, height: 8, borderRadius: 4},
  dotPending: {backgroundColor: C.coral},
  dotPendingOnSelected: {backgroundColor: '#FFD4C7'},
  dotAnswered: {backgroundColor: C.success},
  dotAnsweredOnSelected: {backgroundColor: '#B8F0D8'},
  dotMuted: {backgroundColor: C.textSecondary},
  panel: {borderTopWidth: 1, borderTopColor: C.border, paddingTop: 12, gap: 10},
  promptHead: {gap: 4},
  prompt: {fontSize: 15, fontWeight: '700', color: C.textPrimary},
  modeTag: {fontSize: 12, fontWeight: '600', color: C.textSecondary},
  desc: {fontSize: 13, color: C.textSecondary},
  optionsList: {gap: 8},
  optionCard: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: 10,
    padding: 12,
    borderRadius: R.md,
    borderWidth: 1.5,
    borderColor: C.border,
    backgroundColor: C.surfacePrimary,
  },
  optionRecommended: {backgroundColor: C.jadeSoft, borderColor: '#B4D7C7'},
  optionSelected: {borderColor: C.jade},
  optionBody: {flex: 1, gap: 2},
  optionLabelRow: {flexDirection: 'row', alignItems: 'center', flexWrap: 'wrap', gap: 6},
  optionLabel: {fontSize: 14, fontWeight: '600', color: C.textPrimary},
  optionDesc: {fontSize: 12.5, color: C.textSecondary},
  recPill: {backgroundColor: C.surfacePrimary, borderWidth: 1, borderColor: '#A9CFBD', paddingHorizontal: 8, paddingVertical: 2, borderRadius: R.pill},
  recPillText: {fontSize: 11, fontWeight: '700', color: C.jade},
  radioOuter: {
    width: 20,
    height: 20,
    borderRadius: 10,
    borderWidth: 2,
    borderColor: C.borderStrong,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 1,
  },
  radioInner: {width: 10, height: 10, borderRadius: 5, backgroundColor: C.jade},
  checkBox: {
    width: 20,
    height: 20,
    borderRadius: 5,
    borderWidth: 2,
    borderColor: C.borderStrong,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 1,
  },
  checkInner: {width: 11, height: 11, borderRadius: 2, backgroundColor: C.jade},
  indicatorActive: {borderColor: C.jade},
  otherWrap: {flexDirection: 'column', alignItems: 'stretch'},
  otherHeader: {flexDirection: 'row', alignItems: 'flex-start', gap: 10},
  textArea: {
    minHeight: 74,
    borderRadius: R.md,
    borderWidth: 1,
    borderColor: C.borderStrong,
    backgroundColor: C.bgMain,
    color: C.textPrimary,
    padding: 10,
    fontSize: 14,
    textAlignVertical: 'top',
  },
  feedbackBox: {padding: 10, borderRadius: R.md},
  feedbackSuccess: {backgroundColor: C.successSoft},
  feedbackSuccessText: {color: C.success, fontSize: 13, fontWeight: '600'},
  feedbackError: {backgroundColor: C.errorSoft},
  feedbackErrorText: {color: C.error, fontSize: 13, fontWeight: '600'},
  feedbackInfo: {backgroundColor: C.infoSoft},
  feedbackInfoText: {color: C.info, fontSize: 13, fontWeight: '600'},
  submitBtn: {
    backgroundColor: C.jade,
    borderRadius: R.md,
    minHeight: 44,
    alignItems: 'center',
    justifyContent: 'center',
    paddingHorizontal: 16,
  },
  submitBtnDisabled: {opacity: 0.55},
  submitBtnText: {color: C.jadeTextOnFill, fontSize: 14, fontWeight: '700'},
});


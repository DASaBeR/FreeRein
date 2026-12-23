import React, {useRef, useState} from 'react';
import {
  ActivityIndicator,
  ScrollView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
  type NativeScrollEvent,
  type NativeSyntheticEvent,
} from 'react-native';
import {
  FREEREIN_COLORS as C,
  FREEREIN_RADIUS as R,
  type BridgedSessionSummary,
  type ChatTranscriptItem,
} from '@freerein/connectivity';
import {MarkdownView} from './MarkdownView';

interface ChatTranscriptViewProps {
  session: BridgedSessionSummary | null;
  items: readonly ChatTranscriptItem[];
  hasMoreHistory: boolean;
  loadingHistory: boolean;
  onLoadOlder: () => void;
  onOpenSwitcher: () => void;
}

export function ChatTranscriptView({
  session,
  items,
  hasMoreHistory,
  loadingHistory,
  onLoadOlder,
  onOpenSwitcher,
}: ChatTranscriptViewProps) {
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [pinnedToBottom, setPinnedToBottom] = useState(true);
  const scrollRef = useRef<React.ComponentRef<typeof ScrollView> | null>(null);

  const toggleExpand = (id: string) => {
    setExpandedIds(prev => ({...prev, [id]: !prev[id]}));
  };

  const handleScroll = (e: NativeSyntheticEvent<NativeScrollEvent>) => {
    const {contentOffset, contentSize, layoutMeasurement} = e.nativeEvent;
    const atBottom = contentSize.height - contentOffset.y - layoutMeasurement.height < 48;
    setPinnedToBottom(atBottom);
  };

  const formatTime = (iso: string) => (iso.length >= 19 ? iso.slice(11, 16) : '');

  if (!session) {
    return (
      <View style={styles.emptyCard}>
        <Text style={styles.emptyTitle}>No chat selected</Text>
        <Text style={styles.emptyDesc}>
          Pick an approved project folder on the Projects tab to mirror your active PC Antigravity session or start a new chat.
        </Text>
        <TouchableOpacity style={styles.emptyBtn} onPress={onOpenSwitcher} accessibilityRole="button">
          <Text style={styles.emptyBtnText}>Browse Project Sessions</Text>
        </TouchableOpacity>
      </View>
    );
  }

  const isRunning = session.runState === 'running';

  return (
    <View style={styles.shell}>
      {/* Compact Session Header Bar */}
      <View style={styles.sessionBar}>
        <View style={{flex: 1, minWidth: 0}}>
          <Text style={styles.sessionTitle} numberOfLines={1}>
            {session.title}
          </Text>
          <View style={styles.sessionMetaRow}>
            <View style={styles.providerPill}>
              <Text style={styles.providerPillText}>{session.providerDisplayName}</Text>
            </View>
            {session.projectId ? (
              <Text style={styles.projectLabel} numberOfLines={1}>
                {session.projectId}
              </Text>
            ) : null}
            <View style={[styles.runPill, isRunning ? styles.runPillActive : styles.runPillIdle]}>
              <Text style={[styles.runPillText, isRunning ? styles.runPillTextActive : styles.runPillTextIdle]}>
                {isRunning ? '● Live' : 'Idle'}
              </Text>
            </View>
          </View>
        </View>
        <TouchableOpacity style={styles.switchBtn} onPress={onOpenSwitcher} accessibilityRole="button">
          <Text style={styles.switchBtnText}>Switch</Text>
        </TouchableOpacity>
      </View>

      {/* Scrollable Chat Stream */}
      <View style={styles.streamWrap}>
        <ScrollView
          ref={scrollRef}
          style={styles.stream}
          contentContainerStyle={styles.streamContent}
          onScroll={handleScroll}
          scrollEventThrottle={64}
          keyboardShouldPersistTaps="handled"
          onContentSizeChange={() => {
            if (pinnedToBottom) {
              scrollRef.current?.scrollToEnd({animated: false});
            }
          }}>
          {hasMoreHistory ? (
            <TouchableOpacity
              style={styles.loadOlderBtn}
              onPress={onLoadOlder}
              disabled={loadingHistory}
              accessibilityRole="button">
              <Text style={styles.loadOlderText}>
                {loadingHistory ? 'Loading older messages…' : 'Load earlier messages ↑'}
              </Text>
            </TouchableOpacity>
          ) : null}

          {loadingHistory && items.length === 0 ? (
            <View style={styles.loadingBox}>
              <ActivityIndicator color={C.jade} />
              <Text style={styles.loadingText}>Syncing transcript from PC…</Text>
            </View>
          ) : items.length === 0 ? (
            <View style={styles.loadingBox}>
              <Text style={styles.loadingText}>
                Session ready. Send a prompt below or prompt Antigravity on your PC to watch live here.
              </Text>
            </View>
          ) : (
            items.map(item => {
              const expanded = Boolean(expandedIds[item.id]);

              if (item.kind === 'user') {
                return (
                  <View key={item.id} style={styles.userRow}>
                    <View style={styles.userBubble}>
                      <Text style={styles.userText} selectable>
                        {item.markdown}
                      </Text>
                      <Text style={styles.userTime}>{formatTime(item.timestampUtc)}</Text>
                    </View>
                  </View>
                );
              }

              if (item.kind === 'thinking') {
                return (
                  <View key={item.id} style={styles.thinkingWrap}>
                    <TouchableOpacity
                      style={styles.thinkingPill}
                      onPress={() => toggleExpand(item.id)}
                      accessibilityRole="button">
                      <Text style={styles.thinkingPillText}>
                        {item.status === 'running' ? '● Thinking…' : 'Thought process'}
                      </Text>
                      <Text style={styles.expandHint}>{expanded ? 'Hide ▲' : 'Show ▼'}</Text>
                    </TouchableOpacity>
                    {expanded ? (
                      <View style={styles.thinkingBody}>
                        <MarkdownView markdown={item.markdown} compact />
                      </View>
                    ) : null}
                  </View>
                );
              }

              // A question Claude is asking in VS Code right now (Away off): shown read-only, never answerable here.
              if (item.kind === 'tool_call' && item.toolName === 'AskUserQuestion' && item.status === 'running') {
                return (
                  <View key={item.id} style={styles.askCard} accessibilityRole="summary">
                    <Text style={styles.askTitle}>Claude is asking in VS Code</Text>
                    {item.toolInput ? (
                      <Text style={styles.askBody} selectable>
                        {item.toolInput}
                      </Text>
                    ) : (
                      <Text style={styles.askBody}>{item.toolSummary || item.markdown}</Text>
                    )}
                    <Text style={styles.askHint}>
                      Answer it in VS Code on your PC. To answer questions here instead, turn on "I'm away" before Claude asks.
                    </Text>
                  </View>
                );
              }

              if (item.kind === 'tool_call') {
                const running = item.status === 'running';
                const failed = item.status === 'error';
                const icon = running ? '⏳' : failed ? '✕' : '✓';
                const badgeStyle = running
                  ? styles.toolBadgeRunning
                  : failed
                    ? styles.toolBadgeError
                    : styles.toolBadgeDone;
                const badgeTextStyle = running
                  ? styles.toolBadgeTextRunning
                  : failed
                    ? styles.toolBadgeTextError
                    : styles.toolBadgeTextDone;
                const hasDetails = Boolean(item.toolInput || item.toolOutput);

                return (
                  <View key={item.id} style={[styles.toolCard, running && styles.toolCardRunning]}>
                    <TouchableOpacity
                      style={styles.toolHeader}
                      onPress={() => hasDetails && toggleExpand(item.id)}
                      disabled={!hasDetails}
                      accessibilityRole="button">
                      <View style={[styles.toolBadge, badgeStyle]}>
                        <Text style={[styles.toolBadgeText, badgeTextStyle]}>{icon}</Text>
                      </View>
                      <View style={{flex: 1, minWidth: 0}}>
                        <Text style={styles.toolSummary} numberOfLines={expanded ? undefined : 1}>
                          {item.toolSummary || item.markdown}
                        </Text>
                        {item.toolName ? (
                          <Text style={styles.toolNameMeta}>{item.toolName}</Text>
                        ) : null}
                      </View>
                      {hasDetails ? (
                        <Text style={styles.expandHint}>{expanded ? '▲' : '▼'}</Text>
                      ) : null}
                    </TouchableOpacity>

                    {expanded && hasDetails ? (
                      <View style={styles.toolBody}>
                        {item.toolInput ? (
                          <View style={styles.toolSection}>
                            <Text style={styles.toolSectionLabel}>INPUT</Text>
                            <ScrollView horizontal showsHorizontalScrollIndicator>
                              <Text style={styles.toolPre} selectable>
                                {item.toolInput}
                              </Text>
                            </ScrollView>
                          </View>
                        ) : null}
                        {item.toolOutput ? (
                          <View style={styles.toolSection}>
                            <Text style={styles.toolSectionLabel}>OUTPUT</Text>
                            <ScrollView horizontal showsHorizontalScrollIndicator>
                              <Text style={styles.toolPre} selectable>
                                {item.toolOutput}
                              </Text>
                            </ScrollView>
                          </View>
                        ) : null}
                      </View>
                    ) : null}
                  </View>
                );
              }

              if (item.kind === 'status') {
                return (
                  <View key={item.id} style={styles.statusRow}>
                    <View style={styles.statusPill}>
                      <Text style={styles.statusPillText} numberOfLines={2}>
                        {item.markdown}
                      </Text>
                    </View>
                  </View>
                );
              }

              // Assistant Markdown response
              return (
                <View key={item.id} style={styles.assistantCard}>
                  <View style={styles.assistantHeader}>
                    <Text style={styles.assistantLabel}>{session.providerDisplayName}</Text>
                    <Text style={styles.assistantMeta}>
                      {item.model ? `${item.model} · ` : ''}
                      {formatTime(item.timestampUtc)}
                    </Text>
                  </View>
                  <MarkdownView markdown={item.markdown} />
                </View>
              );
            })
          )}

          {isRunning ? (
            <View style={styles.liveIndicator}>
              <ActivityIndicator size="small" color={C.jade} />
              <Text style={styles.liveIndicatorText}>Agent is working on PC…</Text>
            </View>
          ) : null}
        </ScrollView>

        {!pinnedToBottom ? (
          <TouchableOpacity
            style={styles.jumpBtn}
            onPress={() => {
              setPinnedToBottom(true);
              scrollRef.current?.scrollToEnd({animated: true});
            }}
            accessibilityRole="button">
            <Text style={styles.jumpBtnText}>Jump to latest ↓</Text>
          </TouchableOpacity>
        ) : null}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  shell: {flex: 1, minHeight: 0},
  emptyCard: {
    margin: 14,
    backgroundColor: C.surfacePrimary,
    borderWidth: 1,
    borderColor: C.border,
    borderRadius: R.lg,
    padding: 20,
    alignItems: 'center',
    gap: 10,
  },
  emptyTitle: {fontSize: 17, fontWeight: '700', color: C.textPrimary},
  emptyDesc: {fontSize: 13.5, color: C.textSecondary, textAlign: 'center', lineHeight: 20},
  emptyBtn: {
    marginTop: 4,
    backgroundColor: C.jade,
    paddingHorizontal: 16,
    paddingVertical: 11,
    borderRadius: R.md,
  },
  emptyBtnText: {color: C.jadeTextOnFill, fontWeight: '700', fontSize: 14},
  sessionBar: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    backgroundColor: C.surfacePrimary,
    borderBottomWidth: 1,
    borderBottomColor: C.border,
    paddingHorizontal: 14,
    paddingVertical: 10,
  },
  sessionTitle: {fontSize: 15, fontWeight: '700', color: C.textPrimary},
  sessionMetaRow: {flexDirection: 'row', alignItems: 'center', gap: 6, marginTop: 3, flexWrap: 'wrap'},
  providerPill: {backgroundColor: C.infoSoft, paddingHorizontal: 7, paddingVertical: 2, borderRadius: R.pill},
  providerPillText: {fontSize: 11, fontWeight: '700', color: C.info},
  projectLabel: {fontSize: 11.5, color: C.textSecondary, fontFamily: 'monospace'},
  runPill: {paddingHorizontal: 7, paddingVertical: 2, borderRadius: R.pill},
  runPillActive: {backgroundColor: C.successSoft},
  runPillIdle: {backgroundColor: C.surfaceSecondary},
  runPillText: {fontSize: 11, fontWeight: '700'},
  runPillTextActive: {color: C.success},
  runPillTextIdle: {color: C.textSecondary},
  switchBtn: {
    backgroundColor: C.surfaceSecondary,
    borderWidth: 1,
    borderColor: C.borderStrong,
    borderRadius: R.md,
    paddingHorizontal: 11,
    paddingVertical: 7,
  },
  switchBtnText: {fontSize: 12.5, fontWeight: '700', color: C.textPrimary},
  streamWrap: {flex: 1, position: 'relative'},
  stream: {flex: 1},
  streamContent: {padding: 12, gap: 10, paddingBottom: 24},
  loadOlderBtn: {
    alignSelf: 'center',
    backgroundColor: C.surfacePrimary,
    borderWidth: 1,
    borderColor: C.borderStrong,
    borderRadius: R.pill,
    paddingHorizontal: 14,
    paddingVertical: 7,
  },
  loadOlderText: {fontSize: 12.5, fontWeight: '600', color: C.jade},
  loadingBox: {alignItems: 'center', justifyContent: 'center', paddingVertical: 32, gap: 10},
  loadingText: {fontSize: 13.5, color: C.textSecondary, textAlign: 'center', paddingHorizontal: 16},
  userRow: {alignItems: 'flex-end'},
  userBubble: {
    maxWidth: '88%',
    backgroundColor: C.jadeSoft,
    borderWidth: 1,
    borderColor: '#BCD8CA',
    borderRadius: R.lg,
    borderBottomRightRadius: 4,
    paddingHorizontal: 13,
    paddingVertical: 10,
    gap: 4,
  },
  userText: {fontSize: 14.5, color: C.textPrimary, lineHeight: 21},
  userTime: {fontSize: 10.5, color: C.jadeHover, alignSelf: 'flex-end', fontFamily: 'monospace'},
  thinkingWrap: {gap: 6},
  thinkingPill: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    backgroundColor: C.lilacSoft,
    borderWidth: 1,
    borderColor: '#D8CEE9',
    borderRadius: R.md,
    paddingHorizontal: 12,
    paddingVertical: 8,
  },
  thinkingPillText: {fontSize: 12.5, fontWeight: '700', color: C.lilacText},
  expandHint: {fontSize: 11.5, fontWeight: '600', color: C.textSecondary},
  thinkingBody: {
    backgroundColor: C.surfacePrimary,
    borderWidth: 1,
    borderColor: '#E1DAF0',
    borderRadius: R.md,
    padding: 11,
  },
  toolCard: {
    backgroundColor: C.surfacePrimary,
    borderWidth: 1,
    borderColor: C.border,
    borderRadius: R.md,
    overflow: 'hidden',
  },
  toolCardRunning: {borderColor: C.jade, backgroundColor: '#FAFDFB'},
  toolHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 9,
    paddingHorizontal: 11,
    paddingVertical: 9,
  },
  toolBadge: {
    width: 22,
    height: 22,
    borderRadius: R.pill,
    alignItems: 'center',
    justifyContent: 'center',
  },
  toolBadgeDone: {backgroundColor: C.successSoft},
  toolBadgeRunning: {backgroundColor: C.warningSoft},
  toolBadgeError: {backgroundColor: C.errorSoft},
  toolBadgeText: {fontSize: 11.5, fontWeight: '800'},
  toolBadgeTextDone: {color: C.success},
  toolBadgeTextRunning: {color: C.warning},
  toolBadgeTextError: {color: C.error},
  toolSummary: {fontSize: 13, fontWeight: '600', color: C.textPrimary},
  toolNameMeta: {fontSize: 11, color: C.textSecondary, fontFamily: 'monospace'},
  askCard: {
    borderWidth: 1,
    borderColor: C.coral,
    borderLeftWidth: 4,
    borderRadius: 10,
    backgroundColor: C.coralSoft,
    padding: 12,
    marginVertical: 6,
  },
  askTitle: {fontSize: 14, fontWeight: '700', color: C.coralText, marginBottom: 6},
  askBody: {fontSize: 13, color: C.textPrimary, lineHeight: 19},
  askHint: {fontSize: 12, color: C.textSecondary, marginTop: 8},
  toolBody: {
    backgroundColor: C.terminalBg,
    borderTopWidth: 1,
    borderTopColor: C.terminalBorder,
    padding: 10,
    gap: 8,
  },
  toolSection: {gap: 4},
  toolSectionLabel: {
    fontSize: 10.5,
    fontWeight: '700',
    color: C.terminalTextSecondary,
    letterSpacing: 0.5,
  },
  toolPre: {
    fontFamily: 'monospace',
    fontSize: 11.5,
    lineHeight: 17,
    color: C.terminalTextPrimary,
  },
  statusRow: {alignItems: 'center'},
  statusPill: {
    backgroundColor: C.surfaceSecondary,
    borderRadius: R.pill,
    paddingHorizontal: 11,
    paddingVertical: 4,
  },
  statusPillText: {fontSize: 11.5, fontWeight: '600', color: C.textSecondary, textAlign: 'center'},
  assistantCard: {
    backgroundColor: C.surfacePrimary,
    borderWidth: 1,
    borderColor: C.border,
    borderRadius: R.lg,
    padding: 14,
    gap: 8,
  },
  assistantHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 8,
    paddingBottom: 6,
    borderBottomWidth: 1,
    borderBottomColor: C.border,
  },
  assistantLabel: {fontSize: 12.5, fontWeight: '700', color: C.jade},
  assistantMeta: {fontSize: 11, color: C.textSecondary, fontFamily: 'monospace'},
  liveIndicator: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    paddingVertical: 10,
  },
  liveIndicatorText: {fontSize: 13, fontWeight: '600', color: C.jade},
  jumpBtn: {
    position: 'absolute',
    right: 14,
    bottom: 14,
    backgroundColor: C.jade,
    paddingHorizontal: 13,
    paddingVertical: 8,
    borderRadius: R.pill,
    elevation: 3,
  },
  jumpBtnText: {color: C.jadeTextOnFill, fontSize: 12.5, fontWeight: '700'},
});


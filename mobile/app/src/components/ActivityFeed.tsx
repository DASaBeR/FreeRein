import React, {useMemo, useRef, useState} from 'react';
import {
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
  type NativeScrollEvent,
  type NativeSyntheticEvent,
} from 'react-native';
import {
  FREEREIN_COLORS as C,
  FREEREIN_RADIUS as R,
  parseAnsiSegments,
  type AgentActivityEvent,
} from '@freerein/connectivity';

interface ActivityFeedProps {
  events: readonly AgentActivityEvent[];
  rawOutput: string;
  sessionTitle: string;
}

export function ActivityFeed({events, rawOutput, sessionTitle}: ActivityFeedProps) {
  const [search, setSearch] = useState('');
  const [showRaw, setShowRaw] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [pinnedToBottom, setPinnedToBottom] = useState(true);
  const scrollRef = useRef<React.ComponentRef<typeof ScrollView> | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return events;
    return events.filter(ev =>
      `${ev.title} ${ev.summary} ${ev.detail ?? ''} ${ev.toolName ?? ''} ${ev.command ?? ''} ${ev.filePath ?? ''}`
        .toLowerCase()
        .includes(q),
    );
  }, [events, search]);

  const handleScroll = (e: NativeSyntheticEvent<NativeScrollEvent>) => {
    const {contentOffset, contentSize, layoutMeasurement} = e.nativeEvent;
    const atBottom = contentSize.height - contentOffset.y - layoutMeasurement.height < 36;
    setPinnedToBottom(atBottom);
  };

  const toggleExpand = (id: string) => {
    setExpandedIds(prev => ({...prev, [id]: !prev[id]}));
  };

  const toneColor = (tone: string) => {
    switch (tone) {
      case 'green':
        return C.terminalJade;
      case 'red':
        return C.terminalError;
      case 'amber':
        return C.terminalAmber;
      case 'cyan':
        return C.terminalCyan;
      case 'lilac':
        return C.terminalLilac;
      case 'muted':
        return C.terminalTextSecondary;
      default:
        return C.terminalTextPrimary;
    }
  };

  const accentForKind = (kind: AgentActivityEvent['kind']) => {
    if (kind === 'message') return C.terminalJade;
    if (kind === 'command' || kind === 'tool_start' || kind === 'tool_result') return C.terminalLilac;
    if (kind === 'file_change') return C.terminalCyan;
    if (kind === 'question' || kind === 'approval') return C.terminalCoral;
    if (kind === 'error') return C.terminalError;
    if (kind === 'warning') return C.terminalAmber;
    return C.terminalBorder;
  };

  return (
    <View style={styles.wrap}>
      <View style={styles.toolbar}>
        <Text style={styles.toolbarTitle} numberOfLines={1}>
          {sessionTitle}
        </Text>
        <TouchableOpacity
          style={styles.toggleBtn}
          onPress={() => setShowRaw(v => !v)}
          accessibilityRole="button">
          <Text style={styles.toggleBtnText}>{showRaw ? 'Structured view' : 'Raw terminal'}</Text>
        </TouchableOpacity>
      </View>

      <View style={styles.searchBar}>
        <TextInput
          style={styles.searchInput}
          placeholder="Search messages, commands, or tools…"
          placeholderTextColor={C.textSecondary}
          value={search}
          onChangeText={setSearch}
          accessibilityLabel="Search agent activity"
        />
      </View>

      <View style={styles.terminalBox}>
        <ScrollView
          ref={scrollRef}
          style={styles.scrollArea}
          nestedScrollEnabled
          onScroll={handleScroll}
          scrollEventThrottle={64}
          onContentSizeChange={() => {
            if (pinnedToBottom) {
              scrollRef.current?.scrollToEnd({animated: false});
            }
          }}>
          {showRaw ? (
            rawOutput ? (
              <Text style={styles.rawText} selectable>
                {parseAnsiSegments(rawOutput).map((seg, idx) => (
                  <Text
                    key={idx}
                    style={{
                      color: toneColor(seg.tone),
                      fontWeight: seg.bold ? '700' : '400',
                    }}>
                    {seg.text}
                  </Text>
                ))}
              </Text>
            ) : (
              <Text style={styles.emptyText}>No raw terminal output yet.</Text>
            )
          ) : filtered.length === 0 ? (
            <Text style={styles.emptyText}>
              {events.length === 0
                ? 'Start an agent session or launch the Interactive Demo to see live activity here.'
                : 'No activity matches your search.'}
            </Text>
          ) : (
            filtered.map(ev => {
              const expanded = Boolean(expandedIds[ev.id]);
              return (
                <View key={ev.id} style={[styles.evCard, {borderLeftColor: accentForKind(ev.kind)}]}>
                  <View style={styles.evHead}>
                    <Text style={styles.evTitle}>{ev.title}</Text>
                    <Text style={styles.evTime}>{ev.timestampUtc.slice(11, 19)}</Text>
                  </View>
                  {ev.command ? (
                    <Text style={styles.evCmd} selectable>
                      $ {ev.command}
                    </Text>
                  ) : null}
                  {ev.kind === 'terminal' && ev.rawText ? (
                    <Text style={styles.rawText} selectable>
                      {parseAnsiSegments(ev.rawText).map((seg, i) => (
                        <Text key={i} style={{color: toneColor(seg.tone), fontWeight: seg.bold ? '700' : '400'}}>
                          {seg.text}
                        </Text>
                      ))}
                    </Text>
                  ) : (
                    <Text style={styles.evSummary} selectable>
                      {ev.summary}
                    </Text>
                  )}
                  {ev.detail ? (
                    <TouchableOpacity onPress={() => toggleExpand(ev.id)} style={styles.detailToggle}>
                      <Text style={styles.detailToggleText}>{expanded ? 'Hide details ▲' : 'View details ▼'}</Text>
                    </TouchableOpacity>
                  ) : null}
                  {expanded && ev.detail ? (
                    <Text style={styles.detailPre} selectable>
                      {ev.detail}
                    </Text>
                  ) : null}
                </View>
              );
            })
          )}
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
  wrap: {
    backgroundColor: C.surfacePrimary,
    borderRadius: R.lg,
    borderWidth: 1,
    borderColor: C.border,
    overflow: 'hidden',
  },
  toolbar: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingHorizontal: 14,
    paddingVertical: 11,
    borderBottomWidth: 1,
    borderBottomColor: C.border,
    gap: 8,
  },
  toolbarTitle: {fontSize: 15, fontWeight: '700', color: C.textPrimary, flex: 1},
  toggleBtn: {
    backgroundColor: C.surfaceSecondary,
    borderWidth: 1,
    borderColor: C.borderStrong,
    borderRadius: R.sm,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  toggleBtnText: {fontSize: 12, fontWeight: '600', color: C.textPrimary},
  searchBar: {padding: 10, backgroundColor: C.bgMain, borderBottomWidth: 1, borderBottomColor: C.border},
  searchInput: {
    backgroundColor: C.surfacePrimary,
    borderWidth: 1,
    borderColor: C.borderStrong,
    borderRadius: R.md,
    paddingHorizontal: 11,
    paddingVertical: 8,
    fontSize: 13.5,
    color: C.textPrimary,
  },
  terminalBox: {backgroundColor: C.terminalBg, minHeight: 220, maxHeight: 360},
  scrollArea: {padding: 12},
  emptyText: {color: C.terminalTextSecondary, fontSize: 13, textAlign: 'center', paddingVertical: 24},
  evCard: {
    backgroundColor: C.terminalSurface,
    borderWidth: 1,
    borderColor: C.terminalBorder,
    borderLeftWidth: 3,
    borderRadius: R.md,
    padding: 10,
    marginBottom: 8,
    gap: 4,
  },
  evHead: {flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 8},
  evTitle: {color: C.terminalTextPrimary, fontSize: 13, fontWeight: '700', flex: 1},
  evTime: {color: C.terminalTextSecondary, fontSize: 11, fontFamily: 'monospace'},
  evSummary: {color: C.terminalTextPrimary, fontSize: 13, lineHeight: 19},
  evCmd: {
    backgroundColor: '#21231F',
    color: C.terminalJade,
    fontFamily: 'monospace',
    fontSize: 12,
    padding: 7,
    borderRadius: R.sm,
  },
  rawText: {color: C.terminalTextPrimary, fontFamily: 'monospace', fontSize: 12, lineHeight: 18},
  detailToggle: {paddingTop: 4},
  detailToggleText: {color: C.terminalTextSecondary, fontSize: 12, fontWeight: '600'},
  detailPre: {
    backgroundColor: '#1F211D',
    color: C.terminalTextPrimary,
    fontFamily: 'monospace',
    fontSize: 11.5,
    padding: 8,
    borderRadius: R.sm,
  },
  jumpBtn: {
    position: 'absolute',
    right: 12,
    bottom: 12,
    backgroundColor: C.jade,
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderRadius: R.pill,
  },
  jumpBtnText: {color: C.jadeTextOnFill, fontSize: 12, fontWeight: '700'},
});

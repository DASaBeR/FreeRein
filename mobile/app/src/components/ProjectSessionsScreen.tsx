import React, {useMemo, useState} from 'react';
import {ScrollView, StyleSheet, Text, TextInput, TouchableOpacity, View} from 'react-native';
import {
  FREEREIN_COLORS as C,
  FREEREIN_RADIUS as R,
  type BridgeProviderInfo,
  type BridgedSessionSummary,
} from '@freerein/connectivity';
import type {AvailableProjectItem} from '../sessionController';

interface ProjectSessionsScreenProps {
  connected: boolean;
  projects: readonly AvailableProjectItem[];
  selectedProjectId: string | null;
  providers: readonly BridgeProviderInfo[];
  sessions: readonly BridgedSessionSummary[];
  allSessions: readonly BridgedSessionSummary[];
  activeSessionId: string | null;
  /** Sessions where Claude waits for an answer or approval (Phase 11C-5). */
  waitingSessionIds?: readonly string[];
  onSelectProject: (projectId: string) => void;
  onOpenSession: (sessionId: string) => void;
  onStartNewSession: (providerId: string, projectId: string, opts?: {prompt?: string; title?: string}) => void;
  onRefresh: () => void;
  onGoConnect: () => void;
}

export function ProjectSessionsScreen({
  connected,
  projects,
  selectedProjectId,
  providers,
  sessions,
  allSessions,
  activeSessionId,
  waitingSessionIds = [],
  onSelectProject,
  onOpenSession,
  onStartNewSession,
  onRefresh,
  onGoConnect,
}: ProjectSessionsScreenProps) {
  const [showNewForm, setShowNewForm] = useState(false);
  const [selectedProvider, setSelectedProvider] = useState('antigravity');
  const [newTitle, setNewTitle] = useState('');
  const [newPrompt, setNewPrompt] = useState('');
  const [search, setSearch] = useState('');

  const sessionCountByProject = useMemo(() => {
    const counts = new Map<string, number>();
    for (const s of allSessions) {
      if (s.projectId) {
        counts.set(s.projectId, (counts.get(s.projectId) ?? 0) + 1);
      }
    }
    return counts;
  }, [allSessions]);

  const effectiveProviders: readonly BridgeProviderInfo[] = useMemo(() => {
    if (providers.length > 0) {
      return providers;
    }
    return [
      {
        providerId: 'antigravity',
        displayName: 'Google Antigravity',
        isAvailable: true,
        supportsDiscovery: true,
        supportsLiveTail: true,
        supportsResume: true,
        supportsCreate: true,
      },
    ];
  }, [providers]);

  const filteredSessions = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter(s =>
      `${s.title} ${s.providerDisplayName} ${s.lastPreview ?? ''} ${s.sessionId}`.toLowerCase().includes(q),
    );
  }, [sessions, search]);

  const formatRelative = (iso: string) => {
    try {
      const diffSec = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
      if (!Number.isFinite(diffSec) || diffSec < 15) return 'just now';
      if (diffSec < 60) return `${diffSec}s ago`;
      const min = Math.floor(diffSec / 60);
      if (min < 60) return `${min}m ago`;
      const hr = Math.floor(min / 60);
      if (hr < 24) return `${hr}h ago`;
      return new Date(iso).toLocaleDateString();
    } catch {
      return '';
    }
  };

  if (!connected) {
    return (
      <View style={styles.card}>
        <Text style={styles.cardTitle}>Connect to your PC first</Text>
        <Text style={styles.muted}>
          Once connected, your approved PC project folders and live Antigravity conversations appear here automatically.
        </Text>
        <TouchableOpacity style={styles.primaryBtn} onPress={onGoConnect}>
          <Text style={styles.primaryBtnText}>Go to Connect</Text>
        </TouchableOpacity>
      </View>
    );
  }

  return (
    <View style={styles.stack}>
      {/* Step 1: Project-First Folder Selector */}
      <View style={styles.card}>
        <View style={styles.cardHeadRow}>
          <View style={{flex: 1}}>
            <Text style={styles.cardTitle}>Project Folders</Text>
            <Text style={styles.muted}>Choose a folder to browse or start chats on your PC.</Text>
          </View>
          <TouchableOpacity style={styles.iconBtn} onPress={onRefresh} accessibilityRole="button">
            <Text style={styles.iconBtnText}>Refresh</Text>
          </TouchableOpacity>
        </View>

        {projects.length === 0 ? (
          <View style={styles.emptyBox}>
            <Text style={styles.emptyTitle}>No folders granted to this phone yet</Text>
            <Text style={styles.muted}>
              On your PC Companion dashboard, add a workspace folder under Workspaces &amp; Agents and enable it for this phone under Devices &amp; Pairing.
            </Text>
          </View>
        ) : (
          <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chipRow}>
            {projects.map(p => {
              const active = p.projectId === selectedProjectId;
              const count = sessionCountByProject.get(p.projectId) ?? 0;
              return (
                <TouchableOpacity
                  key={p.projectId}
                  style={[styles.projectChip, active && styles.projectChipActive]}
                  onPress={() => onSelectProject(p.projectId)}
                  accessibilityRole="button">
                  <Text style={[styles.projectChipText, active && styles.projectChipTextActive]}>
                    {p.displayName}
                  </Text>
                  <View style={[styles.countPill, active && styles.countPillActive]}>
                    <Text style={[styles.countPillText, active && styles.countPillTextActive]}>{count}</Text>
                  </View>
                </TouchableOpacity>
              );
            })}
          </ScrollView>
        )}

        {selectedProjectId ? (
          <View style={styles.actionRow}>
            <TouchableOpacity
              style={[styles.primaryBtn, {flex: 1}]}
              onPress={() => setShowNewForm(v => !v)}
              accessibilityRole="button">
              <Text style={styles.primaryBtnText}>{showNewForm ? 'Close New Session' : '+ New Session'}</Text>
            </TouchableOpacity>
          </View>
        ) : null}
      </View>

      {/* Collapsible New Session Sheet */}
      {showNewForm && selectedProjectId ? (
        <View style={[styles.card, styles.newSessionCard]}>
          <Text style={styles.cardTitle}>New Session in {selectedProjectId}</Text>
          <Text style={styles.muted}>
            Starts a native conversation on your PC so you can view &amp; continue it on both phone and PC.
          </Text>

          <Text style={styles.fieldLabel}>Agent</Text>
          <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chipRow}>
            {effectiveProviders.map(prov => {
              const chosen = selectedProvider === prov.providerId;
              const enabled = prov.supportsCreate && prov.isAvailable;
              return (
                <TouchableOpacity
                  key={prov.providerId}
                  style={[styles.agentChip, chosen && styles.agentChipActive, !enabled && styles.agentChipDisabled]}
                  disabled={!enabled}
                  onPress={() => setSelectedProvider(prov.providerId)}>
                  <Text style={[styles.agentChipText, chosen && styles.agentChipTextActive]}>
                    {prov.displayName}
                    {!enabled ? ' (Unavailable)' : ''}
                  </Text>
                </TouchableOpacity>
              );
            })}
          </ScrollView>

          <Text style={styles.fieldLabel}>Title (optional)</Text>
          <TextInput
            style={styles.input}
            placeholder="e.g., Review authentication flow"
            placeholderTextColor={C.textSecondary}
            value={newTitle}
            onChangeText={setNewTitle}
            maxLength={80}
          />

          <Text style={styles.fieldLabel}>First Prompt (optional)</Text>
          <TextInput
            style={[styles.input, styles.multilineInput]}
            placeholder="Ask your agent to inspect code, fix a bug, or write a plan…"
            placeholderTextColor={C.textSecondary}
            value={newPrompt}
            onChangeText={setNewPrompt}
            multiline
            textAlignVertical="top"
          />

          <TouchableOpacity
            style={styles.primaryBtn}
            onPress={() => {
              const trimmedTitle = newTitle.trim();
              const trimmedPrompt = newPrompt.trim();
              setNewTitle('');
              setNewPrompt('');
              setShowNewForm(false);
              onStartNewSession(selectedProvider, selectedProjectId, {
                ...(trimmedTitle ? {title: trimmedTitle} : {}),
                ...(trimmedPrompt ? {prompt: trimmedPrompt} : {}),
              });
            }}>
            <Text style={styles.primaryBtnText}>Start Session on PC</Text>
          </TouchableOpacity>
        </View>
      ) : null}

      {/* Step 2: Chat Sessions for Selected Folder */}
      {selectedProjectId ? (
        <View style={styles.card}>
          <View style={styles.cardHeadRow}>
            <Text style={styles.cardTitle}>Chats in {selectedProjectId}</Text>
            <View style={styles.totalBadge}>
              <Text style={styles.totalBadgeText}>{filteredSessions.length}</Text>
            </View>
          </View>

          {sessions.length > 3 ? (
            <TextInput
              style={styles.input}
              placeholder="Search chats by title or preview…"
              placeholderTextColor={C.textSecondary}
              value={search}
              onChangeText={setSearch}
            />
          ) : null}

          {filteredSessions.length === 0 ? (
            <View style={styles.emptyBox}>
              <Text style={styles.emptyTitle}>
                {sessions.length === 0 ? 'No chats discovered in this folder yet' : 'No matching chats'}
              </Text>
              <Text style={styles.muted}>
                Open a conversation in Antigravity on your PC inside this folder, or tap + New Session above.
              </Text>
            </View>
          ) : (
            <View style={styles.sessionList}>
              {filteredSessions.map(s => {
                const isSelected = s.sessionId === activeSessionId;
                const isRunning = s.runState === 'running';
                const isWaiting = waitingSessionIds.includes(s.sessionId);
                return (
                  <TouchableOpacity
                    key={s.sessionId}
                    style={[styles.sessionItem, isSelected && styles.sessionItemActive]}
                    onPress={() => onOpenSession(s.sessionId)}
                    accessibilityRole="button">
                    <View style={styles.sessionTopRow}>
                      <Text style={styles.sessionTitle} numberOfLines={1}>
                        {s.title}
                      </Text>
                      {isWaiting ? (
                        <View style={styles.waitingPill} accessibilityLabel="Waiting for you">
                          <Text style={styles.waitingPillText}>Waiting for you</Text>
                        </View>
                      ) : null}
                      <View style={[styles.statePill, isRunning ? styles.statePillLive : styles.statePillIdle]}>
                        <Text style={[styles.statePillText, isRunning ? styles.statePillTextLive : styles.statePillTextIdle]}>
                          {isRunning ? '● Live' : 'Idle'}
                        </Text>
                      </View>
                    </View>

                    {s.lastPreview ? (
                      <Text style={styles.sessionPreview} numberOfLines={2}>
                        {s.lastPreview}
                      </Text>
                    ) : null}

                    <View style={styles.sessionFooter}>
                      <View style={styles.agentBadge}>
                        <Text style={styles.agentBadgeText}>{s.providerDisplayName}</Text>
                      </View>
                      {s.queuedPromptCount > 0 ? (
                        <View style={styles.queuedBadge}>
                          <Text style={styles.queuedBadgeText}>{s.queuedPromptCount} queued</Text>
                        </View>
                      ) : null}
                      <Text style={styles.sessionTime}>
                        {s.itemCount} msg{s.itemCount === 1 ? '' : 's'} · {formatRelative(s.lastActivityUtc)}
                      </Text>
                    </View>
                  </TouchableOpacity>
                );
              })}
            </View>
          )}
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  waitingPill: {
    backgroundColor: C.coralSoft,
    borderRadius: 999,
    paddingHorizontal: 8,
    paddingVertical: 2,
    marginRight: 6,
  },
  waitingPillText: {fontSize: 11, fontWeight: '700', color: C.coralText},
  stack: {gap: 14},
  card: {
    backgroundColor: C.surfacePrimary,
    borderColor: C.border,
    borderWidth: 1,
    borderRadius: R.lg,
    padding: 15,
    gap: 10,
  },
  newSessionCard: {borderColor: '#B5D7C6', backgroundColor: '#FBFDFC'},
  cardHeadRow: {flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 8},
  cardTitle: {fontSize: 16, fontWeight: '700', color: C.textPrimary},
  muted: {fontSize: 13, color: C.textSecondary, lineHeight: 19},
  fieldLabel: {fontSize: 12.5, fontWeight: '700', color: C.textPrimary, marginTop: 2},
  iconBtn: {
    backgroundColor: C.surfaceSecondary,
    borderWidth: 1,
    borderColor: C.borderStrong,
    borderRadius: R.md,
    paddingHorizontal: 11,
    paddingVertical: 7,
  },
  iconBtnText: {fontSize: 12.5, fontWeight: '600', color: C.textPrimary},
  chipRow: {flexDirection: 'row', gap: 8, paddingVertical: 2},
  projectChip: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 7,
    paddingHorizontal: 13,
    paddingVertical: 9,
    borderRadius: R.pill,
    borderWidth: 1,
    borderColor: C.borderStrong,
    backgroundColor: C.bgMain,
  },
  projectChipActive: {backgroundColor: C.jade, borderColor: C.jade},
  projectChipText: {fontSize: 13.5, fontWeight: '700', color: C.textPrimary},
  projectChipTextActive: {color: C.jadeTextOnFill},
  countPill: {
    backgroundColor: C.surfaceSecondary,
    borderRadius: R.pill,
    paddingHorizontal: 7,
    paddingVertical: 1,
  },
  countPillActive: {backgroundColor: 'rgba(255,255,255,0.22)'},
  countPillText: {fontSize: 11.5, fontWeight: '700', color: C.textSecondary},
  countPillTextActive: {color: '#FFFFFF'},
  actionRow: {flexDirection: 'row', gap: 8, marginTop: 2},
  agentChip: {
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: R.pill,
    borderWidth: 1,
    borderColor: C.borderStrong,
    backgroundColor: C.bgMain,
  },
  agentChipActive: {backgroundColor: C.jade, borderColor: C.jade},
  agentChipDisabled: {opacity: 0.45},
  agentChipText: {fontSize: 13, fontWeight: '600', color: C.textPrimary},
  agentChipTextActive: {color: C.jadeTextOnFill},
  input: {
    backgroundColor: C.bgMain,
    borderColor: C.borderStrong,
    borderWidth: 1,
    borderRadius: R.md,
    color: C.textPrimary,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 14,
  },
  multilineInput: {minHeight: 82},
  primaryBtn: {
    backgroundColor: C.jade,
    borderRadius: R.md,
    minHeight: 44,
    paddingHorizontal: 15,
    alignItems: 'center',
    justifyContent: 'center',
  },
  primaryBtnText: {color: C.jadeTextOnFill, fontWeight: '700', fontSize: 14},
  totalBadge: {
    backgroundColor: C.jadeSoft,
    paddingHorizontal: 9,
    paddingVertical: 3,
    borderRadius: R.pill,
  },
  totalBadgeText: {fontSize: 12, fontWeight: '700', color: C.jade},
  emptyBox: {
    backgroundColor: C.bgMain,
    borderWidth: 1,
    borderStyle: 'dashed',
    borderColor: C.borderStrong,
    borderRadius: R.md,
    padding: 16,
    gap: 5,
  },
  emptyTitle: {fontSize: 14, fontWeight: '700', color: C.textPrimary},
  sessionList: {gap: 9},
  sessionItem: {
    backgroundColor: C.bgMain,
    borderWidth: 1,
    borderColor: C.border,
    borderRadius: R.md,
    padding: 12,
    gap: 6,
  },
  sessionItemActive: {backgroundColor: C.jadeSoft, borderColor: C.jade},
  sessionTopRow: {flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 8},
  sessionTitle: {flex: 1, fontSize: 14.5, fontWeight: '700', color: C.textPrimary},
  statePill: {paddingHorizontal: 8, paddingVertical: 2, borderRadius: R.pill},
  statePillLive: {backgroundColor: C.successSoft},
  statePillIdle: {backgroundColor: C.surfaceSecondary},
  statePillText: {fontSize: 11, fontWeight: '700'},
  statePillTextLive: {color: C.success},
  statePillTextIdle: {color: C.textSecondary},
  sessionPreview: {fontSize: 13, color: C.textSecondary, lineHeight: 18},
  sessionFooter: {flexDirection: 'row', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginTop: 2},
  agentBadge: {backgroundColor: C.infoSoft, paddingHorizontal: 7, paddingVertical: 2, borderRadius: R.pill},
  agentBadgeText: {fontSize: 11, fontWeight: '700', color: C.info},
  queuedBadge: {backgroundColor: C.coralSoft, paddingHorizontal: 7, paddingVertical: 2, borderRadius: R.pill},
  queuedBadgeText: {fontSize: 11, fontWeight: '700', color: C.coralText},
  sessionTime: {fontSize: 11.5, color: C.textSecondary, marginLeft: 'auto'},
});


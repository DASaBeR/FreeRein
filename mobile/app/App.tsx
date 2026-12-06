import React, {useEffect, useMemo, useState} from 'react';
import {
  Image,
  KeyboardAvoidingView,
  Linking,
  Modal,
  Platform,
  ScrollView,
  StatusBar,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import {SafeAreaProvider, SafeAreaView} from 'react-native-safe-area-context';
import {
  FREEREIN_COLORS as C,
  FREEREIN_RADIUS as R,
  portForwardingWarning,
  type MobileDeviceIdentity,
  type NetworkAvailability,
} from '@freerein/connectivity';
import {createNativeNoiseCrypto} from './src/nativeCrypto';
import {AndroidNonVpnNetworkMonitor, loadOrCreateKeystoreIdentity} from './src/nativeBridges';
import {MobileSessionController, type SessionSnapshot} from './src/sessionController';
import {QuestionTabs} from './src/components/QuestionTabs';
import {ActivityFeed} from './src/components/ActivityFeed';
import {OnboardingCard} from './src/components/OnboardingCard';
import {QrScannerModal} from './src/components/QrScannerModal';

type Tab = 'activity' | 'sessions' | 'connect' | 'settings';

export default function App() {
  const crypto = useMemo(() => createNativeNoiseCrypto(), []);
  const monitor = useMemo(() => new AndroidNonVpnNetworkMonitor(), []);

  const [tab, setTab] = useState<Tab>('connect');
  const [identity, setIdentity] = useState<MobileDeviceIdentity | null>(null);
  const [network, setNetwork] = useState<NetworkAvailability>(monitor.current);
  const [controller, setController] = useState<MobileSessionController | null>(null);
  const [snap, setSnap] = useState<SessionSnapshot | null>(null);

  const [qrInput, setQrInput] = useState('');
  const [scannerOpen, setScannerOpen] = useState(false);
  const [endpointInput, setEndpointInput] = useState('');
  const [selectedAgent, setSelectedAgent] = useState('agy');
  const [selectedProject, setSelectedProject] = useState('');
  const [promptInput, setPromptInput] = useState('');
  const [relayUrlInput, setRelayUrlInput] = useState('');
  const [relayPinInput, setRelayPinInput] = useState('');
  const [showAdvancedNet, setShowAdvancedNet] = useState(false);

  useEffect(() => {
    const unsubNet = monitor.subscribe(next => setNetwork(next));
    let unsubCtrl: (() => void) | undefined;
    let ctrlRef: MobileSessionController | null = null;
    let mounted = true;

    loadOrCreateKeystoreIdentity(crypto)
      .then(async id => {
        if (!mounted) return;
        setIdentity(id);
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'ready', deviceId: id.deviceId, fingerprint: id.fingerprint})}`);
        const ctrl = new MobileSessionController(id, crypto, monitor);
        ctrlRef = ctrl;
        unsubCtrl = ctrl.subscribe(next => {
          setSnap(next);
          setRelayUrlInput(prev => prev || next.relayUrl);
          setRelayPinInput(prev => prev || next.relaySpkiPin);
          if (next.availableProjects.length > 0) {
            const firstProj = next.availableProjects[0]!.projectId;
            setSelectedProject(prev => prev || firstProj);
          }
        });
        await ctrl.initialize();
        setController(ctrl);

        const initialUrl = await Linking.getInitialURL();
        if (initialUrl) {
          const routed = ctrl.handleDeepLink(initialUrl);
          if (routed === 'pair') {
            setQrInput(initialUrl);
            setShowAdvancedNet(true);
            setTab('connect');
          } else if (routed === 'activity') {
            setTab('activity');
          }
        }
      })
      .catch(err => {
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'init_error', error: String(err)})}`);
      });

    const linkSub = Linking.addEventListener('url', ({url}) => {
      if (url.startsWith('freerein://pair?')) {
        setQrInput(url);
        setShowAdvancedNet(true);
        setTab('connect');
      } else if (ctrlRef?.handleDeepLink(url) === 'activity') {
        setTab('activity');
      }
    });

    return () => {
      mounted = false;
      unsubNet();
      unsubCtrl?.();
      ctrlRef?.dispose();
      linkSub.remove();
    };
  }, [crypto, monitor]);

  const pfWarn = useMemo(() => portForwardingWarning(), []);
  const connStatus = snap?.connectionStatus;
  const activeSession = snap?.sessions.find(s => s.sessionId === snap.activeSessionId) ?? null;

  const toneBadgeStyle = (tone?: string) => {
    if (tone === 'success') return {bg: C.successSoft, fg: C.success};
    if (tone === 'warning') return {bg: C.warningSoft, fg: C.warning};
    if (tone === 'error') return {bg: C.errorSoft, fg: C.error};
    if (tone === 'info') return {bg: C.infoSoft, fg: C.info};
    return {bg: C.surfaceSecondary, fg: C.textSecondary};
  };

  const badgeColors = toneBadgeStyle(connStatus?.tone);

  return (
    <SafeAreaProvider>
      <SafeAreaView style={styles.root} edges={['top', 'bottom', 'left', 'right']}>
        <StatusBar barStyle="dark-content" />

      {/* Warm Light-First Header */}
      <View style={styles.header}>
        <View style={styles.brandRow}>
          <View style={styles.brandMark}>
            <Image
              source={require('./src/assets/freerein-mark-white.png')}
              style={styles.brandMarkImg}
              resizeMode="contain"
              accessibilityIgnoresInvertColors
            />
          </View>
          <View>
            <Text style={styles.title}>FreeRein</Text>
            <Text style={styles.subtitle}>
              {snap?.connected ? connStatus?.modeHumanLabel : snap?.pairedPc ? 'Your computer' : 'Not set up yet'}
            </Text>
          </View>
        </View>
        <View style={[styles.statusPill, {backgroundColor: badgeColors.bg}]}>
          <Text style={[styles.statusPillText, {color: badgeColors.fg}]}>
            {connStatus?.label ?? 'Starting…'}
          </Text>
        </View>
      </View>

      {/* Actionable In-App Notification Banner (deep links straight to waiting question tab) */}
      {snap?.recentNotification ? (
        <TouchableOpacity
          style={styles.notifBanner}
          onPress={() => {
            controller?.handleDeepLink(snap.recentNotification!.deepLink);
            setTab('activity');
          }}
          accessibilityRole="button">
          <View style={{flex: 1}}>
            <Text style={styles.notifTitle}>{snap.recentNotification.title}</Text>
            <Text style={styles.notifBody}>{snap.recentNotification.body}</Text>
          </View>
          <TouchableOpacity onPress={() => controller?.dismissNotification()}>
            <Text style={styles.notifDismiss}>Dismiss</Text>
          </TouchableOpacity>
        </TouchableOpacity>
      ) : null}

      {/* Primary 4-Tab Navigation */}
      <View style={styles.navBar} accessibilityRole="tablist">
        {(
          [
            {id: 'activity', label: 'Activity', badge: snap?.pendingQuestionCount ?? 0},
            {id: 'sessions', label: 'Sessions', badge: 0},
            {id: 'connect', label: 'Connect', badge: 0},
            {id: 'settings', label: 'Settings', badge: 0},
          ] as const
        ).map(item => {
          const active = tab === item.id;
          return (
            <TouchableOpacity
              key={item.id}
              style={[styles.navItem, active && styles.navItemActive]}
              onPress={() => setTab(item.id)}
              accessibilityRole="tab"
              accessibilityState={{selected: active}}>
              <Text style={[styles.navText, active && styles.navTextActive]}>{item.label}</Text>
              {item.badge > 0 ? (
                <View style={styles.navBadge}>
                  <Text style={styles.navBadgeText}>{item.badge}</Text>
                </View>
              ) : null}
            </TouchableOpacity>
          );
        })}
      </View>

      <KeyboardAvoidingView
        style={{flex: 1}}
        behavior={Platform.OS === 'ios' ? 'padding' : 'height'}>
      <ScrollView contentContainerStyle={styles.scroll} keyboardShouldPersistTaps="handled">
        {/* ACTIVITY TAB: Questions + Live Agent Activity + Composer */}
        {tab === 'activity' && (
          <>
            {!snap?.connected ? (
              <View style={styles.card}>
                <Text style={styles.cardTitle}>{connStatus?.headline ?? 'Not connected'}</Text>
                <Text style={styles.muted}>{connStatus?.explanation}</Text>
                <TouchableOpacity
                  style={styles.primaryBtn}
                  onPress={() => (snap?.pairedPc ? void controller?.connectPairedPc() : setTab('connect'))}>
                  <Text style={styles.primaryBtnText}>
                    {snap?.pairedPc ? 'Reconnect to Computer' : 'Set Up Connection'}
                  </Text>
                </TouchableOpacity>
              </View>
            ) : null}

            {snap?.needsSessionRefresh ? (
              <View style={[styles.card, {borderColor: C.warning}]}>
                <Text style={styles.warnTitle}>Some output arrived while offline</Text>
                <Text style={styles.muted}>Refresh to sync the latest session state from your computer.</Text>
                <TouchableOpacity style={styles.secondaryBtn} onPress={() => void controller?.syncWorkspaceCatalog()}>
                  <Text style={styles.secondaryBtnText}>Refresh Session</Text>
                </TouchableOpacity>
              </View>
            ) : null}

            {/* Dedicated Agent Question Tabs */}
            {snap && snap.questions.length > 0 ? (
              <QuestionTabs
                questions={snap.questions}
                activeQuestionId={snap.activeQuestionId}
                activeDraft={snap.activeQuestionDraft}
                pendingCount={snap.pendingQuestionCount}
                unseenCount={snap.unseenQuestionCount}
                onSelectTab={id => controller?.selectQuestionTab(id)}
                onNextPending={() => controller?.jumpToNextPendingQuestion()}
                onToggleOption={(qid, oid) => controller?.toggleQuestionOption(qid, oid)}
                onToggleOther={qid => controller?.toggleQuestionOther(qid)}
                onChangeCustomText={(qid, t) => controller?.setQuestionCustomText(qid, t)}
                onSubmit={qid => void controller?.submitQuestionAnswer(qid)}
              />
            ) : null}

            {/* Warm-Graphite Integrated Activity & Terminal Feed */}
            <ActivityFeed
              events={snap?.activeEvents ?? []}
              rawOutput={snap?.activeRawOutput ?? ''}
              sessionTitle={activeSession?.title ?? (snap?.activeSessionId ? `Session ${snap.activeSessionId}` : 'Agent Activity')}
            />

            {/* Message Composer & Stop */}
            <View style={styles.card}>
              <TextInput
                style={styles.input}
                placeholder={
                  snap?.activeSessionId
                    ? 'Send an instruction to your agent…'
                    : 'Start a session on the Sessions tab first…'
                }
                placeholderTextColor={C.textSecondary}
                value={promptInput}
                onChangeText={setPromptInput}
                editable={Boolean(snap?.connected && snap?.activeSessionId)}
                returnKeyType="send"
                onSubmitEditing={() => {
                  const text = promptInput.trim();
                  if (!text) return;
                  setPromptInput('');
                  void controller?.sendPrompt(text);
                }}
              />
              <View style={styles.row}>
                <TouchableOpacity
                  style={[styles.primaryBtn, {flex: 1}, (!snap?.connected || !snap?.activeSessionId) && styles.btnDisabled]}
                  disabled={!snap?.connected || !snap?.activeSessionId}
                  onPress={() => {
                    const text = promptInput.trim();
                    if (!text) return;
                    setPromptInput('');
                    void controller?.sendPrompt(text);
                  }}>
                  <Text style={styles.primaryBtnText}>Send Message</Text>
                </TouchableOpacity>
                {snap?.activeSessionId ? (
                  <TouchableOpacity
                    style={styles.dangerBtn}
                    onPress={() => void controller?.stopActiveAgent()}>
                    <Text style={styles.dangerBtnText}>Stop</Text>
                  </TouchableOpacity>
                ) : null}
              </View>
            </View>
          </>
        )}

        {/* SESSIONS TAB: Switch, Start, or Try Demo */}
        {tab === 'sessions' && (
          <>
            <View style={styles.card}>
              <Text style={styles.cardTitle}>Start a Session</Text>
              <Text style={styles.muted}>
                Pick a coding agent and approved workspace folder from your computer.
              </Text>

              <Text style={styles.fieldLabel}>Agent</Text>
              <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chipRow}>
                {(snap?.availableAgents.length
                  ? snap.availableAgents
                  : [
                      {agentId: 'agy', displayName: 'Antigravity', isAvailable: true},
                      {agentId: 'claude-code', displayName: 'Claude Code', isAvailable: true},
                      {agentId: 'codex', displayName: 'Codex', isAvailable: true},
                      {agentId: 'opencode', displayName: 'OpenCode', isAvailable: true},
                      {agentId: 'guided-demo', displayName: 'Interactive Demo', isAvailable: true},
                    ]
                ).map(a => {
                  const chosen = selectedAgent === a.agentId;
                  return (
                    <TouchableOpacity
                      key={a.agentId}
                      style={[styles.chip, chosen && styles.chipActive]}
                      onPress={() => setSelectedAgent(a.agentId)}>
                      <Text style={[styles.chipText, chosen && styles.chipTextActive]}>{a.displayName}</Text>
                    </TouchableOpacity>
                  );
                })}
              </ScrollView>

              <Text style={styles.fieldLabel}>Workspace</Text>
              {snap && snap.availableProjects.length > 0 ? (
                <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chipRow}>
                  {snap.availableProjects.map(p => {
                    const chosen = selectedProject === p.projectId;
                    return (
                      <TouchableOpacity
                        key={p.projectId}
                        style={[styles.chip, chosen && styles.chipActive]}
                        onPress={() => setSelectedProject(p.projectId)}>
                        <Text style={[styles.chipText, chosen && styles.chipTextActive]}>{p.displayName}</Text>
                      </TouchableOpacity>
                    );
                  })}
                </ScrollView>
              ) : (
                <TextInput
                  style={styles.input}
                  placeholder="Workspace ID (or pick Interactive Demo above)"
                  placeholderTextColor={C.textSecondary}
                  value={selectedProject}
                  onChangeText={setSelectedProject}
                  autoCapitalize="none"
                />
              )}

              <View style={styles.row}>
                <TouchableOpacity
                  style={[styles.primaryBtn, {flex: 1}]}
                  onPress={() => {
                    void controller?.startAgent(selectedAgent, selectedProject.trim());
                    setTab('activity');
                  }}>
                  <Text style={styles.primaryBtnText}>Start Session</Text>
                </TouchableOpacity>
                <TouchableOpacity
                  style={styles.secondaryBtn}
                  onPress={() => void controller?.syncWorkspaceCatalog()}>
                  <Text style={styles.secondaryBtnText}>Refresh</Text>
                </TouchableOpacity>
              </View>
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>Active &amp; Recent Sessions</Text>
              {(snap?.sessions ?? []).length === 0 ? (
                <Text style={styles.muted}>No sessions running yet. Start one above or try the Interactive Demo.</Text>
              ) : (
                (snap?.sessions ?? []).map(s => {
                  const selected = s.sessionId === snap?.activeSessionId;
                  return (
                    <TouchableOpacity
                      key={s.sessionId}
                      style={[styles.sessionRow, selected && styles.sessionRowActive]}
                      onPress={() => {
                        controller?.selectSession(s.sessionId);
                        setTab('activity');
                      }}>
                      <View style={{flex: 1}}>
                        <Text style={styles.sessionTitle}>{s.title}</Text>
                        <Text style={styles.muted}>
                          {s.agentDisplayName ?? s.agent} · {s.projectId}
                        </Text>
                      </View>
                      <View style={styles.statusPillSmall}>
                        <Text style={styles.statusPillSmallText}>
                          {(s.pendingQuestionCount ?? 0) > 0 ? `${s.pendingQuestionCount} waiting` : s.state}
                        </Text>
                      </View>
                    </TouchableOpacity>
                  );
                })
              )}
            </View>
          </>
        )}

        {/* CONNECT TAB: Onboarding or Friendly Connection Health & Reconnect */}
        {tab === 'connect' && (
          <>
            {snap?.pairingSucceededBanner ? (
              <View style={styles.successCard}>
                <Text style={styles.successTitle}>✓ Paired &amp; Connected!</Text>
                <Text style={styles.muted}>
                  Your phone is securely linked to your computer. Open the Sessions tab to start or follow an agent.
                </Text>
                <View style={styles.row}>
                  <TouchableOpacity
                    style={styles.primaryBtn}
                    onPress={() => {
                      controller?.dismissPairingSuccess();
                      setTab('sessions');
                    }}>
                    <Text style={styles.primaryBtnText}>Open Sessions</Text>
                  </TouchableOpacity>
                </View>
              </View>
            ) : null}

            {!snap?.pairedPc ? (
              <OnboardingCard
                qrInput={qrInput}
                onChangeQrInput={setQrInput}
                onPair={() => void controller?.pairWithQrUri(qrInput.trim())}
                onScanQr={() => setScannerOpen(true)}
                discoveredHosts={snap?.discoveredHosts ?? []}
                statusMessage={snap?.statusMessage ?? ''}
                connecting={Boolean(snap?.connecting)}
              />
            ) : (
              <>
                <View style={styles.card}>
                  <Text style={styles.cardTitle}>{connStatus?.headline}</Text>
                  <Text style={styles.body}>{connStatus?.explanation}</Text>
                  <Text style={styles.hintAction}>{connStatus?.recommendedAction}</Text>

                  <View style={styles.metaRow}>
                    <Text style={styles.muted}>
                      Phone network:{' '}
                      {!network.available
                        ? 'Offline'
                        : network.transport === 'wifi_or_ethernet'
                          ? 'Wi-Fi'
                          : network.transport === 'cellular'
                            ? 'Mobile data'
                            : 'Online (VPN active)'}
                      {snap.lastRttMs !== null ? ` · ${snap.lastRttMs} ms` : ''}
                    </Text>
                  </View>

                  <View style={styles.row}>
                    {!snap.connected ? (
                      <TouchableOpacity
                        style={[styles.primaryBtn, {flex: 1}]}
                        onPress={() => void controller?.connectPairedPc()}>
                        <Text style={styles.primaryBtnText}>
                          {snap.connecting || snap.reconnecting ? 'Connecting…' : 'Connect to Computer'}
                        </Text>
                      </TouchableOpacity>
                    ) : (
                      <>
                        <TouchableOpacity style={styles.secondaryBtn} onPress={() => void controller?.sendPing()}>
                          <Text style={styles.secondaryBtnText}>Check Health</Text>
                        </TouchableOpacity>
                        <TouchableOpacity style={styles.dangerBtn} onPress={() => void controller?.disconnect()}>
                          <Text style={styles.dangerBtnText}>Disconnect</Text>
                        </TouchableOpacity>
                      </>
                    )}
                  </View>
                </View>

                {snap.discoveredHosts.length > 0 ? (
                  <View style={styles.card}>
                    <Text style={styles.cardTitle}>Nearby on Wi-Fi</Text>
                    {snap.discoveredHosts.map(h => (
                      <TouchableOpacity
                        key={h.url}
                        style={styles.sessionRow}
                        onPress={() => void controller?.connectPairedPc(h.url)}>
                        <Text style={styles.sessionTitle}>{h.name}</Text>
                        <Text style={styles.linkText}>Connect</Text>
                      </TouchableOpacity>
                    ))}
                  </View>
                ) : null}

                {/* Progressive Disclosure: Advanced Networking (Manual IP / Port Forwarding / Re-pair) */}
                <TouchableOpacity
                  style={styles.disclosureBtn}
                  onPress={() => setShowAdvancedNet(v => !v)}>
                  <Text style={styles.disclosureText}>
                    {showAdvancedNet ? 'Hide advanced connection options ▲' : 'Advanced connection & pairing options ▼'}
                  </Text>
                </TouchableOpacity>

                {showAdvancedNet ? (
                  <View style={styles.card}>
                    <Text style={styles.cardTitle}>Add Manual Address (Advanced)</Text>
                    <TextInput
                      style={styles.input}
                      placeholder="192.168.1.50:47321 or wss://relay.example/ws"
                      placeholderTextColor={C.textSecondary}
                      value={endpointInput}
                      onChangeText={setEndpointInput}
                      autoCapitalize="none"
                    />
                    <TouchableOpacity
                      style={styles.secondaryBtn}
                      onPress={() => void controller?.addManualEndpoint(endpointInput)}>
                      <Text style={styles.secondaryBtnText}>Save Address</Text>
                    </TouchableOpacity>
                    <Text style={styles.warnText}>
                      {pfWarn.title}: {pfWarn.suggestedAction}
                    </Text>

                    <Text style={[styles.cardTitle, {marginTop: 10}]}>Re-pair with a New QR Link</Text>
                    <TextInput
                      style={styles.input}
                      placeholder="freerein://pair?v=1&…"
                      placeholderTextColor={C.textSecondary}
                      value={qrInput}
                      onChangeText={setQrInput}
                      autoCapitalize="none"
                    />
                    <TouchableOpacity
                      style={styles.secondaryBtn}
                      onPress={() => void controller?.pairWithQrUri(qrInput.trim())}>
                      <Text style={styles.secondaryBtnText}>Pair Again</Text>
                    </TouchableOpacity>
                  </View>
                ) : null}
              </>
            )}
          </>
        )}

        {/* SETTINGS TAB: Notifications, Biometrics, Self-Hosted Relay, Device Info */}
        {tab === 'settings' && (
          <>
            <View style={styles.card}>
              <Text style={styles.cardTitle}>Notifications &amp; Privacy</Text>
              <Text style={styles.muted}>
                Note: Background delivery depends on Android battery optimization and your chosen network path.
              </Text>
              {snap ? (
                <>
                  {(
                    [
                      ['notifyOnQuestion', 'Alert when agent asks a question'],
                      ['notifyOnApproval', 'Alert on permission approvals'],
                      ['notifyOnCompletion', 'Alert when task finishes'],
                      ['notifyOnError', 'Alert on errors'],
                      ['notifyOnDisconnect', 'Alert on disconnect'],
                      ['hideSensitiveContent', 'Hide sensitive snippets in alerts'],
                    ] as const
                  ).map(([key, label]) => (
                    <View key={key} style={styles.switchRow}>
                      <Text style={styles.switchLabel}>{label}</Text>
                      <Switch
                        value={Boolean(snap.notificationPrefs[key])}
                        trackColor={{false: C.borderStrong, true: C.jade}}
                        onValueChange={val =>
                          void controller?.setNotificationPrefs({
                            ...snap.notificationPrefs,
                            [key]: val,
                          })
                        }
                      />
                    </View>
                  ))}
                </>
              ) : null}
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>Unlock &amp; Biometric Protection</Text>
              <Text style={styles.muted}>
                Choose how often FreeRein asks for biometrics or device PIN.
              </Text>
              <View style={styles.row}>
                <TouchableOpacity
                  style={snap?.biometricMode === 'per_session' ? styles.primaryBtn : styles.secondaryBtn}
                  onPress={() => void controller?.setBiometricMode('per_session')}>
                  <Text style={snap?.biometricMode === 'per_session' ? styles.primaryBtnText : styles.secondaryBtnText}>
                    Once per session
                  </Text>
                </TouchableOpacity>
                <TouchableOpacity
                  style={snap?.biometricMode === 'per_permission' ? styles.primaryBtn : styles.secondaryBtn}
                  onPress={() => void controller?.setBiometricMode('per_permission')}>
                  <Text style={snap?.biometricMode === 'per_permission' ? styles.primaryBtnText : styles.secondaryBtnText}>
                    Every permission
                  </Text>
                </TouchableOpacity>
              </View>
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>Self-Hosted Relay (Optional)</Text>
              <Text style={styles.muted}>
                Only needed if you host your own Relay container for away-from-home cellular access.
              </Text>
              <TextInput
                style={styles.input}
                placeholder="wss://relay.yourdomain.com/ws"
                placeholderTextColor={C.textSecondary}
                value={relayUrlInput}
                onChangeText={setRelayUrlInput}
                autoCapitalize="none"
              />
              <TextInput
                style={styles.input}
                placeholder="sha256/… (required for self-signed TLS certs)"
                placeholderTextColor={C.textSecondary}
                value={relayPinInput}
                onChangeText={setRelayPinInput}
                autoCapitalize="none"
              />
              <TouchableOpacity
                style={styles.secondaryBtn}
                onPress={() => void controller?.setRelayConfig(relayUrlInput, relayPinInput)}>
                <Text style={styles.secondaryBtnText}>Save Relay Settings</Text>
              </TouchableOpacity>
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>This Phone’s Security Identity</Text>
              <Text style={styles.mono}>ID: {identity?.deviceId ?? 'Loading…'}</Text>
              <Text style={styles.mono}>Fingerprint: {identity?.fingerprint ?? '…'}</Text>
              {snap?.pairedPc ? (
                <TouchableOpacity style={[styles.dangerBtn, {marginTop: 8}]} onPress={() => void controller?.unpair()}>
                  <Text style={styles.dangerBtnText}>Remove Paired Computer</Text>
                </TouchableOpacity>
              ) : null}
            </View>
          </>
        )}
      </ScrollView>
      </KeyboardAvoidingView>

      {/* Live 6-Digit SAS Confirmation Modal */}
      <Modal visible={snap?.pendingSas !== null && snap?.pendingSas !== undefined} transparent animationType="fade">
        <View style={styles.modalOverlay}>
          <View style={styles.modalCard}>
            <Text style={styles.cardTitle}>Confirm 6-Digit Security Code</Text>
            <Text style={styles.sasCode}>{snap?.pendingSas?.sasCode}</Text>
            <Text style={styles.body}>
              Verify this exact 6-digit code appears on your computer screen before approving.
            </Text>
            <Text style={styles.mono}>PC Fingerprint: {snap?.pendingSas?.pcFingerprint}</Text>
            <View style={styles.row}>
              <TouchableOpacity
                style={[styles.primaryBtn, {flex: 1}]}
                onPress={() => snap?.pendingSas?.resolve(true)}>
                <Text style={styles.primaryBtnText}>Codes Match — Approve</Text>
              </TouchableOpacity>
              <TouchableOpacity
                style={styles.dangerBtn}
                onPress={() => snap?.pendingSas?.resolve(false)}>
                <Text style={styles.dangerBtnText}>Reject</Text>
              </TouchableOpacity>
            </View>
          </View>
        </View>
      </Modal>

      {/* Live Explicit Permission Approval Modal (Never Auto-Approved) */}
      <Modal
        visible={snap?.pendingPermission !== null && snap?.pendingPermission !== undefined}
        transparent
        animationType="fade">
        <View style={styles.modalOverlay}>
          <View style={styles.modalCard}>
            <Text style={styles.cardTitle}>Agent Requests Your Approval</Text>
            <Text style={styles.fieldLabel}>Action: {snap?.pendingPermission?.tool}</Text>
            <Text style={styles.body}>{snap?.pendingPermission?.summary}</Text>
            <Text style={styles.muted}>Permissions are never approved automatically.</Text>
            <View style={styles.row}>
              <TouchableOpacity
                style={[styles.primaryBtn, {flex: 1}]}
                onPress={() => void controller?.resolvePermission('allow', 'once')}>
                <Text style={styles.primaryBtnText}>Allow Once</Text>
              </TouchableOpacity>
              <TouchableOpacity
                style={styles.dangerBtn}
                onPress={() => void controller?.resolvePermission('deny', 'once')}>
                <Text style={styles.dangerBtnText}>Deny</Text>
              </TouchableOpacity>
            </View>
          </View>
        </View>
      </Modal>
      <QrScannerModal
        visible={scannerOpen}
        onClose={() => setScannerOpen(false)}
        onScanned={uri => {
          // The QR is single-use and short-lived: pair immediately instead of making the user tap again.
          setScannerOpen(false);
          setQrInput(uri);
          void controller?.pairWithQrUri(uri);
        }}
      />
      </SafeAreaView>
    </SafeAreaProvider>
  );
}

const styles = StyleSheet.create({
  root: {flex: 1, backgroundColor: C.bgMain},
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    backgroundColor: C.surfacePrimary,
    borderBottomWidth: 1,
    borderBottomColor: C.border,
    paddingHorizontal: 16,
    paddingVertical: 12,
    gap: 10,
  },
  brandRow: {flexDirection: 'row', alignItems: 'center', gap: 10},
  brandMark: {
    width: 34,
    height: 34,
    borderRadius: 10,
    backgroundColor: C.jade,
    alignItems: 'center',
    justifyContent: 'center',
  },
  brandMarkImg: {width: 22, height: 22},
  title: {fontSize: 18, fontWeight: '700', color: C.textPrimary},
  subtitle: {fontSize: 12, color: C.textSecondary},
  statusPill: {paddingHorizontal: 11, paddingVertical: 5, borderRadius: R.pill},
  statusPillText: {fontSize: 12, fontWeight: '700'},
  notifBanner: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    backgroundColor: C.coralSoft,
    borderBottomWidth: 1,
    borderBottomColor: '#E8C5BA',
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  notifTitle: {fontSize: 13.5, fontWeight: '700', color: C.coralText},
  notifBody: {fontSize: 12.5, color: C.textPrimary},
  notifDismiss: {fontSize: 12, fontWeight: '700', color: C.coralText},
  navBar: {
    flexDirection: 'row',
    backgroundColor: C.surfacePrimary,
    borderBottomWidth: 1,
    borderBottomColor: C.border,
    paddingHorizontal: 10,
    paddingVertical: 8,
    gap: 6,
  },
  navItem: {
    flex: 1,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 5,
    minHeight: 38,
    borderRadius: R.md,
    backgroundColor: C.bgMain,
  },
  navItemActive: {backgroundColor: C.jadeSoft, borderWidth: 1, borderColor: '#BED8CB'},
  navText: {fontSize: 12.5, fontWeight: '600', color: C.textSecondary},
  navTextActive: {color: C.jadeHover, fontWeight: '700'},
  navBadge: {backgroundColor: C.coral, borderRadius: R.pill, paddingHorizontal: 6, paddingVertical: 1},
  navBadgeText: {color: '#FFFFFF', fontSize: 11, fontWeight: '800'},
  scroll: {padding: 14, gap: 14},
  card: {
    backgroundColor: C.surfacePrimary,
    borderColor: C.border,
    borderWidth: 1,
    borderRadius: R.lg,
    padding: 15,
    gap: 9,
  },
  successCard: {
    backgroundColor: C.jadeSoft,
    borderColor: '#B5D7C6',
    borderWidth: 1,
    borderRadius: R.lg,
    padding: 15,
    gap: 8,
  },
  successTitle: {fontSize: 16, fontWeight: '700', color: C.jade},
  cardTitle: {fontSize: 16, fontWeight: '700', color: C.textPrimary},
  body: {fontSize: 14, color: C.textPrimary, lineHeight: 20},
  muted: {fontSize: 13, color: C.textSecondary, lineHeight: 19},
  hintAction: {fontSize: 13, fontWeight: '600', color: C.jade},
  warnTitle: {fontSize: 15, fontWeight: '700', color: C.warning},
  warnText: {fontSize: 12.5, color: C.warning, lineHeight: 18},
  mono: {fontSize: 12, color: C.textSecondary, fontFamily: 'monospace'},
  fieldLabel: {fontSize: 13, fontWeight: '700', color: C.textPrimary, marginTop: 4},
  metaRow: {paddingVertical: 4},
  row: {flexDirection: 'row', gap: 8, flexWrap: 'wrap', alignItems: 'center'},
  chipRow: {flexDirection: 'row', gap: 8, paddingVertical: 2},
  chip: {
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: R.pill,
    borderWidth: 1,
    borderColor: C.borderStrong,
    backgroundColor: C.bgMain,
  },
  chipActive: {backgroundColor: C.jade, borderColor: C.jade},
  chipText: {fontSize: 13, fontWeight: '600', color: C.textPrimary},
  chipTextActive: {color: C.jadeTextOnFill},
  sessionRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 8,
    padding: 12,
    borderRadius: R.md,
    borderWidth: 1,
    borderColor: C.border,
    backgroundColor: C.bgMain,
  },
  sessionRowActive: {backgroundColor: C.jadeSoft, borderColor: C.jade},
  sessionTitle: {fontSize: 14, fontWeight: '700', color: C.textPrimary},
  statusPillSmall: {backgroundColor: C.surfaceSecondary, paddingHorizontal: 9, paddingVertical: 3, borderRadius: R.pill},
  statusPillSmallText: {fontSize: 11.5, fontWeight: '700', color: C.textPrimary},
  linkText: {fontSize: 13, fontWeight: '700', color: C.jade},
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
  primaryBtn: {
    backgroundColor: C.jade,
    borderRadius: R.md,
    minHeight: 44,
    paddingHorizontal: 15,
    alignItems: 'center',
    justifyContent: 'center',
  },
  primaryBtnText: {color: C.jadeTextOnFill, fontWeight: '700', fontSize: 14},
  secondaryBtn: {
    backgroundColor: C.surfaceSecondary,
    borderColor: C.borderStrong,
    borderWidth: 1,
    borderRadius: R.md,
    minHeight: 44,
    paddingHorizontal: 14,
    alignItems: 'center',
    justifyContent: 'center',
  },
  secondaryBtnText: {color: C.textPrimary, fontWeight: '600', fontSize: 14},
  dangerBtn: {
    backgroundColor: C.error,
    borderRadius: R.md,
    minHeight: 44,
    paddingHorizontal: 15,
    alignItems: 'center',
    justifyContent: 'center',
  },
  dangerBtnText: {color: '#FFFFFF', fontWeight: '700', fontSize: 14},
  btnDisabled: {opacity: 0.5},
  disclosureBtn: {paddingVertical: 8, alignItems: 'center'},
  disclosureText: {fontSize: 13.5, fontWeight: '600', color: C.jade},
  switchRow: {flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingVertical: 4, gap: 10},
  switchLabel: {fontSize: 13.5, color: C.textPrimary, flex: 1},
  modalOverlay: {flex: 1, backgroundColor: 'rgba(48,46,43,0.58)', justifyContent: 'center', padding: 20},
  modalCard: {
    backgroundColor: C.surfacePrimary,
    borderColor: C.coral,
    borderWidth: 1.5,
    borderRadius: R.lg,
    padding: 18,
    gap: 10,
  },
  sasCode: {fontSize: 34, fontWeight: '800', letterSpacing: 6, color: C.coralText, textAlign: 'center', marginVertical: 4},
});

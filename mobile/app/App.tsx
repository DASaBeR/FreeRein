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
  normalizePairingLink,
  portForwardingWarning,
  type MobileDeviceIdentity,
  type NetworkAvailability,
} from '@freerein/connectivity';
import {createNativeNoiseCrypto} from './src/nativeCrypto';
import {PlatformNetworkMonitor, loadOrCreateKeystoreIdentity, takeInitialPairingLink} from './src/nativeBridges';
import {brandMarkWhite} from './src/assets/brand';
import {MobileSessionController, type SessionSnapshot} from './src/sessionController';
import {QuestionTabs} from './src/components/QuestionTabs';
import {ChatTranscriptView} from './src/components/ChatTranscriptView';
import {ProjectSessionsScreen} from './src/components/ProjectSessionsScreen';
import {OnboardingCard} from './src/components/OnboardingCard';
import {QrScannerModal} from './src/components/QrScannerModal';

type Tab = 'chat' | 'projects' | 'connect' | 'settings';

export default function App() {
  const crypto = useMemo(() => createNativeNoiseCrypto(), []);
  const monitor = useMemo(() => new PlatformNetworkMonitor(), []);

  const [tab, setTab] = useState<Tab>('connect');
  const [identity, setIdentity] = useState<MobileDeviceIdentity | null>(null);
  const [network, setNetwork] = useState<NetworkAvailability>(monitor.current);
  const [controller, setController] = useState<MobileSessionController | null>(null);
  const [snap, setSnap] = useState<SessionSnapshot | null>(null);

  const [qrInput, setQrInput] = useState('');
  const [scannerOpen, setScannerOpen] = useState(false);
  const [endpointInput, setEndpointInput] = useState('');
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
        });
        await ctrl.initialize();
        setController(ctrl);

        // Web: the /pair#… link the browser app was opened with (taken once, then removed from the address bar).
        const webPairLink = takeInitialPairingLink();
        if (webPairLink) {
          setQrInput(webPairLink);
          setTab('connect');
          void ctrl.pairWithQrUri(webPairLink);
          return;
        }

        const initialUrl = await Linking.getInitialURL();
        if (initialUrl) {
          const routed = ctrl.handleDeepLink(initialUrl);
          if (routed === 'pair') {
            setQrInput(normalizePairingLink(initialUrl) ?? initialUrl);
            setShowAdvancedNet(true);
            setTab('connect');
          } else if (routed === 'activity') {
            setTab('chat');
          }
        }
      })
      .catch(err => {
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'init_error', error: String(err)})}`);
      });

    const linkSub = Linking.addEventListener('url', ({url}) => {
      const pairLink = normalizePairingLink(url);
      if (pairLink) {
        setQrInput(pairLink);
        setShowAdvancedNet(true);
        setTab('connect');
      } else if (ctrlRef?.handleDeepLink(url) === 'activity') {
        setTab('chat');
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
  const activeBridged = snap?.activeBridgedSession ?? null;
  const isTurnRunning = activeBridged?.runState === 'running';
  const canSendNow = Boolean(snap?.connected && activeBridged && activeBridged.canSendPrompt);

  const toneBadgeStyle = (tone?: string) => {
    if (tone === 'success') return {bg: C.successSoft, fg: C.success};
    if (tone === 'warning') return {bg: C.warningSoft, fg: C.warning};
    if (tone === 'error') return {bg: C.errorSoft, fg: C.error};
    if (tone === 'info') return {bg: C.infoSoft, fg: C.info};
    return {bg: C.surfaceSecondary, fg: C.textSecondary};
  };

  const badgeColors = toneBadgeStyle(connStatus?.tone);

  const handleSendPrompt = () => {
    const text = promptInput.trim();
    if (!text || !canSendNow) return;
    setPromptInput('');
    void controller?.sendPrompt(text);
  };

  return (
    <SafeAreaProvider>
      <SafeAreaView style={styles.root} edges={['top', 'bottom', 'left', 'right']}>
        <StatusBar barStyle="dark-content" />

        {/* Warm Light-First Header */}
        <View style={styles.header}>
          <View style={styles.brandRow}>
            <View style={styles.brandMark}>
              <Image
                source={brandMarkWhite}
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

        {/* Actionable In-App Notification Banner */}
        {snap?.recentNotification ? (
          <TouchableOpacity
            style={styles.notifBanner}
            onPress={() => {
              controller?.handleDeepLink(snap.recentNotification!.deepLink);
              setTab('chat');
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
              {id: 'chat', label: 'Chat', badge: (snap?.pendingQuestionCount ?? 0) + (snap?.pendingPermissionCount ?? 0)},
              {id: 'projects', label: 'Projects', badge: 0},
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
          {/* CHAT TAB: Full-Height Mirrored Markdown Chat + Smart Queue Composer */}
          {tab === 'chat' ? (
            <View style={styles.chatTabRoot}>
              {!snap?.connected ? (
                <View style={styles.offlineBanner}>
                  <Text style={styles.offlineBannerText}>
                    {connStatus?.headline ?? 'Not connected to your computer'}
                  </Text>
                  <TouchableOpacity
                    style={styles.offlineBtn}
                    onPress={() => (snap?.pairedPc ? void controller?.connectPairedPc() : setTab('connect'))}>
                    <Text style={styles.offlineBtnText}>
                      {snap?.pairedPc ? 'Reconnect' : 'Set Up'}
                    </Text>
                  </TouchableOpacity>
                </View>
              ) : null}

              {snap?.needsSessionRefresh ? (
                <View style={styles.refreshBanner}>
                  <Text style={styles.refreshBannerText}>Some updates arrived while offline.</Text>
                  <TouchableOpacity onPress={() => void controller?.syncWorkspaceCatalog()}>
                    <Text style={styles.linkText}>Refresh</Text>
                  </TouchableOpacity>
                </View>
              ) : null}

              {/* Claude Code Away switch (Phase 11C-5): on = questions and approvals come here instead of VS Code */}
              {snap?.claudeAway ? (
                <View style={styles.awayBar}>
                  <View style={{flex: 1}}>
                    <Text style={styles.awayTitle}>Claude Code: I'm away</Text>
                    <Text style={styles.awayHint}>
                      {snap.claudeAway.away
                        ? `Questions and approvals come here. Claude waits up to ${snap.claudeAway.waitMinutes} min.`
                        : 'Off: Claude Code asks in VS Code on your PC.'}
                    </Text>
                  </View>
                  <Switch
                    value={snap.claudeAway.away}
                    onValueChange={v => void controller?.setClaudeAway(v)}
                    disabled={!snap.connected}
                    accessibilityLabel="I'm away: send Claude Code questions and approvals to this device"
                  />
                </View>
              ) : null}

              {snap && snap.waitingSessionIds.length > 0 ? (
                <View style={styles.waitingBanner} accessibilityRole="alert">
                  <Text style={styles.waitingBannerText}>
                    Claude is waiting for you
                    {snap.pendingPermissionCount > 0 ? ` · ${snap.pendingPermissionCount} approval${snap.pendingPermissionCount === 1 ? '' : 's'}` : ''}
                    {snap.pendingQuestionCount > 0 ? ` · ${snap.pendingQuestionCount} question${snap.pendingQuestionCount === 1 ? '' : 's'}` : ''}
                  </Text>
                </View>
              ) : null}

              {/* Dedicated Agent Question Tabs (if agent posed structured questions) */}
              {snap && snap.questions.length > 0 ? (
                <View style={styles.questionsWrap}>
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
                </View>
              ) : null}

              {/* Full-Height Mirrored Markdown Chat Stream */}
              <ChatTranscriptView
                session={activeBridged}
                items={snap?.activeChatItems ?? []}
                hasMoreHistory={Boolean(snap?.hasMoreChatHistory)}
                loadingHistory={Boolean(snap?.loadingHistory)}
                onLoadOlder={() => void controller?.loadOlderChatHistory()}
                onOpenSwitcher={() => setTab('projects')}
              />

              {/* Smart Queue Pill Strip */}
              {activeBridged && (snap?.activeQueuedPrompts.length ?? 0) > 0 ? (
                <View style={styles.queueStrip}>
                  <Text style={styles.queueStripLabel}>
                    Queued ({snap!.activeQueuedPrompts.length}) — sends automatically when PC turn finishes:
                  </Text>
                  {snap!.activeQueuedPrompts.map((q, idx) => (
                    <View key={q.queueId} style={styles.queueChip}>
                      <Text style={styles.queueChipText} numberOfLines={1}>
                        #{idx + 1} {q.preview}
                      </Text>
                      {q.status !== 'dispatching' ? (
                        <TouchableOpacity
                          onPress={() => void controller?.cancelQueuedPrompt(activeBridged.sessionId, q.queueId)}
                          accessibilityLabel="Cancel queued prompt">
                          <Text style={styles.queueCancelText}>✕</Text>
                        </TouchableOpacity>
                      ) : (
                        <Text style={styles.queueDispatchText}>Sending…</Text>
                      )}
                    </View>
                  ))}
                </View>
              ) : null}

              {/* Sticky Bottom Composer */}
              <View style={styles.composerBar}>
                <TextInput
                  style={[styles.input, styles.composerInput]}
                  placeholder={
                    !activeBridged
                      ? 'Pick a session on the Projects tab first…'
                      : isTurnRunning
                        ? 'Type next prompt (queues until PC finishes)…'
                        : `Message ${activeBridged.providerDisplayName}…`
                  }
                  placeholderTextColor={C.textSecondary}
                  value={promptInput}
                  onChangeText={setPromptInput}
                  editable={canSendNow}
                  multiline
                  maxLength={16000}
                />
                <View style={styles.composerActions}>
                  {activeBridged?.canStop ? (
                    <TouchableOpacity
                      style={styles.stopBtnCompact}
                      onPress={() => void controller?.stopActiveAgent()}
                      accessibilityRole="button">
                      <Text style={styles.dangerBtnText}>Stop</Text>
                    </TouchableOpacity>
                  ) : null}
                  <TouchableOpacity
                    style={[
                      styles.sendBtnCompact,
                      isTurnRunning && styles.queueSendBtn,
                      (!canSendNow || !promptInput.trim()) && styles.btnDisabled,
                    ]}
                    disabled={!canSendNow || !promptInput.trim()}
                    onPress={handleSendPrompt}
                    accessibilityRole="button">
                    <Text style={styles.primaryBtnText}>{isTurnRunning ? 'Queue' : 'Send'}</Text>
                  </TouchableOpacity>
                </View>
              </View>
            </View>
          ) : (
            <ScrollView contentContainerStyle={styles.scroll} keyboardShouldPersistTaps="handled">
              {/* PROJECTS TAB: Project-First Folder Picker + Session Switcher + New Session */}
              {tab === 'projects' && (
                <ProjectSessionsScreen
                  connected={Boolean(snap?.connected)}
                  projects={snap?.availableProjects ?? []}
                  selectedProjectId={snap?.selectedProjectId ?? null}
                  providers={snap?.bridgedProviders ?? []}
                  sessions={snap?.bridgedSessions ?? []}
                  allSessions={snap?.allBridgedSessions ?? []}
                  activeSessionId={snap?.activeSessionId ?? null}
                  waitingSessionIds={snap?.waitingSessionIds ?? []}
                  onSelectProject={pid => controller?.selectProject(pid)}
                  onOpenSession={sid => {
                    void controller?.openBridgedSession(sid);
                    setTab('chat');
                  }}
                  onStartNewSession={(provId, projId, opts) => {
                    void controller?.startBridgedSession(provId, projId, opts).then(ok => {
                      if (ok) setTab('chat');
                    });
                  }}
                  onRefresh={() => void controller?.refreshBridgedSessions()}
                  onGoConnect={() => setTab('connect')}
                />
              )}

              {/* CONNECT TAB: Onboarding or Friendly Connection Health & Reconnect */}
              {tab === 'connect' && (
                <>
                  {snap?.pairingSucceededBanner ? (
                    <View style={styles.successCard}>
                      <Text style={styles.successTitle}>✓ Paired &amp; Connected!</Text>
                      <Text style={styles.muted}>
                        Your phone is securely linked to your computer. Open the Projects tab to mirror your PC Antigravity sessions.
                      </Text>
                      <View style={styles.row}>
                        <TouchableOpacity
                          style={styles.primaryBtn}
                          onPress={() => {
                            controller?.dismissPairingSuccess();
                            setTab('projects');
                          }}>
                          <Text style={styles.primaryBtnText}>Open Projects</Text>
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
                              <TouchableOpacity
                                style={[styles.primaryBtn, {flex: 1}]}
                                onPress={() => setTab('projects')}>
                                <Text style={styles.primaryBtnText}>Open Projects</Text>
                              </TouchableOpacity>
                              <TouchableOpacity style={styles.secondaryBtn} onPress={() => void controller?.sendPing()}>
                                <Text style={styles.secondaryBtnText}>Ping</Text>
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

                      {/* Progressive Disclosure: Advanced Networking */}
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

              {/* SETTINGS TAB */}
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
                    <Text style={styles.cardTitle}>Your Server (Advanced)</Text>
                    <Text style={styles.muted}>
                      Usually filled in for you: when your computer is connected to your FreeRein server, scanning its
                      pairing QR sets this up, so you can use FreeRein on mobile data. Edit only if your server moved.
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
          )}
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
              <Text style={styles.cardTitle}>
                Agent Requests Your Approval
                {(snap?.pendingPermissionCount ?? 0) > 1 ? ` (1 of ${snap?.pendingPermissionCount})` : ''}
              </Text>
              <Text style={styles.fieldLabel}>Action: {snap?.pendingPermission?.tool}</Text>
              <ScrollView style={styles.approvalSummaryBox}>
                <Text style={styles.approvalSummary} selectable>
                  {snap?.pendingPermission?.summary}
                </Text>
              </ScrollView>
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
  awayBar: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
    marginHorizontal: 12,
    marginTop: 8,
    padding: 12,
    borderRadius: R.md,
    borderWidth: 1,
    borderColor: C.border,
    backgroundColor: C.surfacePrimary,
  },
  awayTitle: {fontSize: 14, fontWeight: '700', color: C.textPrimary},
  awayHint: {fontSize: 12, color: C.textSecondary, marginTop: 2},
  waitingBanner: {
    marginHorizontal: 12,
    marginTop: 8,
    padding: 10,
    borderRadius: R.md,
    backgroundColor: C.coralSoft,
  },
  waitingBannerText: {fontSize: 13, fontWeight: '700', color: C.coralText},
  approvalSummaryBox: {
    maxHeight: 220,
    marginVertical: 8,
    padding: 10,
    borderRadius: R.md,
    borderWidth: 1,
    borderColor: C.border,
    backgroundColor: C.bgMain,
  },
  approvalSummary: {fontFamily: 'monospace', fontSize: 12, color: C.textPrimary},
  root: {flex: 1, backgroundColor: C.bgMain},
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    backgroundColor: C.surfacePrimary,
    borderBottomWidth: 1,
    borderBottomColor: C.border,
    paddingHorizontal: 16,
    paddingVertical: 11,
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
    paddingVertical: 7,
    gap: 6,
  },
  navItem: {
    flex: 1,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 5,
    minHeight: 36,
    borderRadius: R.md,
    backgroundColor: C.bgMain,
  },
  navItemActive: {backgroundColor: C.jadeSoft, borderWidth: 1, borderColor: '#BED8CB'},
  navText: {fontSize: 12.5, fontWeight: '600', color: C.textSecondary},
  navTextActive: {color: C.jadeHover, fontWeight: '700'},
  navBadge: {backgroundColor: C.coral, borderRadius: R.pill, paddingHorizontal: 6, paddingVertical: 1},
  navBadgeText: {color: '#FFFFFF', fontSize: 11, fontWeight: '800'},
  chatTabRoot: {flex: 1, minHeight: 0},
  offlineBanner: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 8,
    backgroundColor: C.warningSoft,
    borderBottomWidth: 1,
    borderBottomColor: '#E8CFA4',
    paddingHorizontal: 14,
    paddingVertical: 8,
  },
  offlineBannerText: {flex: 1, fontSize: 12.5, fontWeight: '600', color: C.warning},
  offlineBtn: {backgroundColor: C.jade, paddingHorizontal: 11, paddingVertical: 6, borderRadius: R.sm},
  offlineBtnText: {color: C.jadeTextOnFill, fontSize: 12, fontWeight: '700'},
  refreshBanner: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    backgroundColor: C.infoSoft,
    paddingHorizontal: 14,
    paddingVertical: 7,
  },
  refreshBannerText: {fontSize: 12.5, color: C.info, fontWeight: '600'},
  questionsWrap: {paddingHorizontal: 12, paddingTop: 10},
  queueStrip: {
    backgroundColor: C.coralSoft,
    borderTopWidth: 1,
    borderTopColor: '#EAC7BC',
    paddingHorizontal: 12,
    paddingVertical: 8,
    gap: 6,
  },
  queueStripLabel: {fontSize: 11.5, fontWeight: '700', color: C.coralText},
  queueChip: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    backgroundColor: C.surfacePrimary,
    borderWidth: 1,
    borderColor: '#E7C4B8',
    borderRadius: R.md,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  queueChipText: {flex: 1, fontSize: 12.5, color: C.textPrimary, fontWeight: '600'},
  queueCancelText: {fontSize: 14, fontWeight: '800', color: C.coralText, paddingHorizontal: 4},
  queueDispatchText: {fontSize: 11.5, fontWeight: '700', color: C.jade},
  composerBar: {
    flexDirection: 'row',
    alignItems: 'flex-end',
    gap: 8,
    backgroundColor: C.surfacePrimary,
    borderTopWidth: 1,
    borderTopColor: C.border,
    paddingHorizontal: 12,
    paddingVertical: 9,
  },
  composerInput: {flex: 1, maxHeight: 110, minHeight: 42},
  composerActions: {flexDirection: 'row', alignItems: 'center', gap: 6},
  sendBtnCompact: {
    backgroundColor: C.jade,
    borderRadius: R.md,
    minHeight: 42,
    paddingHorizontal: 15,
    alignItems: 'center',
    justifyContent: 'center',
  },
  queueSendBtn: {backgroundColor: C.coral},
  stopBtnCompact: {
    backgroundColor: C.error,
    borderRadius: R.md,
    minHeight: 42,
    paddingHorizontal: 11,
    alignItems: 'center',
    justifyContent: 'center',
  },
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
  warnText: {fontSize: 12.5, color: C.warning, lineHeight: 18},
  mono: {fontSize: 12, color: C.textSecondary, fontFamily: 'monospace'},
  fieldLabel: {fontSize: 13, fontWeight: '700', color: C.textPrimary, marginTop: 4},
  metaRow: {paddingVertical: 4},
  row: {flexDirection: 'row', gap: 8, flexWrap: 'wrap', alignItems: 'center'},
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
  sessionTitle: {fontSize: 14, fontWeight: '700', color: C.textPrimary},
  linkText: {fontSize: 13, fontWeight: '700', color: C.jade},
  input: {
    backgroundColor: C.bgMain,
    borderColor: C.borderStrong,
    borderWidth: 1,
    borderRadius: R.md,
    color: C.textPrimary,
    paddingHorizontal: 12,
    paddingVertical: 9,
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
  sasCode: {
    fontSize: 34,
    fontWeight: '800',
    letterSpacing: 8,
    color: C.coralText,
    textAlign: 'center',
    fontFamily: 'monospace',
  },
});

import React, {useEffect, useMemo, useState} from 'react';
import {
  Linking,
  Modal,
  SafeAreaView,
  ScrollView,
  StatusBar,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import {
  portForwardingWarning,
  type MobileDeviceIdentity,
  type NetworkAvailability,
} from '@freerein/connectivity';
import {createNativeNoiseCrypto} from './src/nativeCrypto';
import {AndroidNonVpnNetworkMonitor, loadOrCreateKeystoreIdentity} from './src/nativeBridges';
import {MobileSessionController, type SessionSnapshot} from './src/sessionController';

type Tab = 'connect' | 'pair' | 'agents' | 'settings';

export default function App() {
  const crypto = useMemo(() => createNativeNoiseCrypto(), []);
  const monitor = useMemo(() => new AndroidNonVpnNetworkMonitor(), []);

  const [tab, setTab] = useState<Tab>('connect');
  const [identity, setIdentity] = useState<MobileDeviceIdentity | null>(null);
  const [network, setNetwork] = useState<NetworkAvailability>(monitor.current);
  const [controller, setController] = useState<MobileSessionController | null>(null);
  const [snap, setSnap] = useState<SessionSnapshot | null>(null);

  const [qrInput, setQrInput] = useState('');
  const [endpointInput, setEndpointInput] = useState('');
  const [agentInput, setAgentInput] = useState('claude-code');
  const [projectInput, setProjectInput] = useState('');
  const [promptInput, setPromptInput] = useState('');
  const [relayUrlInput, setRelayUrlInput] = useState('');
  const [relayPinInput, setRelayPinInput] = useState('');

  useEffect(() => {
    const unsubNet = monitor.subscribe(next => setNetwork(next));
    let unsubCtrl: (() => void) | undefined;
    let mounted = true;

    loadOrCreateKeystoreIdentity(crypto)
      .then(async id => {
        if (!mounted) return;
        setIdentity(id);
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'ready', deviceId: id.deviceId, fingerprint: id.fingerprint})}`);
        const ctrl = new MobileSessionController(id, crypto, monitor);
        unsubCtrl = ctrl.subscribe(next => {
          setSnap(next);
          setRelayUrlInput(prev => prev || next.relayUrl);
          setRelayPinInput(prev => prev || next.relaySpkiPin);
        });
        await ctrl.initialize();
        setController(ctrl);

        const initialUrl = await Linking.getInitialURL();
        if (initialUrl && initialUrl.startsWith('freerein://pair?')) {
          setQrInput(initialUrl);
          setTab('pair');
        }
      })
      .catch(err => {
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'init_error', error: String(err)})}`);
      });

    const linkSub = Linking.addEventListener('url', ({url}) => {
      if (url.startsWith('freerein://pair?')) {
        setQrInput(url);
        setTab('pair');
      }
    });

    return () => {
      mounted = false;
      unsubNet();
      unsubCtrl?.();
      linkSub.remove();
    };
  }, [crypto, monitor]);

  const pfWarn = useMemo(() => portForwardingWarning(), []);

  return (
    <SafeAreaView style={styles.root}>
      <StatusBar barStyle="light-content" />

      <View style={styles.header}>
        <Text style={styles.title}>FreeRein</Text>
        <View style={[styles.badge, snap?.connected ? styles.badgeOk : styles.badgeMuted]}>
          <Text style={styles.badgeText}>{snap?.activeModeLabel ?? 'Starting...'}</Text>
        </View>
      </View>

      <View style={styles.tabs}>
        {(['connect', 'pair', 'agents', 'settings'] as Tab[]).map(t => (
          <TouchableOpacity
            key={t}
            style={[styles.tabBtn, tab === t && styles.tabBtnActive]}
            onPress={() => setTab(t)}>
            <Text style={[styles.tabText, tab === t && styles.tabTextActive]}>
              {t === 'connect' ? 'Connect' : t === 'pair' ? 'Pair' : t === 'agents' ? 'Agents' : 'Settings'}
            </Text>
          </TouchableOpacity>
        ))}
      </View>

      <ScrollView contentContainerStyle={styles.scroll}>
        {tab === 'connect' && (
          <>
            <View style={styles.card}>
              <Text style={styles.cardTitle}>Connection &amp; Link Quality</Text>
              <Text style={styles.meta}>Status: {snap?.statusMessage ?? 'Initializing...'}</Text>
              <Text style={styles.meta}>
                Non-VPN Network: {network.available ? network.transport : 'offline'} · Quality:{' '}
                {snap?.quality ?? 'unknown'}
                {snap?.lastRttMs !== null && snap?.lastRttMs !== undefined ? ` (${snap.lastRttMs} ms)` : ''}
              </Text>
              {snap?.pairedPc ? (
                <>
                  <Text style={styles.mono}>Paired PC: {snap.pairedPc.pcDeviceId}</Text>
                  <Text style={styles.mono}>FP: {snap.pairedPc.pcFingerprint}</Text>
                  <View style={styles.row}>
                    <TouchableOpacity
                      style={styles.btn}
                      onPress={() => void controller?.connectPairedPc()}>
                      <Text style={styles.btnText}>Connect (KK)</Text>
                    </TouchableOpacity>
                    <TouchableOpacity
                      style={styles.btnSec}
                      onPress={() => void controller?.sendPing()}>
                      <Text style={styles.btnSecText}>Ping</Text>
                    </TouchableOpacity>
                    <TouchableOpacity
                      style={styles.btnDanger}
                      onPress={() => void controller?.disconnect()}>
                      <Text style={styles.btnDangerText}>Disconnect</Text>
                    </TouchableOpacity>
                  </View>
                </>
              ) : (
                <Text style={styles.hint}>No paired PC yet. Open the Pair tab to scan or paste a QR code.</Text>
              )}
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>Add Manual Endpoint (IPv4 / IPv6 / Relay)</Text>
              <TextInput
                style={styles.input}
                placeholder="192.168.1.50:47321 or [fe80::1%wlan0]:47321"
                placeholderTextColor="#64748b"
                value={endpointInput}
                onChangeText={setEndpointInput}
                autoCapitalize="none"
              />
              <TouchableOpacity
                style={styles.btn}
                onPress={() => void controller?.addManualEndpoint(endpointInput)}>
                <Text style={styles.btnText}>Save Endpoint</Text>
              </TouchableOpacity>
              <Text style={styles.warnText}>{pfWarn.title}: {pfWarn.message}</Text>
            </View>
          </>
        )}

        {tab === 'pair' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>QR Pairing (Noise XXpsk3 + SAS)</Text>
            <Text style={styles.hint}>
              Scan the QR code shown in the PC Companion (opens FreeRein automatically) or paste the{' '}
              freerein://pair?... URI below.
            </Text>
            <TextInput
              style={[styles.input, {minHeight: 72}]}
              multiline
              placeholder="freerein://pair?v=1&..."
              placeholderTextColor="#64748b"
              value={qrInput}
              onChangeText={setQrInput}
              autoCapitalize="none"
            />
            <TouchableOpacity
              style={styles.btn}
              onPress={() => void controller?.pairWithQrUri(qrInput.trim())}>
              <Text style={styles.btnText}>Pair Now (XXpsk3)</Text>
            </TouchableOpacity>
            <Text style={styles.meta}>{snap?.statusMessage ?? ''}</Text>
          </View>
        )}

        {tab === 'agents' && (
          <>
            <View style={styles.card}>
              <Text style={styles.cardTitle}>Start Local PC Agent</Text>
              {snap?.needsSessionRefresh && (
                <Text style={styles.warnText}>
                  Resume gap detected (RESUME_GAP). Refresh session status from your PC.
                </Text>
              )}
              <TextInput
                style={styles.input}
                placeholder="Agent ID (claude-code, codex, opencode)"
                placeholderTextColor="#64748b"
                value={agentInput}
                onChangeText={setAgentInput}
                autoCapitalize="none"
              />
              <TextInput
                style={styles.input}
                placeholder="Allowed Project ID (from PC Project Registry)"
                placeholderTextColor="#64748b"
                value={projectInput}
                onChangeText={setProjectInput}
                autoCapitalize="none"
              />
              <View style={styles.row}>
                <TouchableOpacity
                  style={styles.btn}
                  onPress={() => void controller?.startAgent(agentInput.trim(), projectInput.trim())}>
                  <Text style={styles.btnText}>Start Agent</Text>
                </TouchableOpacity>
                <TouchableOpacity
                  style={styles.btnDanger}
                  onPress={() => void controller?.stopActiveAgent()}>
                  <Text style={styles.btnDangerText}>Stop</Text>
                </TouchableOpacity>
              </View>
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>
                Live Output Console {snap?.activeSessionId ? `(${snap.activeSessionId})` : ''}
              </Text>
              <View style={styles.consoleBox}>
                {(snap?.consoleLines ?? []).length === 0 ? (
                  <Text style={styles.hint}>No agent output yet.</Text>
                ) : (
                  (snap?.consoleLines ?? []).map((line, i) => (
                    <Text key={i} style={styles.consoleLine}>
                      {line}
                    </Text>
                  ))
                )}
              </View>
              <TextInput
                style={styles.input}
                placeholder="Send prompt to active agent..."
                placeholderTextColor="#64748b"
                value={promptInput}
                onChangeText={setPromptInput}
              />
              <TouchableOpacity
                style={styles.btn}
                onPress={() => {
                  const text = promptInput.trim();
                  if (!text) return;
                  setPromptInput('');
                  void controller?.sendPrompt(text);
                }}>
                <Text style={styles.btnText}>Send Prompt</Text>
              </TouchableOpacity>
            </View>
          </>
        )}

        {tab === 'settings' && (
          <>
            <View style={styles.card}>
              <Text style={styles.cardTitle}>Device Identity (Android Keystore)</Text>
              <Text style={styles.mono}>Device ID: {identity?.deviceId ?? 'loading...'}</Text>
              <Text style={styles.mono}>Fingerprint: {identity?.fingerprint ?? '...'}</Text>
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>Biometric / PIN Policy</Text>
              <Text style={styles.hint}>
                Current: {snap?.biometricMode === 'per_permission' ? 'Before every permission approval' : 'Once per session (default)'}
              </Text>
              <View style={styles.row}>
                <TouchableOpacity
                  style={snap?.biometricMode === 'per_session' ? styles.btn : styles.btnSec}
                  onPress={() => void controller?.setBiometricMode('per_session')}>
                  <Text style={snap?.biometricMode === 'per_session' ? styles.btnText : styles.btnSecText}>
                    Per Session
                  </Text>
                </TouchableOpacity>
                <TouchableOpacity
                  style={snap?.biometricMode === 'per_permission' ? styles.btn : styles.btnSec}
                  onPress={() => void controller?.setBiometricMode('per_permission')}>
                  <Text style={snap?.biometricMode === 'per_permission' ? styles.btnText : styles.btnSecText}>
                    Per Permission
                  </Text>
                </TouchableOpacity>
              </View>
            </View>

            <View style={styles.card}>
              <Text style={styles.cardTitle}>Self-Hosted Relay &amp; Mandatory SPKI Pin</Text>
              <TextInput
                style={styles.input}
                placeholder="wss://relay.example/ws"
                placeholderTextColor="#64748b"
                value={relayUrlInput}
                onChangeText={setRelayUrlInput}
                autoCapitalize="none"
              />
              <TextInput
                style={styles.input}
                placeholder="sha256/... (mandatory for self-signed Relay certs)"
                placeholderTextColor="#64748b"
                value={relayPinInput}
                onChangeText={setRelayPinInput}
                autoCapitalize="none"
              />
              <TouchableOpacity
                style={styles.btn}
                onPress={() => void controller?.setRelayConfig(relayUrlInput, relayPinInput)}>
                <Text style={styles.btnText}>Save Relay Config</Text>
              </TouchableOpacity>
            </View>

            {snap?.pairedPc && (
              <TouchableOpacity style={styles.btnDanger} onPress={() => void controller?.unpair()}>
                <Text style={styles.btnDangerText}>Unpair PC from this Phone</Text>
              </TouchableOpacity>
            )}
          </>
        )}
      </ScrollView>

      {/* Live SAS Confirmation Modal */}
      <Modal visible={snap?.pendingSas !== null && snap?.pendingSas !== undefined} transparent animationType="fade">
        <View style={styles.modalOverlay}>
          <View style={styles.modalCard}>
            <Text style={styles.cardTitle}>Verify Pairing Code (SAS)</Text>
            <Text style={styles.sasCode}>{snap?.pendingSas?.sasCode}</Text>
            <Text style={styles.mono}>PC: {snap?.pendingSas?.pcDeviceId}</Text>
            <Text style={styles.mono}>FP: {snap?.pendingSas?.pcFingerprint}</Text>
            <Text style={styles.hint}>Confirm this exact 6-digit code is shown on your PC Companion screen.</Text>
            <View style={styles.row}>
              <TouchableOpacity
                style={styles.btn}
                onPress={() => snap?.pendingSas?.resolve(true)}>
                <Text style={styles.btnText}>Approve SAS</Text>
              </TouchableOpacity>
              <TouchableOpacity
                style={styles.btnDanger}
                onPress={() => snap?.pendingSas?.resolve(false)}>
                <Text style={styles.btnDangerText}>Reject</Text>
              </TouchableOpacity>
            </View>
          </View>
        </View>
      </Modal>

      {/* Live Agent Permission Approval Modal (Never Auto-Approved) */}
      <Modal
        visible={snap?.pendingPermission !== null && snap?.pendingPermission !== undefined}
        transparent
        animationType="fade">
        <View style={styles.modalOverlay}>
          <View style={styles.modalCard}>
            <Text style={styles.cardTitle}>Agent Permission Request</Text>
            <Text style={styles.meta}>Tool: {snap?.pendingPermission?.tool}</Text>
            <Text style={styles.mono}>{snap?.pendingPermission?.summary}</Text>
            <Text style={styles.hint}>Request ID: {snap?.pendingPermission?.requestId}</Text>
            <View style={styles.row}>
              <TouchableOpacity
                style={styles.btn}
                onPress={() => void controller?.resolvePermission('allow', 'once')}>
                <Text style={styles.btnText}>Allow Once</Text>
              </TouchableOpacity>
              <TouchableOpacity
                style={styles.btnDanger}
                onPress={() => void controller?.resolvePermission('deny', 'once')}>
                <Text style={styles.btnDangerText}>Deny</Text>
              </TouchableOpacity>
            </View>
          </View>
        </View>
      </Modal>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: {flex: 1, backgroundColor: '#0f172a'},
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingHorizontal: 18,
    paddingTop: 14,
    paddingBottom: 10,
  },
  title: {fontSize: 22, fontWeight: '700', color: '#f8fafc'},
  badge: {paddingHorizontal: 10, paddingVertical: 4, borderRadius: 999},
  badgeOk: {backgroundColor: 'rgba(34,197,94,0.2)'},
  badgeMuted: {backgroundColor: '#334155'},
  badgeText: {fontSize: 11, fontWeight: '700', color: '#f1f5f9'},
  tabs: {flexDirection: 'row', paddingHorizontal: 12, gap: 6, marginBottom: 8},
  tabBtn: {flex: 1, paddingVertical: 8, borderRadius: 8, backgroundColor: '#1e293b', alignItems: 'center'},
  tabBtnActive: {backgroundColor: '#38bdf8'},
  tabText: {fontSize: 12, fontWeight: '600', color: '#cbd5e1'},
  tabTextActive: {color: '#0f172a', fontWeight: '700'},
  scroll: {padding: 16, gap: 14},
  card: {
    backgroundColor: '#1e293b',
    borderColor: '#334155',
    borderWidth: 1,
    borderRadius: 10,
    padding: 14,
    gap: 8,
  },
  cardTitle: {fontSize: 15, fontWeight: '700', color: '#38bdf8'},
  mono: {fontSize: 12, color: '#e2e8f0', fontFamily: 'monospace'},
  meta: {fontSize: 13, color: '#cbd5e1'},
  hint: {fontSize: 12, color: '#94a3b8'},
  warnText: {fontSize: 12, color: '#f59e0b'},
  row: {flexDirection: 'row', gap: 8, flexWrap: 'wrap', marginTop: 4},
  input: {
    backgroundColor: '#0f172a',
    borderColor: '#475569',
    borderWidth: 1,
    borderRadius: 6,
    color: '#f8fafc',
    padding: 10,
    fontSize: 13,
  },
  btn: {backgroundColor: '#38bdf8', borderRadius: 6, paddingVertical: 10, paddingHorizontal: 14, alignItems: 'center'},
  btnText: {color: '#0f172a', fontWeight: '700', fontSize: 13},
  btnSec: {backgroundColor: '#334155', borderRadius: 6, paddingVertical: 10, paddingHorizontal: 14, alignItems: 'center'},
  btnSecText: {color: '#f1f5f9', fontWeight: '600', fontSize: 13},
  btnDanger: {backgroundColor: '#ef4444', borderRadius: 6, paddingVertical: 10, paddingHorizontal: 14, alignItems: 'center'},
  btnDangerText: {color: '#ffffff', fontWeight: '700', fontSize: 13},
  consoleBox: {
    backgroundColor: '#020617',
    borderRadius: 6,
    padding: 10,
    minHeight: 110,
    maxHeight: 240,
    gap: 2,
  },
  consoleLine: {fontSize: 11, color: '#a7f3d0', fontFamily: 'monospace'},
  modalOverlay: {
    flex: 1,
    backgroundColor: 'rgba(2,6,23,0.85)',
    justifyContent: 'center',
    padding: 20,
  },
  modalCard: {
    backgroundColor: '#1e293b',
    borderColor: '#f59e0b',
    borderWidth: 1,
    borderRadius: 12,
    padding: 18,
    gap: 10,
  },
  sasCode: {fontSize: 34, fontWeight: '800', letterSpacing: 6, color: '#f59e0b', textAlign: 'center', marginVertical: 4},
});

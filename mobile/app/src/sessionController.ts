import {AppState, type AppStateStatus} from 'react-native';
import {
  ActivityFeedStore,
  BiometricGuard,
  BridgeChatStore,
  ConnectionStateTracker,
  DEFAULT_NOTIFICATION_PREFERENCES,
  DiagnosticCode,
  MobileNetworkController,
  PeerEndpointBook,
  PendingApprovalsStore,
  QuestionTabsStore,
  RelayAuthClient,
  RelayPairingError,
  ResumeCursorTracker,
  SecureChannelClient,
  StreamCreditGrantor,
  buildActionableNotification,
  buildCancelQueuedPromptRequest,
  buildListBridgedSessionsRequest,
  buildSessionHistoryRequest,
  buildStartBridgedSessionRequest,
  buildSubscribeSessionRequest,
  buildUnsubscribeSessionRequest,
  createRuntimeWebSocketFactory,
  decodeBase64Url,
  describeApprovalEnd,
  describeClaudeStop,
  describeConnectionStatus,
  diagnoseConnectionFailure,
  diagnosticMessage,
  encodeBase64Url,
  fromProtocolError,
  isValidSpkiPin,
  pairMobileWithQr,
  pairThroughRelay,
  parseBridgePayload,
  parseErrorCode,
  normalizePairingLink,
  parseManualEndpoint,
  parsePairingUri,
  registerWithRelayAfterLocalPairing,
  wrapDirectSocket,
  type ActionableNotification,
  type AgentActivityEvent,
  type AgentCapabilityInfo,
  type AgentQuestion,
  type AgentSessionSummary,
  type BiometricPolicyMode,
  type BridgeProviderInfo,
  type BridgedSessionSummary,
  type ChatTranscriptItem,
  type ConnectionEndpoint,
  type DiagnosticReport,
  type DiscoveredHost,
  type EndpointKind,
  type FrameTransport,
  type HumanConnectionStatus,
  type InnerMessage,
  type MobileDeviceIdentity,
  type MobilePairingResult,
  type NoiseCrypto,
  type NonVpnNetworkMonitor,
  type NotificationPreferences,
  type QuestionDraft,
  type QueuedPromptInfo,
} from '@freerein/connectivity';
import {
  authenticateBiometric,
  DEVICE_NAME,
  DEVICE_PLATFORM,
  SUPPORTS_DIRECT_CONNECTIONS,
  loadKeystoreJson,
  relayUnsupportedReason,
  saveKeystoreJson,
  setRelaySpkiPins,
  startLocalHostDiscovery,
} from './nativeBridges';

export interface StoredPairedPc {
  readonly pcDeviceId: string;
  readonly pcFingerprint: string;
  readonly pcDisplayName?: string;
  readonly pcStaticPublicKeyB64: string;
  readonly pcSigningPublicKeyB64: string;
  readonly endpoints: ConnectionEndpoint[];
  readonly relayUrl?: string;
  readonly relaySpkiPin?: string;
  readonly pairedAtIso: string;
}

export interface PendingSasPrompt {
  readonly sasCode: string;
  readonly pcDeviceId: string;
  readonly pcFingerprint: string;
  resolve(approved: boolean): void;
}

export interface PendingPermissionModal {
  readonly requestId: string;
  readonly sessionId: string;
  readonly tool: string;
  readonly summary: string;
}

/** The Claude Code Away switch as the PC reports it (Phase 11C-5). */
export interface ClaudeAwayState {
  readonly away: boolean;
  readonly waitMinutes: number;
}

export interface AvailableProjectItem {
  readonly projectId: string;
  readonly displayName: string;
}

export interface SessionSnapshot {
  readonly pairedPc: StoredPairedPc | null;
  readonly connected: boolean;
  readonly connecting: boolean;
  readonly reconnecting: boolean;
  readonly activeModeLabel: string;
  readonly connectionStatus: HumanConnectionStatus;
  readonly lastDiagnostic: DiagnosticReport | null;
  readonly discoveredHosts: readonly DiscoveredHost[];
  readonly quality: string;
  readonly lastRttMs: number | null;
  readonly statusMessage: string;
  readonly pendingSas: PendingSasPrompt | null;
  readonly pendingPermission: PendingPermissionModal | null;
  /** Approvals waiting, including the one shown (several Claude Code sessions can ask at once). */
  readonly pendingPermissionCount: number;
  /** Sessions with a question or approval waiting for the user, for "waiting for you" badges. */
  readonly waitingSessionIds: readonly string[];
  /** The Claude Code Away switch, or null until the PC reports it (older Companion, or no right to see it). */
  readonly claudeAway: ClaudeAwayState | null;
  readonly consoleLines: string[];
  readonly activeSessionId: string | null;
  readonly selectedProjectId: string | null;
  readonly sessions: readonly AgentSessionSummary[];
  readonly bridgedProviders: readonly BridgeProviderInfo[];
  readonly bridgedSessions: readonly BridgedSessionSummary[];
  readonly allBridgedSessions: readonly BridgedSessionSummary[];
  readonly activeBridgedSession: BridgedSessionSummary | null;
  readonly activeChatItems: readonly ChatTranscriptItem[];
  readonly activeQueuedPrompts: readonly QueuedPromptInfo[];
  readonly hasMoreChatHistory: boolean;
  readonly loadingHistory: boolean;
  readonly availableAgents: readonly AgentCapabilityInfo[];
  readonly availableProjects: readonly AvailableProjectItem[];
  readonly activeEvents: readonly AgentActivityEvent[];
  readonly activeRawOutput: string;
  readonly questions: readonly AgentQuestion[];
  readonly activeQuestionId: string | null;
  readonly pendingQuestionCount: number;
  readonly unseenQuestionCount: number;
  readonly activeQuestionDraft: QuestionDraft | null;
  readonly recentNotification: ActionableNotification | null;
  readonly notificationPrefs: NotificationPreferences;
  readonly needsSessionRefresh: boolean;
  readonly biometricMode: BiometricPolicyMode;
  readonly relayUrl: string;
  readonly relaySpkiPin: string;
  readonly pairingSucceededBanner: boolean;
}

const PAIRED_PC_KEY = 'paired_pc_v1';

/** Host part of a `wss://host[:port]/path` URL (IPv6 kept in brackets), used to key certificate pins. */
function relayHost(url: string): string {
  const rest = url.replace(/^wss?:\/\//i, '');
  if (rest.startsWith('[')) {
    const close = rest.indexOf(']');
    return close > 0 ? rest.slice(0, close + 1) : '';
  }
  return rest.split(/[/:?#]/)[0] ?? '';
}
const SETTINGS_KEY = 'settings_v1';

interface StoredSettings {
  biometricMode?: BiometricPolicyMode;
  relayUrl?: string;
  relaySpkiPin?: string;
  notificationPrefs?: NotificationPreferences;
}

/**
 * Production Mobile session controller:
 * manages Keystore-persisted PC pairings, LAN mDNS auto-discovery, live QR pairing (`XXpsk3` + SAS),
 * `Noise_KK` reconnect & automatic AppState/network recovery, normalized activity events,
 * dedicated Question Tabs state, explicit permission approvals, and privacy-respecting notifications.
 */
export class MobileSessionController {
  private readonly endpointBook = new PeerEndpointBook();
  private readonly tracker = new ConnectionStateTracker();
  private readonly biometricGuard = new BiometricGuard('per_session');
  private readonly resumeCursor = new ResumeCursorTracker(Date.now());
  private readonly creditGrantor = new StreamCreditGrantor();
  private readonly activityStore = new ActivityFeedStore();
  private readonly bridgeStore = new BridgeChatStore();
  private readonly questionStore = new QuestionTabsStore();
  private readonly structuredSessions = new Set<string>();
  private readonly socketFactory = createRuntimeWebSocketFactory(
    WebSocket as unknown as Parameters<typeof createRuntimeWebSocketFactory>[0],
  );

  private networkController: MobileNetworkController | null = null;
  private channel: SecureChannelClient | null = null;
  private relayClient: RelayAuthClient | null = null;
  private pairedPc: StoredPairedPc | null = null;
  private pendingSas: PendingSasPrompt | null = null;
  private readonly approvals = new PendingApprovalsStore();
  private claudeAway: ClaudeAwayState | null = null;
  private consoleLines: string[] = [];
  private activeSessionId: string | null = null;
  private activeBridgedSessionId: string | null = null;
  private selectedProjectId: string | null = null;
  private pendingCreatedBridgeProject: string | null = null;
  private loadingHistory = false;
  private bridgedProviders: BridgeProviderInfo[] = [];
  private sessions: AgentSessionSummary[] = [];
  private availableAgents: AgentCapabilityInfo[] = [];
  private availableProjects: AvailableProjectItem[] = [];
  private discoveredHosts: DiscoveredHost[] = [];
  private activeEndpointKind: EndpointKind | undefined;
  private activeModeLabel = 'Disconnected';
  private lastRttMs: number | null = null;
  private lastDiagnostic: DiagnosticReport | null = null;
  private statusMessage = 'Ready';
  private connecting = false;
  private reconnecting = false;
  private pairingSucceededBanner = false;
  private relayUrl = '';
  private relaySpkiPin = '';
  private notificationPrefs: NotificationPreferences = DEFAULT_NOTIFICATION_PREFERENCES;
  private recentNotification: ActionableNotification | null = null;
  private lastPingSentAt = 0;
  private streamSeqCounter = 0;
  private stopMdns: (() => void) | null = null;
  private stopNetMonitor: (() => void) | null = null;
  private appStateSub: {remove(): void} | null = null;

  private readonly listeners = new Set<(snap: SessionSnapshot) => void>();

  constructor(
    private readonly identity: MobileDeviceIdentity,
    private readonly crypto: NoiseCrypto,
    private readonly monitor: NonVpnNetworkMonitor,
  ) {}

  subscribe(listener: (snap: SessionSnapshot) => void): () => void {
    this.listeners.add(listener);
    listener(this.getSnapshot());
    return () => this.listeners.delete(listener);
  }

  /**
   * Which questions the Question Tabs show: the open session's, or every session's while a question waits somewhere
   * else (a Claude Code session in VS Code asking while the user is away), so nothing waits unseen.
   */
  private questionScope(): string | null {
    return this.questionStore.hasPendingOutside(this.activeSessionId) ? null : this.activeSessionId;
  }

  getSnapshot(): SessionSnapshot {
    const questionScope = this.questionScope();
    const activeQuestions = this.questionStore.listQuestions(questionScope);
    const activeQId = this.questionStore.getActiveQuestionId(questionScope);
    const connStatus = describeConnectionStatus({
      connected: this.channel !== null,
      connecting: this.connecting,
      reconnecting: this.reconnecting,
      hasPairedHost: this.pairedPc !== null,
      networkAvailable: this.monitor.current.available,
      activeEndpointKind: this.activeEndpointKind,
      quality: this.tracker.quality,
      connectionState: this.tracker.state,
      ...(this.lastDiagnostic ? {lastDiagnostic: this.lastDiagnostic} : {}),
    });

    const effectiveProject = this.selectedProjectId ?? this.availableProjects[0]?.projectId ?? null;
    const bridgedForProject = effectiveProject
      ? this.bridgeStore.getSessions(effectiveProject)
      : this.bridgeStore.getSessions();
    const activeBridged = this.activeBridgedSessionId
      ? (this.bridgeStore.getSession(this.activeBridgedSessionId) ?? null)
      : null;

    return {
      pairedPc: this.pairedPc,
      connected: this.channel !== null,
      connecting: this.connecting,
      reconnecting: this.reconnecting,
      activeModeLabel: this.activeModeLabel,
      connectionStatus: connStatus,
      lastDiagnostic: this.lastDiagnostic,
      discoveredHosts: this.discoveredHosts,
      quality: this.tracker.quality,
      lastRttMs: this.lastRttMs,
      statusMessage: this.statusMessage,
      pendingSas: this.pendingSas,
      pendingPermission: this.approvals.first(),
      pendingPermissionCount: this.approvals.list().length,
      waitingSessionIds: [...new Set([...this.questionStore.pendingSessionIds(), ...this.approvals.sessionIds()])],
      claudeAway: this.claudeAway,
      consoleLines: this.consoleLines,
      activeSessionId: this.activeSessionId,
      selectedProjectId: effectiveProject,
      sessions: this.sessions,
      bridgedProviders: this.bridgedProviders.length > 0 ? this.bridgedProviders : this.bridgeStore.getProviders(),
      bridgedSessions: bridgedForProject,
      allBridgedSessions: this.bridgeStore.getSessions(),
      activeBridgedSession: activeBridged,
      activeChatItems: this.activeBridgedSessionId ? this.bridgeStore.getItems(this.activeBridgedSessionId) : [],
      activeQueuedPrompts: this.activeBridgedSessionId
        ? this.bridgeStore.getQueuedPrompts(this.activeBridgedSessionId)
        : [],
      hasMoreChatHistory: this.activeBridgedSessionId
        ? this.bridgeStore.hasMoreHistory(this.activeBridgedSessionId)
        : false,
      loadingHistory: this.loadingHistory,
      availableAgents: this.availableAgents,
      availableProjects: this.availableProjects,
      activeEvents: this.activeSessionId ? this.activityStore.getEvents(this.activeSessionId) : [],
      activeRawOutput: this.activeSessionId ? this.activityStore.getRawOutput(this.activeSessionId) : '',
      questions: activeQuestions,
      activeQuestionId: activeQId,
      pendingQuestionCount: this.questionStore.getPendingCount(questionScope),
      unseenQuestionCount: this.questionStore.getUnseenCount(),
      activeQuestionDraft: activeQId ? this.questionStore.getDraft(activeQId) : null,
      recentNotification: this.recentNotification,
      notificationPrefs: this.notificationPrefs,
      needsSessionRefresh: this.resumeCursor.needsSessionRefresh,
      biometricMode: this.biometricGuard.mode,
      relayUrl: this.relayUrl,
      relaySpkiPin: this.relaySpkiPin,
      pairingSucceededBanner: this.pairingSucceededBanner,
    };
  }

  async initialize(): Promise<void> {
    const settings = await loadKeystoreJson<StoredSettings>(SETTINGS_KEY);
    if (settings) {
      if (settings.biometricMode) {
        this.biometricGuard.setMode(settings.biometricMode);
      }
      this.relayUrl = settings.relayUrl ?? '';
      this.relaySpkiPin = settings.relaySpkiPin ?? '';
      if (settings.notificationPrefs) {
        this.notificationPrefs = {...DEFAULT_NOTIFICATION_PREFERENCES, ...settings.notificationPrefs};
      }
      this.applyPins();
    }

    const saved = await loadKeystoreJson<StoredPairedPc>(PAIRED_PC_KEY);
    if (saved) {
      this.pairedPc = saved;
      this.applyPins();
      this.endpointBook.setEndpoints(saved.pcDeviceId, saved.endpoints);
      this.setupNetworkController(saved.pcDeviceId);
      this.statusMessage = 'Ready to connect to your computer';
    }

    // Start non-invasive local LAN auto-discovery (mDNS _freerein._tcp).
    this.startDiscovery();

    // Observe OS network transitions & foreground resumes for seamless reconnection (ADR-013).
    this.stopNetMonitor = this.monitor.subscribe(next => {
      if (!this.networkController || !this.pairedPc) return;
      const action = this.networkController.handleNetworkChange(next, Date.now());
      void this.executeNetworkAction(action);
    });

    this.appStateSub = AppState.addEventListener('change', (state: AppStateStatus) => {
      if (state === 'active' && this.networkController && this.pairedPc) {
        const action = this.networkController.handleAppResume(Date.now());
        void this.executeNetworkAction(action);
      }
    });

    this.emit();

    // Auto-reconnect on launch if a paired PC is already saved and network is available.
    if (this.pairedPc && this.monitor.current.available) {
      void this.connectPairedPc(undefined, true);
    }
  }

  dispose(): void {
    this.stopMdns?.();
    this.stopMdns = null;
    this.stopNetMonitor?.();
    this.stopNetMonitor = null;
    this.appStateSub?.remove();
    this.appStateSub = null;
    this.networkController?.dispose();
  }

  startDiscovery(): void {
    this.stopMdns?.();
    this.stopMdns = startLocalHostDiscovery(host => {
      const existingIdx = this.discoveredHosts.findIndex(h => h.url === host.url);
      if (existingIdx >= 0) {
        const copy = [...this.discoveredHosts];
        copy[existingIdx] = host;
        this.discoveredHosts = copy;
      } else {
        this.discoveredHosts = [...this.discoveredHosts, host];
      }
      this.emit();
    });
  }

  dismissNotification(): void {
    this.recentNotification = null;
    this.emit();
  }

  dismissPairingSuccess(): void {
    this.pairingSucceededBanner = false;
    this.emit();
  }

  async setNotificationPrefs(next: NotificationPreferences): Promise<void> {
    this.notificationPrefs = next;
    await this.saveSettings();
    this.statusMessage = 'Notification preferences saved';
    this.emit();
  }

  async setBiometricMode(mode: BiometricPolicyMode): Promise<void> {
    this.biometricGuard.setMode(mode);
    await this.saveSettings();
    this.statusMessage =
      mode === 'per_permission'
        ? 'Biometric required before every permission approval'
        : 'Biometric required once per session';
    this.emit();
  }

  async setRelayConfig(url: string, spkiPin: string): Promise<void> {
    this.relayUrl = url.trim();
    this.relaySpkiPin = spkiPin.trim();
    this.applyPins();
    await this.saveSettings();
    if (this.pairedPc && this.relayUrl) {
      const parsed = parseManualEndpoint(this.relayUrl, 'relay');
      if (parsed.ok) {
        this.endpointBook.addEndpoint(this.pairedPc.pcDeviceId, parsed.value);
        this.pairedPc = {
          ...this.pairedPc,
          relayUrl: this.relayUrl,
          relaySpkiPin: this.relaySpkiPin,
          endpoints: [...this.endpointBook.getEndpoints(this.pairedPc.pcDeviceId)],
        };
        await saveKeystoreJson(PAIRED_PC_KEY, this.pairedPc);
      }
    }
    this.statusMessage = 'Saved self-hosted Relay settings';
    this.emit();
  }

  async addManualEndpoint(raw: string): Promise<boolean> {
    const parsed = parseManualEndpoint(raw);
    if (!parsed.ok) {
      this.statusMessage = `Invalid address: ${parsed.error.detail}`;
      this.emit();
      return false;
    }
    if (!this.pairedPc) {
      this.statusMessage = 'Pair with your computer first before adding an endpoint';
      this.emit();
      return false;
    }
    this.endpointBook.addEndpoint(this.pairedPc.pcDeviceId, parsed.value);
    const updated: StoredPairedPc = {
      ...this.pairedPc,
      endpoints: [...this.endpointBook.getEndpoints(this.pairedPc.pcDeviceId)],
    };
    this.pairedPc = updated;
    await saveKeystoreJson(PAIRED_PC_KEY, updated);
    this.statusMessage = `Saved ${parsed.value.kind} endpoint`;
    this.emit();
    return true;
  }

  /** Executes live QR pairing (`Noise_XXpsk3` + interactive 6-digit SAS + mutual `pair.confirm`). */
  async pairWithQrUri(qrUri: string, overrideEndpointUrl?: string): Promise<boolean> {
    try {
      await this.disconnect();
      this.connecting = true;
      this.lastDiagnostic = null;
      this.statusMessage = 'Connecting to your computer for secure pairing…';
      this.emit();

      const parsed = parsePairingUri(qrUri, Math.floor(Date.now() / 1000));
      if (!parsed.ok) {
        this.connecting = false;
        const diagCode = fromProtocolError(parsed.error.code) ?? DiagnosticCode.AuthFailed;
        this.lastDiagnostic = {code: diagCode, message: diagnosticMessage(diagCode)};
        this.statusMessage = this.lastDiagnostic.message;
        this.emit();
        return false;
      }

      const qr = parsed.value;
      qr.psk.fill(0); // pairMobileWithQr / pairThroughRelay parse the URI again; keep no extra copy of the secret.
      const relayUrl = overrideEndpointUrl ? undefined : qr.relayUrl;
      const relayPin = qr.relaySpkiPin && isValidSpkiPin(qr.relaySpkiPin) ? qr.relaySpkiPin : undefined;
      if (relayUrl && relayPin) {
        // IP-mode servers use a self-signed certificate: trust exactly the key the PC put in the QR.
        this.applyPins({url: relayUrl, pin: relayPin});
      }

      const relayProblem = relayUrl ? relayUnsupportedReason(relayUrl) : null;
      if (relayProblem) {
        this.connecting = false;
        this.statusMessage = relayProblem;
        this.emit();
        return false;
      }

      const lanUrls: string[] = [];
      if (!SUPPORTS_DIRECT_CONNECTIONS) {
        // A browser page cannot open ws:// connections to the PC (mixed content); it pairs through the server only.
      } else if (overrideEndpointUrl) {
        lanUrls.push(overrideEndpointUrl);
      } else {
        for (const lan of qr.lanEndpoints) {
          const ep = parseManualEndpoint(lan, 'lan');
          if (ep.ok) lanUrls.push(ep.value.url);
        }
      }

      if (lanUrls.length === 0 && !relayUrl) {
        this.connecting = false;
        this.statusMessage = SUPPORTS_DIRECT_CONNECTIONS
          ? 'No reachable network address was found in that pairing code.'
          : 'This pairing code works on the same Wi-Fi only. Connect your computer to your FreeRein server (Devices & Pairing → Connect to Server), then show a new QR.';
        this.emit();
        return false;
      }

      const confirmSas = (sasCode: string, pcDeviceId: string, pcFingerprint: string): Promise<boolean> => {
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'sas_ready', sasCode, pcDeviceId})}`);
        return new Promise<boolean>(resolve => {
          this.pendingSas = {
            sasCode,
            pcDeviceId,
            pcFingerprint,
            resolve: approved => {
              this.pendingSas = null;
              this.emit();
              resolve(approved);
            },
          };
          this.statusMessage = `Confirm 6-digit code ${sasCode} on your computer`;
          this.emit();
        });
      };

      // 1. Same network: talk to the PC directly.
      let lastPairErr: unknown = null;
      let result: MobilePairingResult | null = null;
      let viaRelay = false;
      for (const candidate of lanUrls) {
        try {
          const ws = await this.socketFactory(candidate);
          const transport: FrameTransport = wrapDirectSocket(ws, 'lan');
          result = await pairMobileWithQr(transport, this.identity, DEVICE_NAME, DEVICE_PLATFORM, qrUri, confirmSas, {
            mode: 'direct',
            crypto: this.crypto,
          });
          break;
        } catch (candidateErr) {
          lastPairErr = candidateErr;
          if (candidateErr instanceof Error && candidateErr.message.includes('rejected SAS')) {
            throw candidateErr;
          }
        }
      }

      // 2. Anywhere else: through the user's own server (remote access plan 10B).
      if (!result && relayUrl) {
        this.statusMessage = 'Connecting through your server…';
        this.emit();
        const outcome = await pairThroughRelay(this.identity, this.socketFactory, qrUri, confirmSas, {
          deviceName: DEVICE_NAME,
          platform: DEVICE_PLATFORM,
          crypto: this.crypto,
        });
        result = outcome.result;
        viaRelay = true;
        // The pairing channel is addressed to a short-lived rendezvous; the session continues over Noise_KK below.
        await outcome.result.channel.close().catch(() => {});
        await outcome.relay.close().catch(() => {});
      }

      if (!result) {
        throw lastPairErr ?? new Error('Unable to reach your computer on any pairing address');
      }

      const endpoints: ConnectionEndpoint[] = lanUrls.map(url => ({kind: 'lan', url}));
      if (relayUrl) {
        endpoints.push({kind: 'relay', url: relayUrl});
      }
      const stored: StoredPairedPc = {
        pcDeviceId: result.pcDeviceId,
        pcFingerprint: result.pcFingerprint,
        pcStaticPublicKeyB64: encodeBase64Url(result.pcStaticPublicKey),
        pcSigningPublicKeyB64: encodeBase64Url(result.pcSigningPublicKey),
        endpoints,
        ...(relayUrl ? {relayUrl} : {}),
        ...(relayUrl && relayPin ? {relaySpkiPin: relayPin} : {}),
        pairedAtIso: new Date().toISOString(),
      };
      this.pairedPc = stored;
      this.endpointBook.setEndpoints(stored.pcDeviceId, endpoints);
      this.setupNetworkController(stored.pcDeviceId);
      await saveKeystoreJson(PAIRED_PC_KEY, stored);
      if (relayUrl) {
        // Show the server in Settings (the manual card is now only an advanced fallback).
        this.relayUrl = relayUrl;
        this.relaySpkiPin = relayPin ?? '';
        this.applyPins();
        await this.saveSettings();
      }
      this.pairingSucceededBanner = true;
      console.log(`FREEREIN_E2E ${JSON.stringify({event: 'paired', pcDeviceId: stored.pcDeviceId, via: viaRelay ? 'relay' : 'lan'})}`);

      if (viaRelay) {
        this.connecting = false;
        this.statusMessage = 'Paired! Connecting through your server…';
        this.emit();
        return await this.connectPairedPc(relayUrl);
      }

      if (relayUrl) {
        // Paired on the local network: also join the PC's server now, so this phone can reach it from anywhere later.
        void registerWithRelayAfterLocalPairing(this.identity, this.socketFactory, relayUrl, qr.relayInvite, result).then(ok => {
          console.log(`FREEREIN_E2E ${JSON.stringify({event: 'relay_registered', ok})}`);
        });
      }

      this.channel = result.channel;
      this.connecting = false;
      this.reconnecting = false;
      this.activeEndpointKind = 'lan';
      this.activeModeLabel = 'Local Wi-Fi';
      this.lastDiagnostic = null;
      this.networkController?.onConnected('lan', Date.now());
      this.statusMessage = 'Paired and connected securely!';
      this.emit();
      void this.runReceiveLoop(result.channel);
      void this.syncWorkspaceCatalog();
      return true;
    } catch (err) {
      this.connecting = false;
      this.pendingSas = null;
      const errText = err instanceof Error ? err.message : String(err);
      if (err instanceof RelayPairingError) {
        this.lastDiagnostic = {
          code: err.failure.code === 'unreachable' ? DiagnosticCode.RelayUnreachable : DiagnosticCode.AuthFailed,
          message: `${err.failure.message} ${err.failure.hint}`,
        };
      } else {
        this.lastDiagnostic = diagnoseConnectionFailure({
          endpointKind: 'lan',
          outcome: errText.toLowerCase().includes('timeout') ? 'timeout' : 'refused',
          mdnsDiscovered: this.discoveredHosts.length > 0,
        });
      }
      this.statusMessage = this.lastDiagnostic.message;
      console.log(`FREEREIN_E2E ${JSON.stringify({event: 'pair_error', error: errText})}`);
      this.emit();
      return false;
    }
  }

  /** Connects to the paired PC via `Noise_KK` over the best available endpoint (including mDNS-discovered hosts). */
  async connectPairedPc(explicitUrl?: string, isAutoReconnect = false): Promise<boolean> {
    if (!this.pairedPc) {
      this.statusMessage = 'Pair your computer first to connect';
      this.emit();
      return false;
    }

    const staticPub = decodeBase64Url(this.pairedPc.pcStaticPublicKeyB64, 32);
    const signingPub = decodeBase64Url(this.pairedPc.pcSigningPublicKeyB64, 32);
    if (!staticPub || !signingPub) {
      this.statusMessage = 'Stored device keys could not be loaded. Please pair again.';
      this.emit();
      return false;
    }

    await this.disconnect(true);
    this.connecting = !isAutoReconnect;
    this.reconnecting = isAutoReconnect;
    this.lastDiagnostic = null;
    this.emit();

    const candidateMap = new Map<string, ConnectionEndpoint>();
    if (explicitUrl) {
      candidateMap.set(explicitUrl, this.pairedPc.endpoints.find(e => e.url === explicitUrl) ?? {kind: 'lan', url: explicitUrl});
    } else {
      for (const ep of this.pairedPc.endpoints) {
        if (SUPPORTS_DIRECT_CONNECTIONS || ep.kind === 'relay') {
          candidateMap.set(ep.url, ep);
        }
      }
      // Include freshly mDNS-discovered LAN hosts in case PC IP changed via DHCP!
      for (const host of this.discoveredHosts) {
        if (!candidateMap.has(host.url)) {
          candidateMap.set(host.url, {kind: 'lan', url: host.url});
        }
      }
    }

    for (const ep of candidateMap.values()) {
      try {
        this.statusMessage = isAutoReconnect ? 'Reconnecting to your computer…' : 'Connecting to your computer…';
        this.emit();

        let transport: FrameTransport;
        if (ep.kind === 'relay') {
          const relay = new RelayAuthClient(this.identity, this.socketFactory);
          await relay.connect(ep.url);
          this.relayClient = relay;
          transport = relay.asTransport();
        } else {
          const ws = await this.socketFactory(ep.url);
          transport = wrapDirectSocket(ws, ep.kind);
        }

        const ch = await SecureChannelClient.establish(transport, {
          pattern: 'KK',
          initiator: true,
          mode: ep.kind === 'relay' ? 'relay' : 'direct',
          localIdentity: this.identity,
          remoteStaticPublicKey: staticPub,
          remoteSigningPublicKey: signingPub,
          ...(ep.kind === 'relay' ? {destinationId: this.pairedPc.pcDeviceId} : {}),
          crypto: this.crypto,
        });

        this.channel = ch;
        this.connecting = false;
        this.reconnecting = false;
        this.lastDiagnostic = null;
        this.activeEndpointKind = ep.kind;
        this.activeModeLabel =
          ep.kind === 'lan'
            ? 'Local Wi-Fi'
            : ep.kind === 'private_network'
              ? 'Private Network'
              : 'Self-Hosted Relay';
        this.networkController?.onConnected(ep.kind, Date.now());
        this.statusMessage = `Connected via ${this.activeModeLabel}`;
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'kk_connected', mode: ep.kind, pcDeviceId: ch.peerDeviceId})}`);
        this.emit();

        void this.runReceiveLoop(ch);
        if (this.resumeCursor.lastSeqReceived > 0) {
          await ch.send('resume', {lastSeqReceived: this.resumeCursor.lastSeqReceived}, 'res-1');
        }
        void this.syncWorkspaceCatalog();
        return true;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const upper = msg.toUpperCase();
        const wireCode =
          parseErrorCode(msg) ??
          (upper.includes('DEVICE_REVOKED') || upper.includes('4009')
            ? ('DEVICE_REVOKED' as const)
            : upper.includes('PAIRING_EXPIRED') || upper.includes('4010')
              ? ('PAIRING_EXPIRED' as const)
              : upper.includes('AUTH_FAILED') || upper.includes('4006') || upper.includes('DECRYPT_FAILED')
                ? ('AUTH_FAILED' as const)
                : undefined);
        this.lastDiagnostic = wireCode
          ? {
              code: fromProtocolError(wireCode) ?? DiagnosticCode.AuthFailed,
              message: diagnosticMessage(fromProtocolError(wireCode) ?? DiagnosticCode.AuthFailed),
            }
          : diagnoseConnectionFailure({
              endpointKind: ep.kind,
              outcome: msg.toLowerCase().includes('timeout') ? 'timeout' : 'refused',
              mdnsDiscovered: this.discoveredHosts.length > 0,
            });
      }
    }

    this.connecting = false;
    this.reconnecting = false;
    this.statusMessage = this.lastDiagnostic?.message ?? 'Your computer appears offline.';
    console.log(`FREEREIN_E2E ${JSON.stringify({event: 'kk_failed', error: this.statusMessage})}`);
    this.emit();
    return false;
  }

  async syncWorkspaceCatalog(): Promise<void> {
    if (!this.channel) return;
    try {
      await this.channel.send('agent.list', {}, `al-${Date.now()}`);
      await this.channel.send('project.list', {}, `pl-${Date.now()}`);
      await this.channel.send('session.read', buildListBridgedSessionsRequest(), `bl-${Date.now()}`);
      if (this.activeBridgedSessionId) {
        await this.channel.send(
          'session.read',
          buildSubscribeSessionRequest(this.activeBridgedSessionId, {limit: 80}),
          `bs-${Date.now()}`,
        );
      } else {
        await this.channel.send(
          'session.read',
          this.activeSessionId ? {sessionId: this.activeSessionId} : {},
          `sr-${Date.now()}`,
        );
      }
    } catch {
      // Ignore sync race if channel closed concurrently.
    }
  }

  selectProject(projectId: string): void {
    this.selectedProjectId = projectId;
    this.emit();
    if (this.channel) {
      void this.channel
        .send('session.read', buildListBridgedSessionsRequest(projectId), `bl-${Date.now()}`)
        .catch(() => {});
    }
  }

  async refreshBridgedSessions(projectId?: string): Promise<void> {
    if (!this.channel) return;
    await this.channel.send('project.list', {}, `pl-${Date.now()}`);
    await this.channel.send(
      'session.read',
      buildListBridgedSessionsRequest(projectId ?? undefined),
      `bl-${Date.now()}`,
    );
  }

  async openBridgedSession(sessionId: string): Promise<void> {
    const prev = this.activeBridgedSessionId;
    if (prev && prev !== sessionId && this.channel) {
      void this.channel
        .send('session.read', buildUnsubscribeSessionRequest(prev), `bu-${Date.now()}`)
        .catch(() => {});
    }
    this.activeBridgedSessionId = sessionId;
    this.activeSessionId = sessionId;
    this.loadingHistory = true;
    const summary = this.bridgeStore.getSession(sessionId);
    if (summary?.projectId) {
      this.selectedProjectId = summary.projectId;
    }
    this.emit();
    if (this.channel) {
      try {
        await this.channel.send(
          'session.read',
          buildSubscribeSessionRequest(sessionId, {limit: 80}),
          `bs-${Date.now()}`,
        );
      } catch {
        this.loadingHistory = false;
        this.emit();
      }
    } else {
      this.loadingHistory = false;
      this.emit();
    }
  }

  async loadOlderChatHistory(): Promise<void> {
    if (!this.channel || !this.activeBridgedSessionId || this.loadingHistory) return;
    const items = this.bridgeStore.getItems(this.activeBridgedSessionId);
    if (items.length === 0) return;
    const minSeq = items[0]!.sequence;
    this.loadingHistory = true;
    this.emit();
    try {
      await this.channel.send(
        'session.read',
        buildSessionHistoryRequest(this.activeBridgedSessionId, {beforeSequence: minSeq, limit: 60}),
        `bh-${Date.now()}`,
      );
    } catch {
      this.loadingHistory = false;
      this.emit();
    }
  }

  async startBridgedSession(
    providerId: string,
    projectId: string,
    options?: {prompt?: string; title?: string},
  ): Promise<boolean> {
    if (!this.channel) {
      this.statusMessage = 'Connect to your computer first';
      this.emit();
      return false;
    }
    if (!(await this.ensureBiometric('session_command'))) return false;
    const targetProject = projectId || this.selectedProjectId || '';
    if (!targetProject) {
      this.statusMessage = 'Select an approved project folder first';
      this.emit();
      return false;
    }
    this.selectedProjectId = targetProject;
    this.pendingCreatedBridgeProject = targetProject;
    this.loadingHistory = true;
    this.statusMessage = 'Starting new session on PC…';
    this.emit();
    try {
      const payload = buildStartBridgedSessionRequest(providerId, targetProject, options);
      await this.channel.send('agent.start', payload, `bsn-${Date.now()}`);
      return true;
    } catch (err) {
      this.pendingCreatedBridgeProject = null;
      this.loadingHistory = false;
      this.statusMessage = `Could not start session: ${err instanceof Error ? err.message : String(err)}`;
      this.emit();
      return false;
    }
  }

  async cancelQueuedPrompt(sessionId: string, queueId: string): Promise<void> {
    if (!this.channel) return;
    await this.channel.send(
      'session.read',
      buildCancelQueuedPromptRequest(sessionId, queueId),
      `bq-${Date.now()}`,
    );
  }

  async sendPing(): Promise<void> {
    if (!this.channel) return;
    this.lastPingSentAt = Date.now();
    await this.channel.send('ping', {}, `p-${this.lastPingSentAt}`);
  }

  selectSession(sessionId: string): void {
    this.activeSessionId = sessionId;
    this.emit();
    if (this.channel) {
      void this.channel.send('session.read', {sessionId}, `sr-${Date.now()}`).catch(() => {});
    }
  }

  async startAgent(agent: string, projectId: string): Promise<void> {
    if (!this.channel) {
      this.statusMessage = 'Connect to your computer first';
      this.emit();
      return;
    }
    if (!(await this.ensureBiometric('session_command'))) return;
    const effectiveProject = projectId || (agent === 'guided-demo' ? 'demo-workspace' : '');
    if (!effectiveProject) {
      this.statusMessage = 'Select a workspace folder first';
      this.emit();
      return;
    }
    await this.channel.send('agent.start', {agent, projectId: effectiveProject, options: {}}, `st-${Date.now()}`);
    this.appendConsole(`> Starting ${agent} on ${effectiveProject}...`);
    this.statusMessage = `Starting ${agent}…`;
    this.emit();
  }

  async sendPrompt(text: string): Promise<void> {
    if (!this.channel || !this.activeSessionId) {
      this.statusMessage = 'Select or start a session first';
      this.emit();
      return;
    }
    if (new TextEncoder().encode(text).length > 32 * 1024) {
      this.statusMessage = 'Message too long (32 KiB max)';
      this.emit();
      return;
    }
    if (!(await this.ensureBiometric('session_command'))) return;
    await this.channel.send('agent.prompt', {sessionId: this.activeSessionId, text}, `pr-${Date.now()}`);

    if (this.activeBridgedSessionId === this.activeSessionId) {
      const active = this.bridgeStore.getSession(this.activeSessionId);
      this.statusMessage =
        active?.runState === 'running'
          ? 'Prompt queued — will send automatically when the current turn finishes'
          : 'Prompt sent to your PC agent';
      this.emit();
      return;
    }

    this.activityStore.addEvent({
      id: `local-user-${Date.now()}`,
      sessionId: this.activeSessionId,
      sequence: ++this.streamSeqCounter,
      timestampUtc: new Date().toISOString(),
      kind: 'message',
      title: 'You',
      summary: text,
      status: 'sent',
    });
    this.appendConsole(`> ${text}`);
    this.emit();
  }

  /* ---------------- DEDICATED QUESTION TAB ACTIONS ---------------- */

  selectQuestionTab(questionId: string): void {
    this.questionStore.selectTab(questionId);
    this.emit();
  }

  jumpToNextPendingQuestion(): void {
    this.questionStore.jumpToNextPending(this.activeSessionId);
    this.emit();
  }

  toggleQuestionOption(questionId: string, optionId: string): void {
    this.questionStore.toggleOption(questionId, optionId);
    this.emit();
  }

  toggleQuestionOther(questionId: string): void {
    this.questionStore.toggleOther(questionId);
    this.emit();
  }

  setQuestionCustomText(questionId: string, text: string): void {
    this.questionStore.setCustomText(questionId, text);
    this.emit();
  }

  async submitQuestionAnswer(questionId: string): Promise<boolean> {
    if (!this.channel) {
      this.questionStore.markSubmitFailed(
        questionId,
        'Your phone is currently offline. Your draft is saved — tap Submit again once reconnected.',
      );
      this.emit();
      return false;
    }

    const prep = this.questionStore.beginSubmit(questionId);
    if (!prep.ok) {
      this.emit();
      return false;
    }
    this.emit();

    try {
      if (!(await this.ensureBiometric('session_command'))) {
        this.questionStore.markSubmitFailed(questionId, 'Unlock cancelled. Your draft is preserved.');
        this.emit();
        return false;
      }

      const p = prep.payload;
      await this.channel.send(
        'agent.prompt',
        {
          sessionId: p.sessionId,
          text: `[Answer] ${p.formattedSummary}`,
          questionAnswer: {
            questionId: p.questionId,
            submissionId: p.submissionId,
            selectedOptionIds: p.selectedOptionIds,
            otherSelected: p.otherSelected,
            customText: p.customText,
          },
        },
        p.submissionId.slice(0, 64),
      );
      this.questionStore.markSubmitted(p.questionId, p.formattedSummary);
      // Like VS Code's question form: after one answer, go on to the next unanswered question.
      this.questionStore.jumpToNextPending(this.questionScope());
      this.statusMessage = 'Answer sent to your agent';
      this.emit();
      return true;
    } catch (err) {
      this.questionStore.markSubmitFailed(
        questionId,
        `Could not send answer (${err instanceof Error ? err.message : 'network error'}). Your draft is preserved.`,
      );
      this.emit();
      return false;
    }
  }

  async resolvePermission(decision: 'allow' | 'deny', scope = 'once'): Promise<void> {
    const req = this.approvals.first();
    if (!this.channel || !req) return;
    if (decision === 'allow' && !(await this.ensureBiometric('permission_decision'))) {
      return;
    }
    await this.channel.send(
      'permission.decision',
      {requestId: req.requestId, decision, scope},
      `pm-${req.requestId}`,
    );
    this.appendConsole(`[permission ${req.requestId}: ${decision}]`);
    this.approvals.end(req.requestId);
    this.emit();
  }

  /** Turns the Claude Code Away switch on or off on the PC (Phase 11C-5); the PC replies with the new state. */
  async setClaudeAway(away: boolean): Promise<void> {
    if (!this.channel) return;
    await this.channel.send('claude.away', {away}, 'claude-away');
    this.statusMessage = away
      ? "You're away: Claude Code's questions and approvals come here"
      : "You're back: Claude Code asks in VS Code";
    this.emit();
  }

  async stopActiveAgent(): Promise<void> {
    if (!this.channel || !this.activeSessionId) return;
    await this.channel.send('agent.stop', {sessionId: this.activeSessionId}, `sp-${Date.now()}`);
    this.appendConsole(`[stopped session ${this.activeSessionId}]`);
    this.emit();
  }

  /** Handles actionable deep links such as `freerein://session/<id>/question/<qid>`. */
  handleDeepLink(url: string): 'pair' | 'activity' | null {
    if (normalizePairingLink(url)) {
      return 'pair';
    }
    const match = /^freerein:\/\/session\/([^/]+)(?:\/question\/([^/?]+))?/.exec(url);
    if (match) {
      const sid = decodeURIComponent(match[1]!);
      const qid = match[2] ? decodeURIComponent(match[2]) : null;
      this.activeSessionId = sid;
      if (qid) {
        this.questionStore.selectTab(qid);
      }
      this.recentNotification = null;
      this.emit();
      return 'activity';
    }
    return null;
  }

  async disconnect(silent = false): Promise<void> {
    const ch = this.channel;
    this.channel = null;
    this.activeEndpointKind = undefined;
    this.activeModeLabel = 'Disconnected';
    if (ch) {
      await ch.close().catch(() => {});
    }
    if (this.relayClient) {
      await this.relayClient.close().catch(() => {});
      this.relayClient = null;
    }
    if (!silent) {
      this.emit();
    }
  }

  async unpair(): Promise<void> {
    await this.disconnect(true);
    this.pairedPc = null;
    this.activeSessionId = null;
    this.activeBridgedSessionId = null;
    this.selectedProjectId = null;
    this.bridgedProviders = [];
    this.sessions = [];
    this.consoleLines = [];
    this.lastDiagnostic = null;
    await saveKeystoreJson(PAIRED_PC_KEY, null);
    this.statusMessage = 'Computer removed from this phone';
    this.emit();
  }

  private setupNetworkController(pcDeviceId: string): void {
    this.networkController?.dispose();
    this.networkController = new MobileNetworkController(
      pcDeviceId,
      this.endpointBook,
      this.tracker,
      this.monitor,
    );
  }

  private async executeNetworkAction(action: ReturnType<MobileNetworkController['handleNetworkChange']>): Promise<void> {
    if (action.action === 'disconnect') {
      await this.disconnect();
      this.emitNotification('disconnected');
    } else if (action.action === 'reconnect_now' && this.pairedPc && !this.connecting && !this.reconnecting) {
      await this.connectPairedPc(undefined, true);
    } else if (action.action === 'probe_liveness' && this.channel) {
      void this.sendPing().catch(() => {
        void this.connectPairedPc(undefined, true);
      });
    }
  }

  private emitNotification(
    category: ActionableNotification['category'],
    opts?: {sessionId?: string; questionId?: string; questionTabLabel?: string; sensitiveDetail?: string},
  ): void {
    const session = opts?.sessionId ? this.sessions.find(s => s.sessionId === opts.sessionId) : undefined;
    const notif = buildActionableNotification(this.notificationPrefs, {
      id: `n-${Date.now()}`,
      category,
      ...(opts?.sessionId ? {sessionId: opts.sessionId} : {}),
      ...(session?.title ? {sessionTitle: session.title} : {}),
      ...(opts?.questionId ? {questionId: opts.questionId} : {}),
      ...(opts?.questionTabLabel ? {questionTabLabel: opts.questionTabLabel} : {}),
      ...(opts?.sensitiveDetail ? {sensitiveDetail: opts.sensitiveDetail} : {}),
    });
    if (notif) {
      this.recentNotification = notif;
    }
  }

  private async runReceiveLoop(ch: SecureChannelClient): Promise<void> {
    try {
      while (this.channel === ch) {
        const msg: InnerMessage | null = await ch.receive();
        if (msg === null) {
          break;
        }
        const now = Date.now();
        this.resumeCursor.recordReceived(msg.seq);

        if (msg.kind === 'pong') {
          const rtt = this.lastPingSentAt > 0 ? Math.max(1, now - this.lastPingSentAt) : undefined;
          this.lastRttMs = rtt ?? null;
          this.networkController?.onBytesReceived(now, rtt);
          this.statusMessage = `Connection healthy (${rtt ?? 0} ms)`;
          console.log(`FREEREIN_E2E ${JSON.stringify({event: 'pong', rttMs: rtt ?? 0})}`);
        } else if (msg.kind === 'agent.list.result') {
          if (Array.isArray(msg.body.adapters)) {
            this.availableAgents = msg.body.adapters as AgentCapabilityInfo[];
          }
          if (Array.isArray(msg.body.providers)) {
            this.bridgedProviders = msg.body.providers as BridgeProviderInfo[];
          }
        } else if (msg.kind === 'session.status') {
          const bridgePayload = parseBridgePayload(msg.body);
          if (bridgePayload) {
            this.bridgeStore.applyPayload(bridgePayload);
            if (bridgePayload.type === 'bridged_sessions') {
              if (bridgePayload.providers.length > 0) {
                this.bridgedProviders = [...bridgePayload.providers];
              }
            } else if (bridgePayload.type === 'chat_history') {
              this.loadingHistory = false;
            }
          } else if (msg.body.type === 'project_list' && Array.isArray(msg.body.projects)) {
            this.availableProjects = msg.body.projects as AvailableProjectItem[];
            if (!this.selectedProjectId && this.availableProjects.length > 0) {
              this.selectedProjectId = this.availableProjects[0]!.projectId;
            }
          } else if (msg.body.type === 'session_snapshot') {
            if (Array.isArray(msg.body.sessions)) {
              this.sessions = msg.body.sessions as AgentSessionSummary[];
              if (!this.activeSessionId && this.sessions.length > 0) {
                this.activeSessionId = this.sessions[0]!.sessionId;
              }
            }
            if (Array.isArray(msg.body.questions)) {
              for (const q of msg.body.questions as AgentQuestion[]) {
                this.questionStore.upsertQuestion(q);
              }
            }
            if (Array.isArray(msg.body.events)) {
              for (const ev of msg.body.events as AgentActivityEvent[]) {
                this.activityStore.addEvent(ev);
              }
            }
          }
        } else if (msg.kind === 'agent.lifecycle') {
          const sid = typeof msg.body.sessionId === 'string' ? msg.body.sessionId : null;
          const uiState = typeof msg.body.uiState === 'string' ? msg.body.uiState : String(msg.body.state ?? 'busy');
          if (sid) {
            if (!this.activeSessionId) this.activeSessionId = sid;
            const idx = this.sessions.findIndex(s => s.sessionId === sid);
            if (idx >= 0) {
              const updated = [...this.sessions];
              updated[idx] = {...updated[idx]!, state: uiState};
              this.sessions = updated;
            } else {
              this.sessions = [
                {
                  sessionId: sid,
                  agent: String(msg.body.agent ?? 'agent'),
                  projectId: String(msg.body.projectId ?? 'workspace'),
                  state: uiState,
                  startedAtUtc: new Date().toISOString(),
                  title: typeof msg.body.title === 'string' && msg.body.title ? msg.body.title : `${String(msg.body.agent ?? 'Agent')} · ${String(msg.body.projectId ?? 'workspace')}`,
                },
                ...this.sessions,
              ];
            }
            if (uiState === 'exited' || uiState === 'completed') {
              this.emitNotification('completed', {sessionId: sid});
            }
          }
        } else if (msg.kind === 'agent.response') {
          const bridgePayload = parseBridgePayload(msg.body);
          if (bridgePayload) {
            const prevRunState =
              bridgePayload.type === 'session_updated'
                ? this.bridgeStore.getSession(bridgePayload.session.sessionId)?.runState
                : undefined;
            this.bridgeStore.applyPayload(bridgePayload);
            if (bridgePayload.type === 'session_updated') {
              const s = bridgePayload.session;
              if (
                this.pendingCreatedBridgeProject &&
                s.source === 'freerein' &&
                s.projectId === this.pendingCreatedBridgeProject
              ) {
                this.pendingCreatedBridgeProject = null;
                this.activeBridgedSessionId = s.sessionId;
                this.activeSessionId = s.sessionId;
                this.loadingHistory = false;
                this.statusMessage = 'Session started on PC';
              }
              if (prevRunState === 'running' && s.runState === 'idle') {
                this.emitNotification('completed', {sessionId: s.sessionId});
              }
            }
          } else {
          const rType = msg.body.type;
          if (rType === 'activity' && msg.body.event && typeof msg.body.event === 'object') {
            const ev = msg.body.event as AgentActivityEvent;
            if (!this.activeSessionId) this.activeSessionId = ev.sessionId;
            this.structuredSessions.add(ev.sessionId);
            this.activityStore.addEvent(ev);
            if (ev.kind === 'error') {
              this.emitNotification('error', {sessionId: ev.sessionId, sensitiveDetail: ev.summary});
            }
          } else if (rType === 'question' && msg.body.question && typeof msg.body.question === 'object') {
            const q = msg.body.question as AgentQuestion;
            if (!this.activeSessionId) this.activeSessionId = q.sessionId;
            const {added} = this.questionStore.upsertQuestion(q);
            if (added && q.status === 'pending') {
              this.emitNotification('question', {
                sessionId: q.sessionId,
                questionId: q.questionId,
                questionTabLabel: q.tabLabel,
                sensitiveDetail: q.prompt,
              });
            }
          } else if (rType === 'question_state' && typeof msg.body.questionId === 'string') {
            const st = String(msg.body.status ?? 'answered') as AgentQuestion['status'] | 'error';
            const message = typeof msg.body.message === 'string' ? msg.body.message : null;
            this.questionStore.applyRemoteState(msg.body.questionId, st, message);
          } else if (rType === 'permission_state' && typeof msg.body.requestId === 'string') {
            // Decided on another device or the PC, expired, or moved back to VS Code: close the card.
            const wasWaiting = this.approvals.list().some(a => a.requestId === msg.body.requestId);
            this.approvals.end(msg.body.requestId);
            if (wasWaiting) {
              this.statusMessage = describeApprovalEnd(
                String(msg.body.status ?? ''),
                typeof msg.body.message === 'string' ? msg.body.message : null,
              );
            }
          } else if (rType === 'claude_stop' && typeof msg.body.sessionId === 'string') {
            // Stop of a Claude Code session in VS Code (11C-7b): it lands at Claude's next step.
            this.statusMessage = describeClaudeStop(
              String(msg.body.status ?? ''),
              typeof msg.body.message === 'string' ? msg.body.message : null,
            );
          } else if (rType === 'claude_away' && typeof msg.body.away === 'boolean') {
            this.claudeAway = {
              away: msg.body.away,
              waitMinutes: typeof msg.body.waitMinutes === 'number' ? msg.body.waitMinutes : 60,
            };
          }
          }
        } else if (msg.kind === 'agent.stream') {
          const sid = typeof msg.body.sessionId === 'string' ? msg.body.sessionId : null;
          const stream = typeof msg.body.stream === 'string' ? msg.body.stream : 'stdout';
          const chunk = typeof msg.body.chunk === 'string' ? msg.body.chunk : '';
          if (sid) this.activeSessionId = sid;
          if (chunk.length > 0) {
            this.appendConsole(chunk.replace(/\n$/, ''));
            if (sid) {
              if (this.structuredSessions.has(sid)) {
                // Structured activity cards are already arriving for this session; keep raw stream strictly for Raw Terminal view.
                this.activityStore.appendRaw(sid, chunk);
              } else {
                this.activityStore.ingestLegacyStreamChunk(sid, stream, chunk, ++this.streamSeqCounter);
              }
            }
            const credit = this.creditGrantor.onBytesConsumed(stream, new TextEncoder().encode(chunk).length);
            if (credit) {
              await ch.send('credit', {stream: credit.stream, bytes: credit.bytes});
            }
          }
          if (msg.body.eof === true) {
            this.appendConsole('[session exited]');
          }
        } else if (msg.kind === 'permission.request') {
          const sid = String(msg.body.sessionId ?? this.activeSessionId ?? '');
          const tool = String(msg.body.tool ?? 'tool');
          const summary = String(msg.body.summary ?? 'Agent requested permission');
          const added = this.approvals.upsert({
            requestId: String(msg.body.requestId ?? ''),
            sessionId: sid,
            tool,
            summary,
          });
          if (added) {
            this.emitNotification('approval', {sessionId: sid, sensitiveDetail: `${tool}: ${summary}`});
          }
        } else if (msg.kind === 'error') {
          const code = String(msg.body.code ?? 'ERROR');
          if (code === 'RESUME_GAP') {
            this.resumeCursor.onResumeGap();
          }
          const parsedCode = parseErrorCode(code);
          const diagCode = parsedCode ? fromProtocolError(parsedCode) : undefined;
          if (diagCode) {
            this.lastDiagnostic = {code: diagCode, message: diagnosticMessage(diagCode)};
          }
          this.statusMessage = this.lastDiagnostic?.message ?? `PC reported: ${code}`;
          this.appendConsole(`[error: ${code}]`);
        }

        const ack = this.resumeCursor.pollAck(now);
        if (ack) {
          await ch.send('ack', {upTo: ack.upTo});
        }
        this.emit();
      }
    } catch (err) {
      this.statusMessage = `Connection interrupted: ${err instanceof Error ? err.message : String(err)}`;
    } finally {
      if (this.channel === ch) {
        this.channel = null;
        this.activeEndpointKind = undefined;
        this.activeModeLabel = 'Disconnected';
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'channel_closed'})}`);
        this.emitNotification('disconnected');
        this.emit();
      }
    }
  }

  private async ensureBiometric(action: 'session_command' | 'permission_decision'): Promise<boolean> {
    if (!this.biometricGuard.requiresPrompt(action)) {
      return true;
    }
    const ok = await authenticateBiometric(
      action === 'permission_decision' ? 'Approve Agent Permission' : 'Unlock FreeRein',
      action === 'permission_decision'
        ? 'Confirm your identity before approving this agent action'
        : 'Unlock your FreeRein session',
    );
    if (ok) {
      this.biometricGuard.recordUnlock();
    } else {
      this.statusMessage = 'Unlock cancelled';
      this.emit();
    }
    return ok;
  }

  private appendConsole(line: string): void {
    this.consoleLines = [...this.consoleLines.slice(-199), line];
  }

  private applyPins(extra?: {url: string; pin: string}): void {
    const pins: Record<string, string> = {};
    const add = (url: string | undefined, pin: string | undefined) => {
      if (!url || !pin) return;
      const host = relayHost(url);
      if (host) pins[host] = pin;
    };
    add(this.pairedPc?.relayUrl, this.pairedPc?.relaySpkiPin);
    add(this.relayUrl, this.relaySpkiPin);
    add(extra?.url, extra?.pin);
    setRelaySpkiPins(pins);
  }

  private async saveSettings(): Promise<void> {
    await saveKeystoreJson(SETTINGS_KEY, {
      biometricMode: this.biometricGuard.mode,
      relayUrl: this.relayUrl,
      relaySpkiPin: this.relaySpkiPin,
      notificationPrefs: this.notificationPrefs,
    } satisfies StoredSettings);
  }

  private emit(): void {
    const snap = this.getSnapshot();
    for (const l of this.listeners) {
      l(snap);
    }
  }
}

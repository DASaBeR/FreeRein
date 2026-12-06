import {
  BiometricGuard,
  ConnectionStateTracker,
  MobileNetworkController,
  PeerEndpointBook,
  RelayAuthClient,
  ResumeCursorTracker,
  SecureChannelClient,
  StreamCreditGrantor,
  createRuntimeWebSocketFactory,
  decodeBase64Url,
  encodeBase64Url,
  pairMobileWithQr,
  parseManualEndpoint,
  parsePairingUri,
  wrapDirectSocket,
  type BiometricPolicyMode,
  type ConnectionEndpoint,
  type FrameTransport,
  type InnerMessage,
  type MobileDeviceIdentity,
  type NoiseCrypto,
  type NonVpnNetworkMonitor,
} from '@freerein/connectivity';
import {
  authenticateBiometric,
  loadKeystoreJson,
  saveKeystoreJson,
  setRelaySpkiPins,
} from './nativeBridges';

export interface StoredPairedPc {
  readonly pcDeviceId: string;
  readonly pcFingerprint: string;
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

export interface SessionSnapshot {
  readonly pairedPc: StoredPairedPc | null;
  readonly connected: boolean;
  readonly activeModeLabel: string;
  readonly quality: string;
  readonly lastRttMs: number | null;
  readonly statusMessage: string;
  readonly pendingSas: PendingSasPrompt | null;
  readonly pendingPermission: PendingPermissionModal | null;
  readonly consoleLines: string[];
  readonly activeSessionId: string | null;
  readonly needsSessionRefresh: boolean;
  readonly biometricMode: BiometricPolicyMode;
  readonly relayUrl: string;
  readonly relaySpkiPin: string;
}

const PAIRED_PC_KEY = 'paired_pc_v1';
const SETTINGS_KEY = 'settings_v1';

interface StoredSettings {
  biometricMode?: BiometricPolicyMode;
  relayUrl?: string;
  relaySpkiPin?: string;
}

/**
 * Production Mobile session controller (roadmap 8B):
 * manages Keystore-persisted PC pairings, live QR pairing (`XXpsk3` + SAS), `Noise_KK` reconnect,
 * `MobileNetworkController` (ADR-013), `ResumeCursorTracker` + `StreamCreditGrantor`,
 * `BiometricGuard` (per-session vs per-permission), and live Agent Console / Permission Approval flows.
 */
export class MobileSessionController {
  private readonly endpointBook = new PeerEndpointBook();
  private readonly tracker = new ConnectionStateTracker();
  private readonly biometricGuard = new BiometricGuard('per_session');
  private readonly resumeCursor = new ResumeCursorTracker(Date.now());
  private readonly creditGrantor = new StreamCreditGrantor();
  private readonly socketFactory = createRuntimeWebSocketFactory(
    WebSocket as unknown as Parameters<typeof createRuntimeWebSocketFactory>[0],
  );

  private networkController: MobileNetworkController | null = null;
  private channel: SecureChannelClient | null = null;
  private relayClient: RelayAuthClient | null = null;
  private pairedPc: StoredPairedPc | null = null;
  private pendingSas: PendingSasPrompt | null = null;
  private pendingPermission: PendingPermissionModal | null = null;
  private consoleLines: string[] = [];
  private activeSessionId: string | null = null;
  private activeModeLabel = 'Disconnected';
  private lastRttMs: number | null = null;
  private statusMessage = 'Ready';
  private relayUrl = '';
  private relaySpkiPin = '';
  private lastPingSentAt = 0;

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

  getSnapshot(): SessionSnapshot {
    return {
      pairedPc: this.pairedPc,
      connected: this.channel !== null,
      activeModeLabel: this.activeModeLabel,
      quality: this.tracker.quality,
      lastRttMs: this.lastRttMs,
      statusMessage: this.statusMessage,
      pendingSas: this.pendingSas,
      pendingPermission: this.pendingPermission,
      consoleLines: this.consoleLines,
      activeSessionId: this.activeSessionId,
      needsSessionRefresh: this.resumeCursor.needsSessionRefresh,
      biometricMode: this.biometricGuard.mode,
      relayUrl: this.relayUrl,
      relaySpkiPin: this.relaySpkiPin,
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
      this.applyPins();
    }

    const saved = await loadKeystoreJson<StoredPairedPc>(PAIRED_PC_KEY);
    if (saved) {
      this.pairedPc = saved;
      this.endpointBook.setEndpoints(saved.pcDeviceId, saved.endpoints);
      this.networkController = new MobileNetworkController(
        saved.pcDeviceId,
        this.endpointBook,
        this.tracker,
        this.monitor,
      );
      this.statusMessage = `Loaded paired PC ${saved.pcDeviceId.slice(0, 10)}...`;
    }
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
    this.statusMessage = 'Saved Relay URL & SPKI pin';
    this.emit();
  }

  async addManualEndpoint(raw: string): Promise<boolean> {
    const parsed = parseManualEndpoint(raw);
    if (!parsed.ok) {
      this.statusMessage = `Invalid endpoint: ${parsed.error.detail}`;
      this.emit();
      return false;
    }
    if (!this.pairedPc) {
      this.statusMessage = 'Pair with a PC first before saving manual endpoints';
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
    this.statusMessage = `Added ${parsed.value.kind} endpoint ${parsed.value.url}`;
    this.emit();
    return true;
  }

  /** Executes live QR pairing (`Noise_XXpsk3` + interactive SAS modal + mutual `pair.confirm`). */
  async pairWithQrUri(qrUri: string, overrideEndpointUrl?: string): Promise<boolean> {
    try {
      await this.disconnect();
      this.statusMessage = 'Connecting for QR pairing (XXpsk3)...';
      this.emit();

      const targetUrl = overrideEndpointUrl ?? this.extractFirstWsUrl(qrUri);
      if (!targetUrl) {
        this.emit();
        return false;
      }

      const ws = await this.socketFactory(targetUrl);
      const transport: FrameTransport = wrapDirectSocket(ws, 'lan');

      const result = await pairMobileWithQr(
        transport,
        this.identity,
        'FreeRein Android',
        'android',
        qrUri,
        async (sasCode, pcDeviceId, pcFingerprint) => {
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
            this.statusMessage = `Verify SAS ${sasCode} on PC screen`;
            this.emit();
          });
        },
        {mode: 'direct', crypto: this.crypto},
      );

      const endpoints: ConnectionEndpoint[] = [{kind: 'lan', url: targetUrl}];
      const stored: StoredPairedPc = {
        pcDeviceId: result.pcDeviceId,
        pcFingerprint: result.pcFingerprint,
        pcStaticPublicKeyB64: encodeBase64Url(result.pcStaticPublicKey),
        pcSigningPublicKeyB64: encodeBase64Url(result.pcSigningPublicKey),
        endpoints,
        pairedAtIso: new Date().toISOString(),
      };
      this.pairedPc = stored;
      this.endpointBook.setEndpoints(stored.pcDeviceId, endpoints);
      this.networkController = new MobileNetworkController(
        stored.pcDeviceId,
        this.endpointBook,
        this.tracker,
        this.monitor,
      );
      await saveKeystoreJson(PAIRED_PC_KEY, stored);

      this.channel = result.channel;
      this.activeModeLabel = 'Mode A · LAN Direct';
      this.networkController.onConnected('lan', Date.now());
      this.statusMessage = `Paired with ${stored.pcDeviceId.slice(0, 10)}...`;
      console.log(`FREEREIN_E2E ${JSON.stringify({event: 'paired', pcDeviceId: stored.pcDeviceId})}`);
      this.emit();
      void this.runReceiveLoop(result.channel);
      return true;
    } catch (err) {
      this.pendingSas = null;
      this.statusMessage = `Pairing failed: ${err instanceof Error ? err.message : String(err)}`;
      console.log(`FREEREIN_E2E ${JSON.stringify({event: 'pair_error', error: this.statusMessage})}`);
      this.emit();
      return false;
    }
  }

  /** Connects to the paired PC via `Noise_KK` over the best available endpoint. */
  async connectPairedPc(explicitUrl?: string): Promise<boolean> {
    if (!this.pairedPc) {
      this.statusMessage = 'No paired PC stored yet';
      this.emit();
      return false;
    }

    const staticPub = decodeBase64Url(this.pairedPc.pcStaticPublicKeyB64, 32);
    const signingPub = decodeBase64Url(this.pairedPc.pcSigningPublicKeyB64, 32);
    if (!staticPub || !signingPub) {
      this.statusMessage = 'Stored PC keys are corrupt';
      this.emit();
      return false;
    }

    await this.disconnect();
    const candidates = explicitUrl
      ? [{kind: 'lan' as const, url: explicitUrl}]
      : this.pairedPc.endpoints;

    for (const ep of candidates) {
      try {
        this.statusMessage = `Connecting (${ep.kind}) to ${ep.url}...`;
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
        this.activeModeLabel =
          ep.kind === 'lan'
            ? 'Mode A · LAN Direct'
            : ep.kind === 'private_network'
              ? 'Mode B · Private Network'
              : 'Mode C · Relay';
        this.networkController?.onConnected(ep.kind, Date.now());
        this.statusMessage = `Connected (${this.activeModeLabel})`;
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'kk_connected', mode: ep.kind, pcDeviceId: ch.peerDeviceId})}`);
        this.emit();

        void this.runReceiveLoop(ch);
        if (this.resumeCursor.lastSeqReceived > 0) {
          await ch.send('resume', {lastSeqReceived: this.resumeCursor.lastSeqReceived}, 'res-1');
        }
        return true;
      } catch (err) {
        this.statusMessage = `Connect failed on ${ep.url}: ${err instanceof Error ? err.message : String(err)}`;
        this.emit();
      }
    }

    console.log(`FREEREIN_E2E ${JSON.stringify({event: 'kk_failed', error: this.statusMessage})}`);
    return false;
  }

  async sendPing(): Promise<void> {
    if (!this.channel) return;
    this.lastPingSentAt = Date.now();
    await this.channel.send('ping', {}, `p-${this.lastPingSentAt}`);
  }

  async startAgent(agent: string, projectId: string): Promise<void> {
    if (!this.channel) {
      this.statusMessage = 'Connect to your PC first';
      this.emit();
      return;
    }
    if (!(await this.ensureBiometric('session_command'))) return;
    await this.channel.send('agent.start', {agent, projectId, options: {}}, `st-${Date.now()}`);
    this.appendConsole(`> Starting ${agent} on ${projectId}...`);
  }

  async sendPrompt(text: string): Promise<void> {
    if (!this.channel || !this.activeSessionId) {
      this.statusMessage = 'No active agent session';
      this.emit();
      return;
    }
    if (new TextEncoder().encode(text).length > 32 * 1024) {
      this.statusMessage = 'Prompt too long (32 KiB max)';
      this.emit();
      return;
    }
    if (!(await this.ensureBiometric('session_command'))) return;
    await this.channel.send('agent.prompt', {sessionId: this.activeSessionId, text}, `pr-${Date.now()}`);
    this.appendConsole(`> ${text}`);
  }

  async resolvePermission(decision: 'allow' | 'deny', scope = 'once'): Promise<void> {
    const req = this.pendingPermission;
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
    this.pendingPermission = null;
    this.emit();
  }

  async stopActiveAgent(): Promise<void> {
    if (!this.channel || !this.activeSessionId) return;
    await this.channel.send('agent.stop', {sessionId: this.activeSessionId}, `sp-${Date.now()}`);
    this.appendConsole(`[stopped session ${this.activeSessionId}]`);
    this.activeSessionId = null;
    this.emit();
  }

  async disconnect(): Promise<void> {
    const ch = this.channel;
    this.channel = null;
    this.activeModeLabel = 'Disconnected';
    if (ch) {
      await ch.close().catch(() => {});
    }
    if (this.relayClient) {
      await this.relayClient.close().catch(() => {});
      this.relayClient = null;
    }
    this.emit();
  }

  async unpair(): Promise<void> {
    await this.disconnect();
    this.pairedPc = null;
    this.activeSessionId = null;
    this.consoleLines = [];
    await saveKeystoreJson(PAIRED_PC_KEY, null);
    this.statusMessage = 'Unpaired PC';
    this.emit();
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
          this.statusMessage = `Pong received (${rtt ?? 0} ms)`;
          console.log(`FREEREIN_E2E ${JSON.stringify({event: 'pong', rttMs: rtt ?? 0})}`);
        } else if (msg.kind === 'agent.stream') {
          const sid = typeof msg.body.sessionId === 'string' ? msg.body.sessionId : null;
          const stream = typeof msg.body.stream === 'string' ? msg.body.stream : 'stdout';
          const chunk = typeof msg.body.chunk === 'string' ? msg.body.chunk : '';
          if (sid) this.activeSessionId = sid;
          if (chunk.length > 0) {
            this.appendConsole(chunk.replace(/\n$/, ''));
            const credit = this.creditGrantor.onBytesConsumed(stream, new TextEncoder().encode(chunk).length);
            if (credit) {
              await ch.send('credit', {stream: credit.stream, bytes: credit.bytes});
            }
          }
          if (msg.body.eof === true) {
            this.appendConsole('[session exited]');
          }
        } else if (msg.kind === 'permission.request') {
          this.pendingPermission = {
            requestId: String(msg.body.requestId ?? ''),
            sessionId: String(msg.body.sessionId ?? this.activeSessionId ?? ''),
            tool: String(msg.body.tool ?? 'tool'),
            summary: String(msg.body.summary ?? 'Agent requested permission'),
          };
        } else if (msg.kind === 'error') {
          const code = String(msg.body.code ?? 'ERROR');
          if (code === 'RESUME_GAP') {
            this.resumeCursor.onResumeGap();
          }
          this.statusMessage = `PC error: ${code}`;
          this.appendConsole(`[error: ${code}]`);
        }

        const ack = this.resumeCursor.pollAck(now);
        if (ack) {
          await ch.send('ack', {upTo: ack.upTo});
        }
        this.emit();
      }
    } catch (err) {
      this.statusMessage = `Connection closed: ${err instanceof Error ? err.message : String(err)}`;
    } finally {
      if (this.channel === ch) {
        this.channel = null;
        this.activeModeLabel = 'Disconnected';
        console.log(`FREEREIN_E2E ${JSON.stringify({event: 'channel_closed'})}`);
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
      this.statusMessage = 'Biometric check cancelled';
      this.emit();
    }
    return ok;
  }

  private extractFirstWsUrl(qrUri: string): string | null {
    const parsed = parsePairingUri(qrUri, Math.floor(Date.now() / 1000));
    if (!parsed.ok) {
      this.statusMessage = `QR parse error: ${parsed.error.code} (${parsed.error.detail})`;
      return null;
    }
    for (const lan of parsed.value.lanEndpoints) {
      const ep = parseManualEndpoint(lan, 'lan');
      if (ep.ok) return ep.value.url;
    }
    if (parsed.value.relayUrl) {
      return parsed.value.relayUrl;
    }
    this.statusMessage = 'No reachable endpoint found in QR URI';
    return null;
  }

  private appendConsole(line: string): void {
    this.consoleLines = [...this.consoleLines.slice(-199), line];
  }

  private applyPins(): void {
    if (this.relayUrl && this.relaySpkiPin) {
      const host = this.relayUrl.replace(/^wss?:\/\//, '').split(/[/:]/)[0] ?? '';
      if (host) {
        setRelaySpkiPins({[host]: this.relaySpkiPin});
      }
    }
  }

  private async saveSettings(): Promise<void> {
    await saveKeystoreJson(SETTINGS_KEY, {
      biometricMode: this.biometricGuard.mode,
      relayUrl: this.relayUrl,
      relaySpkiPin: this.relaySpkiPin,
    } satisfies StoredSettings);
  }

  private emit(): void {
    const snap = this.getSnapshot();
    for (const l of this.listeners) {
      l(snap);
    }
  }
}


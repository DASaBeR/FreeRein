import {type ConnectionEndpoint, type ConnectionState, type LinkQuality, type NetworkAvailability} from './connection';
import {linkQualityMessage, type DiagnosticReport, type EndpointKind} from './diagnostics';
import type {MobileNetworkController} from './network-controller';
import type {ResumeCursorTracker} from './reliability';

/** Configurable Mobile biometric/PIN unlock policy (product-owner decision 2026-12-06). */
export type BiometricPolicyMode = 'per_session' | 'per_permission';

/**
 * Enforces Mobile biometric/PIN gating before sending commands (default per-session unlock;
 * opt-in per-permission-approval prompt before every `permission.decision`).
 */
export class BiometricGuard {
  private unlocked = false;

  constructor(private _mode: BiometricPolicyMode = 'per_session') {}

  get mode(): BiometricPolicyMode {
    return this._mode;
  }

  setMode(mode: BiometricPolicyMode): void {
    this._mode = mode;
  }

  get isSessionUnlocked(): boolean {
    return this.unlocked;
  }

  recordUnlock(): void {
    this.unlocked = true;
  }

  lock(): void {
    this.unlocked = false;
  }

  /** Returns true when the Mobile UI must prompt for biometric/PIN before proceeding. */
  requiresPrompt(action: 'session_command' | 'permission_decision'): boolean {
    if (!this.unlocked) {
      return true;
    }
    return action === 'permission_decision' && this._mode === 'per_permission';
  }
}

export interface RelayTlsPinConfig {
  readonly isSelfSigned: boolean;
  /** Expected base64url or hex SHA-256 SPKI pin of the Relay TLS certificate. */
  readonly pinnedSpkiSha256?: string;
}

export interface RelayTlsPinResult {
  readonly allowed: boolean;
  readonly reason: string;
}

/**
 * Enforces mandatory SPKI pinning for self-signed Relay certificates (product-owner decision 2026-12-06):
 * self-signed Relay deployments MUST carry an explicit SPKI pin and match byte-for-byte; no unpinned bypass.
 * CA-signed Relay certs may optionally pin SPKI.
 */
export function verifyRelayTlsPin(config: RelayTlsPinConfig, observedSpkiSha256: string): RelayTlsPinResult {
  const normalizedObserved = observedSpkiSha256.trim().toLowerCase();
  const normalizedPin = config.pinnedSpkiSha256?.trim().toLowerCase();

  if (config.isSelfSigned) {
    if (!normalizedPin) {
      return {
        allowed: false,
        reason: 'Self-signed Relay certificates require an explicit SPKI pin (unpinned bypass is not allowed).',
      };
    }
    if (normalizedPin !== normalizedObserved) {
      return {
        allowed: false,
        reason: 'Relay TLS certificate SPKI pin mismatch.',
      };
    }
    return {allowed: true, reason: 'Self-signed Relay certificate matched SPKI pin.'};
  }

  if (normalizedPin && normalizedPin !== normalizedObserved) {
    return {allowed: false, reason: 'CA-signed Relay certificate did not match configured SPKI pin.'};
  }

  return {allowed: true, reason: normalizedPin ? 'CA-signed Relay matched SPKI pin.' : 'CA-signed Relay verified.'};
}

export interface ConnectionScreenView {
  readonly state: ConnectionState;
  readonly modeLabel: string;
  readonly quality: LinkQuality;
  readonly qualityMessage: string;
  readonly network: NetworkAvailability;
  readonly activeEndpointKind: EndpointKind | undefined;
  readonly endpoints: readonly ConnectionEndpoint[];
  readonly diagnostic: DiagnosticReport | undefined;
  readonly needsSessionRefresh: boolean;
  readonly lastSeqReceived: number;
}

/** Builds a presentation-ready view model for the Mobile Connection & Diagnostics screens (roadmap 6B). */
export function buildConnectionScreenView(
  controller: MobileNetworkController,
  endpoints: readonly ConnectionEndpoint[],
  resumeCursor?: ResumeCursorTracker,
): ConnectionScreenView {
  const kind = controller.activeKind;
  const modeLabel =
    kind === 'lan'
      ? 'Mode A · LAN Direct'
      : kind === 'private_network'
        ? 'Mode B · Private Network'
        : kind === 'relay'
          ? 'Mode C · Self-Hosted Relay'
          : 'Not connected';

  const quality = controller.tracker.quality;
  return {
    state: controller.tracker.state,
    modeLabel,
    quality,
    qualityMessage:
      quality === 'unknown' ? 'Measuring connection...' : linkQualityMessage(quality),
    network: controller.network,
    activeEndpointKind: kind,
    endpoints,
    diagnostic: controller.tracker.lastDiagnostic,
    needsSessionRefresh: resumeCursor?.needsSessionRefresh ?? false,
    lastSeqReceived: resumeCursor?.lastSeqReceived ?? 0,
  };
}


import {DiagnosticCode, type DiagnosticReport, type EndpointKind} from './diagnostics';
import {ProtocolErrorCode, fail, ok, type Result} from './errors';
import type {PairingQrPayload} from './pairing';

/** Non-VPN underlying transport kind tracked on mobile (ADR-013). */
export type NetworkTransportKind = 'none' | 'wifi_or_ethernet' | 'cellular' | 'unknown';

export interface NetworkAvailability {
  readonly available: boolean;
  readonly transport: NetworkTransportKind;
}

/** Abstraction for tracking non-VPN OS network changes (Android registerNetworkCallback with non-VPN NetworkRequest). */
export interface NonVpnNetworkMonitor {
  readonly current: NetworkAvailability;
  subscribe(listener: (next: NetworkAvailability) => void): () => void;
}

export type ConnectionState =
  | 'disconnected'
  | 'network_available'
  | 'transport_connected'
  | 'device_authenticated'
  | 'secure_channel_established'
  | 'pair_authorized'
  | 'agent_session_available'
  | 'failed'
  | 'backoff';

export type LinkQuality = 'unknown' | 'good' | 'slow_or_lossy' | 'unreachable';

export interface ConnectionEndpoint {
  readonly kind: EndpointKind;
  readonly url: string;
}

const ENDPOINT_ORDER: Record<EndpointKind, number> = {
  lan: 0,
  private_network: 1,
  relay: 2,
};

export interface EndpointSelectionOptions {
  readonly privateNetworkAvailable?: boolean;
}

export interface StaggeredEndpointAttempt {
  readonly endpoint: ConnectionEndpoint;
  readonly delayMs: number;
}

export type AdapterState = 'usable' | 'installed_not_connected' | 'not_applicable';

/**
 * Orders endpoints (LAN -> PrivateNetwork -> Relay, preferring LAN over hub-and-spoke VPN),
 * skips LAN on cellular, and optionally skips PrivateNetwork when no tunnel is up (ADR-013).
 */
export function selectEndpoints(
  endpoints: readonly ConnectionEndpoint[],
  network: NetworkAvailability,
  options: EndpointSelectionOptions = {},
): ConnectionEndpoint[] {
  if (!network.available) {
    return [];
  }

  const privateAvailable = options.privateNetworkAvailable ?? true;
  return endpoints
    .filter(e => !(e.kind === 'lan' && network.transport === 'cellular'))
    .filter(e => !(e.kind === 'private_network' && !privateAvailable))
    .slice()
    .sort((a, b) => ENDPOINT_ORDER[a.kind] - ENDPOINT_ORDER[b.kind]);
}

/**
 * Plans a small-stagger parallel race across ordered endpoints (ADR-013 item 3).
 * Candidate 0 starts at 0 ms; each subsequent endpoint starts staggerMs later.
 */
export function planEndpointRace(
  endpoints: readonly ConnectionEndpoint[],
  network: NetworkAvailability,
  staggerMs = 250,
  options: EndpointSelectionOptions = {},
): StaggeredEndpointAttempt[] {
  const ordered = selectEndpoints(endpoints, network, options);
  const step = Math.max(0, staggerMs);
  return ordered.map((endpoint, index) => ({
    endpoint,
    delayMs: index * step,
  }));
}

/**
 * Per-PC endpoint list on the Mobile (roadmap 3A): deduplicates by URL and keeps canonical
 * LAN -> PrivateNetwork -> Relay order.
 */
export class PeerEndpointBook {
  private readonly byPc = new Map<string, ConnectionEndpoint[]>();

  getEndpoints(pcDeviceId: string): readonly ConnectionEndpoint[] {
    return this.byPc.get(pcDeviceId) ?? [];
  }

  setEndpoints(pcDeviceId: string, endpoints: readonly ConnectionEndpoint[]): void {
    const dedup = new Map<string, ConnectionEndpoint>();
    for (const ep of endpoints) {
      dedup.set(ep.url, ep);
    }
    const sorted = Array.from(dedup.values()).sort((a, b) => ENDPOINT_ORDER[a.kind] - ENDPOINT_ORDER[b.kind]);
    this.byPc.set(pcDeviceId, sorted);
  }

  addEndpoint(pcDeviceId: string, endpoint: ConnectionEndpoint): void {
    const existing = this.byPc.get(pcDeviceId) ?? [];
    this.setEndpoints(pcDeviceId, [...existing, endpoint]);
  }

  removeEndpoint(pcDeviceId: string, url: string): boolean {
    const existing = this.byPc.get(pcDeviceId);
    if (!existing) {
      return false;
    }
    const filtered = existing.filter(e => e.url !== url);
    if (filtered.length === existing.length) {
      return false;
    }
    this.setEndpoints(pcDeviceId, filtered);
    return true;
  }

  mergeFromPairingQr(qr: PairingQrPayload): ConnectionEndpoint[] {
    const parsed: ConnectionEndpoint[] = [];
    for (const lan of qr.lanEndpoints) {
      const res = parseManualEndpoint(lan, 'lan');
      if (res.ok) {
        parsed.push(res.value);
      }
    }
    if (qr.relayUrl) {
      const res = parseManualEndpoint(qr.relayUrl, 'relay');
      if (res.ok) {
        parsed.push(res.value);
      } else if (qr.relayUrl.toLowerCase().startsWith('wss://') && qr.relayUrl.length > 6 && !qr.relayUrl.includes('@')) {
        // Pairing QR relay URLs may omit the default :443 port (for example wss://relay.example/ws).
        const slash = qr.relayUrl.indexOf('/', 6);
        const withPort =
          slash < 0
            ? `${qr.relayUrl}:443/ws`
            : `${qr.relayUrl.slice(0, slash)}:443${qr.relayUrl.slice(slash)}`;
        const retry = parseManualEndpoint(withPort, 'relay');
        if (retry.ok) {
          parsed.push({kind: 'relay', url: qr.relayUrl});
        }
      }
    }
    const existing = this.byPc.get(qr.pcDeviceId) ?? [];
    this.setEndpoints(qr.pcDeviceId, [...existing, ...parsed]);
    return [...(this.byPc.get(qr.pcDeviceId) ?? [])];
  }
}

/**
 * Classifies a Tailscale-named adapter on the device/PC (spike finding 3d / roadmap 3A):
 * an adapter labelled Tailscale with only 169.254.x.x and no 100.64.0.0/10 or fd7a:115c:a1e0::/48 address
 * is installed but not connected, and must never be used as an endpoint.
 */
export function classifyTailscaleAdapter(
  adapterName: string,
  ipv4Addresses: readonly string[],
  ipv6Addresses: readonly string[] = [],
): {state: AdapterState; usableAddresses: string[]; note: string} {
  const isTailscaleName = adapterName.toLowerCase().includes('tailscale');
  const usable: string[] = [];

  for (const ip of ipv4Addresses) {
    if (isTailscaleIpv4(ip)) {
      usable.push(ip);
    }
  }
  for (const ip of ipv6Addresses) {
    if (ip.toLowerCase().startsWith('fd7a:115c:a1e0:')) {
      usable.push(ip);
    }
  }

  if (usable.length > 0) {
    return {state: 'usable', usableAddresses: usable, note: 'Tailscale connected.'};
  }

  if (isTailscaleName) {
    const hasApipa = ipv4Addresses.some(ip => ip.startsWith('169.254.'));
    return {
      state: 'installed_not_connected',
      usableAddresses: [],
      note: hasApipa
        ? 'Tailscale adapter is installed but not connected (only 169.254.x.x address, no 100.64.0.0/10 address).'
        : 'Tailscale adapter is installed but not connected.',
    };
  }

  return {state: 'not_applicable', usableAddresses: [], note: 'Not a Tailscale adapter.'};
}

function isTailscaleIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return false;
  }
  const nums = parts.map(Number);
  if (nums.some(n => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  // 100.64.0.0/10 -> first octet 100, second octet 64..127
  return nums[0] === 100 && nums[1]! >= 64 && nums[1]! <= 127;
}

// Hand-written on purpose: React Native's built-in `URL` class throws "not implemented" for several getters
// (hostname, port, protocol, pathname) on some versions, and these tests only run under Node. This parser needs no `URL`.
const ENDPOINT_PATTERN =
  /^(?:([A-Za-z][A-Za-z0-9+.-]*):\/\/)?(\[[0-9A-Fa-f:.]+(?:%(?:25)?[A-Za-z0-9._-]+)?\]|[A-Za-z0-9._-]+):(\d{1,5})((?:\/[^\s?#]*)?)$/;

/** Parses manual host:port, [ipv6]:port, scoped [fe80::1%12]:port, or ws:// / wss:// endpoint strings. */
export function parseManualEndpoint(input: string, defaultKind: EndpointKind = 'lan'): Result<ConnectionEndpoint> {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    return fail(ProtocolErrorCode.MalformedFrame, 'Endpoint cannot be empty.');
  }

  if (trimmed.includes('@')) {
    return fail(ProtocolErrorCode.MalformedFrame, 'Endpoint must not contain userinfo.');
  }

  const match = ENDPOINT_PATTERN.exec(trimmed);
  if (match === null) {
    // Distinguish the common mistake (no port) from garbage, so the UI can say something useful.
    const looksLikeHostOnly =
      /^(?:[A-Za-z][A-Za-z0-9+.-]*:\/\/)?(\[[0-9A-Fa-f:.]+(?:%(?:25)?[A-Za-z0-9._-]+)?\]|[A-Za-z0-9._-]+)(?:\/[^\s?#]*)?$/.test(
        trimmed,
      );
    if (looksLikeHostOnly) {
      return fail(ProtocolErrorCode.MalformedFrame, 'Endpoint must specify an explicit port (1..65535).');
    }

    return fail(ProtocolErrorCode.MalformedFrame, 'Endpoint is not a valid host:port or WebSocket URI.');
  }

  const scheme = (match[1] ?? 'ws').toLowerCase();
  if (scheme !== 'ws' && scheme !== 'wss') {
    return fail(ProtocolErrorCode.MalformedFrame, 'Endpoint scheme must be ws or wss.');
  }

  let host = (match[2] ?? '').toLowerCase();
  if (host.startsWith('[')) {
    const pct = host.indexOf('%');
    if (pct >= 0 && !host.slice(pct + 1).startsWith('25')) {
      host = `${host.slice(0, pct)}%25${host.slice(pct + 1)}`;
    }
  }

  const bare = host.replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  if (bare.length === 0 || bare.length > 253) {
    return fail(ProtocolErrorCode.MalformedFrame, 'Endpoint host is missing.');
  }

  const port = Number(match[3] ?? '');
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return fail(ProtocolErrorCode.MalformedFrame, 'Endpoint must specify an explicit port (1..65535).');
  }

  if (/^0+(\.0+){3}$/.test(bare) || (host.startsWith('[') && /^[0:]+$/.test(bare))) {
    return fail(ProtocolErrorCode.MalformedFrame, 'Endpoint cannot target a wildcard address.');
  }

  const rawPath = match[4] ?? '';
  const path = rawPath === '' || rawPath === '/' ? '/ws' : rawPath;
  const kind: EndpointKind = scheme === 'wss' && defaultKind === 'lan' ? 'relay' : defaultKind;
  return ok({kind, url: `${scheme}://${host}:${port}${path}`});
}

export interface BackoffConfig {
  readonly initialMs: number;
  readonly maxMs: number;
  readonly jitterFraction: number;
}

export const DEFAULT_BACKOFF_CONFIG: BackoffConfig = {
  initialMs: 500,
  maxMs: 30_000,
  jitterFraction: 0.2,
};

/** Computes exponential backoff with ±jitter (protocol doc section 9: 0.5 s doubling to 30 s cap, ±20%). */
export function computeBackoffMs(
  attempt: number,
  randomSample: number,
  config: BackoffConfig = DEFAULT_BACKOFF_CONFIG,
): number {
  const clampedAttempt = Math.max(0, Math.min(attempt, 10));
  const raw = Math.min(config.maxMs, config.initialMs * 2 ** clampedAttempt);
  const factor = 1 + (randomSample * 2 - 1) * config.jitterFraction;
  return Math.max(10, Math.round(raw * factor));
}

export interface AdaptiveTimingConfig {
  readonly connectTimeoutMs: number;
  readonly heartbeatIntervalMs: number;
  readonly baseDeadTimeoutMs: number;
  readonly maxDeadTimeoutMs: number;
  readonly slowRttThresholdMs: number;
  readonly resumeProbeTimeoutMs: number;
}

export const DEFAULT_TIMING_CONFIG: AdaptiveTimingConfig = {
  connectTimeoutMs: 4_000,
  heartbeatIntervalMs: 15_000,
  baseDeadTimeoutMs: 30_000,
  maxDeadTimeoutMs: 45_000,
  slowRttThresholdMs: 5_000,
  resumeProbeTimeoutMs: 2_000,
};

/**
 * Pure state tracker for connection lifecycle, liveness by any received bytes, adaptive timeouts,
 * and backoff reset on network-available events (ADR-012, ADR-013).
 */
export class ConnectionStateTracker {
  private _state: ConnectionState = 'disconnected';
  private _quality: LinkQuality = 'unknown';
  private _attempt = 0;
  private _lastDiagnostic: DiagnosticReport | undefined;
  private _lastBytesAtMs = 0;
  private _deadTimeoutMs: number;

  constructor(private readonly timing: AdaptiveTimingConfig = DEFAULT_TIMING_CONFIG) {
    this._deadTimeoutMs = timing.baseDeadTimeoutMs;
  }

  get state(): ConnectionState {
    return this._state;
  }

  get quality(): LinkQuality {
    return this._quality;
  }

  get attempt(): number {
    return this._attempt;
  }

  get lastDiagnostic(): DiagnosticReport | undefined {
    return this._lastDiagnostic;
  }

  get deadTimeoutMs(): number {
    return this._deadTimeoutMs;
  }

  onNetworkAvailable(): {resetBackoff: boolean} {
    const hadBackoff = this._state === 'backoff' || this._state === 'failed';
    this._attempt = 0;
    if (this._state === 'disconnected' || hadBackoff) {
      this._state = 'network_available';
    }
    return {resetBackoff: hadBackoff};
  }

  onNetworkLost(): void {
    this._state = 'disconnected';
    this._quality = 'unknown';
  }

  onTransportConnected(): void {
    this._state = 'transport_connected';
  }

  onSecureChannelEstablished(nowMs: number): void {
    this._state = 'secure_channel_established';
    this._quality = 'good';
    this._lastBytesAtMs = nowMs;
    this._deadTimeoutMs = this.timing.baseDeadTimeoutMs;
    this._lastDiagnostic = undefined;
  }

  /** Judges liveness by ANY received bytes and adapts timeouts/quality when RTT is slow (ADR-012). */
  onBytesReceived(nowMs: number, measuredRttMs?: number): void {
    this._lastBytesAtMs = nowMs;
    if (measuredRttMs !== undefined && measuredRttMs >= this.timing.slowRttThresholdMs) {
      this._quality = 'slow_or_lossy';
      this._deadTimeoutMs = Math.min(
        this.timing.maxDeadTimeoutMs,
        Math.max(this.timing.baseDeadTimeoutMs, measuredRttMs * 3),
      );
    } else {
      this._quality = 'good';
      this._deadTimeoutMs = this.timing.baseDeadTimeoutMs;
    }
  }

  isLinkDead(nowMs: number): boolean {
    // Only a link that was up can be dead. Before the first bytes there is no baseline (_lastBytesAtMs is 0), so
    // without this guard a tracker that is idle, failed or in backoff would report "dead" for any nowMs.
    if (this._state === 'disconnected' || this._state === 'network_available' || this._state === 'failed' || this._state === 'backoff') {
      return false;
    }

    return nowMs - this._lastBytesAtMs >= this._deadTimeoutMs;
  }

  /**
   * A resume or network-change probe got no bytes within its timeout (ADR-013): the link is already dead, so reset the
   * backoff and go straight to a new attempt instead of waiting for an old backoff timer.
   */
  onResumeProbeFailed(): void {
    this._attempt = 0;
    this._quality = 'unreachable';
    this._state = 'network_available';
  }

  onFailed(report: DiagnosticReport): void {
    this._state = 'failed';
    this._quality = 'unreachable';
    this._lastDiagnostic = report;
  }

  enterBackoff(randomSample: number, config: BackoffConfig = DEFAULT_BACKOFF_CONFIG): number {
    const delayMs = computeBackoffMs(this._attempt, randomSample, config);
    this._attempt++;
    this._state = 'backoff';
    return delayMs;
  }

  resetBackoffIfStable(connectedDurationMs: number, stableThresholdMs = 60_000): void {
    if (connectedDurationMs >= stableThresholdMs) {
      this._attempt = 0;
    }
  }
}

export {DiagnosticCode};

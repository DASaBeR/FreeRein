import {
  ConnectionStateTracker,
  DEFAULT_TIMING_CONFIG,
  PeerEndpointBook,
  planEndpointRace,
  type AdaptiveTimingConfig,
  type EndpointSelectionOptions,
  type NetworkAvailability,
  type NonVpnNetworkMonitor,
  type StaggeredEndpointAttempt,
} from './connection';
import type {EndpointKind} from './diagnostics';

export type NetworkAction =
  | {readonly action: 'none'}
  | {readonly action: 'disconnect'; readonly reason: 'network_lost'}
  | {
      readonly action: 'probe_liveness';
      readonly deadlineMs: number;
      readonly preferDirectUpgrade: boolean;
    }
  | {
      readonly action: 'reconnect_now';
      readonly reason: 'network_available' | 'lan_unusable_on_cellular' | 'app_resume' | 'probe_timeout';
      readonly plan: readonly StaggeredEndpointAttempt[];
    };

export interface MobileNetworkControllerOptions {
  readonly staggerMs?: number;
  readonly timing?: AdaptiveTimingConfig;
  readonly selectionOptions?: EndpointSelectionOptions;
}

/**
 * Coordinates Mobile OS network changes and app-resume events (ADR-013):
 * - Resets reconnect backoff immediately on network-available and app-resume events.
 * - Immediately drops LAN endpoints when switching to cellular and re-runs endpoint selection.
 * - Arms a ~2 s liveness probe on app-resume or surviving-tunnel network transitions, and triggers
 *   immediate reconnect if no bytes arrive before the probe deadline.
 */
export class MobileNetworkController {
  private readonly staggerMs: number;
  private readonly timing: AdaptiveTimingConfig;
  private selectionOptions: EndpointSelectionOptions;
  private currentNetwork: NetworkAvailability;
  private activeEndpointKind: EndpointKind | undefined;
  private probeDeadlineMs: number | undefined;
  private unsubscribe: (() => void) | undefined;

  constructor(
    private readonly pcDeviceId: string,
    private readonly endpointBook: PeerEndpointBook,
    readonly tracker: ConnectionStateTracker,
    monitor: NonVpnNetworkMonitor,
    options: MobileNetworkControllerOptions = {},
  ) {
    this.staggerMs = options.staggerMs ?? 250;
    this.timing = options.timing ?? DEFAULT_TIMING_CONFIG;
    this.selectionOptions = options.selectionOptions ?? {};
    this.currentNetwork = monitor.current;
    this.unsubscribe = monitor.subscribe(next => {
      this.currentNetwork = next;
    });
  }

  get network(): NetworkAvailability {
    return this.currentNetwork;
  }

  get activeKind(): EndpointKind | undefined {
    return this.activeEndpointKind;
  }

  get pendingProbeDeadlineMs(): number | undefined {
    return this.probeDeadlineMs;
  }

  setSelectionOptions(options: EndpointSelectionOptions): void {
    this.selectionOptions = options;
  }

  onConnected(endpointKind: EndpointKind, nowMs: number): void {
    this.activeEndpointKind = endpointKind;
    this.probeDeadlineMs = undefined;
    this.tracker.onSecureChannelEstablished(nowMs);
  }

  onBytesReceived(nowMs: number, measuredRttMs?: number): void {
    this.probeDeadlineMs = undefined;
    this.tracker.onBytesReceived(nowMs, measuredRttMs);
  }

  /** Handles an OS non-VPN network transition (for example Wi-Fi <-> Cellular or offline). */
  handleNetworkChange(next: NetworkAvailability, nowMs: number): NetworkAction {
    this.currentNetwork = next;

    if (!next.available) {
      this.activeEndpointKind = undefined;
      this.probeDeadlineMs = undefined;
      this.tracker.onNetworkLost();
      return {action: 'disconnect', reason: 'network_lost'};
    }

    const isConnected = this.isChannelActive();

    // LAN sockets cannot survive on cellular; immediately re-run endpoint selection without LAN.
    if (isConnected && this.activeEndpointKind === 'lan' && next.transport === 'cellular') {
      this.activeEndpointKind = undefined;
      this.probeDeadlineMs = undefined;
      this.tracker.onResumeProbeFailed();
      return {
        action: 'reconnect_now',
        reason: 'lan_unusable_on_cellular',
        plan: this.planCurrentRace(),
      };
    }

    if (!isConnected) {
      this.tracker.onNetworkAvailable();
      return {
        action: 'reconnect_now',
        reason: 'network_available',
        plan: this.planCurrentRace(),
      };
    }

    // Connected over private network or Relay: probe liveness with 2 s deadline (ADR-013).
    const deadlineMs = nowMs + this.timing.resumeProbeTimeoutMs;
    this.probeDeadlineMs = deadlineMs;
    const preferDirectUpgrade = next.transport === 'wifi_or_ethernet' && this.activeEndpointKind === 'relay';
    return {action: 'probe_liveness', deadlineMs, preferDirectUpgrade};
  }

  /** Handles the Mobile app returning to foreground (ADR-013: reset backoff & probe liveness within ~2 s). */
  handleAppResume(nowMs: number): NetworkAction {
    if (!this.currentNetwork.available) {
      return {action: 'none'};
    }

    if (!this.isChannelActive()) {
      this.tracker.onNetworkAvailable();
      return {
        action: 'reconnect_now',
        reason: 'app_resume',
        plan: this.planCurrentRace(),
      };
    }

    const deadlineMs = nowMs + this.timing.resumeProbeTimeoutMs;
    this.probeDeadlineMs = deadlineMs;
    return {
      action: 'probe_liveness',
      deadlineMs,
      preferDirectUpgrade: this.currentNetwork.transport === 'wifi_or_ethernet' && this.activeEndpointKind === 'relay',
    };
  }

  /** Evaluates whether an armed liveness probe timed out; if so, resets backoff and returns an immediate reconnect plan. */
  checkProbeTimeout(nowMs: number): NetworkAction {
    if (this.probeDeadlineMs === undefined || nowMs < this.probeDeadlineMs) {
      return {action: 'none'};
    }

    this.probeDeadlineMs = undefined;
    this.activeEndpointKind = undefined;
    this.tracker.onResumeProbeFailed();
    if (!this.currentNetwork.available) {
      this.tracker.onNetworkLost();
      return {action: 'disconnect', reason: 'network_lost'};
    }

    return {
      action: 'reconnect_now',
      reason: 'probe_timeout',
      plan: this.planCurrentRace(),
    };
  }

  dispose(): void {
    this.unsubscribe?.();
    this.unsubscribe = undefined;
  }

  private isChannelActive(): boolean {
    return (
      this.tracker.state === 'transport_connected' ||
      this.tracker.state === 'device_authenticated' ||
      this.tracker.state === 'secure_channel_established' ||
      this.tracker.state === 'pair_authorized' ||
      this.tracker.state === 'agent_session_available'
    );
  }

  private planCurrentRace(): StaggeredEndpointAttempt[] {
    const endpoints = this.endpointBook.getEndpoints(this.pcDeviceId);
    return planEndpointRace(endpoints, this.currentNetwork, this.staggerMs, this.selectionOptions);
  }
}


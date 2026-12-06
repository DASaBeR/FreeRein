import {describe, expect, it} from 'vitest';
import {
  ConnectionStateTracker,
  MobileNetworkController,
  PeerEndpointBook,
  ResumeCursorTracker,
  StreamCreditGrantor,
  type NetworkAvailability,
  type NonVpnNetworkMonitor,
} from '../src';

class FakeNetworkMonitor implements NonVpnNetworkMonitor {
  private _current: NetworkAvailability;
  private readonly listeners = new Set<(next: NetworkAvailability) => void>();

  constructor(initial: NetworkAvailability) {
    this._current = initial;
  }

  get current(): NetworkAvailability {
    return this._current;
  }

  subscribe(listener: (next: NetworkAvailability) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  emit(next: NetworkAvailability): void {
    this._current = next;
    for (const listener of this.listeners) {
      listener(next);
    }
  }
}

describe('MobileNetworkController (ADR-013)', () => {
  const pcId = 'PC_TEST_DEVICE_001';

  function makeController(initial: NetworkAvailability) {
    const book = new PeerEndpointBook();
    book.setEndpoints(pcId, [
      {kind: 'lan', url: 'ws://192.168.1.50:47321/ws'},
      {kind: 'private_network', url: 'ws://10.66.66.2:47321/ws'},
      {kind: 'relay', url: 'wss://relay.example:443/ws'},
    ]);
    const tracker = new ConnectionStateTracker();
    const monitor = new FakeNetworkMonitor(initial);
    const controller = new MobileNetworkController(pcId, book, tracker, monitor, {staggerMs: 250});
    return {book, tracker, monitor, controller};
  }

  it('immediately drops LAN and re-races private_network/relay when switching Wi-Fi -> Cellular', () => {
    const {controller, tracker} = makeController({available: true, transport: 'wifi_or_ethernet'});
    controller.onConnected('lan', 1_000);
    expect(controller.activeKind).toBe('lan');

    const action = controller.handleNetworkChange({available: true, transport: 'cellular'}, 2_000);
    expect(action.action).toBe('reconnect_now');
    if (action.action === 'reconnect_now') {
      expect(action.reason).toBe('lan_unusable_on_cellular');
      expect(action.plan.map(p => p.endpoint.kind)).toEqual(['private_network', 'relay']);
      expect(action.plan.map(p => p.delayMs)).toEqual([0, 250]);
    }
    expect(tracker.attempt).toBe(0);
  });

  it('arms a 2 s liveness probe on app resume and reconnects immediately if probe times out', () => {
    const {controller, tracker} = makeController({available: true, transport: 'cellular'});
    controller.onConnected('relay', 1_000);

    const probe = controller.handleAppResume(10_000);
    expect(probe.action).toBe('probe_liveness');
    if (probe.action === 'probe_liveness') {
      expect(probe.deadlineMs).toBe(12_000);
    }

    // Before deadline: no reconnect yet.
    expect(controller.checkProbeTimeout(11_999).action).toBe('none');

    // At 12_000 ms with no bytes: immediate reconnect with backoff reset.
    const timeoutAction = controller.checkProbeTimeout(12_000);
    expect(timeoutAction.action).toBe('reconnect_now');
    if (timeoutAction.action === 'reconnect_now') {
      expect(timeoutAction.reason).toBe('probe_timeout');
      expect(timeoutAction.plan.map(p => p.endpoint.kind)).toEqual(['private_network', 'relay']);
    }
    expect(tracker.attempt).toBe(0);
  });

  it('cancels the liveness probe when any bytes arrive within 2 s', () => {
    const {controller} = makeController({available: true, transport: 'wifi_or_ethernet'});
    controller.onConnected('relay', 1_000);

    const probe = controller.handleAppResume(5_000);
    expect(probe.action).toBe('probe_liveness');
    if (probe.action === 'probe_liveness') {
      expect(probe.preferDirectUpgrade).toBe(true);
    }

    controller.onBytesReceived(5_400, 120);
    expect(controller.pendingProbeDeadlineMs).toBeUndefined();
    expect(controller.checkProbeTimeout(8_000).action).toBe('none');
  });

  it('resets backoff and reconnects immediately when network returns during backoff', () => {
    const {controller, tracker} = makeController({available: false, transport: 'none'});
    tracker.enterBackoff(0.5);
    tracker.enterBackoff(0.5);
    expect(tracker.attempt).toBe(2);

    const action = controller.handleNetworkChange({available: true, transport: 'wifi_or_ethernet'}, 5_000);
    expect(action.action).toBe('reconnect_now');
    if (action.action === 'reconnect_now') {
      expect(action.reason).toBe('network_available');
      expect(action.plan.map(p => p.endpoint.kind)).toEqual(['lan', 'private_network', 'relay']);
    }
    expect(tracker.attempt).toBe(0);
  });
});

describe('ResumeCursorTracker & StreamCreditGrantor', () => {
  it('deduplicates replayed seqs, triggers ack every 32 messages or 1 s, and tracks RESUME_GAP', () => {
    const cursor = new ResumeCursorTracker(0);
    expect(cursor.recordReceived(1)).toBe(true);
    expect(cursor.recordReceived(1)).toBe(false); // duplicate ignored
    expect(cursor.buildResumeRequest()).toEqual({lastSeqReceived: 1});

    // Under 32 messages and under 1000 ms -> no ack yet.
    expect(cursor.pollAck(500)).toBeUndefined();
    // At 1000 ms -> time-based ack fires.
    expect(cursor.pollAck(1_000)).toEqual({upTo: 1});
    expect(cursor.pollAck(2_000)).toBeUndefined();

    // 32 messages -> count-based ack fires immediately without waiting 1 s.
    for (let s = 2; s <= 33; s++) {
      expect(cursor.recordReceived(s)).toBe(true);
    }
    expect(cursor.pollAck(1_050)).toEqual({upTo: 33});

    // RESUME_GAP triggers session refresh flag.
    cursor.onResumeGap();
    expect(cursor.needsSessionRefresh).toBe(true);
    cursor.onSessionRefreshed();
    expect(cursor.needsSessionRefresh).toBe(false);
  });

  it('emits stream credit replenishment when consumed bytes reach threshold', () => {
    const grantor = new StreamCreditGrantor(64 * 1024);
    expect(grantor.onBytesConsumed('stdout', 32 * 1024)).toBeUndefined();
    expect(grantor.onBytesConsumed('stdout', 32 * 1024)).toEqual({stream: 'stdout', bytes: 64 * 1024});
    expect(grantor.onBytesConsumed('stdout', 1024)).toBeUndefined();
  });
});


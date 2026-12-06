import {describe, expect, it} from 'vitest';
import {
  BiometricGuard,
  ConnectionStateTracker,
  MobileNetworkController,
  PeerEndpointBook,
  ResumeCursorTracker,
  buildConnectionScreenView,
  verifyRelayTlsPin,
  type NetworkAvailability,
  type NonVpnNetworkMonitor,
} from '../src';

describe('Mobile UI screen models, biometric guard, and Relay SPKI pinning (6B)', () => {
  it('BiometricGuard defaults to per-session unlock and supports opt-in per-permission prompts', () => {
    const guard = new BiometricGuard();
    expect(guard.mode).toBe('per_session');
    expect(guard.requiresPrompt('session_command')).toBe(true);
    expect(guard.requiresPrompt('permission_decision')).toBe(true);

    guard.recordUnlock();
    expect(guard.requiresPrompt('session_command')).toBe(false);
    expect(guard.requiresPrompt('permission_decision')).toBe(false);

    // Opt-in per-permission mode prompts before every permission.decision even while session is unlocked.
    guard.setMode('per_permission');
    expect(guard.requiresPrompt('session_command')).toBe(false);
    expect(guard.requiresPrompt('permission_decision')).toBe(true);

    guard.lock();
    expect(guard.requiresPrompt('session_command')).toBe(true);
  });

  it('verifyRelayTlsPin enforces mandatory SPKI pinning for self-signed Relay certs', () => {
    // Self-signed without pin -> rejected (no unpinned bypass).
    expect(verifyRelayTlsPin({isSelfSigned: true}, 'abc123').allowed).toBe(false);
    // Self-signed with mismatching pin -> rejected.
    expect(verifyRelayTlsPin({isSelfSigned: true, pinnedSpkiSha256: 'expected'}, 'wrong').allowed).toBe(false);
    // Self-signed with matching pin -> allowed.
    expect(verifyRelayTlsPin({isSelfSigned: true, pinnedSpkiSha256: 'AbC123'}, 'abc123').allowed).toBe(true);
    // CA-signed without pin -> allowed; with wrong pin -> rejected.
    expect(verifyRelayTlsPin({isSelfSigned: false}, 'anything').allowed).toBe(true);
    expect(verifyRelayTlsPin({isSelfSigned: false, pinnedSpkiSha256: 'expected'}, 'wrong').allowed).toBe(false);
  });

  it('buildConnectionScreenView renders mode badge, quality, and RESUME_GAP state', () => {
    const pcId = 'PC_UI_01';
    const book = new PeerEndpointBook();
    book.setEndpoints(pcId, [{kind: 'lan', url: 'ws://192.168.1.50:47321/ws'}]);
    const monitor: NonVpnNetworkMonitor = {
      current: {available: true, transport: 'wifi_or_ethernet'} as NetworkAvailability,
      subscribe: () => () => {},
    };
    const controller = new MobileNetworkController(pcId, book, new ConnectionStateTracker(), monitor);
    controller.onConnected('lan', 1_000);
    controller.onBytesReceived(2_000, 12);

    const cursor = new ResumeCursorTracker(0);
    cursor.recordReceived(15);
    cursor.onResumeGap();

    const view = buildConnectionScreenView(controller, book.getEndpoints(pcId), cursor);
    expect(view.modeLabel).toBe('Mode A · LAN Direct');
    expect(view.quality).toBe('good');
    expect(view.needsSessionRefresh).toBe(true);
    expect(view.lastSeqReceived).toBe(15);
  });
});


import {describe, expect, it} from 'vitest';
import {
  ConnectionStateTracker,
  DiagnosticCode,
  PeerEndpointBook,
  ProtocolErrorCode,
  classifyTailscaleAdapter,
  computeBackoffMs,
  diagnoseConnectionFailure,
  diagnosticMessage,
  fromProtocolError,
  linkQualityMessage,
  meshVpnUnavailableHint,
  parseManualEndpoint,
  parsePairingUri,
  planEndpointRace,
  portForwardingWarning,
  selectEndpoints,
  type ConnectionEndpoint,
} from '../src/index';

describe('diagnostics mapping', () => {
  it('reports PC found but not reachable when mDNS succeeded and TCP connect timed out', () => {
    const report = diagnoseConnectionFailure({
      endpointKind: 'lan',
      outcome: 'timeout',
      mdnsDiscovered: true,
    });
    expect(report.code).toBe(DiagnosticCode.FirewallSuspected);
    expect(report.message).toBe('PC found but not reachable: check the PC firewall');
  });

  it('maps direct timeouts without mDNS, refusals, no-route, and relay failures', () => {
    expect(diagnoseConnectionFailure({endpointKind: 'lan', outcome: 'timeout'})).toEqual({
      code: DiagnosticCode.ConnectTimeout,
      message: diagnosticMessage(DiagnosticCode.ConnectTimeout),
    });

    expect(diagnoseConnectionFailure({endpointKind: 'lan', outcome: 'refused'})).toEqual({
      code: DiagnosticCode.FirewallSuspected,
      message: diagnosticMessage(DiagnosticCode.FirewallSuspected),
    });

    expect(diagnoseConnectionFailure({endpointKind: 'private_network', outcome: 'no_route'})).toEqual({
      code: DiagnosticCode.NoRoute,
      message: diagnosticMessage(DiagnosticCode.NoRoute),
    });

    expect(diagnoseConnectionFailure({endpointKind: 'relay', outcome: 'timeout', mdnsDiscovered: true})).toEqual({
      code: DiagnosticCode.RelayUnreachable,
      message: diagnosticMessage(DiagnosticCode.RelayUnreachable),
    });
  });

  it('maps wire protocol errors to diagnostics', () => {
    expect(fromProtocolError(ProtocolErrorCode.DecryptFailed)).toBe(DiagnosticCode.DecryptFailed);
    expect(fromProtocolError(ProtocolErrorCode.DeviceRevoked)).toBe(DiagnosticCode.DeviceRevoked);
    expect(fromProtocolError(ProtocolErrorCode.PairingExpired)).toBe(DiagnosticCode.PairingExpired);
    expect(fromProtocolError(ProtocolErrorCode.ProtocolVersion)).toBe(DiagnosticCode.ProtocolVersion);
    expect(fromProtocolError(ProtocolErrorCode.MalformedFrame)).toBeUndefined();

    const report = diagnoseConnectionFailure({
      endpointKind: 'lan',
      outcome: 'protocol_error',
      protocolError: ProtocolErrorCode.AuthFailed,
    });
    expect(report.code).toBe(DiagnosticCode.AuthFailed);
  });
});

describe('endpoint selection and manual parsing', () => {
  const endpoints: ConnectionEndpoint[] = [
    {kind: 'relay', url: 'wss://relay.example/ws'},
    {kind: 'private_network', url: 'ws://10.66.66.2:47321/ws'},
    {kind: 'lan', url: 'ws://192.168.1.2:47321/ws'},
  ];

  it('orders LAN -> PrivateNetwork -> Relay on Wi-Fi/Ethernet and skips LAN on cellular', () => {
    expect(selectEndpoints(endpoints, {available: true, transport: 'wifi_or_ethernet'}).map(e => e.kind)).toEqual([
      'lan',
      'private_network',
      'relay',
    ]);

    expect(selectEndpoints(endpoints, {available: true, transport: 'cellular'}).map(e => e.kind)).toEqual([
      'private_network',
      'relay',
    ]);

    expect(selectEndpoints(endpoints, {available: false, transport: 'none'})).toEqual([]);
  });

  it('parses valid manual endpoints and rejects invalid inputs', () => {
    const ipv4 = parseManualEndpoint('192.168.1.10:47321');
    expect(ipv4.ok).toBe(true);
    if (ipv4.ok) {
      expect(ipv4.value).toEqual({kind: 'lan', url: 'ws://192.168.1.10:47321/ws'});
    }

    const ipv6 = parseManualEndpoint('[fe80::1]:47321');
    expect(ipv6.ok).toBe(true);
    if (ipv6.ok) {
      expect(ipv6.value.url).toBe('ws://[fe80::1]:47321/ws');
    }

    const wss = parseManualEndpoint('wss://relay.example:8443/ws');
    expect(wss.ok).toBe(true);
    if (wss.ok) {
      expect(wss.value.kind).toBe('relay');
    }

    for (const bad of ['', '192.168.1.10', '0.0.0.0:47321', '[::]:47321', 'http://192.168.1.10:47321', 'user@192.168.1.10:47321']) {
      expect(parseManualEndpoint(bad).ok).toBe(false);
    }
  });

  it('parses without the URL class and matches the .NET parser on edge cases', () => {
    const saved = globalThis.URL;
    // Hermes/React Native may not implement URL getters: the parser must not touch it at all.
    (globalThis as {URL?: unknown}).URL = function () {
      throw new Error('URL must not be used');
    };
    try {
      // An explicit default port is accepted, as in the .NET parser (the URL class would have normalised it away and failed).
      const wss443 = parseManualEndpoint('wss://relay.example:443/ws');
      expect(wss443.ok && wss443.value).toEqual({kind: 'relay', url: 'wss://relay.example:443/ws'});
      const ws80 = parseManualEndpoint('ws://10.0.0.5:80');
      expect(ws80.ok && ws80.value.url).toBe('ws://10.0.0.5:80/ws');

      // Case and path.
      const mixed = parseManualEndpoint('WS://MyPC.local:47321/custom');
      expect(mixed.ok && mixed.value.url).toBe('ws://mypc.local:47321/custom');

      // Rejections: wildcard spellings, port range, host characters, queries, fragments, spaces inside.
      for (const bad of [
        '0.0.0.0:1', '00.0.0.0:1', '[::]:47321', '[0:0:0:0:0:0:0:0]:47321', 'host:0', 'host:65536', 'host:99999', 'ho st:47321',
        'host_$:47321', 'host:47321?x=1', 'host:47321#f', 'ws://', 'ws://:47321', 'ftp://host:21', 'host:4a', '::1:47321',
      ]) {
        expect(parseManualEndpoint(bad).ok, bad).toBe(false);
      }

      const noPort = parseManualEndpoint('192.168.1.10');
      expect(!noPort.ok && noPort.error.detail).toContain('explicit port');
    } finally {
      globalThis.URL = saved;
    }
  });
});

describe('connection state tracker, adaptive liveness, and backoff', () => {
  it('computes exponential backoff with ±20% jitter capped at 30s', () => {
    expect(computeBackoffMs(0, 0.5)).toBe(500);
    expect(computeBackoffMs(1, 0.5)).toBe(1_000);
    expect(computeBackoffMs(0, 0.0)).toBe(400);
    expect(computeBackoffMs(0, 1.0)).toBe(600);
    expect(computeBackoffMs(10, 0.5)).toBe(30_000);
  });

  it('tracks liveness by any received bytes, adapts timeouts on slow RTT, and resets backoff on network available', () => {
    const tracker = new ConnectionStateTracker();
    expect(tracker.state).toBe('disconnected');

    tracker.onNetworkAvailable();
    expect(tracker.state).toBe('network_available');

    tracker.onTransportConnected();
    expect(tracker.state).toBe('transport_connected');

    tracker.onSecureChannelEstablished(10_000);
    expect(tracker.state).toBe('secure_channel_established');
    expect(tracker.quality).toBe('good');

    // Any received bytes at t=25_000 keep link alive past t=40_000 (30s dead timeout from t=10_000).
    tracker.onBytesReceived(25_000);
    expect(tracker.isLinkDead(41_000)).toBe(false);

    // Slow RTT (12_000 ms >= 5_000 ms) marks link slow_or_lossy and extends dead timeout to 36_000 ms.
    tracker.onBytesReceived(42_000, 12_000);
    expect(tracker.quality).toBe('slow_or_lossy');
    expect(tracker.deadTimeoutMs).toBe(36_000);
    expect(tracker.isLinkDead(75_000)).toBe(false);
    expect(tracker.isLinkDead(78_000)).toBe(true);

    // Failure -> Backoff -> Network available resets attempt & wakes immediately.
    tracker.onFailed({code: DiagnosticCode.ConnectTimeout, message: diagnosticMessage(DiagnosticCode.ConnectTimeout)});
    expect(tracker.state).toBe('failed');
    tracker.enterBackoff(0.5);
    tracker.enterBackoff(0.5);
    expect(tracker.state).toBe('backoff');
    expect(tracker.attempt).toBe(2);

    const {resetBackoff} = tracker.onNetworkAvailable();
    expect(resetBackoff).toBe(true);
    expect(tracker.attempt).toBe(0);
    expect(tracker.state).toBe('network_available');
  });
});

describe('Phase 3A: endpoint book, staggered race, scoped IPv6, and VPN/lossy hints', () => {
  it('maintains ordered, deduplicated endpoints per PC and merges from pairing QR', () => {
    const book = new PeerEndpointBook();
    const pcId = 'PC123456789012345678901234';
    book.addEndpoint(pcId, {kind: 'relay', url: 'wss://relay.example/ws'});
    book.addEndpoint(pcId, {kind: 'private_network', url: 'ws://10.66.66.2:47321/ws'});
    book.addEndpoint(pcId, {kind: 'lan', url: 'ws://192.168.1.2:47321/ws'});
    book.addEndpoint(pcId, {kind: 'lan', url: 'ws://192.168.1.2:47321/ws'}); // duplicate

    expect(book.getEndpoints(pcId).map(e => e.kind)).toEqual(['lan', 'private_network', 'relay']);
    expect(book.removeEndpoint(pcId, 'ws://10.66.66.2:47321/ws')).toBe(true);
    expect(book.getEndpoints(pcId).map(e => e.kind)).toEqual(['lan', 'relay']);

    const merged = book.mergeFromPairingQr({
      version: 1,
      pcDeviceId: pcId,
      pcStaticPublicKey: new Uint8Array(32),
      pcSigningPublicKey: new Uint8Array(32),
      psk: new Uint8Array(32),
      expiresAtUnixSeconds: 9999999999,
      lanEndpoints: ['192.168.1.50:47321'],
      relayUrl: 'wss://relay2.example/ws',
      rendezvousId: 'rv-1',
    });
    expect(merged.some(e => e.url === 'ws://192.168.1.50:47321/ws')).toBe(true);
    expect(merged.some(e => e.url === 'wss://relay2.example/ws')).toBe(true);
    void parsePairingUri;
  });

  it('plans staggered race preferring LAN first and skips unavailable PrivateNetwork', () => {
    const endpoints: ConnectionEndpoint[] = [
      {kind: 'relay', url: 'wss://relay.example/ws'},
      {kind: 'private_network', url: 'ws://10.66.66.2:47321/ws'},
      {kind: 'lan', url: 'ws://192.168.1.2:47321/ws'},
    ];

    const raceWifi = planEndpointRace(endpoints, {available: true, transport: 'wifi_or_ethernet'}, 250);
    expect(raceWifi.map(r => [r.endpoint.kind, r.delayMs])).toEqual([
      ['lan', 0],
      ['private_network', 250],
      ['relay', 500],
    ]);

    const noTunnel = selectEndpoints(
      endpoints,
      {available: true, transport: 'wifi_or_ethernet'},
      {privateNetworkAvailable: false},
    );
    expect(noTunnel.map(e => e.kind)).toEqual(['lan', 'relay']);
  });

  it('parses scoped IPv6 manual endpoints without using URL', () => {
    const saved = globalThis.URL;
    (globalThis as {URL?: unknown}).URL = function () {
      throw new Error('URL must not be used');
    };
    try {
      const numeric = parseManualEndpoint('[fe80::1%12]:47321');
      expect(numeric.ok && numeric.value.url).toBe('ws://[fe80::1%2512]:47321/ws');

      const named = parseManualEndpoint('ws://[fe80::abcd%eth0]:47321/ws', 'lan');
      expect(named.ok && named.value.url).toBe('ws://[fe80::abcd%25eth0]:47321/ws');

      const already = parseManualEndpoint('[fe80::1%2512]:47321');
      expect(already.ok && already.value.url).toBe('ws://[fe80::1%2512]:47321/ws');
    } finally {
      globalThis.URL = saved;
    }
  });

  it('classifies Tailscale APIPA-only adapter as installed_not_connected and surfaces lossy/VPN hints', () => {
    const apipa = classifyTailscaleAdapter('Tailscale', ['169.254.12.34']);
    expect(apipa.state).toBe('installed_not_connected');
    expect(apipa.usableAddresses).toEqual([]);

    const connected = classifyTailscaleAdapter('Tailscale', ['100.100.10.20']);
    expect(connected.state).toBe('usable');
    expect(connected.usableAddresses).toEqual(['100.100.10.20']);

    expect(linkQualityMessage('slow_or_lossy')).toBe('Connected, but the network is losing packets.');
    const hint = meshVpnUnavailableHint('sign_in_failed');
    expect(hint.code).toBe('MESH_VPN_UNAVAILABLE');
    expect(hint.suggestedAction).toContain('Relay');

    const pf = portForwardingWarning();
    expect(pf.code).toBe('PORT_FORWARDING_EXPOSURE');
    expect(pf.title.toLowerCase()).toContain('internet');
  });
});

describe('connection tracker: guards and resume probe', () => {
  it('does not report a link that never came up as dead', () => {
    const tracker = new ConnectionStateTracker();
    expect(tracker.isLinkDead(10_000_000)).toBe(false);
    tracker.onFailed({code: DiagnosticCode.ConnectTimeout, message: 'x'});
    expect(tracker.isLinkDead(10_000_000)).toBe(false);
    tracker.enterBackoff(0.5);
    expect(tracker.isLinkDead(10_000_000)).toBe(false);

    tracker.onSecureChannelEstablished(1_000);
    expect(tracker.isLinkDead(1_000 + 29_999)).toBe(false);
    expect(tracker.isLinkDead(1_000 + 30_000)).toBe(true);
  });

  it('a failed resume probe resets backoff and goes straight to a new attempt', () => {
    const tracker = new ConnectionStateTracker();
    tracker.onSecureChannelEstablished(0);
    tracker.enterBackoff(0.5);
    tracker.enterBackoff(0.5);
    expect(tracker.attempt).toBe(2);

    tracker.onResumeProbeFailed();
    expect(tracker.attempt).toBe(0);
    expect(tracker.state).toBe('network_available');
    expect(tracker.quality).toBe('unreachable');
  });
});

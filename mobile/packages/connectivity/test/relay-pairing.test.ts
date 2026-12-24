import {describe, expect, it} from 'vitest';
import {
  RelayAuthClient,
  RelayPairingError,
  SecureChannelClient,
  connectRelayWithOptionalEnroll,
  createRuntimeWebSocketFactory,
  describeRelayFailure,
  encodeBase64Url,
  generateMobileIdentity,
  isValidSpkiPin,
  nobleCrypto,
  pairMobileWithQr,
  pairThroughRelay,
  parsePairingUri,
  registerWithRelayAfterLocalPairing,
  type BinarySocketFactory,
  type FrameTransport,
} from '../src';
import {FakeRelay, answerPings, buildPairingQr, connectFakePc, runFakePcPairing} from './fake-relay';

const PIN = `sha256/${Buffer.alloc(32, 7).toString('base64')}`;
const OPTIONS = {deviceName: 'Test Phone', platform: 'android'} as const;
const approve = async () => true;

describe('pairing URI relay fields rp/ri (remote access plan 10B)', () => {
  const pc = generateMobileIdentity(nobleCrypto);
  const psk = nobleCrypto.randomBytes(32);
  const invite = encodeBase64Url(nobleCrypto.randomBytes(32));

  it('parses rp and ri together with relay and rv, as .NET encodes them', () => {
    const res = parsePairingUri(buildPairingQr(pc, psk, {relay: 'wss://203.0.113.7:8443/ws', rv: 'rv-1', rp: PIN, ri: invite}));
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.relaySpkiPin).toBe(PIN);
      expect(res.value.relayInvite).toBe(invite);
    }
    const plain = parsePairingUri(buildPairingQr(pc, psk, {relay: 'wss://r.test/ws', rv: 'rv-1'}));
    expect(plain.ok && plain.value.relaySpkiPin === undefined && plain.value.relayInvite === undefined).toBe(true);
  });

  it('rejects rp/ri without relay, malformed values, and duplicates', () => {
    const lan = buildPairingQr(pc, psk, {lan: ['192.168.1.2:47321']});
    expect(parsePairingUri(`${lan}&rp=${encodeURIComponent(PIN)}`).ok).toBe(false);
    expect(parsePairingUri(`${lan}&ri=${invite}`).ok).toBe(false);
    const relay = buildPairingQr(pc, psk, {relay: 'wss://r.test/ws', rv: 'rv-1'});
    expect(parsePairingUri(`${relay}&rp=sha256%2Fshort`).ok).toBe(false);
    expect(parsePairingUri(`${relay}&rp=%ZZ`).ok).toBe(false);
    expect(parsePairingUri(`${relay}&ri=AAAA`).ok).toBe(false);
    expect(parsePairingUri(`${relay}&ri=${invite}&ri=${invite}`).ok).toBe(false);
  });

  it('validates SPKI pins in the installer format', () => {
    expect(isValidSpkiPin(PIN)).toBe(true);
    expect(isValidSpkiPin(PIN.replace('sha256/', 'sha1/'))).toBe(false);
    expect(isValidSpkiPin(PIN.slice(0, -1))).toBe(false);
    expect(isValidSpkiPin(`${PIN} `)).toBe(false);
  });
});

describe('pairing through the Relay (remote access plan 10B-2)', () => {
  it('a new phone enrolls with the QR invite, pairs via the rendezvous, submits the grant, and reconnects with KK', async () => {
    const relay = new FakeRelay();
    const pc = generateMobileIdentity(nobleCrypto);
    const phone = generateMobileIdentity(nobleCrypto);
    const psk = nobleCrypto.randomBytes(32);
    const pcRelay = await connectFakePc(relay, pc, 'rv-abc');
    const invite = relay.newInvite();
    const qr = buildPairingQr(pc, psk, {relay: relay.origin, rv: 'rv-abc', rp: PIN, ri: invite});

    let sas = '';
    const [, outcome] = await Promise.all([
      runFakePcPairing(pcRelay.asTransport(), pc, phone, psk, 'relay'),
      pairThroughRelay(phone, relay.socketFactory, qr, async code => {
        sas = code;
        return true;
      }, OPTIONS),
    ]);

    expect(sas).toMatch(/^\d{6}$/);
    expect(outcome.result.pcDeviceId).toBe(pc.deviceId);
    expect(outcome.grantSubmitted).toBe(true);
    expect(relay.hasGrant(pc.deviceId, phone.deviceId)).toBe(true);
    expect(relay.invites.has(invite)).toBe(false);
    expect(relay.devices.has(phone.deviceId)).toBe(true);
    await outcome.result.channel.close();
    await outcome.relay.close();
    await pcRelay.close(); // The fake PC has no per-channel demux (the real Companion does); give it a fresh connection.

    // Reconnect from anywhere: KK addressed to the PC's device id, routed by the grant (the rendezvous is gone).
    relay.rendezvous.clear();
    const pcRelay2 = new RelayAuthClient(pc, relay.socketFactory);
    await pcRelay2.connect(relay.origin);
    const phoneRelay = new RelayAuthClient(phone, relay.socketFactory);
    await phoneRelay.connect(relay.origin);
    const [pcKk, phoneKk] = await Promise.all([
      SecureChannelClient.establish(pcRelay2.asTransport(), {
        pattern: 'KK',
        initiator: false,
        mode: 'relay',
        localIdentity: pc,
        remoteStaticPublicKey: phone.staticKeyPair.publicKey,
        remoteSigningPublicKey: phone.signingPublicKey,
      }),
      SecureChannelClient.establish(phoneRelay.asTransport(), {
        pattern: 'KK',
        initiator: true,
        mode: 'relay',
        localIdentity: phone,
        remoteStaticPublicKey: pc.staticKeyPair.publicKey,
        remoteSigningPublicKey: pc.signingPublicKey,
        destinationId: pc.deviceId,
      }),
    ]);
    void answerPings(pcKk);
    await phoneKk.send('ping', {}, 'kk-1');
    const pong = await phoneKk.receive();
    expect(pong?.kind).toBe('pong');
    await phoneRelay.close();
    await pcRelay2.close();
  });

  it('an already-enrolled phone does not spend the invite', async () => {
    const relay = new FakeRelay();
    const pc = generateMobileIdentity(nobleCrypto);
    const phone = generateMobileIdentity(nobleCrypto);
    relay.register(phone);
    const invite = relay.newInvite();

    const client = await connectRelayWithOptionalEnroll(phone, relay.socketFactory, relay.origin, invite);
    expect(client.state).toBe('authenticated');
    expect(relay.enrollAttempts).toEqual([]);
    expect(relay.invites.has(invite)).toBe(true);
    await client.close();
    void pc;
  });

  // Regression (2026-12-19 field test): browsers throw on WebSocket.close(1008), which replaced the Relay's refusal of an
  // unknown device, so a new browser never enrolled and was told the server was unreachable.
  it('a new device enrolls even when its socket throws on non-standard close codes, like a browser', async () => {
    const relay = new FakeRelay();
    const phone = generateMobileIdentity(nobleCrypto);
    const invite = relay.newInvite();
    const browserStrict: BinarySocketFactory = async url => {
      const socket = await relay.socketFactory(url);
      return {
        ...socket,
        // Over a real network the refusal message is handled before the server's close frame arrives; the in-memory
        // relay closes synchronously, which would hide the client's own close() call.
        onClose: h => socket.onClose((code, reason) => setTimeout(() => h(code, reason), 20)),
        close: (code, reason) => {
          if (code !== undefined && code !== 1000 && (code < 3000 || code > 4999)) {
            throw new Error(`InvalidAccessError: invalid code ${code}`);
          }
          socket.close(code, reason);
        },
      };
    };

    const client = await connectRelayWithOptionalEnroll(phone, browserStrict, relay.origin, invite);
    expect(client.state).toBe('authenticated');
    expect(relay.devices.has(phone.deviceId)).toBe(true);
    await client.close();
  });

  it('the runtime WebSocket wrapper only passes close codes that browsers accept', async () => {
    const calls: Array<[number | undefined, string | undefined]> = [];
    class StrictWebSocket {
      binaryType = 'blob';
      onopen: (() => void) | null = null;
      onmessage: ((ev: {data: unknown}) => void) | null = null;
      onclose: ((ev: {code?: number; reason?: string}) => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      constructor(_url: string) {
        queueMicrotask(() => this.onopen?.());
      }
      send(): void {}
      close(code?: number, reason?: string): void {
        if (code !== undefined && code !== 1000 && (code < 3000 || code > 4999)) {
          throw new Error('InvalidAccessError');
        }
        calls.push([code, reason]);
      }
    }
    const socket = await createRuntimeWebSocketFactory(StrictWebSocket)('wss://r.test/ws');
    socket.close(1008, 'AUTH_FAILED');
    socket.close(4001, 'custom');
    socket.close(1000, '');
    expect(calls).toEqual([
      [1000, 'AUTH_FAILED'],
      [4001, 'custom'],
      [1000, ''],
    ]);
  });

  it('a used or expired invite gives an actionable "new QR" message', async () => {
    const relay = new FakeRelay();
    const phone = generateMobileIdentity(nobleCrypto);
    const err = await connectRelayWithOptionalEnroll(phone, relay.socketFactory, relay.origin, encodeBase64Url(new Uint8Array(32))).catch(e => e);
    expect(err).toBeInstanceOf(RelayPairingError);
    expect((err as RelayPairingError).failure.code).toBe('invite_rejected');
    expect((err as RelayPairingError).failure.hint).toContain('New QR');
  });

  it('an unknown phone without an invite is refused, not enrolled', async () => {
    const relay = new FakeRelay();
    const phone = generateMobileIdentity(nobleCrypto);
    const err = await connectRelayWithOptionalEnroll(phone, relay.socketFactory, relay.origin).catch(e => e);
    expect((err as RelayPairingError).failure.code).toBe('auth_failed');
    expect(relay.devices.has(phone.deviceId)).toBe(false);
  });

  it('network and certificate failures map to their own hints', async () => {
    const phone = generateMobileIdentity(nobleCrypto);
    const offline = await connectRelayWithOptionalEnroll(phone, async () => {
      throw new Error('WebSocket connection failed');
    }, 'wss://down.test/ws', 'x').catch(e => e);
    expect((offline as RelayPairingError).failure.code).toBe('unreachable');

    const pinned = await connectRelayWithOptionalEnroll(phone, async () => {
      throw new Error('Untrusted certificate and SPKI pin mismatch (got sha256/abc)');
    }, 'wss://203.0.113.7/ws', 'x').catch(e => e);
    expect((pinned as RelayPairingError).failure.code).toBe('certificate');

    expect(describeRelayFailure(new Error('timeout')).code).toBe('unreachable');
  });

  it('a rejected 6-digit code aborts pairing and closes the Relay connection', async () => {
    const relay = new FakeRelay();
    const pc = generateMobileIdentity(nobleCrypto);
    const phone = generateMobileIdentity(nobleCrypto);
    const psk = nobleCrypto.randomBytes(32);
    const pcRelay = await connectFakePc(relay, pc, 'rv-x');
    const qr = buildPairingQr(pc, psk, {relay: relay.origin, rv: 'rv-x', ri: relay.newInvite()});

    const pcSide = runFakePcPairing(pcRelay.asTransport(), pc, phone, psk, 'relay').catch(() => undefined);
    await expect(pairThroughRelay(phone, relay.socketFactory, qr, async () => false, OPTIONS)).rejects.toThrow(/SAS/);
    expect(relay.hasGrant(pc.deviceId, phone.deviceId)).toBe(false);
    await pcRelay.close();
    await pcSide;
  });
});

describe('local pairing that also offers the Relay', () => {
  it('enrolls with the QR invite and submits the grant so the phone is reachable remotely later', async () => {
    const relay = new FakeRelay();
    const pc = generateMobileIdentity(nobleCrypto);
    const phone = generateMobileIdentity(nobleCrypto);
    relay.register(pc);
    const psk = nobleCrypto.randomBytes(32);
    const invite = relay.newInvite();
    const qr = buildPairingQr(pc, psk, {lan: ['127.0.0.1:47321'], relay: relay.origin, rv: 'rv-lan', ri: invite});
    const {client, server} = createInMemoryTransportPair();

    const [, result] = await Promise.all([
      runFakePcPairing(server, pc, phone, psk, 'direct'),
      pairMobileWithQr(client, phone, OPTIONS.deviceName, OPTIONS.platform, qr, approve, {mode: 'direct'}),
    ]);

    expect(await registerWithRelayAfterLocalPairing(phone, relay.socketFactory, relay.origin, invite, result)).toBe(true);
    expect(relay.hasGrant(pc.deviceId, phone.deviceId)).toBe(true);

    // A second attempt (invite already used) still works for the now-enrolled phone: the grant is idempotent.
    expect(await registerWithRelayAfterLocalPairing(phone, relay.socketFactory, relay.origin, invite, result)).toBe(true);

    // A phone with a bad invite is not registered, and the helper reports false instead of throwing.
    const other = generateMobileIdentity(nobleCrypto);
    expect(await registerWithRelayAfterLocalPairing(other, relay.socketFactory, relay.origin, invite, result)).toBe(false);
    await result.channel.close();
  });
});

function createInMemoryTransportPair(): {client: FrameTransport; server: FrameTransport} {
  const queues = {c2s: [] as Uint8Array[], s2c: [] as Uint8Array[]};
  const waiters = {c2s: [] as Array<(f: Uint8Array | null) => void>, s2c: [] as Array<(f: Uint8Array | null) => void>};
  let closed = false;
  const close = async () => {
    closed = true;
    for (const w of [...waiters.c2s, ...waiters.s2c]) w(null);
    waiters.c2s.length = 0;
    waiters.s2c.length = 0;
  };
  const end = (out: 'c2s' | 's2c', inn: 'c2s' | 's2c'): FrameTransport => ({
    kind: 'lan',
    send: async f => {
      const w = waiters[out].shift();
      if (w) w(f);
      else queues[out].push(f);
    },
    receive: async () => {
      const q = queues[inn].shift();
      if (q !== undefined) return q;
      if (closed) return null;
      return new Promise(r => waiters[inn].push(r));
    },
    close,
  });
  return {client: end('c2s', 's2c'), server: end('s2c', 'c2s')};
}

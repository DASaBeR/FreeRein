import {describe, expect, it} from 'vitest';
import {
  RelayAuthClient,
  SecureChannelClient,
  buildRelayAuthSigningInput,
  decodeFrame,
  encodeBase64Url,
  encodeFrame,
  generateMobileIdentity,
  nobleCrypto,
  restoreMobileIdentity,
  verify,
  type BinarySocket,
  type FrameTransport,
} from '../src';

function createInMemoryTransportPair(): {client: FrameTransport; server: FrameTransport} {
  const c2s: Uint8Array[] = [];
  const s2c: Uint8Array[] = [];
  const c2sWaiters: Array<(f: Uint8Array | null) => void> = [];
  const s2cWaiters: Array<(f: Uint8Array | null) => void> = [];
  let closed = false;

  const closeAll = async () => {
    closed = true;
    while (c2sWaiters.length) c2sWaiters.shift()!(null);
    while (s2cWaiters.length) s2cWaiters.shift()!(null);
  };

  return {
    client: {
      kind: 'lan',
      send: async frame => {
        const w = c2sWaiters.shift();
        if (w) w(frame);
        else c2s.push(frame);
      },
      receive: async () => {
        const q = s2c.shift();
        if (q !== undefined) return q;
        if (closed) return null;
        return new Promise(r => s2cWaiters.push(r));
      },
      close: closeAll,
    },
    server: {
      kind: 'lan',
      send: async frame => {
        const w = s2cWaiters.shift();
        if (w) w(frame);
        else s2c.push(frame);
      },
      receive: async () => {
        const q = c2s.shift();
        if (q !== undefined) return q;
        if (closed) return null;
        return new Promise(r => c2sWaiters.push(r));
      },
      close: closeAll,
    },
  };
}

describe('TypeScript SecureChannelClient & RelayAuthClient (roadmap 8A)', () => {
  it('restores identical MobileDeviceIdentity from persisted private keys', () => {
    const orig = generateMobileIdentity(nobleCrypto);
    const restored = restoreMobileIdentity(orig.staticPrivateKey, orig.signingPrivateKey, nobleCrypto);
    expect(restored.deviceId).toBe(orig.deviceId);
    expect(restored.fingerprint).toBe(orig.fingerprint);
  });

  it('establishes Noise KK SecureChannelClient and exchanges encrypted ping/pong', async () => {
    const pc = generateMobileIdentity(nobleCrypto);
    const mobile = generateMobileIdentity(nobleCrypto);
    const {client, server} = createInMemoryTransportPair();

    const [pcCh, mobCh] = await Promise.all([
      SecureChannelClient.establish(server, {
        pattern: 'KK',
        initiator: false,
        localIdentity: pc,
        remoteStaticPublicKey: mobile.staticKeyPair.publicKey,
        remoteSigningPublicKey: mobile.signingPublicKey,
      }),
      SecureChannelClient.establish(client, {
        pattern: 'KK',
        initiator: true,
        localIdentity: mobile,
        remoteStaticPublicKey: pc.staticKeyPair.publicKey,
        remoteSigningPublicKey: pc.signingPublicKey,
      }),
    ]);

    expect(pcCh.peerDeviceId).toBe(mobile.deviceId);
    expect(mobCh.peerDeviceId).toBe(pc.deviceId);

    await mobCh.send('ping', {}, 'c-1');
    const gotPing = await pcCh.receive();
    expect(gotPing?.kind).toBe('ping');
    expect(gotPing?.corr).toBe('c-1');

    await pcCh.send('pong', {}, 'c-1');
    const gotPong = await mobCh.receive();
    expect(gotPong?.kind).toBe('pong');

    // Regression test: verify directional m2p (mobile -> pc) and p2m (pc -> mobile) validation on receive()
    await mobCh.send('agent.start', {agent: 'agy', projectId: 'freerein', options: {}}, 'c-start');
    const gotStart = await pcCh.receive();
    expect(gotStart?.kind).toBe('agent.start');
    expect(gotStart?.body.agent).toBe('agy');

    await pcCh.send(
      'agent.stream',
      {sessionId: 'agy-1', stream: 'stdout', chunk: '[antigravity] ready\n', eof: false},
      'c-stream',
    );
    const gotStream = await mobCh.receive();
    expect(gotStream?.kind).toBe('agent.stream');
    expect(gotStream?.body.chunk).toBe('[antigravity] ready\n');

    await mobCh.close();
    await pcCh.close();
  });

  it('RelayAuthClient completes enroll + Ed25519 challenge-response, dispatches presence, and handles 1001 Going Away', async () => {
    const mobile = generateMobileIdentity(nobleCrypto);
    const challenge = nobleCrypto.randomBytes(32);
    const relayOrigin = 'wss://relay.test/ws';
    const enc = new TextEncoder();
    const dec = new TextDecoder();

    let clientOnMsg: ((d: Uint8Array) => void) | undefined;
    let clientOnClose: ((code: number, reason: string) => void) | undefined;

    const sendFromServer = (json: string) => {
      const f = encodeFrame({v: 1, t: 'c'}, enc.encode(json));
      if (!f.ok) throw new Error('encode failed');
      clientOnMsg?.(f.value);
    };

    const mockSocket: BinarySocket = {
      send: raw => {
        const parsed = decodeFrame(raw);
        expect(parsed.ok).toBe(true);
        if (!parsed.ok) return;
        const msg = JSON.parse(dec.decode(parsed.value.body)) as Record<string, unknown>;
        if (msg.kind === 'enroll') {
          expect(msg.invite).toBe('INVITE_TOKEN_123');
          sendFromServer(JSON.stringify({kind: 'enroll.ok', deviceId: mobile.deviceId}));
        } else if (msg.kind === 'auth.response') {
          expect(msg.deviceId).toBe(mobile.deviceId);
          const input = buildRelayAuthSigningInput(relayOrigin, challenge, msg.ts as number);
          const sigBytes = Buffer.from((msg.sig as string).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
          expect(verify(mobile.signingPublicKey, input, new Uint8Array(sigBytes))).toBe(true);
          sendFromServer(JSON.stringify({kind: 'auth.ok', deviceId: mobile.deviceId}));
        }
      },
      close: () => {},
      onMessage: h => {
        clientOnMsg = h;
        // Emit auth.challenge immediately after handler attaches
        queueMicrotask(() => {
          sendFromServer(
            JSON.stringify({
              kind: 'auth.challenge',
              nonce: encodeBase64Url(challenge),
              relayOrigin,
              ts: Math.floor(Date.now() / 1000),
            }),
          );
        });
      },
      onClose: h => {
        clientOnClose = h;
      },
      onError: () => {},
    };

    const relay = new RelayAuthClient(mobile, async () => mockSocket);
    const presenceEvents: Array<{peerDeviceId: string; online: boolean}> = [];
    relay.onPresenceChanged = ev => presenceEvents.push(ev);

    await relay.connectAndEnroll(relayOrigin, 'INVITE_TOKEN_123');
    expect(relay.state).toBe('authenticated');

    // Deliver presence event
    sendFromServer(JSON.stringify({kind: 'presence', peer: 'PC_PEER_1', online: true}));
    expect(presenceEvents).toEqual([{peerDeviceId: 'PC_PEER_1', online: true}]);

    // Deliver 1001 Going Away
    clientOnClose?.(1001, 'GOING_AWAY');
    expect(relay.state).toBe('going_away');
    expect(await relay.receiveFrame()).toBeNull();
  });
});

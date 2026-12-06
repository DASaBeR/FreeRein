import {createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {describe, expect, it} from 'vitest';
import {
  associatedData,
  computeSas,
  deviceIds,
  MAX_PLAINTEXT_LENGTH,
  NoiseError,
  NoiseHandshake,
  NoiseKeyPair,
  NoiseTransportSession,
  nobleCrypto,
  prologue,
  base32,
  sign,
  signingPublicKey,
  verify,
  type NoiseCrypto,
  type NoiseHandshakeResult,
  type NoisePattern,
  type OuterHeader,
} from '../src';
import {fromHex, repoRoot, toHex, utf8} from './helpers';

/* eslint-disable @typescript-eslint/no-explicit-any */
const official: any = JSON.parse(readFileSync(join(repoRoot, 'tests', 'interop', 'official', 'noise-official-vectors.json'), 'utf8'));
const interop: any = JSON.parse(readFileSync(join(repoRoot, 'tests', 'interop', 'noise-interop-v1.json'), 'utf8'));

// A second provider on Node's crypto (OpenSSL). It stands in for a native provider (react-native-quick-crypto on the phone):
// any provider must pass exactly the same vectors.
const X_PKCS8 = fromHex('302e020100300506032b656e04220420');
const X_SPKI = fromHex('302a300506032b656e032100');
const xPriv = (raw: Uint8Array) => createPrivateKey({key: Buffer.concat([X_PKCS8, raw]), format: 'der', type: 'pkcs8'});
const nodeCrypto: NoiseCrypto = {
  x25519PublicKey: (priv) => new Uint8Array(createPublicKey(xPriv(priv)).export({format: 'der', type: 'spki'})).slice(-32),
  x25519: (priv, pub) => {
    const out = new Uint8Array(diffieHellman({privateKey: xPriv(priv), publicKey: createPublicKey({key: Buffer.concat([X_SPKI, pub]), format: 'der', type: 'spki'})}));
    if (out.every((b) => b === 0)) throw new Error('zero');
    return out;
  },
  aeadEncrypt: (k, n, ad, pt) => {
    const c = createCipheriv('chacha20-poly1305', k, n, {authTagLength: 16});
    c.setAAD(ad, {plaintextLength: pt.length});
    return new Uint8Array(Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]));
  },
  aeadDecrypt: (k, n, ad, ct) => {
    const d = createDecipheriv('chacha20-poly1305', k, n, {authTagLength: 16});
    d.setAAD(ad, {plaintextLength: ct.length - 16});
    d.setAuthTag(ct.subarray(ct.length - 16));
    return new Uint8Array(Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]));
  },
  sha256: (d) => new Uint8Array(createHash('sha256').update(d).digest()),
  hmacSha256: (k, d) => new Uint8Array(createHmac('sha256', k).update(d).digest()),
  randomBytes: (n) => new Uint8Array(randomBytes(n)),
};

const PROVIDERS: [string, NoiseCrypto][] = [
  ['noble', nobleCrypto],
  ['node', nodeCrypto],
];

const PSK = Uint8Array.from({length: 32}, (_, i) => i + 1);

function run(i: NoiseHandshake, r: NoiseHandshake, payloads: Record<number, Uint8Array> = {}): [NoiseHandshakeResult, NoiseHandshakeResult] {
  let turn = 0;
  while (!i.isFinished) {
    const [w, rd] = turn % 2 === 0 ? [i, r] : [r, i];
    const p = payloads[turn] ?? new Uint8Array(0);
    expect(toHex(rd.readMessage(w.writeMessage(p)))).toBe(toHex(p));
    turn++;
  }
  expect(r.isFinished).toBe(true);
  return [i.complete(), r.complete()];
}

const kk = (local: NoiseKeyPair, remote: Uint8Array, initiator: boolean, mode: 'direct' | 'relay' = 'relay', crypto: NoiseCrypto = nobleCrypto) =>
  new NoiseHandshake({pattern: 'KK', initiator, prologue: prologue(mode), localStatic: local, remoteStatic: remote, crypto});

const failure = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    if (e instanceof NoiseError) return e.failure;
    throw e;
  }
  throw new Error('expected a NoiseError');
};

describe.each(PROVIDERS)('Noise with the %s provider', (_name, crypto) => {
  it.each((official.vectors as any[]).map((v: any): [string, any] => [`${v.source} ${v.protocol_name}`, v]))('reproduces the official vector %s', (_n, v: any) => {
    const pattern: NoisePattern = v.protocol_name.includes('XXpsk3') ? 'XXpsk3' : 'KK';
    const hsLen = pattern === 'XXpsk3' ? 3 : 2;
    const side = (s: 'init' | 'resp') =>
      new NoiseHandshake({
        pattern,
        initiator: s === 'init',
        prologue: fromHex(v[`${s}_prologue`]),
        localStatic: NoiseKeyPair.fromPrivateKey(fromHex(v[`${s}_static`]), crypto),
        fixedEphemeral: NoiseKeyPair.fromPrivateKey(fromHex(v[`${s}_ephemeral`]), crypto),
        ...(v[`${s}_remote_static`] ? {remoteStatic: fromHex(v[`${s}_remote_static`])} : {}),
        ...(v[`${s}_psks`]?.length ? {psk: fromHex(v[`${s}_psks`][0])} : {}),
        crypto,
      });
    const a = side('init');
    const b = side('resp');
    let ra: NoiseHandshakeResult | undefined;
    let rb: NoiseHandshakeResult | undefined;
    v.messages.forEach((m: any, i: number) => {
      const fromInit = i % 2 === 0;
      let ct: Uint8Array;
      if (i < hsLen) {
        const [w, r] = fromInit ? [a, b] : [b, a];
        ct = w.writeMessage(fromHex(m.payload));
        expect(toHex(r.readMessage(ct))).toBe(m.payload);
        if (i === hsLen - 1) {
          ra = a.complete();
          rb = b.complete();
          if (v.handshake_hash) expect(toHex(ra.handshakeHash)).toBe(v.handshake_hash);
        }
      } else {
        const [s, r] = fromInit ? [ra!, rb!] : [rb!, ra!];
        ct = s.send.encryptWithAd(new Uint8Array(0), fromHex(m.payload));
        expect(toHex(r.receive.decryptWithAd(new Uint8Array(0), ct))).toBe(m.payload);
      }
      expect(toHex(ct), `message ${i}`).toBe(m.ciphertext);
    });
  });

  it.each((interop.sessions as any[]).map((s: any): [string, any] => [s.name, s]))('reproduces the interop session: %s', (_n, v: any) => {
    const pattern: NoisePattern = v.protocolName.includes('XXpsk3') ? 'XXpsk3' : 'KK';
    expect(toHex(prologue(v.mode))).toBe(v.prologueHex);
    const dev = (name: string) => interop.devices.find((d: any) => d.name === name);
    const iStatic = NoiseKeyPair.fromPrivateKey(fromHex(dev(v.initiator).x25519Private), crypto);
    const rStatic = NoiseKeyPair.fromPrivateKey(fromHex(dev(v.responder).x25519Private), crypto);
    const psk = v.pskHex ? {psk: fromHex(v.pskHex)} : {};
    const I = new NoiseHandshake({pattern, initiator: true, prologue: prologue(v.mode), localStatic: iStatic, remoteStatic: rStatic.publicKey, ...psk, fixedEphemeral: NoiseKeyPair.fromPrivateKey(fromHex(v.initiatorEphemeralPrivate), crypto), crypto});
    const R = new NoiseHandshake({
      pattern,
      initiator: false,
      prologue: prologue(v.mode),
      localStatic: rStatic,
      ...(pattern === 'KK' ? {remoteStatic: iStatic.publicKey} : {}),
      ...psk,
      fixedEphemeral: NoiseKeyPair.fromPrivateKey(fromHex(v.responderEphemeralPrivate), crypto),
      crypto,
    });
    for (const m of v.handshake) {
      const [w, r] = m.from === 'initiator' ? [I, R] : [R, I];
      const msg = w.writeMessage(fromHex(m.payloadHex));
      expect(toHex(msg)).toBe(m.messageHex);
      expect(toHex(r.readMessage(msg))).toBe(m.payloadHex);
    }
    const ir = I.complete();
    const rr = R.complete();
    expect(toHex(ir.handshakeHash)).toBe(v.handshakeHash);
    expect(computeSas(ir.handshakeHash)).toBe(v.sas);
    expect(computeSas(rr.handshakeHash)).toBe(v.sas);
    const si = new NoiseTransportSession(ir);
    const sr = new NoiseTransportSession(rr);
    for (const step of v.transport) {
      const [s, r] = step.from === 'initiator' ? [si, sr] : [sr, si];
      if (step.op === 'rekey') {
        s.rekeySend();
        r.rekeyReceive();
        continue;
      }
      const ad = associatedData(step.header as OuterHeader);
      expect(toHex(ad)).toBe(step.adHex);
      const ct = s.encrypt(ad, fromHex(step.payloadHex));
      expect(toHex(ct)).toBe(step.ciphertextHex);
      expect(toHex(r.decrypt(ad, ct))).toBe(step.payloadHex);
    }
  });
});

describe('FreeRein derivations (interop file)', () => {
  it('matches prologues, device IDs, fingerprints, SAS and the Ed25519 signature', () => {
    expect(toHex(prologue('direct'))).toBe(interop.prologues.direct);
    expect(toHex(prologue('relay'))).toBe(interop.prologues.relay);
    for (const d of interop.devices) {
      expect(toHex(nobleCrypto.x25519PublicKey(fromHex(d.x25519Private)))).toBe(d.x25519Public);
      expect(toHex(signingPublicKey(fromHex(d.ed25519Seed)))).toBe(d.ed25519Public);
      expect(deviceIds(fromHex(d.x25519Public), fromHex(d.ed25519Public))).toEqual({deviceId: d.deviceId, fingerprint: d.fingerprint});
    }
    expect(interop.sas.some((c: any) => c.sas.startsWith('0'))).toBe(true);
    for (const c of interop.sas) expect(computeSas(fromHex(c.handshakeHash))).toBe(c.sas);
    const s = interop.signature;
    expect(toHex(sign(fromHex(s.seedHex), fromHex(s.messageHex)))).toBe(s.signatureHex);
    expect(verify(fromHex(s.publicHex), fromHex(s.messageHex), fromHex(s.signatureHex))).toBe(true);
    expect(verify(fromHex(s.publicHex), utf8('other'), fromHex(s.signatureHex))).toBe(false);
  });

  it('base32 follows RFC 4648 without padding', () => {
    const cases: [string, string][] = [['', ''], ['f', 'MY'], ['fo', 'MZXQ'], ['foo', 'MZXW6'], ['foob', 'MZXW6YQ'], ['fooba', 'MZXW6YTB'], ['foobar', 'MZXW6YTBOI']];
    for (const [i, o] of cases) expect(base32(utf8(i))).toBe(o);
  });
});

describe('Noise behaviour', () => {
  const pair = () => {
    const mobile = NoiseKeyPair.generate();
    const pc = NoiseKeyPair.generate();
    return {mobile, pc};
  };
  const pairing = (mobile: NoiseKeyPair, pinned: Uint8Array, pc: NoiseKeyPair, mobilePsk = PSK) => [
    new NoiseHandshake({pattern: 'XXpsk3', initiator: true, prologue: prologue('direct'), localStatic: mobile, remoteStatic: pinned, psk: mobilePsk}),
    new NoiseHandshake({pattern: 'XXpsk3', initiator: false, prologue: prologue('direct'), localStatic: pc, psk: PSK}),
  ] as const;
  const sessions = () => {
    const {mobile, pc} = pair();
    const [a, b] = run(kk(mobile, pc.publicKey, true), kk(pc, mobile.publicKey, false));
    return [new NoiseTransportSession(a), new NoiseTransportSession(b)] as const;
  };

  it('pairs with the right PSK and pin; both sides get the same SAS', () => {
    const {mobile, pc} = pair();
    const [m, p] = pairing(mobile, pc.publicKey, pc);
    const [a, b] = run(m, p, {2: utf8('{"name":"Phone"}')});
    expect(toHex(a.handshakeHash)).toBe(toHex(b.handshakeHash));
    expect(computeSas(a.handshakeHash)).toBe(computeSas(b.handshakeHash));
    expect(toHex(a.remoteStatic)).toBe(toHex(pc.publicKey));
    expect(toHex(b.remoteStatic)).toBe(toHex(mobile.publicKey));
  });

  it('a wrong PSK fails at the PC on message 3', () => {
    const {mobile, pc} = pair();
    const wrong = Uint8Array.from(PSK);
    wrong[0]! ^= 1;
    const [m, p] = pairing(mobile, pc.publicKey, pc, wrong);
    p.readMessage(m.writeMessage(new Uint8Array(0)));
    m.readMessage(p.writeMessage(new Uint8Array(0)));
    expect(failure(() => p.readMessage(m.writeMessage(new Uint8Array(0))))).toBe('DECRYPT_FAILED');
    expect(failure(() => p.complete())).toBe('INVALID_STATE');
  });

  it('an impostor PC (knows the PSK, not the pinned key) fails at the Mobile on message 2', () => {
    const {mobile, pc} = pair();
    const impostor = NoiseKeyPair.generate();
    const [m, p] = pairing(mobile, pc.publicKey, impostor);
    p.readMessage(m.writeMessage(new Uint8Array(0)));
    expect(failure(() => m.readMessage(p.writeMessage(new Uint8Array(0))))).toBe('UNEXPECTED_REMOTE_STATIC');
  });

  it('a mode mismatch in the prologue fails', () => {
    const {mobile, pc} = pair();
    const m = kk(mobile, pc.publicKey, true, 'direct');
    const p = kk(pc, mobile.publicKey, false, 'relay');
    expect(failure(() => p.readMessage(m.writeMessage(new Uint8Array(0))))).toBe('DECRYPT_FAILED');
  });

  it('KK from an unpaired device fails at the responder', () => {
    const {mobile, pc} = pair();
    const stranger = NoiseKeyPair.generate();
    const s = kk(stranger, pc.publicKey, true);
    const p = kk(pc, mobile.publicKey, false);
    expect(failure(() => p.readMessage(s.writeMessage(new Uint8Array(0))))).toBe('DECRYPT_FAILED');
  });

  it.each([0, 1, 2])('a tampered handshake message %i fails', (idx) => {
    const {mobile, pc} = pair();
    const [m, p] = pairing(mobile, pc.publicKey, pc);
    const writers = [m, p, m];
    const readers = [p, m, p];
    for (let i = 0; i < idx; i++) readers[i]!.readMessage(writers[i]!.writeMessage(new Uint8Array(0)));
    const msg = writers[idx]!.writeMessage(new Uint8Array(0));
    msg[msg.length - 1]! ^= 1;
    expect(failure(() => readers[idx]!.readMessage(msg))).toBe('DECRYPT_FAILED');
  });

  it('rejects a low-order (all-zero) ephemeral', () => {
    const {mobile, pc} = pair();
    const p = kk(pc, mobile.publicKey, false);
    expect(failure(() => p.readMessage(new Uint8Array(48)))).toBe('INVALID_PUBLIC_KEY');
  });

  it('rejects too short and too long handshake messages, and out-of-turn calls', () => {
    const {mobile, pc} = pair();
    expect(failure(() => pairing(mobile, pc.publicKey, pc)[1].readMessage(new Uint8Array(31)))).toBe('MALFORMED_MESSAGE');
    expect(failure(() => pairing(mobile, pc.publicKey, pc)[1].readMessage(new Uint8Array(65536)))).toBe('MALFORMED_MESSAGE');
    expect(failure(() => pairing(mobile, pc.publicKey, pc)[0].writeMessage(new Uint8Array(65535 - 48 + 1)))).toBe('MALFORMED_MESSAGE');
    expect(failure(() => pairing(mobile, pc.publicKey, pc)[1].writeMessage(new Uint8Array(0)))).toBe('INVALID_STATE');
  });

  it('rejects options that do not fit the pattern', () => {
    const k = NoiseKeyPair.generate();
    const base = {initiator: true, prologue: new Uint8Array(0), localStatic: k};
    expect(() => new NoiseHandshake({...base, pattern: 'XXpsk3'})).toThrow();
    expect(() => new NoiseHandshake({...base, pattern: 'XXpsk3', psk: new Uint8Array(31)})).toThrow();
    expect(() => new NoiseHandshake({...base, pattern: 'KK'})).toThrow();
    expect(() => new NoiseHandshake({...base, pattern: 'KK', remoteStatic: k.publicKey, psk: PSK})).toThrow();
  });

  const hdr = (over: Partial<OuterHeader> = {}): OuterHeader => ({v: 1, t: 'd', dst: 'PCDEVICE', ch: 'ch1', id: 'AAAAAAAAAAAAAAAA', ...over});

  it('transport: round trip; the Relay rewriting src does not break decryption', () => {
    const [m, p] = sessions();
    const ct = m.encrypt(associatedData(hdr({src: 'FORGED'})), utf8('hi'));
    expect(toHex(p.decrypt(associatedData(hdr({src: 'REALMOBILE'})), ct))).toBe(toHex(utf8('hi')));
    expect(toHex(m.decrypt(associatedData(hdr()), p.encrypt(associatedData(hdr()), utf8('back'))))).toBe(toHex(utf8('back')));
  });

  it.each([['ch', {ch: 'ch2'}], ['dst', {dst: 'OTHER'}], ['id', {id: 'BBBBBBBBBBBBBBBB'}], ['t', {t: 'hs' as const}]])('transport: a changed %s fails closed', (_f, over) => {
    const [m, p] = sessions();
    const ct = m.encrypt(associatedData(hdr()), utf8('x'));
    expect(failure(() => p.decrypt(associatedData(hdr(over as Partial<OuterHeader>)), ct))).toBe('DECRYPT_FAILED');
    expect(p.isFailed).toBe(true);
    expect(failure(() => p.decrypt(associatedData(hdr()), m.encrypt(associatedData(hdr()), utf8('y'))))).toBe('INVALID_STATE');
  });

  it('transport: tamper, replay, reorder and reflection all fail closed', () => {
    const e = new Uint8Array(0);
    let [m, p] = sessions();
    const ct = m.encrypt(e, utf8('x'));
    ct[0]! ^= 0x80;
    expect(failure(() => p.decrypt(e, ct))).toBe('DECRYPT_FAILED');

    [m, p] = sessions();
    const once = m.encrypt(e, utf8('once'));
    p.decrypt(e, once);
    expect(failure(() => p.decrypt(e, once))).toBe('DECRYPT_FAILED');

    [m, p] = sessions();
    m.encrypt(e, utf8('first'));
    expect(failure(() => p.decrypt(e, m.encrypt(e, utf8('second'))))).toBe('DECRYPT_FAILED');

    [m, p] = sessions();
    expect(failure(() => m.decrypt(e, m.encrypt(e, utf8('x'))))).toBe('DECRYPT_FAILED');

    [m, p] = sessions();
    expect(failure(() => p.decrypt(e, new Uint8Array(65536)))).toBe('MALFORMED_MESSAGE');
    expect(p.isFailed).toBe(true);
    expect(() => m.encrypt(e, new Uint8Array(MAX_PLAINTEXT_LENGTH + 1))).toThrow();
    expect(m.encrypt(e, new Uint8Array(MAX_PLAINTEXT_LENGTH)).length).toBe(65535);
  });

  it('rekey at a message boundary keeps the channel working; a missed rekey fails closed', () => {
    const e = new Uint8Array(0);
    let [m, p] = sessions();
    const before = m.encrypt(e, utf8('before'));
    const signal = m.encrypt(e, utf8('rekey'));
    m.rekeySend();
    const after = m.encrypt(e, utf8('after'));
    p.decrypt(e, before);
    p.decrypt(e, signal);
    p.rekeyReceive();
    expect(toHex(p.decrypt(e, after))).toBe(toHex(utf8('after')));

    [m, p] = sessions();
    m.rekeySend();
    expect(failure(() => p.decrypt(e, m.encrypt(e, utf8('x'))))).toBe('DECRYPT_FAILED');
  });

  it('rekey policy: due after the message limit or the age', () => {
    let now = 0;
    const {mobile, pc} = pair();
    const [a] = run(kk(mobile, pc.publicKey, true), kk(pc, mobile.publicKey, false));
    const s = new NoiseTransportSession(a, {maxMessages: 3, maxAgeMs: 1000}, () => now);
    for (let i = 0; i < 3; i++) {
      expect(s.isSendRekeyDue).toBe(false);
      s.encrypt(new Uint8Array(0), new Uint8Array(1));
    }
    expect(s.isSendRekeyDue).toBe(true);
    s.rekeySend();
    expect(s.isSendRekeyDue).toBe(false);
    now = 999;
    expect(s.isSendRekeyDue).toBe(false);
    now = 1000;
    expect(s.isSendRekeyDue).toBe(true);
  });

  it('secrets never appear in toString or error messages; dispose zeroes the private key', () => {
    const priv = Uint8Array.from({length: 32}, (_, i) => 100 + i);
    const key = NoiseKeyPair.fromPrivateKey(priv);
    const pc = NoiseKeyPair.generate();
    const [m, p] = pairing(key, pc.publicKey, pc);
    const texts = [key.toString(), m.toString()];
    const [a, b] = run(m, p);
    const session = new NoiseTransportSession(a);
    texts.push(a.toString(), session.toString(), a.send.toString(), b.receive.toString());
    for (const t of texts) {
      expect(t).toMatch(/hidden/);
      expect(t.toLowerCase()).not.toContain(toHex(priv));
      expect(t.toLowerCase()).not.toContain(toHex(PSK));
    }
    try {
      session.decrypt(new Uint8Array(0), new Uint8Array(16));
    } catch (e) {
      expect((e as Error).message).toBe('decryption failed');
    }
    key.dispose();
    expect(failure(() => key.exportPrivateKey())).toBe('INVALID_STATE');
    expect(priv.some((x) => x !== 0)).toBe(true); // the caller's copy is untouched; the key pair kept its own
  });
});

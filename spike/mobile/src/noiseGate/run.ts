// Phase 1B follow-up: Noise conformance ON THE PHONE (ADR-003 "Phase 1B outcome", condition for react-native-quick-crypto).
// THROWAWAY spike code. The files in ./noise and header/constants/errors are unchanged copies of mobile/packages/connectivity/src
// (Metro cannot import outside the project root); official.json and interop.json are copies of tests/interop. The PC side checks
// the copies are byte-identical (SHA-256) before the run is recorded.
// Output: on-screen lines plus one "NOISE_RESULT {...}" line on console.log (adb logcat -s ReactNativeJS).
import {associatedData, type OuterHeader} from './header';
import {nobleCrypto, type NoiseCrypto} from './noise/crypto';
import {computeSas, deviceIds, prologue, sign, signingPublicKey, verify} from './noise/freerein';
import {NoiseError, NoiseHandshake, NoiseKeyPair, NoiseTransportSession, type NoisePattern} from './noise/noise';
import official from './official.json';
import interop from './interop.json';

/* eslint-disable @typescript-eslint/no-explicit-any */
const now = (): number => (globalThis as any).performance?.now?.() ?? Date.now();
const fromHex = (s: string) => {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
};
const toHex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');

type Row = {name: string; ok: boolean; detail: string};
export type NoiseReport = {provider: string; rows: Row[]; numbers: Record<string, number | string>};

function quickAead(qc: any): Pick<NoiseCrypto, 'aeadEncrypt' | 'aeadDecrypt'> {
  // The documented Node-style API: createCipheriv('chacha20-poly1305') with a 16-byte tag.
  return {
    aeadEncrypt: (k, n, ad, pt) => {
      const c = qc.createCipheriv('chacha20-poly1305', k, n, {authTagLength: 16});
      c.setAAD(ad, {plaintextLength: pt.length});
      const body = c.update(pt);
      const fin = c.final();
      const tag = c.getAuthTag();
      const out = new Uint8Array(body.length + fin.length + tag.length);
      out.set(body, 0);
      out.set(fin, body.length);
      out.set(tag, body.length + fin.length);
      return out;
    },
    aeadDecrypt: (k, n, ad, ct) => {
      if (ct.length < 16) throw new Error('short');
      const tagStart = ct.length - 16;
      const d = qc.createDecipheriv('chacha20-poly1305', k, n, {authTagLength: 16});
      d.setAAD(ad, {plaintextLength: tagStart});
      d.setAuthTag(ct.subarray(tagStart));
      const body = d.update(ct.subarray(0, tagStart));
      const fin = d.final(); // throws on a bad tag
      const out = new Uint8Array(body.length + fin.length);
      out.set(body, 0);
      out.set(fin, body.length);
      return out;
    },
  };
}

const X_PKCS8 = fromHex('302e020100300506032b656e04220420');
const X_SPKI = fromHex('302a300506032b656e032100');
const cat = (a: Uint8Array, b: Uint8Array) => {
  const o = new Uint8Array(a.length + b.length);
  o.set(a, 0);
  o.set(b, a.length);
  return o;
};

// Finding of the first phone run: noble's randomBytes needs crypto.getRandomValues, which Hermes does not provide. Every phone
// provider therefore takes randomness from a native CSPRNG (quick-crypto randomBytes). 'noble' = noble primitives + native random.
function makeProvider(name: string): NoiseCrypto {
  const qc = require('react-native-quick-crypto');
  const random = {randomBytes: (n: number) => new Uint8Array(qc.randomBytes(n))};
  if (name === 'noble') return {...nobleCrypto, ...random};
  if (name === 'hybrid') return {...nobleCrypto, ...quickAead(qc), ...random};
  // native-all: every primitive through quick-crypto's documented Node-style API (measurement for Phase 4, not adopted).
  const priv = (raw: Uint8Array) => qc.createPrivateKey({key: qc.Buffer.from(cat(X_PKCS8, raw)), format: 'der', type: 'pkcs8'});
  return {
    ...quickAead(qc),
    x25519PublicKey: raw => new Uint8Array(qc.createPublicKey(priv(raw)).export({format: 'der', type: 'spki'})).slice(-32),
    x25519: (raw, pub) => {
      const out = new Uint8Array(
        qc.diffieHellman({privateKey: priv(raw), publicKey: qc.createPublicKey({key: qc.Buffer.from(cat(X_SPKI, pub)), format: 'der', type: 'spki'})}),
      );
      if (out.every(b => b === 0)) throw new Error('zero');
      return out;
    },
    sha256: d => new Uint8Array(qc.createHash('sha256').update(d).digest()),
    hmacSha256: (k, d) => new Uint8Array(qc.createHmac('sha256', k).update(d).digest()),
    randomBytes: n => new Uint8Array(qc.randomBytes(n)),
  };
}

function check(rows: Row[], name: string, f: () => string | void) {
  try {
    const d = f();
    rows.push({name, ok: true, detail: d ?? 'ok'});
  } catch (e) {
    rows.push({name, ok: false, detail: String(e instanceof Error ? e.message : e).slice(0, 160)});
  }
}
const eq = (a: string, b: string, what: string) => {
  if (a !== b) throw new Error(`${what} differs`);
};

function officialVector(v: any, crypto: NoiseCrypto) {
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
  let ra: any, rb: any;
  v.messages.forEach((m: any, i: number) => {
    const fromInit = i % 2 === 0;
    let ct: Uint8Array;
    if (i < hsLen) {
      const [w, r] = fromInit ? [a, b] : [b, a];
      ct = w.writeMessage(fromHex(m.payload));
      eq(toHex(r.readMessage(ct)), m.payload, `payload ${i}`);
      if (i === hsLen - 1) {
        ra = a.complete();
        rb = b.complete();
        if (v.handshake_hash) eq(toHex(ra.handshakeHash), v.handshake_hash, 'handshake hash');
      }
    } else {
      const [s, r] = fromInit ? [ra, rb] : [rb, ra];
      ct = s.send.encryptWithAd(new Uint8Array(0), fromHex(m.payload));
      eq(toHex(r.receive.decryptWithAd(new Uint8Array(0), ct)), m.payload, `transport ${i}`);
    }
    eq(toHex(ct), m.ciphertext, `message ${i}`);
  });
  return `${v.messages.length} messages`;
}

function interopSession(v: any, crypto: NoiseCrypto) {
  const pattern: NoisePattern = v.protocolName.includes('XXpsk3') ? 'XXpsk3' : 'KK';
  const dev = (name: string) => (interop as any).devices.find((d: any) => d.name === name);
  const iS = NoiseKeyPair.fromPrivateKey(fromHex(dev(v.initiator).x25519Private), crypto);
  const rS = NoiseKeyPair.fromPrivateKey(fromHex(dev(v.responder).x25519Private), crypto);
  const psk = v.pskHex ? {psk: fromHex(v.pskHex)} : {};
  const I = new NoiseHandshake({pattern, initiator: true, prologue: prologue(v.mode), localStatic: iS, remoteStatic: rS.publicKey, ...psk, fixedEphemeral: NoiseKeyPair.fromPrivateKey(fromHex(v.initiatorEphemeralPrivate), crypto), crypto});
  const R = new NoiseHandshake({
    pattern,
    initiator: false,
    prologue: prologue(v.mode),
    localStatic: rS,
    ...(pattern === 'KK' ? {remoteStatic: iS.publicKey} : {}),
    ...psk,
    fixedEphemeral: NoiseKeyPair.fromPrivateKey(fromHex(v.responderEphemeralPrivate), crypto),
    crypto,
  });
  for (const m of v.handshake) {
    const [w, r] = m.from === 'initiator' ? [I, R] : [R, I];
    const msg = w.writeMessage(fromHex(m.payloadHex));
    eq(toHex(msg), m.messageHex, 'handshake message');
    eq(toHex(r.readMessage(msg)), m.payloadHex, 'handshake payload');
  }
  const ir = I.complete();
  const rr = R.complete();
  eq(toHex(ir.handshakeHash), v.handshakeHash, 'handshake hash');
  eq(computeSas(ir.handshakeHash), v.sas, 'SAS');
  eq(computeSas(rr.handshakeHash), v.sas, 'SAS responder');
  const si = new NoiseTransportSession(ir);
  const sr = new NoiseTransportSession(rr);
  let n = 0;
  for (const step of v.transport) {
    const [s, r] = step.from === 'initiator' ? [si, sr] : [sr, si];
    if (step.op === 'rekey') {
      s.rekeySend();
      r.rekeyReceive();
      continue;
    }
    const ad = associatedData(step.header as OuterHeader);
    eq(toHex(ad), step.adHex, 'AD');
    const ct = s.encrypt(ad, fromHex(step.payloadHex));
    eq(toHex(ct), step.ciphertextHex, 'ciphertext');
    eq(toHex(r.decrypt(ad, ct)), step.payloadHex, 'plaintext');
    n++;
  }
  return `${v.handshake.length} handshake + ${n} transport messages`;
}

function failureOf(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    return e instanceof NoiseError ? e.failure : 'OTHER:' + String(e);
  }
  return 'NO_FAILURE';
}

function timeIt(fn: () => void, minMs: number, minIters: number): number {
  fn();
  const t0 = now();
  let n = 0;
  while (n < minIters || now() - t0 < minMs) {
    fn();
    n++;
  }
  return (now() - t0) / n;
}

export function runNoiseGate(providerName: 'noble' | 'hybrid' | 'native-all'): NoiseReport {
  const rows: Row[] = [];
  const numbers: Record<string, number | string> = {};
  let crypto: NoiseCrypto;
  try {
    crypto = makeProvider(providerName);
  } catch (e) {
    rows.push({name: 'load provider', ok: false, detail: String(e)});
    return {provider: providerName, rows, numbers};
  }

  check(rows, 'Hermes: noble randomBytes without a polyfill (expected to fail)', () => {
    try {
      nobleCrypto.randomBytes(32);
      return 'unexpectedly works';
    } catch (e) {
      return 'fails as expected: ' + String(e instanceof Error ? e.message : e).slice(0, 80);
    }
  });
  check(rows, 'provider CSPRNG: 32 bytes, two calls differ', () => {
    const a = crypto.randomBytes(32);
    const b = crypto.randomBytes(32);
    if (a.length !== 32 || toHex(a) === toHex(b)) throw new Error('bad random');
    return 'ok';
  });
  for (const v of (official as any).vectors) check(rows, `official ${v.source} ${v.protocol_name.replace('_25519_ChaChaPoly_SHA256', '')}`, () => officialVector(v, crypto));
  for (const v of (interop as any).sessions) check(rows, `interop ${v.protocolName.includes('XX') ? 'pairing XXpsk3' : 'reconnect KK + rekey'}`, () => interopSession(v, crypto));
  check(rows, 'interop derivations (prologue, IDs, SAS, Ed25519)', () => {
    const j = interop as any;
    eq(toHex(prologue('direct')), j.prologues.direct, 'prologue');
    for (const d of j.devices) {
      eq(toHex(crypto.x25519PublicKey(fromHex(d.x25519Private))), d.x25519Public, 'x25519 public');
      eq(toHex(signingPublicKey(fromHex(d.ed25519Seed))), d.ed25519Public, 'ed25519 public');
      const ids = deviceIds(fromHex(d.x25519Public), fromHex(d.ed25519Public));
      eq(ids.deviceId + ids.fingerprint, d.deviceId + d.fingerprint, 'device id');
    }
    for (const c of j.sas) eq(computeSas(fromHex(c.handshakeHash)), c.sas, 'sas');
    eq(toHex(sign(fromHex(j.signature.seedHex), fromHex(j.signature.messageHex))), j.signature.signatureHex, 'signature');
    if (!verify(fromHex(j.signature.publicHex), fromHex(j.signature.messageHex), fromHex(j.signature.signatureHex))) throw new Error('verify');
    return `${j.devices.length} devices, ${j.sas.length} SAS`;
  });

  // Fail-closed behaviour with this provider: wrong PSK, impostor, tamper, replay, low-order key.
  check(rows, 'negative cases', () => {
    const psk = new Uint8Array(32).fill(7);
    const mobile = NoiseKeyPair.generate(crypto);
    const pc = NoiseKeyPair.generate(crypto);
    const mk = (pin: Uint8Array, local: NoiseKeyPair, initiator: boolean, k: Uint8Array) =>
      new NoiseHandshake({pattern: 'XXpsk3', initiator, prologue: prologue('direct'), localStatic: local, ...(initiator ? {remoteStatic: pin} : {}), psk: k, crypto});
    const wrong = Uint8Array.from(psk);
    wrong[0] ^= 1;
    let m = mk(pc.publicKey, mobile, true, wrong);
    let p = mk(pc.publicKey, pc, false, psk);
    p.readMessage(m.writeMessage(new Uint8Array(0)));
    m.readMessage(p.writeMessage(new Uint8Array(0)));
    eq(failureOf(() => p.readMessage(m.writeMessage(new Uint8Array(0)))), 'DECRYPT_FAILED', 'wrong psk');

    const impostor = NoiseKeyPair.generate(crypto);
    m = mk(pc.publicKey, mobile, true, psk);
    p = mk(pc.publicKey, impostor, false, psk);
    p.readMessage(m.writeMessage(new Uint8Array(0)));
    eq(failureOf(() => m.readMessage(p.writeMessage(new Uint8Array(0)))), 'UNEXPECTED_REMOTE_STATIC', 'impostor');

    const kk = (l: NoiseKeyPair, r: Uint8Array, i: boolean) => new NoiseHandshake({pattern: 'KK', initiator: i, prologue: prologue('relay'), localStatic: l, remoteStatic: r, crypto});
    const resp = kk(pc, mobile.publicKey, false);
    eq(failureOf(() => resp.readMessage(new Uint8Array(48))), 'INVALID_PUBLIC_KEY', 'low-order key');

    const a = kk(mobile, pc.publicKey, true);
    const b = kk(pc, mobile.publicKey, false);
    b.readMessage(a.writeMessage(new Uint8Array(0)));
    a.readMessage(b.writeMessage(new Uint8Array(0)));
    const sa = new NoiseTransportSession(a.complete());
    const sb = new NoiseTransportSession(b.complete());
    const ct = sa.encrypt(new Uint8Array(0), new Uint8Array(100));
    sb.decrypt(new Uint8Array(0), ct);
    eq(failureOf(() => sb.decrypt(new Uint8Array(0), ct)), 'DECRYPT_FAILED', 'replay');
    eq(failureOf(() => sb.decrypt(new Uint8Array(0), sa.encrypt(new Uint8Array(0), new Uint8Array(1)))), 'INVALID_STATE', 'closed after failure');
    return 'wrong PSK, impostor, low-order, replay, fail-closed';
  });

  // Timings: one handshake = both sides in this process (the phone would do only its own half: roughly half the time).
  try {
    const mobile = NoiseKeyPair.generate(crypto);
    const pc = NoiseKeyPair.generate(crypto);
    const psk = new Uint8Array(32).fill(3);
    numbers.pairing_both_sides_ms = +timeIt(() => {
      const m = new NoiseHandshake({pattern: 'XXpsk3', initiator: true, prologue: prologue('direct'), localStatic: mobile, remoteStatic: pc.publicKey, psk, crypto});
      const p = new NoiseHandshake({pattern: 'XXpsk3', initiator: false, prologue: prologue('direct'), localStatic: pc, psk, crypto});
      p.readMessage(m.writeMessage(new Uint8Array(0)));
      m.readMessage(p.writeMessage(new Uint8Array(0)));
      p.readMessage(m.writeMessage(new Uint8Array(100)));
      m.complete();
      p.complete();
    }, 1500, 3).toFixed(1);
    let sa!: NoiseTransportSession, sb!: NoiseTransportSession;
    numbers.reconnect_both_sides_ms = +timeIt(() => {
      const a = new NoiseHandshake({pattern: 'KK', initiator: true, prologue: prologue('relay'), localStatic: mobile, remoteStatic: pc.publicKey, crypto});
      const b = new NoiseHandshake({pattern: 'KK', initiator: false, prologue: prologue('relay'), localStatic: pc, remoteStatic: mobile.publicKey, crypto});
      b.readMessage(a.writeMessage(new Uint8Array(0)));
      a.readMessage(b.writeMessage(new Uint8Array(0)));
      sa = new NoiseTransportSession(a.complete());
      sb = new NoiseTransportSession(b.complete());
    }, 1500, 3).toFixed(1);
    const ad = new Uint8Array(80);
    const big = new Uint8Array(65000).fill(0x61);
    const small = new Uint8Array(200).fill(0x62);
    numbers.encrypt_decrypt_65000B_ms = +timeIt(() => sb.decrypt(ad, sa.encrypt(ad, big)), 1000, 3).toFixed(3);
    numbers.encrypt_decrypt_200B_ms = +timeIt(() => sb.decrypt(ad, sa.encrypt(ad, small)), 500, 20).toFixed(3);
    numbers.throughput_MiBps = +((65000 / 1048576) / ((numbers.encrypt_decrypt_65000B_ms as number) / 1000)).toFixed(1);
  } catch (e) {
    numbers.timing_error = String(e).slice(0, 160);
  }

  const report = {provider: providerName, rows, numbers};
  console.log('NOISE_RESULT ' + JSON.stringify(report));
  return report;
}

export function noiseReportLines(r: NoiseReport): string[] {
  const pass = r.rows.filter(x => x.ok).length;
  return [
    `noise ${r.provider}: ${pass}/${r.rows.length} checks pass`,
    ...r.rows.map(x => `  ${x.ok ? 'PASS' : 'FAIL'} ${x.name}: ${x.detail}`),
    `  numbers ${JSON.stringify(r.numbers)}`,
  ];
}

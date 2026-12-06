// Phase 1A native-crypto gate (roadmap 1A, ADR-003 amendment of 2026-12-04). THROWAWAY measurement code.
// Runs on the phone (Hermes, new architecture). Three backends are compared on the SAME vectors as spike/crypto-check:
//   noble        pure JS baseline (what the spike measured: X25519 67 ms, AEAD 0.4 MiB/s)
//   (react-native-libsodium was dropped: it does not build on Windows and lacks X25519 + IETF ChaCha20-Poly1305; see docs)
//   quickcrypto  react-native-quick-crypto (OpenSSL via Nitro)
// Output is one JSON line "GATE_RESULT {...}" on console.log (adb logcat -s ReactNativeJS) and in the on-screen log.
import {x25519} from '@noble/curves/ed25519.js';
import {chacha20poly1305} from '@noble/ciphers/chacha.js';
import vectors from './vectors.json';

type Row = {name: string; ok: boolean; detail: string};
export type GateReport = {backend: string; rows: Row[]; numbers: Record<string, number | string>};

const now = (): number => (globalThis as any).performance?.now?.() ?? Date.now();
const hex = (s: string) => {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
};
const toHex = (b: Uint8Array | ArrayBuffer) => Array.from(new Uint8Array(b as any), x => x.toString(16).padStart(2, '0')).join('');
const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && toHex(a) === toHex(b);

/** What a Noise implementation needs from a crypto module. */
interface Backend {
  name: string;
  dh(priv: Uint8Array, pub: Uint8Array): Uint8Array;
  /** returns ciphertext || 16-byte tag */
  seal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array): Uint8Array;
  /** throws on a bad tag */
  open(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array;
}

const BASEPOINT = (() => {
  const b = new Uint8Array(32);
  b[0] = 9;
  return b;
})();

const noble: Backend = {
  name: 'noble',
  dh: (p, q) => x25519.scalarMult(p, q),
  seal: (k, n, a, pt) => chacha20poly1305(k, n, a).encrypt(pt),
  open: (k, n, a, ct) => chacha20poly1305(k, n, a).decrypt(ct),
};

function makeQuickCrypto(): Backend {
  // Lazy require so a load failure is reported instead of crashing the app at start-up.
  const qc = require('react-native-quick-crypto');
  const {Ed, createCipheriv, createDecipheriv} = qc;
  const dhEngine = new Ed('x25519', {});
  return {
    name: 'quickcrypto',
    dh: (p, q) => new Uint8Array(dhEngine.getSharedSecret(p, q)),
    seal: (k, n, a, pt) => {
      const c = createCipheriv('chacha20-poly1305', k, n, {authTagLength: 16});
      c.setAAD(a, {plaintextLength: pt.length});
      const body = c.update(pt);
      const fin = c.final();
      const tag = c.getAuthTag();
      const out = new Uint8Array(body.length + fin.length + tag.length);
      out.set(body, 0);
      out.set(fin, body.length);
      out.set(tag, body.length + fin.length);
      return out;
    },
    open: (k, n, a, ct) => {
      const tagStart = ct.length - 16;
      const d = createDecipheriv('chacha20-poly1305', k, n, {authTagLength: 16});
      d.setAAD(a, {plaintextLength: tagStart});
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

function correctness(be: Backend, rows: Row[]) {
  const add = (name: string, fn: () => string | true) => {
    try {
      const r = fn();
      rows.push({name, ok: r === true, detail: r === true ? 'ok' : r});
    } catch (e) {
      rows.push({name, ok: false, detail: 'threw: ' + String(e)});
    }
  };

  add('X25519 RFC 7748 §5.2', () => {
    const out = be.dh(
      hex('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'),
      hex('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'),
    );
    return toHex(out) === 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552' || `got ${toHex(out)}`;
  });
  add('X25519 RFC 7748 §6.1 (public key via base point, shared secret both ways)', () => {
    const aPriv = hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const bPriv = hex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
    const aPub = be.dh(aPriv, BASEPOINT);
    const bPub = be.dh(bPriv, BASEPOINT);
    if (toHex(aPub) !== '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a') return `alice pub ${toHex(aPub)}`;
    if (toHex(bPub) !== 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f') return `bob pub ${toHex(bPub)}`;
    const want = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
    const s1 = toHex(be.dh(aPriv, bPub));
    const s2 = toHex(be.dh(bPriv, aPub));
    return (s1 === want && s2 === want) || `shared ${s1} / ${s2}`;
  });
  add('ChaCha20-Poly1305 RFC 8439 §2.8.2', () => {
    const key = hex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
    const nonce = hex('070000004041424344454647');
    const aad = hex('50515253c0c1c2c3c4c5c6c7');
    const pt = Uint8Array.from(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
      c => c.charCodeAt(0),
    );
    const ct = be.seal(key, nonce, aad, pt);
    if (toHex(ct.subarray(0, 16)) !== 'd31a8d34648e60db7b86afbc53ef7ec2') return 'ct head mismatch';
    if (toHex(ct.subarray(ct.length - 16)) !== '1ae10b594f09e26a7e902ecbd0600691') return 'tag mismatch';
    return same(be.open(key, nonce, aad, ct), pt) || 'decrypt mismatch';
  });

  add(`X25519 vectors (${vectors.x25519.length} from crypto-check)`, () => {
    for (let i = 0; i < vectors.x25519.length; i++) {
      const v = vectors.x25519[i];
      const got = toHex(be.dh(hex(v.priv), hex(v.peerPub)));
      if (got !== v.shared) return `case ${i}: got ${got}`;
    }
    return true;
  });
  add(`ChaCha20-Poly1305 vectors (${vectors.aead.length}): encrypt equal, decrypt back, tamper rejected`, () => {
    let tampered = 0;
    for (let i = 0; i < vectors.aead.length; i++) {
      const v = vectors.aead[i];
      const key = hex(v.key), nonce = hex(v.nonce), aad = hex(v.aad), pt = hex(v.pt), ct = hex(v.ct);
      if (toHex(be.seal(key, nonce, aad, pt)) !== v.ct) return `case ${i}: encrypt mismatch`;
      if (toHex(be.open(key, nonce, aad, ct)) !== v.pt) return `case ${i}: decrypt mismatch`;
      const bad = ct.slice();
      bad[bad.length - 1] ^= 1; // flip a tag bit
      let rejected = false;
      try {
        be.open(key, nonce, aad, bad);
      } catch {
        rejected = true;
      }
      if (!rejected) return `case ${i}: tampered tag accepted`;
      tampered++;
    }
    return tampered === vectors.aead.length || 'tamper count';
  });
  add('AAD binding: wrong AAD rejected', () => {
    const key = new Uint8Array(32).fill(3), nonce = new Uint8Array(12);
    const ct = be.seal(key, nonce, new Uint8Array([1, 2, 3]), new Uint8Array([9, 9, 9]));
    try {
      be.open(key, nonce, new Uint8Array([1, 2, 4]), ct);
      return 'wrong AAD accepted';
    } catch {
      return true;
    }
  });
}

/** Run `fn` until at least minMs and minIters have passed; return mean ms per call. */
function timeIt(fn: () => void, minMs: number, minIters: number): number {
  fn(); // warm-up (JIT-less Hermes still warms caches / lazy init)
  const t0 = now();
  let n = 0;
  while (n < minIters || now() - t0 < minMs) {
    fn();
    n++;
  }
  return (now() - t0) / n;
}

function measure(be: Backend, numbers: Record<string, number | string>) {
  const priv = hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
  const pub = hex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
  numbers.x25519_ms = +timeIt(() => be.dh(priv, pub), 800, 10).toFixed(3);
  const key = new Uint8Array(32).fill(1), nonce = new Uint8Array(12), aad = new Uint8Array(40);
  for (const kib of [1, 16, 64, 256]) {
    const data = new Uint8Array(kib * 1024).fill(0x5a);
    const sealed = be.seal(key, nonce, aad, data);
    const encMs = timeIt(() => be.seal(key, nonce, aad, data), 800, 3);
    const decMs = timeIt(() => be.open(key, nonce, aad, sealed), 800, 3);
    numbers[`seal_${kib}KiB_ms`] = +encMs.toFixed(3);
    numbers[`open_${kib}KiB_ms`] = +decMs.toFixed(3);
    numbers[`seal_${kib}KiB_MiBps`] = +(kib / 1024 / (encMs / 1000)).toFixed(1);
    numbers[`open_${kib}KiB_MiBps`] = +(kib / 1024 / (decMs / 1000)).toFixed(1);
  }
}

/** Extra primitives Noise/ADR-009 may need from quick-crypto: hashes, HKDF, Ed25519. Availability only; no decision here. */
function probeQuickCryptoExtras(rows: Row[], numbers: Record<string, number | string>) {
  const qc = require('react-native-quick-crypto');
  const add = (name: string, fn: () => string | true) => {
    try {
      const r = fn();
      rows.push({name, ok: r === true, detail: r === true ? 'ok' : r});
    } catch (e) {
      rows.push({name, ok: false, detail: 'threw: ' + String(e)});
    }
  };
  const abc = Uint8Array.from('abc', c => c.charCodeAt(0));
  // RFC 7693 Appendix A / B known answers for "abc"
  add('BLAKE2s-256("abc")', () => {
    const h = toHex(qc.createHash('blake2s256').update(abc).digest());
    return h === '508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982' || `got ${h}`;
  });
  add('BLAKE2b-512("abc")', () => {
    const h = toHex(qc.createHash('blake2b512').update(abc).digest());
    return (
      h === 'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923' ||
      `got ${h}`
    );
  });
  add('SHA-256("abc")', () => {
    const h = toHex(qc.createHash('sha256').update(abc).digest());
    return h === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' || `got ${h}`;
  });
  add('HMAC-SHA256 RFC 4231 case 2', () => {
    const key = Uint8Array.from('Jefe', c => c.charCodeAt(0));
    const msg = Uint8Array.from('what do ya want for nothing?', c => c.charCodeAt(0));
    const h = toHex(qc.createHmac('sha256', key).update(msg).digest());
    return h === '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843' || `got ${h}`;
  });
  add('Ed25519 RFC 8032 test 1 (sign empty message, verify)', () => {
    const seed = hex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
    const der = new Uint8Array(48);
    der.set(hex('302e020100300506032b657004220420'), 0);
    der.set(seed, 16);
    const priv = qc.createPrivateKey({key: qc.Buffer.from(der), format: 'der', type: 'pkcs8'});
    const pubKey = qc.createPublicKey(priv);
    const sig = toHex(qc.sign(null, qc.Buffer.alloc(0), priv));
    const want =
      'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';
    if (sig !== want) return `sig ${sig}`;
    return qc.verify(null, qc.Buffer.alloc(0), pubKey, qc.Buffer.from(hex(want))) === true || 'verify false';
  });
  numbers.randomBytesOk = (() => {
    try {
      return qc.randomBytes(32).length === 32 ? 'yes' : 'no';
    } catch (e) {
      return 'threw ' + String(e);
    }
  })();
}

/** Facts about the Hermes runtime that the TypeScript protocol codec relies on (Phase 1A). */
function runtimeFacts(rows: Row[], numbers: Record<string, number | string>) {
  const g = globalThis as any;
  numbers.hermes = String(!!g.HermesInternal);
  numbers.hasTextEncoder = typeof g.TextEncoder;
  numbers.hasTextDecoder = typeof g.TextDecoder;
  numbers.hasBigInt = typeof g.BigInt;
  try {
    const enc = new g.TextEncoder().encode('é€😀');
    numbers.textEncoderBytes = Array.from(enc as Uint8Array).join(',');
    const ok = new g.TextDecoder('utf-8', {fatal: true}).decode(enc) === 'é€😀';
    rows.push({name: 'TextDecoder fatal: valid UTF-8 round-trips', ok, detail: ok ? 'ok' : 'mismatch'});
  } catch (e) {
    rows.push({name: 'TextDecoder fatal: valid UTF-8 round-trips', ok: false, detail: 'threw: ' + String(e)});
  }
  for (const [name, bytes] of [
    ['lone 0xFF', [0xff]],
    ['truncated 2-byte sequence', [0xc3]],
    ['overlong encoding of "/"', [0xc0, 0xaf]],
    ['UTF-8 encoded surrogate U+D800', [0xed, 0xa0, 0x80]],
  ] as [string, number[]][]) {
    try {
      const out = new g.TextDecoder('utf-8', {fatal: true}).decode(Uint8Array.from(bytes));
      rows.push({name: `TextDecoder fatal rejects ${name}`, ok: false, detail: 'accepted: ' + JSON.stringify(out)});
    } catch {
      rows.push({name: `TextDecoder fatal rejects ${name}`, ok: true, detail: 'threw as required'});
    }
  }
  try {
    const dec = new g.TextDecoder('utf-8', {fatal: true}).decode(Uint8Array.from([0xef, 0xbb, 0xbf, 0x41]));
    numbers.bomHandling = JSON.stringify(dec); // "A" = BOM stripped, "﻿A" = BOM kept
  } catch (e) {
    numbers.bomHandling = 'threw ' + String(e);
  }
  let parsed = '';
  try {
    parsed = JSON.stringify(JSON.parse('{"a":1,"a":2,"n":1e2,"f":1.0}'));
  } catch (e) {
    parsed = 'threw ' + String(e);
  }
  numbers.jsonParseDupAndExp = parsed; // documents JSON.parse behaviour (duplicate keys: last wins; 1e2 -> 100)
}

export function runGate(which: 'noble' | 'quickcrypto'): GateReport {
  const rows: Row[] = [];
  const numbers: Record<string, number | string> = {};
  let be: Backend;
  try {
    be = which === 'noble' ? noble : makeQuickCrypto();
  } catch (e) {
    rows.push({name: `load ${which}`, ok: false, detail: String(e)});
    return {backend: which, rows, numbers};
  }
  rows.push({name: `load ${which}`, ok: true, detail: 'ok'});
  if (which === 'noble') runtimeFacts(rows, numbers);
  correctness(be, rows);
  try {
    measure(be, numbers);
  } catch (e) {
    rows.push({name: 'measure', ok: false, detail: String(e)});
  }
  if (which === 'quickcrypto') {
    try {
      probeQuickCryptoExtras(rows, numbers);
    } catch (e) {
      rows.push({name: 'extras', ok: false, detail: String(e)});
    }
  }
  return {backend: which, rows, numbers};
}

export function reportLines(r: GateReport): string[] {
  const out = r.rows.map(x => `gate[${r.backend}] ${x.ok ? 'PASS' : 'FAIL'} ${x.name}: ${x.detail}`);
  out.push(`gate[${r.backend}] numbers ${JSON.stringify(r.numbers)}`);
  // one machine-readable line for adb logcat
  console.log('GATE_RESULT ' + JSON.stringify(r));
  return out;
}

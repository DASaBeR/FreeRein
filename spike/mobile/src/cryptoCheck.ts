// Spike crypto feasibility check (roadmap Phase 0.5, row 13).
// Verifies that X25519 and ChaCha20-Poly1305 run correctly on the device's JS engine (Hermes)
// against RFC test vectors, and measures speed. Cross-language Noise vectors are Phase 1 work.
import {x25519} from '@noble/curves/ed25519.js';
import {chacha20poly1305} from '@noble/ciphers/chacha.js';

const hex = (s: string) => {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
};
const toHex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const now = (): number => (globalThis as any).performance?.now?.() ?? Date.now();
// ASCII-only helpers (avoid depending on TextEncoder/TextDecoder availability in Hermes)
const ascii = (s: string) => Uint8Array.from(s, c => c.charCodeAt(0));
const fromAscii = (b: Uint8Array) => String.fromCharCode(...b);

export type CheckResult = {name: string; ok: boolean; detail: string};

export function runCryptoCheck(): CheckResult[] {
  const results: CheckResult[] = [];
  const check = (name: string, fn: () => string | true) => {
    try {
      const r = fn();
      results.push({name, ok: r === true, detail: r === true ? 'ok' : r});
    } catch (e) {
      results.push({name, ok: false, detail: String(e)});
    }
  };

  // RFC 7748 §5.2, first vector
  check('X25519 RFC 7748 §5.2', () => {
    const out = x25519.scalarMult(
      hex('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'),
      hex('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'),
    );
    const want = 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552';
    return toHex(out) === want || `got ${toHex(out)}`;
  });

  // RFC 7748 §6.1 Diffie-Hellman
  check('X25519 RFC 7748 §6.1 DH', () => {
    const alicePriv = hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const bobPriv = hex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
    const alicePub = x25519.getPublicKey(alicePriv);
    const bobPub = x25519.getPublicKey(bobPriv);
    if (toHex(alicePub) !== '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a') return `alice pub ${toHex(alicePub)}`;
    if (toHex(bobPub) !== 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f') return `bob pub ${toHex(bobPub)}`;
    const s1 = toHex(x25519.getSharedSecret(alicePriv, bobPub));
    const s2 = toHex(x25519.getSharedSecret(bobPriv, alicePub));
    const want = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
    return (s1 === want && s2 === want) || `shared ${s1} / ${s2}`;
  });

  // RFC 8439 §2.8.2 AEAD
  check('ChaCha20-Poly1305 RFC 8439 §2.8.2', () => {
    const key = hex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
    const nonce = hex('070000004041424344454647');
    const aad = hex('50515253c0c1c2c3c4c5c6c7');
    const pt = ascii(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
    );
    const ct = chacha20poly1305(key, nonce, aad).encrypt(pt);
    const tag = toHex(ct.slice(ct.length - 16));
    const head = toHex(ct.slice(0, 16));
    if (head !== 'd31a8d34648e60db7b86afbc53ef7ec2') return `ct head ${head}`;
    if (tag !== '1ae10b594f09e26a7e902ecbd0600691') return `tag ${tag}`;
    const back = chacha20poly1305(key, nonce, aad).decrypt(ct);
    return fromAscii(back) === fromAscii(pt) || 'decrypt mismatch';
  });

  check('ChaCha20-Poly1305 tamper rejected', () => {
    const key = new Uint8Array(32).fill(7);
    const nonce = new Uint8Array(12);
    const ct = chacha20poly1305(key, nonce).encrypt(new Uint8Array([1, 2, 3]));
    ct[0] ^= 1;
    try {
      chacha20poly1305(key, nonce).decrypt(ct);
      return 'tampered ciphertext accepted';
    } catch {
      return true;
    }
  });

  // Performance (informational; marked ok if it runs)
  check('Speed: X25519', () => {
    const priv = hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const pub = hex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
    const n = 50;
    const t0 = now();
    for (let i = 0; i < n; i++) x25519.getSharedSecret(priv, pub);
    const ms = (now() - t0) / n;
    results.push({name: 'X25519 per op', ok: true, detail: `${ms.toFixed(2)} ms`});
    return true;
  });

  check('Speed: ChaCha20-Poly1305 1 MiB', () => {
    const key = new Uint8Array(32).fill(1);
    const data = new Uint8Array(1024 * 1024);
    const t0 = now();
    const ct = chacha20poly1305(key, new Uint8Array(12)).encrypt(data);
    const ms = now() - t0;
    results.push({name: 'AEAD throughput', ok: ct.length === data.length + 16, detail: `${(1000 / ms).toFixed(1)} MiB/s (${ms.toFixed(0)} ms/MiB)`});
    return true;
  });

  return results.filter(r => !r.name.startsWith('Speed:'));
}

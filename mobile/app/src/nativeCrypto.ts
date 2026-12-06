import type {NoiseCrypto} from '@freerein/connectivity';

/* eslint-disable @typescript-eslint/no-explicit-any */
const fromHex = (s: string) => {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substring(i * 2, i * 2 + 2), 16);
  return out;
};

const X_PKCS8 = fromHex('302e020100300506032b656e04220420');
const X_SPKI = fromHex('302a300506032b656e032100');

function cat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const o = new Uint8Array(a.length + b.length);
  o.set(a, 0);
  o.set(b, a.length);
  return o;
}

/**
 * Production native NoiseCrypto provider backed by `react-native-quick-crypto` OpenSSL
 * (verified 9/9 conformance on Redmi 9T: 13.6 ms XXpsk3, 12.5 ms KK, 61.7 MiB/s).
 */
export function createNativeNoiseCrypto(): NoiseCrypto {
  const qc = require('react-native-quick-crypto');
  const priv = (raw: Uint8Array) =>
    qc.createPrivateKey({key: qc.Buffer.from(cat(X_PKCS8, raw)), format: 'der', type: 'pkcs8'});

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
      if (ct.length < 16) throw new Error('short ciphertext');
      const tagStart = ct.length - 16;
      const d = qc.createDecipheriv('chacha20-poly1305', k, n, {authTagLength: 16});
      d.setAAD(ad, {plaintextLength: tagStart});
      d.setAuthTag(ct.subarray(tagStart));
      const body = d.update(ct.subarray(0, tagStart));
      const fin = d.final();
      const out = new Uint8Array(body.length + fin.length);
      out.set(body, 0);
      out.set(fin, body.length);
      return out;
    },
    x25519PublicKey: raw =>
      new Uint8Array(qc.createPublicKey(priv(raw)).export({format: 'der', type: 'spki'})).slice(-32),
    x25519: (raw, pub) => {
      const out = new Uint8Array(
        qc.diffieHellman({
          privateKey: priv(raw),
          publicKey: qc.createPublicKey({key: qc.Buffer.from(cat(X_SPKI, pub)), format: 'der', type: 'spki'}),
        }),
      );
      if (out.every(b => b === 0)) throw new Error('zero shared secret');
      return out;
    },
    sha256: d => new Uint8Array(qc.createHash('sha256').update(d).digest()),
    hmacSha256: (k, d) => new Uint8Array(qc.createHmac('sha256', k).update(d).digest()),
    randomBytes: n => new Uint8Array(qc.randomBytes(n)),
  };
}


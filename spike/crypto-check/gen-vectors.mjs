// Generates random X25519 / ChaCha20-Poly1305 cases with the SAME library the phone runs (@noble, on Hermes),
// and cross-checks each case with Node's built-in OpenSSL. Output: vectors.json, verified by Program.cs (.NET).
// Run from this folder:  node gen-vectors.mjs
import {createHash, createCipheriv, diffieHellman, createPrivateKey, createPublicKey} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {x25519} from '../mobile/node_modules/@noble/curves/ed25519.js';
import {chacha20poly1305} from '../mobile/node_modules/@noble/ciphers/chacha.js';

let ctr = 0; // deterministic PRNG so the vectors are reproducible
const rnd = n => { const out = []; while (out.length < n) out.push(...createHash('sha256').update('freerein-spike-' + ctr++).digest()); return Uint8Array.from(out.slice(0, n)); };
const hex = b => Buffer.from(b).toString('hex');

const x = [];
for (let i = 0; i < 100; i++) {
  const a = rnd(32), b = rnd(32);
  const bPub = x25519.getPublicKey(b);
  const shared = x25519.getSharedSecret(a, bPub);
  // OpenSSL cross-check
  const der = (k, pub) => Buffer.concat([Buffer.from(pub ? '302a300506032b656e032100' : '302e020100300506032b656e04220420', 'hex'), Buffer.from(k)]);
  const osl = diffieHellman({privateKey: createPrivateKey({key: der(a, false), format: 'der', type: 'pkcs8'}), publicKey: createPublicKey({key: der(bPub, true), format: 'der', type: 'spki'})});
  if (hex(osl) !== hex(shared)) throw new Error('noble != OpenSSL X25519 at case ' + i);
  x.push({priv: hex(a), peerPub: hex(bPub), shared: hex(shared)});
}

const aead = [];
const sizes = [0, 1, 15, 16, 17, 63, 64, 65, 255, 1000, 4096, 65536];
for (const size of sizes) for (let r = 0; r < 4; r++) {
  const key = rnd(32), nonce = rnd(12), aad = rnd(r * 5), pt = rnd(size);
  const out = chacha20poly1305(key, nonce, aad).encrypt(pt); // ciphertext || 16-byte tag
  const c = createCipheriv('chacha20-poly1305', key, nonce, {authTagLength: 16}); c.setAAD(aad, {plaintextLength: size});
  const osl = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
  if (hex(osl) !== hex(out)) throw new Error('noble != OpenSSL AEAD at size ' + size);
  aead.push({key: hex(key), nonce: hex(nonce), aad: hex(aad), pt: hex(pt), ct: hex(out)});
}
writeFileSync('vectors.json', JSON.stringify({generatedBy: '@noble (Hermes library) + OpenSSL cross-check', x25519: x, aead}));
console.log(`wrote vectors.json: ${x.length} X25519 cases, ${aead.length} AEAD cases (noble == OpenSSL for all)`);

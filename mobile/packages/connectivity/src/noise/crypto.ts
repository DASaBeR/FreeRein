import {chacha20poly1305} from '@noble/ciphers/chacha.js';
import {x25519} from '@noble/curves/ed25519.js';
import {hmac} from '@noble/hashes/hmac.js';
import {sha256} from '@noble/hashes/sha2.js';
import {randomBytes} from '@noble/hashes/utils.js';

/**
 * The primitives the Noise suite `25519_ChaChaPoly_SHA256` needs. The default is pure JavaScript (@noble), for Node and tests.
 * **On the phone** the app passes the "native-all" provider: every primitive from react-native-quick-crypto (decision of
 * 2026-12-04; measured on the device: handshake about 45x and AEAD about 300x faster than @noble). Hermes has no
 * `crypto.getRandomValues`, so `nobleCrypto.randomBytes` throws there: a phone provider must always take randomness from a native
 * CSPRNG, also when it falls back to @noble for the other primitives. Any provider must pass the official and interop vectors
 * (test/noise.test.ts runs them on every provider; spike/mobile/src/noiseGate/run.ts is the on-device runner).
 */
export interface NoiseCrypto {
  /** X25519 public key from a 32-byte private key. */
  x25519PublicKey(privateKey: Uint8Array): Uint8Array;
  /** X25519 shared secret. Must throw when the result would be all zeros (low-order peer key). */
  x25519(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array;
  /** ChaCha20-Poly1305 (RFC 8439). Returns ciphertext || 16-byte tag. */
  aeadEncrypt(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, plaintext: Uint8Array): Uint8Array;
  /** ChaCha20-Poly1305 open. Must throw when the tag does not verify. */
  aeadDecrypt(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, ciphertext: Uint8Array): Uint8Array;
  sha256(data: Uint8Array): Uint8Array;
  hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array;
  randomBytes(length: number): Uint8Array;
}

const isAllZero = (b: Uint8Array): boolean => {
  let acc = 0;
  for (let i = 0; i < b.length; i++) acc |= b[i]!;
  return acc === 0;
};

/** Pure-JavaScript provider (@noble 2.4). Correct everywhere; slow on the phone for bulk AEAD and DH (1A gate figures). */
export const nobleCrypto: NoiseCrypto = {
  x25519PublicKey: (priv) => x25519.getPublicKey(priv),
  x25519: (priv, pub) => {
    // noble rejects low-order inputs itself; the explicit check keeps the contract independent of the library default.
    const out = x25519.getSharedSecret(priv, pub);
    if (isAllZero(out)) throw new Error('all-zero Diffie-Hellman result');
    return out;
  },
  aeadEncrypt: (key, nonce, ad, pt) => chacha20poly1305(key, nonce, ad).encrypt(pt),
  aeadDecrypt: (key, nonce, ad, ct) => chacha20poly1305(key, nonce, ad).decrypt(ct),
  sha256: (data) => sha256(data),
  hmacSha256: (key, data) => hmac(sha256, key, data),
  randomBytes: (n) => randomBytes(n),
};

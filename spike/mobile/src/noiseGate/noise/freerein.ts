// FreeRein's use of Noise (protocol doc section 3) and the device identity derivations (pairing doc section 1).
import {ed25519} from '@noble/curves/ed25519.js';
import {hkdf} from '@noble/hashes/hkdf.js';
import {sha256} from '@noble/hashes/sha2.js';

export type NoiseMode = 'direct' | 'relay';

const ascii = (s: string): Uint8Array => Uint8Array.from(s, (c) => c.charCodeAt(0));

/** Prologue: ASCII("FreeRein/1") || 0x00 || ASCII(mode). */
export function prologue(mode: NoiseMode): Uint8Array {
  if (mode !== 'direct' && mode !== 'relay') throw new Error('unknown mode');
  const a = ascii('FreeRein/1');
  const b = ascii(mode);
  const out = new Uint8Array(a.length + 1 + b.length);
  out.set(a, 0);
  out.set(b, a.length + 1);
  return out;
}

export const SAS_DIGITS = 6;

/** SAS: HKDF-SHA256(IKM = h, salt = empty, info = "FreeRein-SAS/1", L = 8) as a big-endian u64, mod 10^6, 6 digits. */
export function computeSas(handshakeHash: Uint8Array): string {
  if (handshakeHash.length !== 32) throw new Error('the handshake hash is 32 bytes');
  const okm = hkdf(sha256, handshakeHash, new Uint8Array(0), ascii('FreeRein-SAS/1'), 8);
  const value = new DataView(okm.buffer, okm.byteOffset, 8).getBigUint64(0, false) % 1_000_000n;
  return value.toString().padStart(SAS_DIGITS, '0');
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 base32, uppercase, no padding. */
export function base32(data: Uint8Array): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of data) {
    buffer = ((buffer << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(buffer << (5 - bits)) & 31];
  return out;
}

/** Device ID (26 base32 characters) and fingerprint (XXXX-XXXX-XXXX-XXXX-XXXX, uppercase hex) from the two public keys. */
export function deviceIds(staticPublicKey: Uint8Array, signingPublicKey: Uint8Array): {deviceId: string; fingerprint: string} {
  if (staticPublicKey.length !== 32 || signingPublicKey.length !== 32) throw new Error('public keys are 32 bytes');
  const label = ascii('FreeRein-DeviceId/1');
  const input = new Uint8Array(label.length + 64);
  input.set(label, 0);
  input.set(staticPublicKey, label.length);
  input.set(signingPublicKey, label.length + 32);
  const digest = sha256(input);
  const hex = Array.from(digest.subarray(0, 10), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  return {deviceId: base32(digest).slice(0, 26), fingerprint: [0, 4, 8, 12, 16].map((i) => hex.slice(i, i + 4)).join('-')};
}

/** Ed25519 public key from a 32-byte seed. */
export const signingPublicKey = (seed: Uint8Array): Uint8Array => ed25519.getPublicKey(seed);

/** Ed25519 signature (RFC 8032). */
export const sign = (seed: Uint8Array, data: Uint8Array): Uint8Array => ed25519.sign(data, seed);

/** Ed25519 verification. Returns false on any malformed input. */
export function verify(publicKey: Uint8Array, data: Uint8Array, signature: Uint8Array): boolean {
  try {
    return ed25519.verify(signature, data, publicKey);
  } catch {
    return false;
  }
}

import {MAJOR_VERSION} from './constants';
import {ProtocolErrorCode, type Result, fail, ok} from './errors';
import {isValidIdentifier} from './header';
import {deviceIds, sign, verify} from './noise/freerein';

const PAIRING_URI_PREFIX = 'freerein://pair?';
const MAX_URI_LENGTH = 2048;
const MAX_LAN_ENDPOINTS = 8;
const PAIR_SIGN_DOMAIN = asciiBytes('FreeRein-Pair/1');
const MAX_MSG3_BYTES = 512;
const MAX_DEVICE_NAME_BYTES = 64;
const MAX_PLATFORM_LENGTH = 32;

const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64URL_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64URL_ALPHABET.length; i++) {
    table[B64URL_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

export interface PairingQrPayload {
  readonly version: number;
  readonly pcDeviceId: string;
  readonly pcStaticPublicKey: Uint8Array;
  readonly pcSigningPublicKey: Uint8Array;
  readonly psk: Uint8Array;
  readonly expiresAtUnixSeconds: number;
  readonly lanEndpoints: readonly string[];
  readonly relayUrl?: string;
  readonly rendezvousId?: string;
  /** `rp`: SPKI pin (`sha256/<base64>`) of a Relay with a self-signed certificate (remote access plan 10B). */
  readonly relaySpkiPin?: string;
  /** `ri`: single-use invite that lets this phone enroll with the PC's Relay. A secret: never log it. */
  readonly relayInvite?: string;
}

const SPKI_PIN_PATTERN = /^sha256\/[A-Za-z0-9+/]{43}=$/;

/** True for a `sha256/<base64 of 32 bytes>` leaf SPKI pin, the format the Relay installer prints. */
export function isValidSpkiPin(pin: string): boolean {
  return SPKI_PIN_PATTERN.test(pin);
}

export interface PairStatement {
  readonly version: number;
  readonly deviceA: string;
  readonly deviceB: string;
  readonly handshakeHash: Uint8Array;
  readonly issuedAtUnixSeconds: number;
}

export interface PairingMessage3Payload {
  readonly deviceName: string;
  readonly signingPublicKey: Uint8Array;
  readonly platform: string;
}

/** Encodes bytes to unpadded RFC 4648 base64url (no Buffer/atob dependency). */
export function encodeBase64Url(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  while (i + 3 <= bytes.length) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63]! +
      B64URL_ALPHABET[(n >>> 12) & 63]! +
      B64URL_ALPHABET[(n >>> 6) & 63]! +
      B64URL_ALPHABET[n & 63]!;
    i += 3;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out += B64URL_ALPHABET[(n >>> 18) & 63]! + B64URL_ALPHABET[(n >>> 12) & 63]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63]! +
      B64URL_ALPHABET[(n >>> 12) & 63]! +
      B64URL_ALPHABET[(n >>> 6) & 63]!;
  }
  return out;
}

/** Strictly decodes unpadded RFC 4648 base64url of exact byte length. */
export function decodeBase64Url(encoded: string, expectedLength: number): Uint8Array | null {
  if (!encoded || encoded.length % 4 === 1) {
    return null;
  }
  const vals = new Uint8Array(encoded.length);
  for (let i = 0; i < encoded.length; i++) {
    const code = encoded.charCodeAt(i);
    if (code >= 128 || B64URL_LOOKUP[code]! < 0) {
      return null;
    }
    vals[i] = B64URL_LOOKUP[code]!;
  }
  const outLen = Math.floor((encoded.length * 3) / 4);
  if (outLen !== expectedLength) {
    return null;
  }
  const out = new Uint8Array(outLen);
  let oi = 0;
  let i = 0;
  while (i + 4 <= vals.length) {
    const n = (vals[i]! << 18) | (vals[i + 1]! << 12) | (vals[i + 2]! << 6) | vals[i + 3]!;
    out[oi++] = (n >>> 16) & 0xff;
    out[oi++] = (n >>> 8) & 0xff;
    out[oi++] = n & 0xff;
    i += 4;
  }
  const rem = vals.length - i;
  if (rem === 2) {
    const n = (vals[i]! << 18) | (vals[i + 1]! << 12);
    out[oi++] = (n >>> 16) & 0xff;
  } else if (rem === 3) {
    const n = (vals[i]! << 18) | (vals[i + 1]! << 12) | (vals[i + 2]! << 6);
    out[oi++] = (n >>> 16) & 0xff;
    out[oi++] = (n >>> 8) & 0xff;
  }
  if (encodeBase64Url(out) !== encoded) {
    return null;
  }
  return out;
}

const WEB_PAIR_LINK = /^https:\/\/([A-Za-z0-9.-]+(?::\d{1,5})?)\/pair#([^#\s]+)$/;

/**
 * A pairing link in either form: the app form `freerein://pair?<query>` or the web form
 * `https://<server>/pair#<query>` (remote access plan 11). The web form opens the browser app from a phone's camera; the
 * fragment never reaches the server. Returns the app form, or `null` when the text is neither.
 */
export function normalizePairingLink(text: string): string | null {
  const trimmed = text.trim();
  if (trimmed.startsWith(PAIRING_URI_PREFIX)) {
    return trimmed;
  }
  const web = WEB_PAIR_LINK.exec(trimmed);
  return web ? PAIRING_URI_PREFIX + web[2] : null;
}

/** The host (and port) a web-form pairing link was issued for, or `null` for the app form / invalid links. */
export function webPairingLinkHost(text: string): string | null {
  return WEB_PAIR_LINK.exec(text.trim())?.[1]?.toLowerCase() ?? null;
}

/** Strictly parses a pairing QR (pairing doc section 3.1), in the app form or the web form (see {@link normalizePairingLink}). */
export function parsePairingUri(
  link: string,
  nowUnixSeconds: number = Math.floor(Date.now() / 1000),
): Result<PairingQrPayload> {
  const uri = link && link.length <= MAX_URI_LENGTH ? normalizePairingLink(link) : null;
  if (!uri || uri.length > MAX_URI_LENGTH) {
    return fail(ProtocolErrorCode.MalformedFrame, 'invalid pairing URI');
  }
  const query = uri.slice(PAIRING_URI_PREFIX.length);
  if (!query) {
    return fail(ProtocolErrorCode.MalformedFrame, 'empty pairing URI query');
  }

  const fields = new Map<string, string>();
  for (const part of query.split('&')) {
    const eq = part.indexOf('=');
    if (eq <= 0 || eq === part.length - 1) {
      return fail(ProtocolErrorCode.MalformedFrame, 'malformed pairing URI parameter');
    }
    const key = part.slice(0, eq);
    const val = part.slice(eq + 1);
    if (fields.has(key)) {
      return fail(ProtocolErrorCode.MalformedFrame, 'duplicate pairing URI parameter');
    }
    fields.set(key, val);
  }

  const vRaw = fields.get('v');
  if (!vRaw || !/^\d+$/.test(vRaw)) {
    return fail(ProtocolErrorCode.MalformedFrame, 'missing or invalid pairing URI version');
  }
  const version = Number(vRaw);
  if (version !== MAJOR_VERSION) {
    return fail(ProtocolErrorCode.ProtocolVersion, 'unsupported pairing URI version');
  }

  const pcId = fields.get('pc');
  const pkRaw = fields.get('pk');
  const skRaw = fields.get('sk');
  const sRaw = fields.get('s');
  const expRaw = fields.get('exp');
  if (!pcId || !pkRaw || !skRaw || !sRaw || !expRaw) {
    return fail(ProtocolErrorCode.MalformedFrame, 'missing required pairing URI parameter');
  }

  if (!/^\d+$/.test(expRaw)) {
    return fail(ProtocolErrorCode.MalformedFrame, 'invalid pairing expiry');
  }
  const exp = Number(expRaw);
  if (!Number.isSafeInteger(exp) || exp <= nowUnixSeconds) {
    return fail(ProtocolErrorCode.PairingExpired, 'pairing QR code has expired');
  }

  const pk = decodeBase64Url(pkRaw, 32);
  const sk = decodeBase64Url(skRaw, 32);
  const s = decodeBase64Url(sRaw, 32);
  if (!pk || !sk || !s) {
    return fail(ProtocolErrorCode.MalformedFrame, 'invalid key or secret encoding in pairing URI');
  }

  const expected = deviceIds(pk, sk);
  if (pcId !== expected.deviceId) {
    s.fill(0);
    return fail(ProtocolErrorCode.AuthFailed, 'pairing URI device ID does not match public keys');
  }

  const lanEndpoints: string[] = [];
  const lanRaw = fields.get('lan');
  if (lanRaw !== undefined) {
    let decodedLan: string;
    try {
      decodedLan = decodeURIComponent(lanRaw);
    } catch {
      s.fill(0);
      return fail(ProtocolErrorCode.MalformedFrame, 'invalid LAN endpoint encoding');
    }
    const parts = decodedLan.split(',');
    if (parts.length === 0 || parts.length > MAX_LAN_ENDPOINTS) {
      s.fill(0);
      return fail(ProtocolErrorCode.MalformedFrame, 'invalid LAN endpoint list');
    }
    for (const ep of parts) {
      if (!isValidHostPort(ep)) {
        s.fill(0);
        return fail(ProtocolErrorCode.MalformedFrame, 'invalid LAN host:port');
      }
      lanEndpoints.push(ep);
    }
  }

  const relayRaw = fields.get('relay');
  const rvRaw = fields.get('rv');
  if ((relayRaw !== undefined) !== (rvRaw !== undefined)) {
    s.fill(0);
    return fail(ProtocolErrorCode.MalformedFrame, 'relay and rv must appear together');
  }

  let relayUrl: string | undefined;
  let rendezvousId: string | undefined;
  if (relayRaw !== undefined && rvRaw !== undefined) {
    try {
      relayUrl = decodeURIComponent(relayRaw);
    } catch {
      s.fill(0);
      return fail(ProtocolErrorCode.MalformedFrame, 'invalid relay URL encoding');
    }
    if (!relayUrl.toLowerCase().startsWith('wss://') || relayUrl.length <= 6 || !isValidIdentifier(rvRaw)) {
      s.fill(0);
      return fail(ProtocolErrorCode.MalformedFrame, 'invalid relay URL or rendezvous ID');
    }
    rendezvousId = rvRaw;
  }

  const rpRaw = fields.get('rp');
  const riRaw = fields.get('ri');
  if ((rpRaw !== undefined || riRaw !== undefined) && relayUrl === undefined) {
    s.fill(0);
    return fail(ProtocolErrorCode.MalformedFrame, 'rp and ri require relay and rv');
  }
  let relaySpkiPin: string | undefined;
  if (rpRaw !== undefined) {
    try {
      relaySpkiPin = decodeURIComponent(rpRaw);
    } catch {
      s.fill(0);
      return fail(ProtocolErrorCode.MalformedFrame, 'invalid relay pin encoding');
    }
    if (!isValidSpkiPin(relaySpkiPin)) {
      s.fill(0);
      return fail(ProtocolErrorCode.MalformedFrame, 'invalid relay pin');
    }
  }
  if (riRaw !== undefined && !decodeBase64Url(riRaw, 32)) {
    s.fill(0);
    return fail(ProtocolErrorCode.MalformedFrame, 'invalid relay invite');
  }

  return ok({
    version,
    pcDeviceId: pcId,
    pcStaticPublicKey: pk,
    pcSigningPublicKey: sk,
    psk: s,
    expiresAtUnixSeconds: exp,
    lanEndpoints,
    ...(relayUrl !== undefined && rendezvousId !== undefined ? {relayUrl, rendezvousId} : {}),
    ...(relaySpkiPin !== undefined ? {relaySpkiPin} : {}),
    ...(riRaw !== undefined ? {relayInvite: riRaw} : {}),
  });
}

/** Canonical ASCII JSON encoding of PairStatement (pairing doc section 3.4). */
export function encodePairStatementCanonical(statement: PairStatement): Uint8Array {
  if (statement.version !== MAJOR_VERSION) {
    throw new Error('Only PairStatement version 1 is supported');
  }
  if (statement.handshakeHash.length !== 32) {
    throw new Error('Handshake hash must be 32 bytes');
  }
  if (!Number.isSafeInteger(statement.issuedAtUnixSeconds) || statement.issuedAtUnixSeconds < 0) {
    throw new Error('iat must be a non-negative safe integer');
  }
  const hh = encodeBase64Url(statement.handshakeHash);
  const text = `{"v":${statement.version},"a":"${statement.deviceA}","b":"${statement.deviceB}","hh":"${hh}","iat":${statement.issuedAtUnixSeconds}}`;
  return asciiBytes(text);
}

/** Signs a PairStatement with an Ed25519 signing seed. */
export function signPairStatement(signingSeed: Uint8Array, statement: PairStatement): Uint8Array {
  return sign(signingSeed, buildPairSigningInput(statement));
}

/** Verifies a PairStatement Ed25519 signature. */
export function verifyPairStatement(signingPublicKey: Uint8Array, statement: PairStatement, signature: Uint8Array): boolean {
  if (signingPublicKey.length !== 32 || signature.length !== 64) {
    return false;
  }
  return verify(signingPublicKey, buildPairSigningInput(statement), signature);
}

/** Encodes the Mobile's XXpsk3 message 3 payload (`{deviceName, ed25519Pub, platform}`). */
export function encodePairingMessage3Payload(payload: PairingMessage3Payload): Uint8Array {
  if (!payload.deviceName.trim() || /[\x00-\x1f\x7f]/.test(payload.deviceName)) {
    throw new Error('Invalid deviceName');
  }
  if (payload.signingPublicKey.length !== 32) {
    throw new Error('Ed25519 signing public key must be 32 bytes');
  }
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(payload.platform) || payload.platform.length > MAX_PLATFORM_LENGTH) {
    throw new Error('Invalid platform');
  }
  const encoder = new TextEncoder();
  if (encoder.encode(payload.deviceName).length > MAX_DEVICE_NAME_BYTES) {
    throw new Error('deviceName exceeds 64 UTF-8 bytes');
  }
  const json = JSON.stringify({
    deviceName: payload.deviceName,
    ed25519Pub: encodeBase64Url(payload.signingPublicKey),
    platform: payload.platform,
  });
  const bytes = encoder.encode(json);
  if (bytes.length > MAX_MSG3_BYTES) {
    throw new Error('Encoded pairing payload exceeds maximum length');
  }
  return bytes;
}

function buildPairSigningInput(statement: PairStatement): Uint8Array {
  const canonical = encodePairStatementCanonical(statement);
  const out = new Uint8Array(PAIR_SIGN_DOMAIN.length + canonical.length);
  out.set(PAIR_SIGN_DOMAIN, 0);
  out.set(canonical, PAIR_SIGN_DOMAIN.length);
  return out;
}

function isValidHostPort(value: string): boolean {
  if (!value || value.length > 256) {
    return false;
  }
  let host: string;
  let portStr: string;
  if (value.startsWith('[')) {
    const close = value.indexOf(']');
    if (close <= 1 || close + 2 >= value.length || value[close + 1] !== ':') {
      return false;
    }
    host = value.slice(1, close);
    portStr = value.slice(close + 2);
  } else {
    const colon = value.lastIndexOf(':');
    if (colon <= 0 || colon === value.length - 1) {
      return false;
    }
    host = value.slice(0, colon);
    if (host.includes(':')) {
      return false;
    }
    portStr = value.slice(colon + 1);
  }
  if (/[\s\x00-\x1f\x7f/\\]/.test(host) || !/^\d+$/.test(portStr)) {
    return false;
  }
  const port = Number(portStr);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function asciiBytes(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    out[i] = text.charCodeAt(i);
  }
  return out;
}

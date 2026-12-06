import {MAJOR_VERSION, MAX_IDENTIFIER_LENGTH, MESSAGE_ID_LENGTH} from './constants';
import {fail, ok, type Result} from './errors';
import {ProtocolErrorCode as Code} from './errors';

/** Frame type, the wire name of header field `t`. */
export type FrameType = 'hs' | 'd' | 'c' | 'p';
const FRAME_TYPES: readonly string[] = ['hs', 'd', 'c', 'p'];

/**
 * The relay-visible outer header (protocol doc section 2.1). Field names are the wire names.
 * `src` is set by the Relay from the authenticated connection: a client-supplied value carries no meaning.
 */
export interface OuterHeader {
  readonly v: number;
  readonly t: FrameType;
  readonly dst?: string;
  readonly src?: string;
  readonly ch?: string;
  readonly id?: string;
}

/** Identifier alphabet: A-Z a-z 0-9 _ -. Needs no JSON escaping, which keeps the canonical header identical across languages. */
export function isIdentifierChar(c: number): boolean {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d;
}

export function isValidIdentifier(value: unknown, maxLength: number = MAX_IDENTIFIER_LENGTH): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) return false;
  for (let i = 0; i < value.length; i++) if (!isIdentifierChar(value.charCodeAt(i))) return false;
  return true;
}

export const isValidMessageId = (value: unknown): value is string => isValidIdentifier(value, MESSAGE_ID_LENGTH) && (value as string).length === MESSAGE_ID_LENGTH;

/** Handshake and data frames carry `ch` and `id`; relay control and ping frames do not need to (Phase 1A choice, to be confirmed in 1B). */
export const requiresChannelAndId = (t: FrameType): boolean => t === 'hs' || t === 'd';

/** Validates a header. Returns undefined when it is well formed. */
export function validateHeader(h: OuterHeader): {code: Code; detail: string} | undefined {
  if (h.v !== MAJOR_VERSION) return {code: Code.ProtocolVersion, detail: 'unsupported protocol major version'};
  if (!FRAME_TYPES.includes(h.t)) return {code: Code.MalformedFrame, detail: 'unknown frame type'};
  if (h.dst !== undefined && !isValidIdentifier(h.dst)) return {code: Code.MalformedFrame, detail: 'invalid dst'};
  if (h.src !== undefined && !isValidIdentifier(h.src)) return {code: Code.MalformedFrame, detail: 'invalid src'};
  if (h.ch !== undefined && !isValidIdentifier(h.ch)) return {code: Code.MalformedFrame, detail: 'invalid ch'};
  if (h.id !== undefined && !isValidMessageId(h.id)) return {code: Code.MalformedFrame, detail: 'invalid id'};
  if (requiresChannelAndId(h.t) && (h.ch === undefined || h.id === undefined)) return {code: Code.MalformedFrame, detail: 'ch and id are required for this frame type'};
  return undefined;
}

/** Canonical header text: ASCII, fixed field order v,t,dst,src,ch,id, no whitespace, absent fields omitted. Throws on an invalid header. */
export function canonicalHeaderText(h: OuterHeader): string {
  const invalid = validateHeader(h);
  if (invalid) throw new Error(`invalid header: ${invalid.detail}`);
  return canonicalTextOfValid(h);
}

/**
 * The associated data that binds a transport message to its routing header: the canonical header with `src` omitted, because
 * the Relay rewrites `src` (protocol doc section 3). Never use the received header bytes directly.
 */
export function associatedData(h: OuterHeader): Uint8Array {
  const {src: _src, ...rest} = h;
  return encodeHeader(rest);
}

function canonicalTextOfValid(h: OuterHeader): string {
  let s = `{"v":${h.v},"t":"${h.t}"`;
  if (h.dst !== undefined) s += `,"dst":"${h.dst}"`;
  if (h.src !== undefined) s += `,"src":"${h.src}"`;
  if (h.ch !== undefined) s += `,"ch":"${h.ch}"`;
  if (h.id !== undefined) s += `,"id":"${h.id}"`;
  return s + '}';
}

export function encodeHeader(h: OuterHeader): Uint8Array {
  const text = canonicalHeaderText(h);
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}

type Scalar = {kind: 'string'; value: string} | {kind: 'int'; value: number} | {kind: 'other'};

/**
 * Strict parser for the flat header object. Only printable ASCII is accepted (the caller checks), no string escapes, no nesting,
 * no trailing data. Duplicate keys are reported by the caller through the returned list. JSON whitespace between tokens is
 * tolerated here so that a non-canonical but well-formed header can still be classified (version check); the canonical
 * comparison then rejects it.
 */
function parseFlatObject(text: string): [string, Scalar][] | undefined {
  let i = 0;
  const n = text.length;
  const ws = () => {
    while (i < n && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++;
  };
  const str = (): string | undefined => {
    if (text[i] !== '"') return undefined;
    i++;
    const start = i;
    while (i < n && text[i] !== '"') {
      if (text[i] === '\\') return undefined; // escapes are never part of a canonical header
      i++;
    }
    if (i >= n) return undefined;
    const s = text.slice(start, i);
    i++;
    return s;
  };
  ws();
  if (text[i] !== '{') return undefined;
  i++;
  const entries: [string, Scalar][] = [];
  ws();
  if (text[i] === '}') {
    i++;
  } else {
    for (;;) {
      ws();
      const key = str();
      if (key === undefined) return undefined;
      ws();
      if (text[i] !== ':') return undefined;
      i++;
      ws();
      let value: Scalar;
      if (text[i] === '"') {
        const s = str();
        if (s === undefined) return undefined;
        value = {kind: 'string', value: s};
      } else {
        const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
        if (m) {
          i += m[0].length;
          value = m[2] === undefined && m[3] === undefined && Number.isSafeInteger(Number(m[0])) ? {kind: 'int', value: Number(m[0])} : {kind: 'other'};
        } else if (text[i] === '{' || text[i] === '[') {
          return undefined; // nested values never appear in a header
        } else {
          const lit = /^(true|false|null)/.exec(text.slice(i));
          if (!lit) return undefined;
          i += lit[0].length;
          value = {kind: 'other'};
        }
      }
      entries.push([key, value]);
      ws();
      if (text[i] === ',') {
        i++;
        continue;
      }
      if (text[i] === '}') {
        i++;
        break;
      }
      return undefined;
    }
  }
  ws();
  return i === n ? entries : undefined; // trailing data after the object
}

/** Parses header bytes strictly: only the canonical encoding of a valid header is accepted. */
export function parseHeader(bytes: Uint8Array): Result<OuterHeader> {
  let text = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (b < 0x20 || b > 0x7e) return fail(Code.MalformedFrame, 'header contains a byte outside printable ASCII');
    text += String.fromCharCode(b);
  }

  const entries = parseFlatObject(text);
  if (entries === undefined) return fail(Code.MalformedFrame, 'header is not a valid flat JSON object');

  const seen = new Set<string>();
  let v: Scalar | undefined;
  let unknownField = false;
  let typeError = false;
  const strings: Record<string, string | undefined> = {};
  for (const [key, value] of entries) {
    if (seen.has(key)) return fail(Code.MalformedFrame, 'duplicate header field');
    seen.add(key);
    switch (key) {
      case 'v':
        v = value;
        break;
      case 't':
      case 'dst':
      case 'src':
      case 'ch':
      case 'id':
        if (value.kind === 'string') strings[key] = value.value;
        else typeError = true;
        break;
      default:
        unknownField = true;
    }
  }

  // Version is checked before anything else so that a newer major version is reported as such, not as "malformed".
  if (v === undefined) return fail(Code.MalformedFrame, 'v is missing');
  if (v.kind !== 'int') return fail(Code.MalformedFrame, 'v is not an integer');
  if (v.value !== MAJOR_VERSION) return fail(Code.ProtocolVersion, 'unsupported protocol major version');
  if (unknownField) return fail(Code.MalformedFrame, 'unknown header field');
  if (typeError) return fail(Code.MalformedFrame, 'a header field has the wrong type');
  const t = strings.t;
  if (t === undefined || !FRAME_TYPES.includes(t)) return fail(Code.MalformedFrame, 'unknown frame type');

  const candidate: OuterHeader = {
    v: MAJOR_VERSION,
    t: t as FrameType,
    ...(strings.dst !== undefined ? {dst: strings.dst} : {}),
    ...(strings.src !== undefined ? {src: strings.src} : {}),
    ...(strings.ch !== undefined ? {ch: strings.ch} : {}),
    ...(strings.id !== undefined ? {id: strings.id} : {}),
  };
  const invalid = validateHeader(candidate);
  if (invalid) return fail(invalid.code, invalid.detail);

  // Canonical form: re-encode and compare. Rejects reordered fields, whitespace and any other variant.
  if (canonicalTextOfValid(candidate) !== text) return fail(Code.MalformedFrame, 'header is not in canonical form');
  return ok(candidate);
}

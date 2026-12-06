import {MAX_INNER_MESSAGE_BYTES} from './constants';
import {fail, ok, ProtocolErrorCode as Code, type Result} from './errors';
import {isValidIdentifier} from './header';
import {defaultSchema, type FieldSpec, type KindSpec, type MessageSchema, type SchemaLimits} from './schema';

export type PeerRole = 'mobile' | 'pc';
export type JsonObject = {[key: string]: unknown};

/**
 * A decrypted application message (protocol doc section 5). `seq` and `ts` are JSON numbers restricted to 0..2^53-1 so they are exact
 * in JavaScript (the wire spec says u64; v1 restricts it).
 */
export interface InnerMessage {
  readonly seq: number;
  readonly ts: number;
  readonly kind: string;
  readonly corr?: string;
  readonly body: JsonObject;
}

const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);
const hasOwn = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

/** UTF-8 byte length of a JS string, or -1 when it contains an unpaired surrogate (not representable in UTF-8). */
export function utf8Length(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return -1;
      n += 4;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return -1;
    else n += 3;
  }
  return n;
}

/** Walks the whole parsed document: depth limit and unpaired surrogates in any string or property name. Returns false when violated. */
function walkStructure(value: unknown, depth: number, limits: SchemaLimits): boolean {
  if (typeof value === 'string') return utf8Length(value) >= 0;
  if (Array.isArray(value)) {
    if (depth > limits.maxJsonDepth) return false;
    return value.every(item => walkStructure(item, depth + 1, limits));
  }
  if (isObject(value)) {
    if (depth > limits.maxJsonDepth) return false;
    const keys = Object.keys(value);
    if (keys.length > limits.maxObjectProperties) return false;
    return keys.every(k => utf8Length(k) >= 0 && walkStructure(value[k], depth + 1, limits));
  }
  return true;
}

/** Generic limits for contents of open fields and unknown fields: string bytes, array items, property name bytes. */
function walkGeneric(value: unknown, limits: SchemaLimits): boolean {
  if (typeof value === 'string') return utf8Length(value) <= limits.maxStringBytes;
  if (Array.isArray(value)) return value.length <= limits.maxArrayItems && value.every(item => walkGeneric(item, limits));
  if (isObject(value)) return Object.keys(value).every(k => utf8Length(k) <= limits.maxPropertyNameBytes && walkGeneric(value[k], limits));
  return true;
}

const safeInt = (v: unknown, limits: SchemaLimits): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= limits.maxSafeInteger;

function validateField(f: FieldSpec, v: unknown, limits: SchemaLimits): boolean {
  switch (f.type) {
    case 'uint':
      return safeInt(v, limits);
    case 'bool':
      return typeof v === 'boolean';
    case 'string':
      return typeof v === 'string' && utf8Length(v) <= (f.maxStringBytes ?? limits.maxStringBytes);
    case 'enum':
      return typeof v === 'string' && (f.values ?? []).includes(v);
    case 'object':
      return isObject(v) && walkGeneric(v, limits);
    case 'array':
      return Array.isArray(v) && v.length <= (f.maxItems ?? limits.maxArrayItems) && walkGeneric(v, limits);
    case 'stringArray':
      return Array.isArray(v) && v.length <= (f.maxItems ?? limits.maxArrayItems) && v.every(i => typeof i === 'string' && utf8Length(i) <= (f.maxStringBytes ?? limits.maxStringBytes));
  }
}

function validateBody(spec: KindSpec, body: JsonObject, limits: SchemaLimits): boolean {
  const scalarDeclared = new Set<string>();
  for (const f of spec.fields) {
    if (f.type !== 'object' && f.type !== 'array') scalarDeclared.add(f.name);
    if (!hasOwn(body, f.name)) {
      if (f.required) return false;
      continue;
    }
    if (!validateField(f, body[f.name], limits)) return false;
  }
  for (const k of Object.keys(body)) {
    if (utf8Length(k) > limits.maxPropertyNameBytes) return false;
    if (!scalarDeclared.has(k) && !walkGeneric(body[k], limits)) return false;
  }
  return true;
}

function decodeUtf8Strict(bytes: Uint8Array): string | undefined {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return undefined; // a BOM is not valid before JSON
  try {
    return new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes);
  } catch {
    return undefined;
  }
}

function validate(root: unknown, receiver: PeerRole, schema: MessageSchema): Result<InnerMessage> {
  const limits = schema.limits;
  if (!isObject(root)) return fail(Code.InvalidMessage, 'message is not a JSON object');
  if (!hasOwn(root, 'seq') || !safeInt(root.seq, limits)) return fail(Code.InvalidMessage, 'seq is missing or not a safe non-negative integer');
  if (!hasOwn(root, 'ts') || !safeInt(root.ts, limits)) return fail(Code.InvalidMessage, 'ts is missing or not a safe non-negative integer');
  if (!hasOwn(root, 'kind') || typeof root.kind !== 'string') return fail(Code.InvalidMessage, 'kind is missing or not a string');
  const kind = root.kind;
  if (kind.length === 0 || kind.length > limits.maxKindLength) return fail(Code.InvalidMessage, 'kind has an invalid length');
  let corr: string | undefined;
  if (hasOwn(root, 'corr')) {
    if (!isValidIdentifier(root.corr, limits.maxCorrLength)) return fail(Code.InvalidMessage, 'corr is not a valid identifier');
    corr = root.corr;
  }
  const spec = schema.kinds.get(kind);
  if (spec === undefined) return fail(Code.UnsupportedKind, 'message kind is not allowlisted');
  const directionOk = spec.direction === 'both' || (spec.direction === 'm2p' && receiver === 'pc') || (spec.direction === 'p2m' && receiver === 'mobile');
  if (!directionOk) return fail(Code.UnsupportedKind, 'message kind is not allowed in this direction');
  if (!hasOwn(root, 'body') || !isObject(root.body)) return fail(Code.InvalidMessage, 'body is missing or not a JSON object');
  if (!validateBody(spec, root.body, limits)) return fail(Code.InvalidMessage, 'a body field is missing, has the wrong type or exceeds a limit');
  return ok({seq: root.seq, ts: root.ts, kind, ...(corr !== undefined ? {corr} : {}), body: root.body});
}

/** Decodes and validates a message. `receiver` is the role of the device that received it. Never throws on peer input. */
export function decodeInner(bytes: Uint8Array, receiver: PeerRole, schema: MessageSchema = defaultSchema): Result<InnerMessage> {
  if (bytes.length > MAX_INNER_MESSAGE_BYTES) return fail(Code.FrameTooLarge, 'inner message exceeds the maximum size');
  const text = decodeUtf8Strict(bytes);
  if (text === undefined) return fail(Code.MalformedFrame, 'inner message is not valid UTF-8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return fail(Code.MalformedFrame, 'inner message is not valid JSON');
  }
  // Depth and unpaired surrogates are structural properties, reported as malformed like a parser error.
  if (!walkStructure(parsed, 1, schema.limits)) return fail(Code.MalformedFrame, 'inner message nesting, object size or string encoding is invalid');
  return validate(parsed, receiver, schema);
}

/** Encodes a message after validating it exactly as a receiver would. `sender` is the role of the sending device. */
export function encodeInner(message: InnerMessage, sender: PeerRole, schema: MessageSchema = defaultSchema): Result<Uint8Array> {
  if (!isObject(message.body)) return fail(Code.InvalidMessage, 'body must be a JSON object');
  const receiver: PeerRole = sender === 'mobile' ? 'pc' : 'mobile';
  const envelope: JsonObject = {seq: message.seq, ts: message.ts, kind: message.kind, ...(message.corr !== undefined ? {corr: message.corr} : {}), body: message.body};
  const bytes = new TextEncoder().encode(JSON.stringify(envelope));
  const check = decodeInner(bytes, receiver, schema);
  return check.ok ? ok(bytes) : check;
}

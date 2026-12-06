import {createHash} from 'node:crypto';
import {describe, expect, it} from 'vitest';
import {
  DEFAULT_MAX_FRAME_BYTES,
  HARD_MAX_FRAME_BYTES,
  associatedData,
  canonicalHeaderText,
  decodeFrame,
  encodeFrame,
  encodeHeader,
  isValidIdentifier,
  isValidMessageId,
  parseHeader,
  type OuterHeader,
} from '../src';
import {ascii, fromHex, toHex, vectors} from './helpers';

const ID = 'AAAAAAAAAAAAAAAA';
const dataHeader = (extra: Partial<OuterHeader> = {}): OuterHeader => ({v: 1, t: 'd', ch: 'chan-1', id: ID, ...extra});
const must = <T>(r: {ok: true; value: T} | {ok: false; error: unknown}): T => {
  if (!r.ok) throw new Error(JSON.stringify(r.error));
  return r.value;
};

describe('frame codec', () => {
  it('encodes the documented layout with a canonical header', () => {
    const h: OuterHeader = {v: 1, t: 'd', dst: 'PC1', src: 'M1', ch: 'ch-1', id: ID};
    const frame = must(encodeFrame(h, Uint8Array.of(1, 2, 3)));
    const expected = '{"v":1,"t":"d","dst":"PC1","src":"M1","ch":"ch-1","id":"AAAAAAAAAAAAAAAA"}';
    expect((frame[0]! << 8) | frame[1]!).toBe(expected.length);
    expect(ascii(frame.subarray(2, 2 + expected.length))).toBe(expected);
    expect(Array.from(frame.subarray(2 + expected.length))).toEqual([1, 2, 3]);
  });

  it.each(['hs', 'd', 'c', 'p'] as const)('round-trips frame type %s', t => {
    const h: OuterHeader = {v: 1, t, ch: 'ch', id: ID, dst: 'dst-1'};
    const frame = must(decodeFrame(must(encodeFrame(h, Uint8Array.of(9, 8, 7, 6)))));
    expect(frame.header).toEqual(h);
    expect(Array.from(frame.body)).toEqual([9, 8, 7, 6]);
  });

  it('allows an empty body at the codec level', () => {
    expect(must(decodeFrame(must(encodeFrame(dataHeader(), new Uint8Array())))).body.length).toBe(0);
  });

  it('rejects invalid headers on encode', () => {
    const bad: OuterHeader[] = [
      {v: 1, t: 'd', id: ID},
      {v: 1, t: 'd', ch: 'c'},
      {v: 1, t: 'd', ch: 'c', id: 'short'},
      {v: 1, t: 'd', ch: 'a b', id: ID},
      {v: 1, t: 'd', ch: 'c"x', id: ID},
      {v: 1, t: 'd', ch: 'é', id: ID},
      {v: 1, t: 'd', dst: 'a'.repeat(65), ch: 'c', id: ID},
      {v: 1, t: 'x' as never, ch: 'c', id: ID},
    ];
    for (const h of bad) {
      const r = encodeFrame(h, new Uint8Array());
      expect(r.ok, JSON.stringify(h)).toBe(false);
    }
    const r = encodeFrame({v: 2, t: 'p'}, new Uint8Array());
    expect(!r.ok && r.error.code).toBe('PROTOCOL_VERSION');
  });

  it('enforces the frame size limit exactly on encode and decode', () => {
    const h = dataHeader();
    const headerLength = encodeHeader(h).length;
    const max = DEFAULT_MAX_FRAME_BYTES;
    expect(max).toBe(64 * 1024);
    const atLimit = must(encodeFrame(h, new Uint8Array(max - 2 - headerLength)));
    expect(atLimit.length).toBe(max);
    expect(decodeFrame(atLimit).ok).toBe(true);
    const tooBig = encodeFrame(h, new Uint8Array(max - 2 - headerLength + 1));
    expect(!tooBig.ok && tooBig.error.code).toBe('FRAME_TOO_LARGE');
    const over = new Uint8Array(max + 1);
    over.set(atLimit);
    const dec = decodeFrame(over);
    expect(!dec.ok && dec.error.code).toBe('FRAME_TOO_LARGE');
  });

  it('honours a custom limit and refuses limits above the hard ceiling', () => {
    const r = encodeFrame(dataHeader(), new Uint8Array(100), 100);
    expect(!r.ok && r.error.code).toBe('FRAME_TOO_LARGE');
    expect(() => encodeFrame(dataHeader(), new Uint8Array(), HARD_MAX_FRAME_BYTES + 1)).toThrow(RangeError);
    expect(() => decodeFrame(new Uint8Array(), 2)).toThrow(RangeError);
  });

  it('rejects malformed prefixes without throwing', () => {
    const cases: number[][] = [[], [0], [0, 0, 1], [4, 1, ...new Array(2000).fill(0x20)], [0xff, 0xff, 0x7b, 0x7d], [0, 5, 0x7b, 0x7d]];
    for (const c of cases) {
      const r = decodeFrame(Uint8Array.from(c));
      expect(r.ok).toBe(false);
      expect(!r.ok && r.error.code).toBe('MALFORMED_FRAME');
    }
  });

  it('enforces the header length limit by length, before parsing, at the exact boundary', () => {
    // A valid canonical header is far below 1024 bytes, so the limit is a defensive bound. Pin it by the reported reason.
    const over = new Uint8Array(2 + 1025);
    over[0] = 1025 >> 8;
    over[1] = 1025 & 255;
    const o = decodeFrame(over);
    expect(!o.ok && o.error.detail).toContain('maximum header size');
    const at = new Uint8Array(2 + 1024);
    at[0] = 1024 >> 8;
    at[1] = 1024 & 255;
    const a = decodeFrame(at);
    expect(a.ok).toBe(false);
    expect(!a.ok && a.error.detail).not.toContain('maximum header size');
  });

  it('never throws on any truncation or single-bit mutation of a valid frame', () => {
    const original = must(encodeFrame(dataHeader({dst: 'PC1', src: 'M1'}), Uint8Array.of(1, 2, 3, 4)));
    const headerEnd = 2 + ((original[0]! << 8) | original[1]!);
    for (let length = 0; length < headerEnd; length++) expect(decodeFrame(original.subarray(0, length)).ok).toBe(false);
    for (let i = 0; i < headerEnd; i++) {
      for (let bit = 0; bit < 8; bit++) {
        const copy = original.slice();
        copy[i]! ^= 1 << bit;
        const r = decodeFrame(copy);
        if (r.ok) expect(toHex(r.value.headerBytes)).toBe(toHex(encodeHeader(r.value.header)));
      }
    }
  });

  it('parses a client-supplied src but gives it no meaning (the Relay overwrites it)', () => {
    const r = must(decodeFrame(must(encodeFrame(dataHeader({dst: 'PC1', src: 'SPOOFED'}), new Uint8Array()))));
    expect(r.header.src).toBe('SPOOFED');
  });

  it('matches the identifier alphabet of the protocol document', () => {
    expect(isValidIdentifier('Az09_-')).toBe(true);
    for (const bad of ['', 'a.b', 'a=b', 'a/b', 'a b', 'é', 'a'.repeat(65)]) expect(isValidIdentifier(bad), bad).toBe(false);
    expect(isValidIdentifier('a'.repeat(64))).toBe(true);
    expect(isValidMessageId(ID)).toBe(true);
    expect(isValidMessageId(ID.slice(1))).toBe(false);
    expect(parseHeader(new TextEncoder().encode('{"v":1,"t":"p"}')).ok).toBe(true);
  });
});

describe('shared vectors (tests/vectors/frame-vectors-v1.json)', () => {
  it('decodes every valid frame to the expected header and body, and re-encodes it byte for byte', () => {
    expect(vectors.valid.length).toBeGreaterThanOrEqual(6);
    for (const v of vectors.valid) {
      const bytes = fromHex(v.frameHex);
      const r = decodeFrame(bytes);
      expect(r.ok, v.name).toBe(true);
      if (!r.ok) continue;
      expect(toHex(r.value.body), v.name).toBe(v.bodyHex);
      expect(ascii(r.value.headerBytes), v.name).toBe(v.canonicalHeader);
      expect(r.value.header, v.name).toEqual(v.header);
      expect(toHex(must(encodeFrame(r.value.header, r.value.body))), v.name).toBe(v.frameHex);
    }
  });

  it('rejects every invalid frame with the expected code', () => {
    expect(vectors.invalid.length).toBeGreaterThanOrEqual(30);
    for (const v of vectors.invalid) {
      const r = decodeFrame(fromHex(v.frameHex));
      expect(r.ok, `${v.name}: was accepted`).toBe(false);
      expect(!r.ok && r.error.code, v.name).toBe(v.error);
    }
  });

  it('builds the frame at exactly the limit with the same bytes as the other implementations', () => {
    const h = vectors.limit.header as unknown as OuterHeader;
    const bytes = must(encodeFrame(h, new Uint8Array(vectors.limit.bodyLength).fill(0x41)));
    expect(bytes.length).toBe(vectors.limit.frameLength);
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(vectors.limit.frameSha256Hex);
    expect(vectors.defaultMaxFrameBytes).toBe(DEFAULT_MAX_FRAME_BYTES);
  });

  it('builds the associated data as the canonical header without src', () => {
    expect(vectors.associatedData.length).toBeGreaterThanOrEqual(3);
    for (const v of vectors.associatedData) {
      expect(toHex(associatedData(v.header as unknown as OuterHeader)), v.name).toBe(v.adHex);
    }
  });

  it('refuses to encode an invalid header, so a value cannot inject JSON', () => {
    const injected = {v: 1, t: 'd', ch: 'x', id: 'AAAAAAAAAAAAAAAA', dst: 'a","src":"evil'} as OuterHeader;
    expect(() => encodeHeader(injected)).toThrow();
    expect(() => canonicalHeaderText(injected)).toThrow();
    expect(() => associatedData(injected)).toThrow();
  });
});

import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {describe, expect, it} from 'vitest';
import {MAJOR_VERSION, MAX_INNER_MESSAGE_BYTES, defaultSchema, isSupportedMajor, negotiateMinor, parseErrorCode, ProtocolErrorCode} from '../src';
import {repoRoot} from './helpers';

describe('shared schema', () => {
  it('the TypeScript copy is byte-identical to the .NET source of truth (run `npm run sync-schema` if this fails)', () => {
    const canonical = readFileSync(join(repoRoot, 'src', 'FreeRein.Connectivity.Protocol', 'schema', 'inner-message-v1.json'));
    const copy = readFileSync(join(repoRoot, 'mobile', 'packages', 'connectivity', 'src', 'schema', 'inner-message-v1.json'));
    expect(copy.equals(canonical)).toBe(true);
  });

  it('exposes the documented limits', () => {
    expect(defaultSchema.limits).toMatchObject({maxSafeInteger: Number.MAX_SAFE_INTEGER, maxJsonDepth: 16, maxStringBytes: 32768, maxArrayItems: 256, maxObjectProperties: 1024, maxPropertyNameBytes: 256});
    expect(MAX_INNER_MESSAGE_BYTES).toBe(65519);
  });
});

describe('version negotiation', () => {
  it.each([[3, 1, 3, 3], [3, 1, 2, 2], [3, 1, 1, 1], [3, 1, 7, 3], [0, 0, 0, 0]])('local %i min %i remote %i -> %i', (local, min, remote, expected) => {
    const r = negotiateMinor(local, min, remote);
    expect(r.ok && r.value).toBe(expected);
  });

  it('refuses a peer below the configured minimum (no silent downgrade)', () => {
    const r = negotiateMinor(3, 2, 1);
    expect(!r.ok && r.error.code).toBe('PROTOCOL_VERSION');
  });

  it('refuses a negative or fractional remote minor and rejects an inconsistent local configuration', () => {
    for (const bad of [-1, 1.5, Number.NaN]) {
      const r = negotiateMinor(3, 0, bad);
      expect(!r.ok && r.error.code).toBe('INVALID_MESSAGE');
    }
    expect(() => negotiateMinor(1, 2, 1)).toThrow(RangeError);
    expect(() => negotiateMinor(-1, 0, 1)).toThrow(RangeError);
  });

  it('only major 1 is supported', () => {
    expect(isSupportedMajor(1)).toBe(true);
    expect(isSupportedMajor(0)).toBe(false);
    expect(isSupportedMajor(2)).toBe(false);
    expect(MAJOR_VERSION).toBe(1);
  });
});

describe('error codes', () => {
  it('wire names are unique, upper snake case, and parse back', () => {
    const values = Object.values(ProtocolErrorCode);
    expect(new Set(values).size).toBe(values.length);
    for (const v of values) {
      expect(v).toMatch(/^[A-Z_]+$/);
      expect(parseErrorCode(v)).toBe(v);
    }
    expect(parseErrorCode('SOMETHING_NEW')).toBeUndefined();
    expect(parseErrorCode('frame_too_large')).toBeUndefined();
  });
});

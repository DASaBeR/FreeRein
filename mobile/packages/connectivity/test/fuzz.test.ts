import {describe, expect, it} from 'vitest';
import {decodeFrame, decodeInner, encodeFrame, parseHeader, parseManualEndpoint, parsePairingUri} from '../src';

function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(1664525, s) + 1013904223) >>> 0;
    return s / 0x1_0000_0000;
  };
}

describe('Parser fuzz & property tests (roadmap 5B)', () => {
  it('decodeFrame and parseHeader never throw on random or malformed inputs', () => {
    const rand = lcg(0x5bf02201);
    for (let i = 0; i < 1_000; i++) {
      const len = i < 100 ? i : Math.floor(rand() * 2048);
      const buf = new Uint8Array(len);
      for (let j = 0; j < len; j++) {
        buf[j] = Math.floor(rand() * 256);
      }
      const res = decodeFrame(buf, 4096);
      if (!res.ok) {
        expect(res.error.code).toBeTruthy();
      }
      const hdrRes = parseHeader(buf);
      if (!hdrRes.ok) {
        expect(hdrRes.error.code).toBeTruthy();
      }
    }
  });

  it('encodeFrame -> decodeFrame round-trips random valid frames', () => {
    const rand = lcg(0x5bf02202);
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-';
    const randId = (n: number) =>
      Array.from({length: n}, () => alphabet[Math.floor(rand() * alphabet.length)]!).join('');

    for (let i = 0; i < 300; i++) {
      const bodyLen = Math.floor(rand() * 256);
      const body = new Uint8Array(bodyLen);
      for (let j = 0; j < bodyLen; j++) {
        body[j] = Math.floor(rand() * 256);
      }
      const header = {
        v: 1,
        t: 'd' as const,
        dst: randId(16),
        src: randId(16),
        ch: randId(12),
        id: randId(16),
      };
      const enc = encodeFrame(header, body);
      expect(enc.ok).toBe(true);
      if (enc.ok) {
        const dec = decodeFrame(enc.value);
        expect(dec.ok).toBe(true);
        if (dec.ok) {
          expect(dec.value.header).toEqual(header);
          expect(dec.value.body).toEqual(body);
        }
      }
    }
  });

  it('decodeInner, parseManualEndpoint, and parsePairingUri never throw on adversarial inputs', () => {
    const rand = lcg(0x5bf02203);
    for (let i = 0; i < 500; i++) {
      const len = Math.floor(rand() * 256);
      const buf = new Uint8Array(len);
      for (let j = 0; j < len; j++) {
        buf[j] = Math.floor(rand() * 256);
      }
      expect(decodeInner(buf, 'mobile').ok).toBe(false);
    }

    const weirdStrings = [
      '',
      'ws://',
      'ws://[::1]:99999/ws',
      'ws://user:pass@127.0.0.1:47321/ws',
      'http://127.0.0.1:47321',
      'freerein://pair?v=1&psk=notbase64***',
      'freerein://pair?' + 'a=1&'.repeat(200),
    ];
    for (const s of weirdStrings) {
      expect(parseManualEndpoint(s).ok).toBe(false);
      expect(parsePairingUri(s, Date.now()).ok).toBe(false);
    }
  });
});


import {describe, expect, it} from 'vitest';
import {HARD_MAX_FRAME_BYTES, decodeInner, defaultSchema, encodeInner, type FieldSpec, type InnerMessage, type KindSpec, type PeerRole} from '../src';
import {fromHex, utf8, vectors} from './helpers';

const json = (s: string) => utf8(s);
const kinds = (): KindSpec[] => [...defaultSchema.kinds.values()];

describe('inner message codec', () => {
  it('accepts every valid shared vector and round-trips it', () => {
    for (const v of vectors.inner.valid) {
      const r = decodeInner(json(v.json), v.receiver);
      expect(r.ok, v.name).toBe(true);
      if (!r.ok) continue;
      const sender: PeerRole = v.receiver === 'pc' ? 'mobile' : 'pc';
      const enc = encodeInner(r.value, sender);
      expect(enc.ok, `${v.name} encode`).toBe(true);
      if (!enc.ok) continue;
      const again = decodeInner(enc.value, v.receiver);
      expect(again.ok, `${v.name} re-decode`).toBe(true);
      expect(again.ok && again.value, v.name).toEqual(r.value);
    }
  });

  it('rejects every invalid shared vector with the expected code (except cases the TypeScript side cannot see)', () => {
    let run = 0;
    for (const v of vectors.inner.invalid) {
      if (v.dotnetOnly) continue;
      const bytes = v.jsonHex !== undefined ? fromHex(v.jsonHex) : json(v.json);
      const r = decodeInner(bytes, v.receiver);
      expect(r.ok, `${v.name}: was accepted`).toBe(false);
      expect(!r.ok && r.error.code, v.name).toBe(v.error);
      run++;
    }
    expect(run).toBeGreaterThanOrEqual(45);
  });

  it('the schema holds exactly the kinds of the protocol document', () => {
    const documented = [
      'hello', 'hello.ack', 'ping', 'pong', 'ack', 'credit', 'rekey', 'resume', 'agent.list', 'agent.list.result', 'agent.start',
      'agent.stop', 'agent.prompt', 'agent.response', 'agent.stream', 'agent.lifecycle', 'permission.request', 'permission.decision',
      'session.status', 'session.read', 'project.list', 'claude.away', 'pair.confirm', 'identity.rotate', 'error',
    ];
    expect([...defaultSchema.kinds.keys()].sort()).toEqual([...documented].sort());
    for (const k of defaultSchema.kinds.keys()) expect(k).not.toMatch(/shell|exec|file|forward/i);
  });

  const minimal = (f: FieldSpec): string =>
    ({uint: '0', string: '"x"', bool: 'true', enum: `"${f.values?.[0]}"`, object: '{}', array: '[]', stringArray: '[]'})[f.type];

  it('every kind accepts a minimal valid body for its receiver, and rejects an empty body when fields are required', () => {
    for (const spec of kinds()) {
      const receiver: PeerRole = spec.direction === 'p2m' ? 'mobile' : 'pc';
      const body = '{' + spec.fields.filter(f => f.required).map(f => `"${f.name}":${minimal(f)}`).join(',') + '}';
      const ok = decodeInner(json(`{"seq":1,"ts":1,"kind":"${spec.kind}","body":${body}}`), receiver);
      expect(ok.ok, spec.kind).toBe(true);
      if (spec.fields.some(f => f.required)) {
        const empty = decodeInner(json(`{"seq":1,"ts":1,"kind":"${spec.kind}","body":{}}`), receiver);
        expect(!empty.ok && empty.error.code, spec.kind).toBe('INVALID_MESSAGE');
      }
    }
  });

  it('never accepts an unknown kind', () => {
    for (const kind of ['agent.exec', 'file.read', 'port.forward', 'AGENT.LIST', 'agent.list ', 'ping\u0000']) {
      expect(decodeInner(json(`{"seq":1,"ts":1,"kind":${JSON.stringify(kind)},"body":{}}`), 'pc').ok, kind).toBe(false);
    }
  });

  it('encode refuses what a decoder would reject', () => {
    const m = (over: Partial<InnerMessage>): InnerMessage => ({seq: 1, ts: 1, kind: 'ping', body: {}, ...over});
    expect(encodeInner(m({kind: 'ack', body: {upTo: 1}}), 'mobile').ok).toBe(true);
    expect(encodeInner(m({kind: 'agent.prompt', body: {sessionId: 's', text: 'x'}}), 'pc').ok).toBe(false); // wrong direction
    expect(encodeInner(m({kind: 'agent.prompt', body: {sessionId: 's', text: 'x'}}), 'mobile').ok).toBe(true);
    expect(encodeInner(m({seq: 2 ** 53}), 'mobile').ok).toBe(false);
    expect(encodeInner(m({kind: 'shell.exec'}), 'mobile').ok).toBe(false);
    expect(encodeInner(m({corr: 'bad corr'}), 'mobile').ok).toBe(false);
    expect(encodeInner(m({body: [] as never}), 'mobile').ok).toBe(false);
    expect(encodeInner(m({kind: 'ack', body: {}}), 'mobile').ok).toBe(false);
  });

  it('never throws on arbitrary garbage', () => {
    let x = 12345;
    const next = () => (x = (x * 1103515245 + 12345) & 0x7fffffff);
    for (let i = 0; i < 2000; i++) {
      const junk = new Uint8Array(next() % 200);
      for (let j = 0; j < junk.length; j++) junk[j] = next() & 255;
      expect(decodeInner(junk, 'pc').ok).toBe(false);
    }
  });

  it('error descriptions never contain peer-supplied content', () => {
    const secret = 'TOP-SECRET-MARKER-123';
    const inputs = [
      `{"seq":1,"ts":1,"kind":"${secret}","body":{}}`,
      `{"seq":"${secret}","ts":1,"kind":"ping","body":{}}`,
      `{"seq":1,"ts":1,"kind":"ping","corr":"${secret} x","body":{}}`,
      `{"seq":1,"ts":1,"kind":"ack","body":{"upTo":"${secret}"}}`,
      `not json ${secret}`,
    ];
    for (const s of inputs) {
      const r = decodeInner(json(s), 'pc');
      expect(r.ok).toBe(false);
      expect(JSON.stringify(!r.ok && r.error)).not.toContain(secret);
    }
  });

  it('string caps count UTF-8 bytes at the exact boundary', () => {
    const cases: [string, boolean][] = [['a'.repeat(128), true], ['a'.repeat(129), false], ['é'.repeat(64), true], ['é'.repeat(65), false]];
    for (const [value, accepted] of cases) {
      expect(decodeInner(json(`{"seq":1,"ts":1,"kind":"agent.stop","body":{"sessionId":"${value}"}}`), 'pc').ok).toBe(accepted);
    }
  });

  it('seq boundary is the largest safe integer', () => {
    const r = decodeInner(json('{"seq":9007199254740991,"ts":0,"kind":"ping","body":{}}'), 'pc');
    expect(r.ok && r.value.seq).toBe(9007199254740991);
    expect(decodeInner(json('{"seq":9007199254740992,"ts":0,"kind":"ping","body":{}}'), 'pc').ok).toBe(false);
    expect(decodeInner(json('{"seq":18446744073709551615,"ts":0,"kind":"ping","body":{}}'), 'pc').ok).toBe(false);
  });

  it('rejects oversized input', () => {
    const r = decodeInner(new Uint8Array(HARD_MAX_FRAME_BYTES + 1), 'pc');
    expect(!r.ok && r.error.code).toBe('FRAME_TOO_LARGE');
  });

  it('a hostile property named __proto__ does not pollute or confuse validation', () => {
    const r = decodeInner(json('{"seq":1,"ts":1,"kind":"ping","body":{"__proto__":{"polluted":true}}}'), 'pc');
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(r.ok).toBe(true);
  });
});

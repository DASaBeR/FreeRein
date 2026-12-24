import {describe, expect, it} from 'vitest';
import {
  EncryptedKeyValueStore,
  encodeBase64Url,
  generateMobileIdentity,
  nobleCrypto,
  normalizePairingLink,
  parsePairingUri,
  webPairingLinkHost,
  type KeyValueBackend,
} from '../src';
import {buildPairingQr} from './fake-relay';

describe('web pairing links (remote access plan 11)', () => {
  const pc = generateMobileIdentity(nobleCrypto);
  const psk = nobleCrypto.randomBytes(32);
  const app = buildPairingQr(pc, psk, {relay: 'wss://relay.example.com/ws', rv: 'rv-1', ri: encodeBase64Url(nobleCrypto.randomBytes(32))});
  const query = app.slice('freerein://pair?'.length);

  it('accepts https://<server>/pair#<query> as the same payload as freerein://pair?<query>', () => {
    const web = `https://relay.example.com/pair#${query}`;
    expect(normalizePairingLink(web)).toBe(app);
    expect(normalizePairingLink(app)).toBe(app);
    const parsed = parsePairingUri(web);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.value.pcDeviceId).toBe(pc.deviceId);
    expect(webPairingLinkHost(web)).toBe('relay.example.com');
    expect(webPairingLinkHost(`https://Relay.Example.com:8443/pair#${query}`)).toBe('relay.example.com:8443');
    expect(webPairingLinkHost(app)).toBeNull();
  });

  it('rejects look-alikes: http, other paths, query instead of fragment, userinfo, extra fragments', () => {
    for (const bad of [
      `http://relay.example.com/pair#${query}`,
      `https://relay.example.com/pairx#${query}`,
      `https://relay.example.com/pair?${query}`,
      `https://user@relay.example.com/pair#${query}`,
      `https://relay.example.com/pair#${query}#x`,
      `https://relay.example.com/x/pair#${query}`,
      'https://relay.example.com/pair#',
    ]) {
      expect(normalizePairingLink(bad)).toBeNull();
      expect(parsePairingUri(bad).ok).toBe(false);
    }
  });
});

describe('EncryptedKeyValueStore (browser key storage, decision D11-1)', () => {
  const memoryBackend = (): KeyValueBackend & {data: Map<string, unknown>} => {
    const data = new Map<string, unknown>();
    return {
      data,
      get: async k => data.get(k),
      put: async (k, v) => {
        data.set(k, v);
      },
      delete: async k => {
        data.delete(k);
      },
    };
  };

  it('round-trips bytes and JSON, and stores neither in plain form', async () => {
    const backend = memoryBackend();
    const store = new EncryptedKeyValueStore(backend);
    const seed = nobleCrypto.randomBytes(64);
    await store.putBytes('identity', seed);
    await store.putJson('settings', {relayUrl: 'wss://r.test/ws'});

    expect(await store.getBytes('identity')).toEqual(seed);
    expect(await store.getJson('settings')).toEqual({relayUrl: 'wss://r.test/ws'});
    expect(await store.getBytes('missing')).toBeNull();

    const record = backend.data.get('identity') as {ct: Uint8Array};
    expect(Buffer.from(record.ct).includes(Buffer.from(seed.subarray(0, 16)))).toBe(false);
    const wrapKey = backend.data.get('__freerein_wrap_key_v1') as CryptoKey;
    expect(wrapKey.extractable).toBe(false);
    await expect(globalThis.crypto.subtle.exportKey('raw', wrapKey)).rejects.toThrow();
  });

  it('a new store instance on the same backend reads earlier data (reload)', async () => {
    const backend = memoryBackend();
    await new EncryptedKeyValueStore(backend).putJson('k', {a: 1});
    expect(await new EncryptedKeyValueStore(backend).getJson('k')).toEqual({a: 1});
  });

  it('detects tampering and swapped records', async () => {
    const backend = memoryBackend();
    const store = new EncryptedKeyValueStore(backend);
    await store.putJson('a', {who: 'a'});
    await store.putJson('b', {who: 'b'});

    backend.data.set('a', backend.data.get('b'));
    await expect(store.getJson('a')).rejects.toThrow();

    await store.putJson('c', {who: 'c'});
    const rec = backend.data.get('c') as {v: number; iv: Uint8Array; ct: Uint8Array};
    const ct = new Uint8Array(rec.ct);
    ct[0] = ct[0]! ^ 1;
    backend.data.set('c', {...rec, ct});
    await expect(store.getJson('c')).rejects.toThrow();

    backend.data.set('d', {v: 2, iv: new Uint8Array(12), ct: new Uint8Array(32)});
    await expect(store.getJson('d')).rejects.toThrow(/unknown format/);
  });

  it('without the wrapping key the data cannot be read', async () => {
    const backend = memoryBackend();
    await new EncryptedKeyValueStore(backend).putJson('k', {secret: true});
    backend.data.delete('__freerein_wrap_key_v1');
    await expect(new EncryptedKeyValueStore(backend).getJson('k')).rejects.toThrow();
  });
});

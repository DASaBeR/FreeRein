import {describe, expect, it} from 'vitest';
import {
  NoiseKeyPair,
  ProtocolErrorCode,
  deviceIds,
  encodeBase64Url,
  encodePairStatementCanonical,
  encodePairingMessage3Payload,
  nobleCrypto,
  parsePairingUri,
  signPairStatement,
  signingPublicKey,
  verifyPairStatement,
} from '../src/index';

describe('pairing URI, PairStatement, and msg3 payload', () => {
  it('parses a valid pairing URI and rejects expired, wrong-version, and mismatched-id URIs', () => {
    const staticKp = NoiseKeyPair.generate(nobleCrypto);
    const signSeed = nobleCrypto.randomBytes(32);
    const signPub = signingPublicKey(signSeed);
    const {deviceId} = deviceIds(staticKp.publicKey, signPub);
    const psk = nobleCrypto.randomBytes(32);
    const now = 1765000000;
    const exp = now + 120;

    const uri =
      `freerein://pair?v=1&pc=${deviceId}` +
      `&pk=${encodeBase64Url(staticKp.publicKey)}` +
      `&sk=${encodeBase64Url(signPub)}` +
      `&s=${encodeBase64Url(psk)}` +
      `&exp=${exp}` +
      `&lan=${encodeURIComponent('192.168.1.2:47321,[fe80::1]:47321')}` +
      `&relay=${encodeURIComponent('wss://relay.example.test/ws')}&rv=rv-123`;

    const res = parsePairingUri(uri, now);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.pcDeviceId).toBe(deviceId);
      expect(res.value.lanEndpoints).toEqual(['192.168.1.2:47321', '[fe80::1]:47321']);
      expect(res.value.relayUrl).toBe('wss://relay.example.test/ws');
      expect(res.value.rendezvousId).toBe('rv-123');
      expect(res.value.psk).toEqual(psk);
    }

    const expired = parsePairingUri(uri, exp);
    expect(expired.ok).toBe(false);
    if (!expired.ok) {
      expect(expired.error.code).toBe(ProtocolErrorCode.PairingExpired);
    }

    const badVer = parsePairingUri(uri.replace('?v=1&', '?v=2&'), now);
    expect(badVer.ok).toBe(false);
    if (!badVer.ok) {
      expect(badVer.error.code).toBe(ProtocolErrorCode.ProtocolVersion);
    }

    const badId = parsePairingUri(uri.replace(`&pc=${deviceId}&`, '&pc=AAAAAAAAAAAAAAAAAAAAAAAAAA&'), now);
    expect(badId.ok).toBe(false);
    if (!badId.ok) {
      expect(badId.error.code).toBe(ProtocolErrorCode.AuthFailed);
    }

    staticKp.dispose();
  });

  it('encodes canonical PairStatement and signs/verifies with Ed25519', () => {
    const seed = nobleCrypto.randomBytes(32);
    const pub = signingPublicKey(seed);
    const hh = new Uint8Array(32).fill(0x42);
    const stmt = {
      version: 1,
      deviceA: 'PCDEVICEID1234567890123456',
      deviceB: 'MOBILEDID12345678901234567',
      handshakeHash: hh,
      issuedAtUnixSeconds: 1765000000,
    };

    const canonical = new TextDecoder().decode(encodePairStatementCanonical(stmt));
    expect(canonical).toBe(
      `{"v":1,"a":"PCDEVICEID1234567890123456","b":"MOBILEDID12345678901234567","hh":"${encodeBase64Url(hh)}","iat":1765000000}`,
    );

    const sig = signPairStatement(seed, stmt);
    expect(verifyPairStatement(pub, stmt, sig)).toBe(true);
    expect(verifyPairStatement(pub, {...stmt, issuedAtUnixSeconds: 1765000001}, sig)).toBe(false);
  });

  it('encodes and validates PairingMessage3Payload', () => {
    const pub = signingPublicKey(nobleCrypto.randomBytes(32));
    const encoded = encodePairingMessage3Payload({
      deviceName: 'Redmi 9T',
      signingPublicKey: pub,
      platform: 'android',
    });
    const parsed = JSON.parse(new TextDecoder().decode(encoded)) as Record<string, string>;
    expect(parsed.deviceName).toBe('Redmi 9T');
    expect(parsed.ed25519Pub).toBe(encodeBase64Url(pub));
    expect(parsed.platform).toBe('android');

    expect(() =>
      encodePairingMessage3Payload({deviceName: 'Bad\nName', signingPublicKey: pub, platform: 'android'}),
    ).toThrow();
  });
});


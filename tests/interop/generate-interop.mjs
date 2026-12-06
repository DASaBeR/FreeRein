// Generates tests/interop/noise-interop-v1.json: FreeRein-specific Noise vectors (prologue, payload rules, header AD, rekey,
// SAS, device IDs) that the .NET and TypeScript implementations must both reproduce byte for byte.
//
// This file is a THIRD Noise implementation, on Node's built-in crypto (OpenSSL), independent of the .NET code (NSec + BCL) and
// of the TypeScript package (@noble). Before writing anything it checks itself against the official vectors in
// official/noise-official-vectors.json and refuses to write if any of them fails.
//
// Usage: node tests/interop/generate-interop.mjs
import {createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Buffer.from(s, 'hex');
const ascii = (s) => Buffer.from(s, 'ascii');

// ---- primitives -----------------------------------------------------------------------------------------------------------
const X25519_PKCS8 = unhex('302e020100300506032b656e04220420');
const ED25519_PKCS8 = unhex('302e020100300506032b657004220420');
const X25519_SPKI = unhex('302a300506032b656e032100');
const x25519Private = (raw) => createPrivateKey({key: Buffer.concat([X25519_PKCS8, raw]), format: 'der', type: 'pkcs8'});
const x25519Public = (raw) => Buffer.from(createPublicKey(x25519Private(raw)).export({format: 'der', type: 'spki'})).subarray(-32);
const dh = (priv, pub) => {
  const out = diffieHellman({privateKey: x25519Private(priv), publicKey: createPublicKey({key: Buffer.concat([X25519_SPKI, pub]), format: 'der', type: 'spki'})});
  if (out.every((b) => b === 0)) throw new Error('all-zero DH');
  return out;
};
const ed25519Public = (seed) => Buffer.from(createPublicKey(createPrivateKey({key: Buffer.concat([ED25519_PKCS8, seed]), format: 'der', type: 'pkcs8'})).export({format: 'der', type: 'spki'})).subarray(-32);
const ed25519Sign = (seed, data) => sign(null, data, createPrivateKey({key: Buffer.concat([ED25519_PKCS8, seed]), format: 'der', type: 'pkcs8'}));
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const hmac = (key, ...parts) => createHmac('sha256', key).update(Buffer.concat(parts)).digest();
const nonce = (n) => {
  const b = Buffer.alloc(12);
  b.writeBigUInt64LE(BigInt(n), 4);
  return b;
};
const encrypt = (k, n, ad, pt) => {
  const c = createCipheriv('chacha20-poly1305', k, nonce(n), {authTagLength: 16});
  c.setAAD(ad, {plaintextLength: pt.length});
  return Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
};
const decrypt = (k, n, ad, ct) => {
  const d = createDecipheriv('chacha20-poly1305', k, nonce(n), {authTagLength: 16});
  d.setAAD(ad, {plaintextLength: ct.length - 16});
  d.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
};
const hkdf = (ck, ikm, n) => {
  const temp = hmac(ck, ikm);
  const o1 = hmac(temp, Buffer.from([1]));
  const o2 = hmac(temp, o1, Buffer.from([2]));
  return n === 2 ? [o1, o2] : [o1, o2, hmac(temp, o2, Buffer.from([3]))];
};

// ---- Noise (spec section 5), XXpsk3 and KK only -----------------------------------------------------------------------------
class Cipher {
  constructor(k) {
    this.k = k;
    this.n = 0n;
  }
  enc(ad, pt) {
    if (!this.k) return Buffer.from(pt);
    return encrypt(this.k, this.n++, ad, pt);
  }
  dec(ad, ct) {
    if (!this.k) return Buffer.from(ct);
    const pt = decrypt(this.k, this.n, ad, ct);
    this.n++;
    return pt;
  }
  rekey() {
    this.k = encrypt(this.k, 0xffffffffffffffffn, Buffer.alloc(0), Buffer.alloc(32)).subarray(0, 32);
  }
}

const PATTERNS = {
  XXpsk3: {name: 'Noise_XXpsk3_25519_ChaChaPoly_SHA256', psk: true, pre: false, msgs: [['e'], ['e', 'ee', 's', 'es'], ['s', 'se', 'psk']]},
  KK: {name: 'Noise_KK_25519_ChaChaPoly_SHA256', psk: false, pre: true, msgs: [['e', 'es', 'ss'], ['e', 'ee', 'se']]},
};

class Handshake {
  constructor({pattern, initiator, prologue, s, e, rs, psk}) {
    this.p = PATTERNS[pattern];
    this.initiator = initiator;
    this.s = s;
    this.e = e;
    this.rs = rs;
    this.psk = psk;
    this.pin = pattern === 'XXpsk3' ? rs : undefined;
    if (pattern === 'XXpsk3') this.rs = undefined;
    const name = ascii(this.p.name);
    this.h = name.length <= 32 ? Buffer.concat([name, Buffer.alloc(32 - name.length)]) : sha256(name);
    this.ck = Buffer.from(this.h);
    this.c = new Cipher();
    this.mixHash(prologue);
    if (this.p.pre) {
      const sPub = x25519Public(s);
      this.mixHash(initiator ? sPub : rs);
      this.mixHash(initiator ? rs : sPub);
    }
    this.i = 0;
  }
  mixHash(d) {
    this.h = sha256(this.h, d);
  }
  mixKey(ikm) {
    const [ck, k] = hkdf(this.ck, ikm, 2);
    this.ck = ck;
    this.c = new Cipher(k);
  }
  mixKeyAndHash(ikm) {
    const [ck, th, k] = hkdf(this.ck, ikm, 3);
    this.ck = ck;
    this.mixHash(th);
    this.c = new Cipher(k);
  }
  encHash(pt) {
    const ct = this.c.enc(this.h, pt);
    this.mixHash(ct);
    return ct;
  }
  decHash(ct) {
    const pt = this.c.dec(this.h, ct);
    this.mixHash(ct);
    return pt;
  }
  dhToken(t) {
    const I = this.initiator;
    const pairs = {ee: [this.e, this.re], es: I ? [this.e, this.rs] : [this.s, this.re], se: I ? [this.s, this.re] : [this.e, this.rs], ss: [this.s, this.rs]};
    const [l, r] = pairs[t];
    this.mixKey(dh(l, r));
  }
  write(payload) {
    const out = [];
    for (const t of this.p.msgs[this.i]) {
      if (t === 'e') {
        const pub = x25519Public(this.e);
        out.push(pub);
        this.mixHash(pub);
        if (this.p.psk) this.mixKey(pub);
      } else if (t === 's') out.push(this.encHash(x25519Public(this.s)));
      else if (t === 'psk') this.mixKeyAndHash(this.psk);
      else this.dhToken(t);
    }
    out.push(this.encHash(payload));
    this.i++;
    return Buffer.concat(out);
  }
  read(msg) {
    let o = 0;
    for (const t of this.p.msgs[this.i]) {
      if (t === 'e') {
        this.re = msg.subarray(o, o + 32);
        o += 32;
        this.mixHash(this.re);
        if (this.p.psk) this.mixKey(this.re);
      } else if (t === 's') {
        const len = this.c.k ? 48 : 32;
        this.rs = this.decHash(msg.subarray(o, o + len));
        o += len;
        if (this.pin && !this.rs.equals(this.pin)) throw new Error('pin mismatch');
      } else if (t === 'psk') this.mixKeyAndHash(this.psk);
      else this.dhToken(t);
    }
    const payload = this.decHash(msg.subarray(o));
    this.i++;
    return payload;
  }
  get done() {
    return this.i === this.p.msgs.length;
  }
  split() {
    const [k1, k2] = hkdf(this.ck, Buffer.alloc(0), 2);
    return this.initiator ? {send: new Cipher(k1), recv: new Cipher(k2)} : {send: new Cipher(k2), recv: new Cipher(k1)};
  }
}

// ---- self-check against the official vectors ----------------------------------------------------------------------------------
const official = JSON.parse(readFileSync(join(here, 'official', 'noise-official-vectors.json'), 'utf8'));
for (const v of official.vectors) {
  const pattern = v.protocol_name.includes('XXpsk3') ? 'XXpsk3' : 'KK';
  const hsLen = pattern === 'XXpsk3' ? 3 : 2;
  const mk = (side) =>
    new Handshake({
      pattern,
      initiator: side === 'init',
      prologue: unhex(v[`${side}_prologue`]),
      s: unhex(v[`${side}_static`]),
      e: unhex(v[`${side}_ephemeral`]),
      rs: pattern === 'KK' ? unhex(v[`${side}_remote_static`]) : undefined,
      psk: v[`${side}_psks`]?.length ? unhex(v[`${side}_psks`][0]) : undefined,
    });
  const a = mk('init');
  const b = mk('resp');
  v.messages.forEach((m, i) => {
    let ct;
    if (i < hsLen) {
      const [w, r] = i % 2 === 0 ? [a, b] : [b, a];
      ct = w.write(unhex(m.payload));
      if (!r.read(ct).equals(unhex(m.payload))) throw new Error('payload');
      if (i === hsLen - 1) {
        if (v.handshake_hash && hex(a.h) !== v.handshake_hash) throw new Error(`${v.source} ${v.protocol_name}: handshake hash`);
        a.t = a.split();
        b.t = b.split();
      }
    } else {
      const [w, r] = i % 2 === 0 ? [a, b] : [b, a];
      ct = w.t.send.enc(Buffer.alloc(0), unhex(m.payload));
      r.t.recv.dec(Buffer.alloc(0), ct);
    }
    if (hex(ct) !== m.ciphertext) throw new Error(`${v.source} ${v.protocol_name}: message ${i} differs`);
  });
}
console.log(`self-check: ${official.vectors.length} official vectors reproduced`);

// ---- FreeRein layer -----------------------------------------------------------------------------------------------------------
const prologue = (mode) => Buffer.concat([ascii('FreeRein/1'), Buffer.from([0]), ascii(mode)]);
const sas = (h) => (Buffer.from(hkdfSync('sha256', h, Buffer.alloc(0), ascii('FreeRein-SAS/1'), 8)).readBigUInt64BE(0) % 1000000n).toString().padStart(6, '0');
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const base32 = (b) => {
  let bits = 0,
    value = 0,
    out = '';
  for (const byte of b) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
};
const ids = (xPub, edPub) => {
  const d = sha256(ascii('FreeRein-DeviceId/1'), xPub, edPub);
  const f = hex(d).toUpperCase().slice(0, 20);
  return {deviceId: base32(d).slice(0, 26), fingerprint: [0, 4, 8, 12, 16].map((i) => f.slice(i, i + 4)).join('-')};
};
// Canonical header without src (protocol doc sections 2 and 4). Values here are fixed test identifiers, already valid.
const ad = (h) => ascii(`{"v":1,"t":"${h.t}"` + (h.dst ? `,"dst":"${h.dst}"` : '') + (h.ch ? `,"ch":"${h.ch}"` : '') + (h.id ? `,"id":"${h.id}"` : '') + '}');

// Deterministic test keys: SHA-256 of a label. Test-only values; never use them for anything real.
const key = (label) => sha256(ascii(`FreeRein interop test key: ${label}`));
const device = (name) => {
  const x = key(`${name} x25519`);
  const ed = key(`${name} ed25519 seed`);
  const xPub = x25519Public(x);
  const edPub = ed25519Public(ed);
  return {name, x25519Private: hex(x), x25519Public: hex(xPub), ed25519Seed: hex(ed), ed25519Public: hex(edPub), ...ids(xPub, edPub)};
};
const mobile = device('mobile');
const pc = device('pc');

function runSession({name, pattern, mode, init, resp, initE, respE, psk, payloads, transport}) {
  const I = new Handshake({pattern, initiator: true, prologue: prologue(mode), s: unhex(init.x25519Private), e: initE, rs: unhex(resp.x25519Public), psk});
  const R = new Handshake({pattern, initiator: false, prologue: prologue(mode), s: unhex(resp.x25519Private), e: respE, rs: pattern === 'KK' ? unhex(init.x25519Public) : undefined, psk});
  const handshake = [];
  let turn = 0;
  while (!I.done) {
    const [w, r, from] = turn % 2 === 0 ? [I, R, 'initiator'] : [R, I, 'responder'];
    const payload = payloads[turn] ?? Buffer.alloc(0);
    const msg = w.write(payload);
    if (!r.read(msg).equals(payload)) throw new Error('payload');
    handshake.push({from, payloadHex: hex(payload), messageHex: hex(msg)});
    turn++;
  }
  if (!I.h.equals(R.h)) throw new Error('hash');
  const ti = I.split();
  const tr = R.split();
  const steps = [];
  for (const step of transport) {
    const [s, r] = step.from === 'initiator' ? [ti, tr] : [tr, ti];
    if (step.op === 'rekey') {
      s.send.rekey();
      r.recv.rekey();
      steps.push(step);
      continue;
    }
    const a = ad(step.header);
    const ct = s.send.enc(a, step.payload);
    if (!r.recv.dec(a, ct).equals(step.payload)) throw new Error('transport');
    steps.push({op: 'message', from: step.from, header: step.header, adHex: hex(a), payloadHex: hex(step.payload), ciphertextHex: hex(ct)});
  }
  return {
    name,
    protocolName: PATTERNS[pattern].name,
    mode,
    prologueHex: hex(prologue(mode)),
    initiator: init.name,
    responder: resp.name,
    initiatorEphemeralPrivate: hex(initE),
    responderEphemeralPrivate: hex(respE),
    ...(psk ? {pskHex: hex(psk)} : {}),
    handshake,
    handshakeHash: hex(I.h),
    sas: sas(I.h),
    transport: steps,
  };
}

const ID = (n) => `AAAAAAAAAAAAAAA${n}`;
const inner = (seq, kind, body) => ascii(JSON.stringify({seq, ts: 1764748800000 + seq, kind, body}));
const relayHdr = (n, src) => ({v: 1, t: 'd', dst: pc.deviceId, ...(src ? {src} : {}), ch: 'chRelay01', id: ID(n)});

const pairingPayload = ascii(JSON.stringify({name: 'Test phone', platform: 'android', ed25519: Buffer.from(unhex(mobile.ed25519Public)).toString('base64url')}));
const sessions = [
  runSession({
    name: 'pairing over a direct connection (XXpsk3, the Mobile pins the PC key from the QR code)',
    pattern: 'XXpsk3',
    mode: 'direct',
    init: mobile,
    resp: pc,
    initE: key('pairing mobile ephemeral'),
    respE: key('pairing pc ephemeral'),
    psk: key('pairing psk'),
    payloads: {2: pairingPayload},
    transport: [
      {from: 'initiator', header: {v: 1, t: 'd', ch: 'chPair01', id: ID('A')}, payload: inner(1, 'hello', {minor: 0, features: []})},
      {from: 'responder', header: {v: 1, t: 'd', ch: 'chPair01', id: ID('B')}, payload: inner(1, 'hello.ack', {minor: 0})},
      {from: 'initiator', header: {v: 1, t: 'd', ch: 'chPair01', id: ID('C')}, payload: Buffer.alloc(0)},
    ],
  }),
  runSession({
    name: 'reconnect through the Relay (KK), with a send rekey by the Mobile; src is rewritten by the Relay and not part of AD',
    pattern: 'KK',
    mode: 'relay',
    init: mobile,
    resp: pc,
    initE: key('reconnect mobile ephemeral'),
    respE: key('reconnect pc ephemeral'),
    payloads: {},
    transport: [
      {from: 'initiator', header: relayHdr('1', mobile.deviceId), payload: inner(10, 'ping', {})},
      {from: 'responder', header: {v: 1, t: 'd', dst: mobile.deviceId, src: pc.deviceId, ch: 'chRelay01', id: ID('2')}, payload: inner(20, 'pong', {})},
      {from: 'initiator', header: relayHdr('3'), payload: inner(11, 'rekey', {})},
      {op: 'rekey', from: 'initiator'},
      {from: 'initiator', header: relayHdr('4'), payload: inner(12, 'agent.prompt', {sessionId: 's1', text: 'héllo 😀'})},
      {from: 'initiator', header: relayHdr('5'), payload: Buffer.alloc(4096, 0x61)},
      {from: 'responder', header: {v: 1, t: 'd', dst: mobile.deviceId, ch: 'chRelay01', id: ID('6')}, payload: inner(21, 'ack', {upTo: 12})},
    ],
  }),
];

// SAS edge cases: a hash whose SAS has a leading zero, plus fixed hashes.
const sasVectors = [];
for (let i = 0; sasVectors.length < 6; i++) {
  const h = sha256(ascii(`sas ${i}`));
  const s = sas(h);
  if (sasVectors.length < 4 || s.startsWith('0')) sasVectors.push({handshakeHash: hex(h), sas: s});
}
if (!sasVectors.some((v) => v.sas.startsWith('0'))) throw new Error('no leading-zero SAS case');

// The PairStatement signature (pairing doc) is not defined byte-exactly yet; only the Ed25519 primitive is pinned here.
const signature = {seedHex: mobile.ed25519Seed, publicHex: mobile.ed25519Public, messageHex: hex(ascii('FreeRein interop signature check')), signatureHex: hex(ed25519Sign(unhex(mobile.ed25519Seed), ascii('FreeRein interop signature check')))};

const out = {
  $comment:
    'Generated by generate-interop.mjs (Node crypto, an implementation independent of both the .NET and TypeScript code). Do not edit by hand. Test keys only. ' +
    'Handshake payloads are empty except XXpsk3 message 3 (pairing data). AD = canonical outer header without src. Transport steps run in order; ' +
    'a rekey step applies Noise Rekey() to the sender\'s send key and the receiver\'s receive key.',
  version: 1,
  prologues: {direct: hex(prologue('direct')), relay: hex(prologue('relay'))},
  devices: [mobile, pc],
  sessions,
  sas: sasVectors,
  signature,
};
writeFileSync(join(here, 'noise-interop-v1.json'), JSON.stringify(out, null, 1) + '\n');
console.log(`wrote noise-interop-v1.json: ${sessions.length} sessions, ${sasVectors.length} SAS vectors, ${out.devices.length} devices`);

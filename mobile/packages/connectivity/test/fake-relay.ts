import {
  ProtocolErrorCode,
  RelayAuthClient,
  SecureChannelClient,
  buildRelayAuthSigningInput,
  decodeBase64Url,
  decodeFrame,
  deviceIds,
  encodeBase64Url,
  encodeFrame,
  nobleCrypto,
  signPairStatement,
  verify,
  verifyPairStatement,
  type BinarySocket,
  type BinarySocketFactory,
  type FrameTransport,
  type MobileDeviceIdentity,
  type PairStatement,
} from '../src';

const enc = new TextEncoder();
const dec = new TextDecoder();

interface FakeConn {
  deviceId?: string;
  deliver(raw: Uint8Array): void;
  close(code: number, reason: string): void;
}

/**
 * In-memory stand-in for the blind Relay (`AuthenticatedRelayRouter`): challenge-response auth, single-use invites,
 * rendezvous that binds its first sender, dual-signed grants, and forwarding with `src` stamped by the Relay.
 */
export class FakeRelay {
  readonly origin = 'wss://relay.test/ws';
  readonly devices = new Map<string, {ed: Uint8Array}>();
  readonly invites = new Set<string>();
  readonly grants = new Set<string>();
  readonly rendezvous = new Map<string, {owner: string; bound?: string}>();
  readonly enrollAttempts: string[] = [];
  private readonly online = new Map<string, FakeConn>();

  register(identity: MobileDeviceIdentity): void {
    this.devices.set(identity.deviceId, {ed: identity.signingPublicKey});
  }

  newInvite(): string {
    const token = encodeBase64Url(nobleCrypto.randomBytes(32));
    this.invites.add(token);
    return token;
  }

  hasGrant(a: string, b: string): boolean {
    return this.grants.has(grantKey(a, b));
  }

  readonly socketFactory: BinarySocketFactory = async () => this.openSocket();

  private openSocket(): BinarySocket {
    const challenge = nobleCrypto.randomBytes(32);
    let onMsg: ((d: Uint8Array) => void) | undefined;
    let onClose: ((code: number, reason: string) => void) | undefined;
    let closed = false;
    const conn: FakeConn = {
      // Like a real socket: a frame sent before the close is still delivered (the Relay sends its error reply, then
      // closes). Checking `closed` at delivery time dropped those replies and hid the client's refusal handling.
      deliver: raw => {
        if (closed) return;
        queueMicrotask(() => onMsg?.(raw));
      },
      close: (code, reason) => {
        if (closed) return;
        closed = true;
        if (conn.deviceId && this.online.get(conn.deviceId) === conn) this.online.delete(conn.deviceId);
        queueMicrotask(() => onClose?.(code, reason));
      },
    };
    const control = (obj: Record<string, unknown>) => {
      const f = encodeFrame({v: 1, t: 'c'}, enc.encode(JSON.stringify(obj)));
      if (!f.ok) throw new Error('encode');
      conn.deliver(f.value);
    };
    let authed = false;

    const handle = (raw: Uint8Array) => {
      const frame = decodeFrame(raw);
      if (!frame.ok) return;
      const {header, body} = frame.value;
      if (header.t === 'c') {
        const msg = JSON.parse(dec.decode(body)) as Record<string, unknown>;
        if (!authed && msg.kind === 'enroll') {
          const invite = String(msg.invite);
          this.enrollAttempts.push(invite);
          const ed = decodeBase64Url(String(msg.ed25519Pub), 32);
          const x = decodeBase64Url(String(msg.x25519Pub), 32);
          if (!ed || !x || !this.invites.delete(invite)) {
            control({kind: 'error', code: ProtocolErrorCode.NotAuthorized});
            conn.close(1008, ProtocolErrorCode.NotAuthorized);
            return;
          }
          const id = deviceIds(x, ed).deviceId;
          if (this.devices.has(id)) {
            control({kind: 'error', code: ProtocolErrorCode.NotAuthorized});
            conn.close(1008, ProtocolErrorCode.NotAuthorized);
            return;
          }
          this.devices.set(id, {ed});
          control({kind: 'enroll.ok', deviceId: id});
          return;
        }
        if (!authed && msg.kind === 'auth.response') {
          const dev = this.devices.get(String(msg.deviceId));
          const sig = decodeBase64Url(String(msg.sig), 64);
          if (!dev || !sig || !verify(dev.ed, buildRelayAuthSigningInput(this.origin, challenge, Number(msg.ts)), sig)) {
            control({kind: 'error', code: ProtocolErrorCode.NotAuthorized});
            conn.close(1008, ProtocolErrorCode.NotAuthorized);
            return;
          }
          authed = true;
          conn.deviceId = String(msg.deviceId);
          this.online.set(conn.deviceId, conn);
          control({kind: 'auth.ok', deviceId: conn.deviceId});
          return;
        }
        if (authed && msg.kind === 'grant.create') {
          const st = msg.statement as Record<string, unknown>;
          const statement: PairStatement = {
            version: Number(st.v),
            deviceA: String(st.a),
            deviceB: String(st.b),
            handshakeHash: decodeBase64Url(String(st.hh), 32) ?? new Uint8Array(32),
            issuedAtUnixSeconds: Number(st.iat),
          };
          const a = this.devices.get(statement.deviceA);
          const b = this.devices.get(statement.deviceB);
          const sigA = decodeBase64Url(String(msg.sigA), 64);
          const sigB = decodeBase64Url(String(msg.sigB), 64);
          const senderIsParty = conn.deviceId === statement.deviceA || conn.deviceId === statement.deviceB;
          if (!a || !b || !sigA || !sigB || !senderIsParty ||
              !verifyPairStatement(a.ed, statement, sigA) || !verifyPairStatement(b.ed, statement, sigB)) {
            control({kind: 'error', code: ProtocolErrorCode.NotAuthorized});
            return;
          }
          this.grants.add(grantKey(statement.deviceA, statement.deviceB));
          control({kind: 'grant.ok'});
          return;
        }
        control({kind: 'error', code: ProtocolErrorCode.NotAuthorized});
        return;
      }

      if (!authed || !conn.deviceId || !header.dst) return;
      const from = conn.deviceId;
      let target: string | undefined;
      const rv = this.rendezvous.get(header.dst);
      if (rv) {
        rv.bound ??= from;
        if (rv.bound === from) target = rv.owner;
      } else if (
        [...this.rendezvous.values()].some(r => r.owner === from && r.bound === header.dst) ||
        this.hasGrant(from, header.dst)
      ) {
        target = header.dst;
      }
      const dest = target ? this.online.get(target) : undefined;
      if (!dest) return;
      const stamped = encodeFrame({...header, src: from}, body);
      if (stamped.ok) dest.deliver(stamped.value);
    };

    return {
      send: data => handle(data),
      close: (code, reason) => conn.close(code ?? 1000, reason ?? ''),
      onMessage: h => {
        onMsg = h;
        control({kind: 'auth.challenge', nonce: encodeBase64Url(challenge), relayOrigin: this.origin, ts: Math.floor(Date.now() / 1000)});
      },
      onClose: h => {
        onClose = h;
      },
      onError: () => {},
    };
  }
}

function grantKey(a: string, b: string): string {
  return a < b ? `${a}|${b}` : `${b}|${a}`;
}

/** Builds a pairing QR exactly as .NET `PairingUri.Encode` does. */
export function buildPairingQr(
  pc: MobileDeviceIdentity,
  psk: Uint8Array,
  opts: {lan?: string[]; relay?: string; rv?: string; rp?: string; ri?: string; exp?: number} = {},
): string {
  let uri =
    `freerein://pair?v=1&pc=${pc.deviceId}` +
    `&pk=${encodeBase64Url(pc.staticKeyPair.publicKey)}` +
    `&sk=${encodeBase64Url(pc.signingPublicKey)}` +
    `&s=${encodeBase64Url(psk)}` +
    `&exp=${opts.exp ?? Math.floor(Date.now() / 1000) + 120}`;
  if (opts.lan) uri += `&lan=${encodeURIComponent(opts.lan.join(','))}`;
  if (opts.relay) uri += `&relay=${encodeURIComponent(opts.relay)}&rv=${opts.rv}`;
  if (opts.rp) uri += `&rp=${encodeURIComponent(opts.rp)}`;
  if (opts.ri) uri += `&ri=${opts.ri}`;
  return uri;
}

/**
 * The PC half of QR pairing (what .NET `QrPairingService` + `CompanionSessionHost` do): XXpsk3 responder, its signed
 * `pair.confirm`, the phone's `pair.confirm`, then answers pings until the channel closes.
 */
export async function runFakePcPairing(
  transport: FrameTransport,
  pc: MobileDeviceIdentity,
  phone: MobileDeviceIdentity,
  psk: Uint8Array,
  mode: 'direct' | 'relay',
): Promise<SecureChannelClient> {
  const ch = await SecureChannelClient.establish(transport, {pattern: 'XXpsk3', initiator: false, mode, localIdentity: pc, psk});
  await finishFakePcPairing(ch, pc, phone);
  return ch;
}

/** Sends the PC's signed pair.confirm, waits for the phone's, then keeps answering pings. */
export async function finishFakePcPairing(
  ch: SecureChannelClient,
  pc: MobileDeviceIdentity,
  phone: MobileDeviceIdentity,
): Promise<void> {
  const [a, b] = pc.deviceId < phone.deviceId ? [pc.deviceId, phone.deviceId] : [phone.deviceId, pc.deviceId];
  const statement: PairStatement = {
    version: 1,
    deviceA: a,
    deviceB: b,
    handshakeHash: ch.handshakeHash,
    issuedAtUnixSeconds: Math.floor(Date.now() / 1000),
  };
  await ch.send('pair.confirm', {
    statement: {v: 1, a, b, hh: encodeBase64Url(statement.handshakeHash), iat: statement.issuedAtUnixSeconds},
    sig: encodeBase64Url(signPairStatement(pc.signingPrivateKey, statement)),
  });
  const phoneConfirm = await ch.receive();
  if (phoneConfirm?.kind !== 'pair.confirm') throw new Error('expected phone pair.confirm');
  void answerPings(ch);
}

/** Replies `pong` to every `ping` until the channel closes. */
export async function answerPings(ch: SecureChannelClient): Promise<void> {
  try {
    for (;;) {
      const msg = await ch.receive();
      if (!msg) return;
      if (msg.kind === 'ping') await ch.send('pong', {}, msg.corr);
    }
  } catch {
    // Channel closed.
  }
}

/** Connects the fake PC to the fake Relay as an already-enrolled device and opens a rendezvous. */
export async function connectFakePc(relay: FakeRelay, pc: MobileDeviceIdentity, rv: string): Promise<RelayAuthClient> {
  relay.register(pc);
  const client = new RelayAuthClient(pc, relay.socketFactory);
  await client.connect(relay.origin);
  relay.rendezvous.set(rv, {owner: pc.deviceId});
  return client;
}

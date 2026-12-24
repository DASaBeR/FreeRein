import {ProtocolErrorCode, ProtocolError} from './errors';
import {decodeFrame, encodeFrame} from './frame';
import {sign, signingPublicKey, deviceIds} from './noise/freerein';
import {NoiseKeyPair} from './noise/noise';
import {nobleCrypto, type NoiseCrypto} from './noise/crypto';
import {decodeBase64Url, encodeBase64Url, type PairStatement} from './pairing';

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder();

/** Minimal binary WebSocket interface satisfied by browser/RN/Node WebSocket and in-memory test mocks. */
export interface BinarySocket {
  send(data: Uint8Array): void;
  close(code?: number, reason?: string): void;
  onMessage(handler: (data: Uint8Array) => void): void;
  onClose(handler: (code: number, reason: string) => void): void;
  onError(handler: (err: unknown) => void): void;
}

export type BinarySocketFactory = (url: string) => Promise<BinarySocket>;

/** Frame-level transport interface shared by Mode A/B WebSocket and Mode C Relay. */
export interface FrameTransport {
  readonly kind: 'lan' | 'private_network' | 'relay';
  send(frame: Uint8Array): Promise<void>;
  receive(): Promise<Uint8Array | null>;
  close(reason?: ProtocolErrorCode): Promise<void>;
}

/** Mobile device long-term identity (X25519 Noise static key + Ed25519 signing key). */
export interface MobileDeviceIdentity {
  readonly staticKeyPair: NoiseKeyPair;
  readonly staticPrivateKey: Uint8Array;
  readonly signingPrivateKey: Uint8Array;
  readonly signingPublicKey: Uint8Array;
  readonly deviceId: string;
  readonly fingerprint: string;
}

/** Generates a fresh Mobile device identity using the supplied crypto provider. */
export function generateMobileIdentity(crypto: NoiseCrypto = nobleCrypto): MobileDeviceIdentity {
  const staticPrivateKey = crypto.randomBytes(32);
  const staticKeyPair = NoiseKeyPair.fromPrivateKey(staticPrivateKey, crypto);
  const signingPrivateKey = crypto.randomBytes(32);
  const sigPub = signingPublicKey(signingPrivateKey);
  const ids = deviceIds(staticKeyPair.publicKey, sigPub);
  return {
    staticKeyPair,
    staticPrivateKey,
    signingPrivateKey,
    signingPublicKey: sigPub,
    deviceId: ids.deviceId,
    fingerprint: ids.fingerprint,
  };
}

/** Reconstructs a Mobile device identity from persisted 32-byte static + 32-byte signing private keys. */
export function restoreMobileIdentity(
  staticPrivateKey: Uint8Array,
  signingPrivateKey: Uint8Array,
  crypto: NoiseCrypto = nobleCrypto,
): MobileDeviceIdentity {
  const staticKeyPair = NoiseKeyPair.fromPrivateKey(staticPrivateKey, crypto);
  const sigPub = signingPublicKey(signingPrivateKey);
  const ids = deviceIds(staticKeyPair.publicKey, sigPub);
  return {
    staticKeyPair,
    staticPrivateKey: new Uint8Array(staticPrivateKey),
    signingPrivateKey: new Uint8Array(signingPrivateKey),
    signingPublicKey: sigPub,
    deviceId: ids.deviceId,
    fingerprint: ids.fingerprint,
  };
}

/** Domain-separated Relay signing inputs matching .NET `RelayAuthProtocol.cs` byte-for-byte. */
export function buildRelayAuthSigningInput(relayOrigin: string, challenge: Uint8Array, timestampSeconds: number): Uint8Array {
  const prefix = UTF8_ENC.encode(`FreeRein-Relay-Auth/1${relayOrigin}`);
  const tsBytes = UTF8_ENC.encode(String(timestampSeconds));
  const out = new Uint8Array(prefix.length + challenge.length + tsBytes.length);
  out.set(prefix, 0);
  out.set(challenge, prefix.length);
  out.set(tsBytes, prefix.length + challenge.length);
  return out;
}

export function buildRelayRevokeSigningInput(senderDeviceId: string, peerDeviceId: string, timestampSeconds: number): Uint8Array {
  return UTF8_ENC.encode(`FreeRein-Relay-Revoke/1${senderDeviceId}:${peerDeviceId}:${timestampSeconds}`);
}

function encodeControlFrame(json: string): Uint8Array {
  const res = encodeFrame({v: 1, t: 'c'}, UTF8_ENC.encode(json));
  if (!res.ok) {
    throw new Error(`Failed to encode control frame: ${res.error.code}`);
  }
  return res.value;
}

export type RelayClientStatus = 'disconnected' | 'connected' | 'authenticated' | 'going_away';

export interface RelayPresenceUpdate {
  readonly peerDeviceId: string;
  readonly online: boolean;
}

/**
 * TypeScript Mode C Relay client matching .NET `RelayClient` & `AuthenticatedRelayRouter` (roadmap 8A):
 * Ed25519 challenge-response auth, one-time invite enrollment, dual-signed grant creation/revocation,
 * presence notifications, `1001 Going Away` handling, and opaque frame forwarding.
 */
export class RelayAuthClient {
  private socket: BinarySocket | undefined;
  private _state: RelayClientStatus = 'disconnected';
  private _lastError: ProtocolErrorCode | undefined;

  private readonly inboundDataQueue: Uint8Array[] = [];
  private readonly inboundDataWaiters: Array<(frame: Uint8Array | null) => void> = [];
  private readonly preAuthQueue: Uint8Array[] = [];
  private readonly preAuthWaiters: Array<(frame: Uint8Array | null) => void> = [];
  private pendingControlWaiter: {resolve: (msg: Record<string, unknown>) => void; reject: (err: Error) => void} | undefined;
  private closed = false;

  onPresenceChanged: ((ev: RelayPresenceUpdate) => void) | undefined;
  onControlError: ((code: ProtocolErrorCode) => void) | undefined;

  constructor(
    private readonly identity: MobileDeviceIdentity,
    private readonly socketFactory: BinarySocketFactory,
    private readonly nowMs: () => number = () => Date.now(),
  ) {}

  get state(): RelayClientStatus {
    return this._state;
  }

  get lastError(): ProtocolErrorCode | undefined {
    return this._lastError;
  }

  async connect(relayUrl: string): Promise<void> {
    await this.connectInternal(relayUrl, undefined);
  }

  async connectAndEnroll(relayUrl: string, inviteToken: string): Promise<void> {
    await this.connectInternal(relayUrl, inviteToken);
  }

  async createGrant(statement: PairStatement, sigA: Uint8Array, sigB: Uint8Array): Promise<void> {
    this.ensureAuthenticated();
    const payload = JSON.stringify({
      kind: 'grant.create',
      statement: {
        v: statement.version,
        a: statement.deviceA,
        b: statement.deviceB,
        hh: encodeBase64Url(statement.handshakeHash),
        iat: statement.issuedAtUnixSeconds,
      },
      sigA: encodeBase64Url(sigA),
      sigB: encodeBase64Url(sigB),
    });
    const reply = await this.sendControlRpc(payload);
    if (reply.kind !== 'grant.ok') {
      throw this.toProtocolError(reply, ProtocolErrorCode.NotAuthorized);
    }
  }

  async revokeGrant(peerDeviceId: string): Promise<void> {
    this.ensureAuthenticated();
    const ts = Math.floor(this.nowMs() / 1000);
    const sig = sign(this.identity.signingPrivateKey, buildRelayRevokeSigningInput(this.identity.deviceId, peerDeviceId, ts));
    const payload = JSON.stringify({
      kind: 'grant.revoke',
      peer: peerDeviceId,
      ts,
      sig: encodeBase64Url(sig),
    });
    const reply = await this.sendControlRpc(payload);
    if (reply.kind !== 'grant.revoked') {
      throw this.toProtocolError(reply, ProtocolErrorCode.NotAuthorized);
    }
  }

  async sendFrame(frame: Uint8Array): Promise<void> {
    this.ensureAuthenticated();
    this.socket!.send(frame);
  }

  async receiveFrame(): Promise<Uint8Array | null> {
    const queued = this.inboundDataQueue.shift();
    if (queued !== undefined) {
      return queued;
    }
    if (this.closed) {
      return null;
    }
    return new Promise<Uint8Array | null>(resolve => {
      this.inboundDataWaiters.push(resolve);
    });
  }

  asTransport(): FrameTransport {
    return {
      kind: 'relay',
      send: frame => this.sendFrame(frame),
      receive: () => this.receiveFrame(),
      close: reason => this.close(reason),
    };
  }

  async close(reason?: ProtocolErrorCode): Promise<void> {
    this.closed = true;
    if (this.socket) {
      try {
        this.socket.close(reason ? 1008 : 1000, reason ?? '');
      } catch {
        // Closing must never replace the error that made us close (callers classify that error).
      }
      this.socket = undefined;
    }
    if (this._state !== 'going_away') {
      this._state = 'disconnected';
    }
    this.drainWaitersOnClose();
  }

  private async connectInternal(relayUrl: string, inviteToken: string | undefined): Promise<void> {
    const ws = await this.socketFactory(relayUrl);
    this.socket = ws;
    this.closed = false;
    this._state = 'connected';

    ws.onMessage(raw => this.handleIncomingBytes(raw));
    ws.onClose((code, reason) => {
      this.closed = true;
      if (code === 1001) {
        this._state = 'going_away';
      } else {
        this._state = 'disconnected';
      }
      if (reason && Object.values(ProtocolErrorCode).includes(reason as ProtocolErrorCode)) {
        this._lastError = reason as ProtocolErrorCode;
      }
      this.drainWaitersOnClose();
    });
    ws.onError(() => {
      this.closed = true;
      this.drainWaitersOnClose();
    });

    // 1. Read auth.challenge
    const challenge = await this.readPreAuthControl();
    if (challenge.kind !== 'auth.challenge' || typeof challenge.nonce !== 'string' || typeof challenge.relayOrigin !== 'string') {
      await this.close(ProtocolErrorCode.AuthFailed);
      throw new Error('Invalid auth.challenge from Relay');
    }

    const challengeBytes = decodeBase64Url(challenge.nonce, 32);
    if (!challengeBytes) {
      await this.close(ProtocolErrorCode.AuthFailed);
      throw new Error('Invalid challenge nonce length');
    }

    // 2. Optional one-time invite enrollment
    if (inviteToken !== undefined) {
      const enrollJson = JSON.stringify({
        kind: 'enroll',
        invite: inviteToken,
        ed25519Pub: encodeBase64Url(this.identity.signingPublicKey),
        x25519Pub: encodeBase64Url(this.identity.staticKeyPair.publicKey),
      });
      ws.send(encodeControlFrame(enrollJson));
      const enrollResp = await this.readPreAuthControl();
      if (enrollResp.kind !== 'enroll.ok') {
        await this.close(ProtocolErrorCode.NotAuthorized);
        throw this.toProtocolError(enrollResp, ProtocolErrorCode.NotAuthorized);
      }
    }

    // 3. Sign challenge & send auth.response
    const ts = Math.floor(this.nowMs() / 1000);
    const sig = sign(
      this.identity.signingPrivateKey,
      buildRelayAuthSigningInput(challenge.relayOrigin, challengeBytes, ts),
    );
    ws.send(
      encodeControlFrame(
        JSON.stringify({
          kind: 'auth.response',
          deviceId: this.identity.deviceId,
          ts,
          sig: encodeBase64Url(sig),
        }),
      ),
    );

    // 4. Expect auth.ok
    const authResp = await this.readPreAuthControl();
    if (authResp.kind !== 'auth.ok') {
      await this.close(ProtocolErrorCode.AuthFailed);
      throw this.toProtocolError(authResp, ProtocolErrorCode.AuthFailed);
    }

    this._state = 'authenticated';
  }

  private handleIncomingBytes(raw: Uint8Array): void {
    if (this._state !== 'authenticated') {
      const waiter = this.preAuthWaiters.shift();
      if (waiter) {
        waiter(raw);
      } else {
        this.preAuthQueue.push(raw);
      }
      return;
    }

    const decoded = decodeFrame(raw);
    if (!decoded.ok) {
      return;
    }

    if (decoded.value.header.t === 'c') {
      try {
        const obj = JSON.parse(UTF8_DEC.decode(decoded.value.body)) as Record<string, unknown>;
        if (obj.kind === 'presence' && typeof obj.peer === 'string' && typeof obj.online === 'boolean') {
          this.onPresenceChanged?.({peerDeviceId: obj.peer, online: obj.online});
          return;
        }
        if (this.pendingControlWaiter) {
          const w = this.pendingControlWaiter;
          this.pendingControlWaiter = undefined;
          w.resolve(obj);
          return;
        }
        if (obj.kind === 'error' && typeof obj.code === 'string') {
          this._lastError = obj.code as ProtocolErrorCode;
          this.onControlError?.(obj.code as ProtocolErrorCode);
        }
      } catch {
        // Ignore malformed control payload
      }
      return;
    }

    const dataWaiter = this.inboundDataWaiters.shift();
    if (dataWaiter) {
      dataWaiter(raw);
    } else {
      this.inboundDataQueue.push(raw);
    }
  }

  private async readPreAuthControl(): Promise<Record<string, unknown>> {
    const raw =
      this.preAuthQueue.shift() ??
      (await new Promise<Uint8Array | null>(resolve => {
        if (this.closed) {
          resolve(null);
        } else {
          this.preAuthWaiters.push(resolve);
        }
      }));

    if (raw === null) {
      throw new Error(`Relay closed during authentication (${this._lastError ?? ProtocolErrorCode.AuthFailed})`);
    }
    const decoded = decodeFrame(raw);
    if (!decoded.ok || decoded.value.header.t !== 'c') {
      throw new Error('Expected Relay control frame');
    }
    return JSON.parse(UTF8_DEC.decode(decoded.value.body)) as Record<string, unknown>;
  }

  private async sendControlRpc(json: string): Promise<Record<string, unknown>> {
    return new Promise<Record<string, unknown>>((resolve, reject) => {
      this.pendingControlWaiter = {resolve, reject};
      this.socket!.send(encodeControlFrame(json));
    });
  }

  private drainWaitersOnClose(): void {
    while (this.preAuthWaiters.length > 0) {
      this.preAuthWaiters.shift()!(null);
    }
    while (this.inboundDataWaiters.length > 0) {
      this.inboundDataWaiters.shift()!(null);
    }
    if (this.pendingControlWaiter) {
      const w = this.pendingControlWaiter;
      this.pendingControlWaiter = undefined;
      w.reject(new Error('Relay connection closed'));
    }
  }

  private ensureAuthenticated(): void {
    if (this._state !== 'authenticated' || !this.socket) {
      throw new Error('RelayAuthClient is not authenticated');
    }
  }

  private toProtocolError(reply: Record<string, unknown>, fallback: ProtocolErrorCode): Error {
    const code = typeof reply.code === 'string' ? (reply.code as ProtocolErrorCode) : fallback;
    this._lastError = code;
    const err: ProtocolError = {code, detail: `Relay error: ${code}`};
    return Object.assign(new Error(err.detail), {protocolError: err});
  }
}

/** Wraps a standard runtime WebSocket (React Native / Node 22 / Browser) as a `BinarySocket`. */
export function createRuntimeWebSocketFactory(
  WebSocketCtor: new (url: string) => {
    binaryType: string;
    send(data: Uint8Array | ArrayBuffer): void;
    close(code?: number, reason?: string): void;
    onopen: (() => void) | null;
    onmessage: ((ev: {data: unknown}) => void) | null;
    onclose: ((ev: {code?: number; reason?: string}) => void) | null;
    onerror: ((ev: unknown) => void) | null;
  },
): BinarySocketFactory {
  return url =>
    new Promise<BinarySocket>((resolve, reject) => {
      const ws = new WebSocketCtor(url);
      ws.binaryType = 'arraybuffer';
      let msgHandler: ((data: Uint8Array) => void) | undefined;
      let closeHandler: ((code: number, reason: string) => void) | undefined;
      let errHandler: ((err: unknown) => void) | undefined;
      let settled = false;

      ws.onmessage = ev => {
        if (!msgHandler) return;
        if (ev.data instanceof ArrayBuffer) {
          msgHandler(new Uint8Array(ev.data));
        } else if (ArrayBuffer.isView(ev.data)) {
          msgHandler(new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength));
        }
      };
      ws.onclose = ev => {
        closeHandler?.(ev.code ?? 1000, ev.reason ?? '');
      };
      ws.onerror = ev => {
        if (!settled) {
          settled = true;
          reject(ev instanceof Error ? ev : new Error('WebSocket connection failed'));
        } else {
          errHandler?.(ev);
        }
      };
      ws.onopen = () => {
        if (settled) return;
        settled = true;
        resolve({
          send: data => ws.send(data),
          close: (code, reason) => ws.close(standardCloseCode(code), reason),
          onMessage: h => {
            msgHandler = h;
          },
          onClose: h => {
            closeHandler = h;
          },
          onError: h => {
            errHandler = h;
          },
        });
      };
    });
}

/**
 * Browsers and Node accept only 1000 and 3000–4999 in `WebSocket.close()` and throw `InvalidAccessError` for anything
 * else (React Native accepts any code). A throw there replaced the Relay's refusal of an unknown device, so the browser
 * client never enrolled and reported the server as unreachable (2026-12-19 field test). Other codes become 1000; the
 * reason (the protocol error code) is kept.
 */
export function standardCloseCode(code: number | undefined): number | undefined {
  if (code === undefined || code === 1000 || (code >= 3000 && code <= 4999)) {
    return code;
  }
  return 1000;
}

/** Wraps a direct Mode A/B `BinarySocket` as a `FrameTransport`. */
export function wrapDirectSocket(socket: BinarySocket, kind: 'lan' | 'private_network' = 'lan'): FrameTransport {
  const queue: Uint8Array[] = [];
  const waiters: Array<(f: Uint8Array | null) => void> = [];
  let closed = false;

  socket.onMessage(raw => {
    const w = waiters.shift();
    if (w) {
      w(raw);
    } else {
      queue.push(raw);
    }
  });
  const finish = () => {
    closed = true;
    while (waiters.length > 0) {
      waiters.shift()!(null);
    }
  };
  socket.onClose(() => finish());
  socket.onError(() => finish());

  return {
    kind,
    send: async frame => {
      socket.send(frame);
    },
    receive: async () => {
      const next = queue.shift();
      if (next !== undefined) return next;
      if (closed) return null;
      return new Promise<Uint8Array | null>(resolve => waiters.push(resolve));
    },
    close: async reason => {
      socket.close(reason ? 1008 : 1000, reason ?? '');
      finish();
    },
  };
}

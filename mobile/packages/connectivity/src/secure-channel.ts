import {MAJOR_VERSION, MINOR_VERSION} from './constants';
import {ProtocolErrorCode} from './errors';
import {decodeFrame, encodeFrame} from './frame';
import {associatedData, type OuterHeader} from './header';
import {decodeInner, encodeInner, type InnerMessage, type JsonObject} from './inner';
import {nobleCrypto, type NoiseCrypto} from './noise/crypto';
import {computeSas, deviceIds, prologue, type NoiseMode} from './noise/freerein';
import {NoiseHandshake, NoiseTransportSession, type NoisePattern} from './noise/noise';
import {
  decodeBase64Url,
  encodeBase64Url,
  encodePairingMessage3Payload,
  parsePairingUri,
  signPairStatement,
  verifyPairStatement,
  type PairStatement,
} from './pairing';
import type {FrameTransport, MobileDeviceIdentity} from './relay-client';
import {negotiateMinor} from './version';

export interface SecureChannelClientOptions {
  readonly pattern: NoisePattern;
  readonly initiator: boolean;
  readonly mode?: NoiseMode;
  readonly localIdentity: MobileDeviceIdentity;
  readonly remoteStaticPublicKey?: Uint8Array;
  readonly remoteSigningPublicKey?: Uint8Array;
  readonly psk?: Uint8Array;
  readonly xxpsk3Message3Payload?: Uint8Array;
  readonly destinationId?: string;
  readonly localMinorVersion?: number;
  readonly minimumMinorVersion?: number;
  readonly crypto?: NoiseCrypto;
  readonly nowMs?: () => number;
}

function randomId16(crypto: NoiseCrypto): string {
  return encodeBase64Url(crypto.randomBytes(12));
}

/**
 * Full TypeScript Noise secure channel (`XXpsk3` for QR pairing, `KK` for reconnect) over any
 * `FrameTransport` (direct LAN/private WebSocket or Mode C `RelayAuthClient`, roadmap 8A).
 * Wire-compatible byte-for-byte with .NET `NoiseSecureChannel`.
 */
export class SecureChannelClient {
  private nextSeq = 1;
  private lastRecvSeq = 0;
  private closed = false;

  private constructor(
    private readonly transport: FrameTransport,
    private readonly session: NoiseTransportSession,
    private readonly channelId: string,
    private readonly destinationId: string | undefined,
    readonly peerDeviceId: string,
    readonly peerFingerprint: string,
    readonly handshakeHash: Uint8Array,
    readonly negotiatedMinorVersion: number,
    private readonly localRole: 'mobile' | 'pc',
    private readonly crypto: NoiseCrypto,
    private readonly nowMs: () => number,
  ) {}

  static async establish(
    transport: FrameTransport,
    options: SecureChannelClientOptions,
  ): Promise<SecureChannelClient> {
    const crypto = options.crypto ?? nobleCrypto;
    const nowMs = options.nowMs ?? (() => Date.now());
    const mode: NoiseMode = options.mode ?? (transport.kind === 'relay' ? 'relay' : 'direct');
    const localMinor = options.localMinorVersion ?? MINOR_VERSION;
    const minMinor = options.minimumMinorVersion ?? 0;

    const hs = new NoiseHandshake({
      pattern: options.pattern,
      initiator: options.initiator,
      prologue: prologue(mode),
      localStatic: options.localIdentity.staticKeyPair,
      ...(options.remoteStaticPublicKey ? {remoteStatic: options.remoteStaticPublicKey} : {}),
      ...(options.psk ? {psk: options.psk} : {}),
      crypto,
    });

    let channelId: string | undefined = options.initiator ? randomId16(crypto) : undefined;
    let destinationId: string | undefined = options.destinationId;
    let msgIdx = 0;

    while (!hs.isFinished) {
      if (hs.isMyTurn) {
        const allowPayload = options.pattern === 'XXpsk3' && msgIdx === 2;
        const payload = allowPayload && options.xxpsk3Message3Payload ? options.xxpsk3Message3Payload : new Uint8Array(0);
        const body = hs.writeMessage(payload);
        msgIdx++;

        const header: OuterHeader = {
          v: MAJOR_VERSION,
          t: 'hs',
          ...(destinationId ? {dst: destinationId} : {}),
          ch: channelId!,
          id: randomId16(crypto),
        };
        const enc = encodeFrame(header, body);
        if (!enc.ok) {
          await transport.close(enc.error.code);
          throw new Error(`Handshake frame encode failed: ${enc.error.code}`);
        }
        await transport.send(enc.value);
      } else {
        const raw = await transport.receive();
        if (raw === null) {
          throw new Error('Transport closed during Noise handshake');
        }
        const dec = decodeFrame(raw);
        if (!dec.ok || dec.value.header.t !== 'hs' || !dec.value.header.ch) {
          await transport.close(ProtocolErrorCode.MalformedFrame);
          throw new Error('Expected handshake frame');
        }
        if (channelId === undefined) {
          channelId = dec.value.header.ch;
        } else if (channelId !== dec.value.header.ch) {
          await transport.close(ProtocolErrorCode.MalformedFrame);
          throw new Error('Channel ID mismatch during handshake');
        }
        if (!destinationId && mode === 'relay' && dec.value.header.src) {
          destinationId = dec.value.header.src;
        }
        const pt = hs.readMessage(dec.value.body);
        const isMsg3 = options.pattern === 'XXpsk3' && msgIdx === 2;
        msgIdx++;
        if (!isMsg3 && pt.length !== 0) {
          await transport.close(ProtocolErrorCode.AuthFailed);
          throw new Error('Unexpected non-empty handshake payload');
        }
      }
    }

    const result = hs.complete();
    if (options.remoteStaticPublicKey) {
      if (result.remoteStatic.length !== options.remoteStaticPublicKey.length) {
        result.dispose();
        await transport.close(ProtocolErrorCode.AuthFailed);
        throw new Error('Remote static key mismatch');
      }
      let diff = 0;
      for (let i = 0; i < result.remoteStatic.length; i++) {
        diff |= result.remoteStatic[i]! ^ options.remoteStaticPublicKey[i]!;
      }
      if (diff !== 0) {
        result.dispose();
        await transport.close(ProtocolErrorCode.AuthFailed);
        throw new Error('Remote static key mismatch');
      }
    }

    const remoteSigPub = options.remoteSigningPublicKey ?? new Uint8Array(32);
    const ids = deviceIds(result.remoteStatic, remoteSigPub);
    const session = new NoiseTransportSession(result, undefined, nowMs);
    const channel = new SecureChannelClient(
      transport,
      session,
      channelId!,
      destinationId,
      ids.deviceId,
      ids.fingerprint,
      new Uint8Array(result.handshakeHash),
      localMinor,
      options.initiator ? 'mobile' : 'pc',
      crypto,
      nowMs,
    );

    // Negotiate hello / hello.ack
    if (options.initiator) {
      await channel.send('hello', {minor: localMinor});
      const ack = await channel.receive();
      if (!ack || ack.kind !== 'hello.ack' || typeof ack.body.minor !== 'number') {
        await channel.close(ProtocolErrorCode.MalformedFrame);
        throw new Error('Expected hello.ack');
      }
      const neg = negotiateMinor(localMinor, minMinor, ack.body.minor);
      if (!neg.ok) {
        await channel.close(neg.error.code);
        throw new Error(`Minor version negotiation failed: ${neg.error.code}`);
      }
      return new SecureChannelClient(
        transport,
        session,
        channelId!,
        destinationId,
        ids.deviceId,
        ids.fingerprint,
        channel.handshakeHash,
        neg.value,
        channel.localRole,
        crypto,
        nowMs,
      ).syncSeq(channel.nextSeq, channel.lastRecvSeq);
    } else {
      const hello = await channel.receive();
      if (!hello || hello.kind !== 'hello' || typeof hello.body.minor !== 'number') {
        await channel.close(ProtocolErrorCode.MalformedFrame);
        throw new Error('Expected hello');
      }
      const neg = negotiateMinor(localMinor, minMinor, hello.body.minor);
      if (!neg.ok) {
        await channel.close(neg.error.code);
        throw new Error(`Minor version negotiation failed: ${neg.error.code}`);
      }
      await channel.send('hello.ack', {minor: neg.value}, hello.corr);
      return new SecureChannelClient(
        transport,
        session,
        channelId!,
        destinationId,
        ids.deviceId,
        ids.fingerprint,
        channel.handshakeHash,
        neg.value,
        channel.localRole,
        crypto,
        nowMs,
      ).syncSeq(channel.nextSeq, channel.lastRecvSeq);
    }
  }

  private syncSeq(nextSeq: number, lastRecvSeq: number): this {
    this.nextSeq = nextSeq;
    this.lastRecvSeq = lastRecvSeq;
    return this;
  }

  async send(kind: string, body: JsonObject, corr?: string): Promise<number> {
    if (this.closed) {
      throw new Error('SecureChannelClient is closed');
    }
    const seq = this.nextSeq++;
    const msg: InnerMessage = {
      seq,
      ts: this.nowMs(),
      kind,
      ...(corr !== undefined ? {corr} : {}),
      body,
    };
    const encodedInner = encodeInner(msg, this.localRole);
    if (!encodedInner.ok) {
      throw new Error(`Inner encode failed: ${encodedInner.error.code} (${encodedInner.error.detail})`);
    }
    const header: OuterHeader = {
      v: MAJOR_VERSION,
      t: 'd',
      ...(this.destinationId ? {dst: this.destinationId} : {}),
      ch: this.channelId,
      id: randomId16(this.crypto),
    };
    const ad = associatedData(header);
    const ct = this.session.encrypt(ad, encodedInner.value);
    const wire = encodeFrame(header, ct);
    if (!wire.ok) {
      throw new Error(`Frame encode failed: ${wire.error.code}`);
    }
    await this.transport.send(wire.value);
    return seq;
  }

  async receive(): Promise<InnerMessage | null> {
    while (!this.closed) {
      const raw = await this.transport.receive();
      if (raw === null) {
        this.closed = true;
        return null;
      }
      const dec = decodeFrame(raw);
      if (!dec.ok || dec.value.header.t !== 'd' || dec.value.header.ch !== this.channelId) {
        await this.close(ProtocolErrorCode.MalformedFrame);
        return null;
      }
      const ad = associatedData(dec.value.header);
      let pt: Uint8Array;
      try {
        pt = this.session.decrypt(ad, dec.value.body);
      } catch {
        await this.close(ProtocolErrorCode.DecryptFailed);
        return null;
      }
      const peerRole = this.localRole === 'mobile' ? 'pc' : 'mobile';
      const inner = decodeInner(pt, peerRole);
      if (!inner.ok) {
        await this.close(inner.error.code);
        return null;
      }
      if (inner.value.seq <= this.lastRecvSeq) {
        await this.close(ProtocolErrorCode.MalformedFrame);
        return null;
      }
      this.lastRecvSeq = inner.value.seq;
      if (inner.value.kind === 'rekey') {
        this.session.rekeyReceive();
        continue;
      }
      return inner.value;
    }
    return null;
  }

  async close(reason?: ProtocolErrorCode): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.session.dispose();
    await this.transport.close(reason);
  }
}

export interface MobilePairingResult {
  readonly channel: SecureChannelClient;
  readonly pcDeviceId: string;
  readonly pcFingerprint: string;
  readonly pcStaticPublicKey: Uint8Array;
  readonly pcSigningPublicKey: Uint8Array;
  readonly statement: PairStatement;
  readonly mobileSignature: Uint8Array;
  readonly pcSignature: Uint8Array;
}

/**
 * Executes the Mobile half of FreeRein QR pairing (`XXpsk3` + SAS + mutual Ed25519 `pair.confirm`)
 * matching .NET `QrPairingService` byte-for-byte (roadmap 8A).
 */
export async function pairMobileWithQr(
  transport: FrameTransport,
  mobileIdentity: MobileDeviceIdentity,
  deviceName: string,
  platform: string,
  qrUri: string,
  confirmSas: (sasCode: string, pcDeviceId: string, pcFingerprint: string) => Promise<boolean>,
  options?: {mode?: NoiseMode; crypto?: NoiseCrypto; nowMs?: () => number},
): Promise<MobilePairingResult> {
  const crypto = options?.crypto ?? nobleCrypto;
  const nowMs = options?.nowMs ?? (() => Date.now());
  const parsed = parsePairingUri(qrUri, Math.floor(nowMs() / 1000));
  if (!parsed.ok) {
    await transport.close(parsed.error.code);
    throw new Error(`Invalid QR URI: ${parsed.error.code}`);
  }

  const qr = parsed.value;
  const mode: NoiseMode = options?.mode ?? (transport.kind === 'relay' ? 'relay' : 'direct');
  const msg3Payload = encodePairingMessage3Payload({
    deviceName,
    signingPublicKey: mobileIdentity.signingPublicKey,
    platform,
  });

  const channel = await SecureChannelClient.establish(transport, {
    pattern: 'XXpsk3',
    initiator: true,
    mode,
    localIdentity: mobileIdentity,
    remoteStaticPublicKey: qr.pcStaticPublicKey,
    remoteSigningPublicKey: qr.pcSigningPublicKey,
    psk: qr.psk,
    xxpsk3Message3Payload: msg3Payload,
    ...(mode === 'relay' && qr.rendezvousId ? {destinationId: qr.rendezvousId} : {}),
    crypto,
    nowMs,
  });

  const sas = computeSas(channel.handshakeHash);
  const pcIds = deviceIds(qr.pcStaticPublicKey, qr.pcSigningPublicKey);
  const approved = await confirmSas(sas, qr.pcDeviceId, pcIds.fingerprint);
  if (!approved) {
    await channel.close(ProtocolErrorCode.AuthFailed);
    throw new Error('User rejected SAS confirmation');
  }

  // Receive PC's signed pair.confirm statement
  const pcConfirm = await channel.receive();
  if (!pcConfirm || pcConfirm.kind !== 'pair.confirm') {
    await channel.close(ProtocolErrorCode.AuthFailed);
    throw new Error('Expected pair.confirm from PC');
  }

  const stmtObj = pcConfirm.body.statement as Record<string, unknown> | undefined;
  const pcSigStr = pcConfirm.body.sig;
  if (
    !stmtObj ||
    typeof stmtObj.v !== 'number' ||
    typeof stmtObj.a !== 'string' ||
    typeof stmtObj.b !== 'string' ||
    typeof stmtObj.hh !== 'string' ||
    typeof stmtObj.iat !== 'number' ||
    typeof pcSigStr !== 'string'
  ) {
    await channel.close(ProtocolErrorCode.InvalidMessage);
    throw new Error('Malformed pair.confirm from PC');
  }

  const hhBytes = decodeBase64Url(stmtObj.hh, 32);
  const pcSigBytes = decodeBase64Url(pcSigStr, 64);
  if (!hhBytes || !pcSigBytes) {
    await channel.close(ProtocolErrorCode.InvalidMessage);
    throw new Error('Invalid pair.confirm signature or hash');
  }

  const statement: PairStatement = {
    version: stmtObj.v,
    deviceA: stmtObj.a,
    deviceB: stmtObj.b,
    handshakeHash: hhBytes,
    issuedAtUnixSeconds: stmtObj.iat,
  };
  if (!verifyPairStatement(qr.pcSigningPublicKey, statement, pcSigBytes)) {
    await channel.close(ProtocolErrorCode.AuthFailed);
    throw new Error('PC pair.confirm signature verification failed');
  }

  const mobileSig = signPairStatement(mobileIdentity.signingPrivateKey, statement);
  await channel.send('pair.confirm', {
    statement: {
      v: statement.version,
      a: statement.deviceA,
      b: statement.deviceB,
      hh: encodeBase64Url(statement.handshakeHash),
      iat: statement.issuedAtUnixSeconds,
    },
    sig: encodeBase64Url(mobileSig),
  });

  return {
    channel,
    pcDeviceId: qr.pcDeviceId,
    pcFingerprint: pcIds.fingerprint,
    pcStaticPublicKey: qr.pcStaticPublicKey,
    pcSigningPublicKey: qr.pcSigningPublicKey,
    statement,
    mobileSignature: mobileSig,
    pcSignature: pcSigBytes,
  };
}

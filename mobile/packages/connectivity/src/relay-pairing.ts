import {type NoiseCrypto} from './noise/crypto';
import {parsePairingUri} from './pairing';
import {RelayAuthClient, type BinarySocketFactory, type MobileDeviceIdentity} from './relay-client';
import {pairMobileWithQr, type MobilePairingResult, type SecureChannelClient} from './secure-channel';

/**
 * Remote access plan 10B-2: pairing a phone through the user's self-hosted Relay.
 *
 * A pairing QR from a PC that is connected to a Relay carries `relay` + `rv` (single-use rendezvous), optionally `rp`
 * (the Relay's certificate pin for IP-mode servers) and `ri` (a single-use invite so this phone can enroll with the
 * Relay). The phone:
 *  1. connects to the Relay, enrolling with `ri` only when it is not yet known there;
 *  2. runs `XXpsk3` + SAS in Relay mode addressed to the rendezvous;
 *  3. submits the dual-signed pair grant itself (idempotent with the PC's), so the Relay will route `Noise_KK`
 *     reconnects (addressed to the PC's device id) once the short-lived rendezvous is gone.
 */

export type RelayFailureCode = 'certificate' | 'invite_rejected' | 'auth_failed' | 'unreachable';

/** A user-facing explanation of a Relay problem, with something the user can do about it. */
export interface RelayFailure {
  readonly code: RelayFailureCode;
  readonly message: string;
  readonly hint: string;
}

/** Error thrown by the helpers in this module; `failure` is ready to show to the user. */
export class RelayPairingError extends Error {
  constructor(
    readonly failure: RelayFailure,
    readonly causeError?: unknown,
  ) {
    super(failure.message);
    this.name = 'RelayPairingError';
  }
}

export interface RelayPairingOptions {
  readonly deviceName: string;
  readonly platform: string;
  readonly crypto?: NoiseCrypto;
  readonly nowMs?: () => number;
  /** How long to wait for the PC to confirm it saved the pairing (ping barrier). Default 5000 ms. */
  readonly barrierTimeoutMs?: number;
}

export interface RelayPairingOutcome {
  readonly result: MobilePairingResult;
  /** The authenticated Relay connection the pairing ran on. Close it, then reconnect with `Noise_KK`. */
  readonly relay: RelayAuthClient;
  /** Whether this phone's own grant submission succeeded (the PC submits one too). */
  readonly grantSubmitted: boolean;
}

/**
 * Connects and authenticates to the Relay. A phone that is already enrolled just authenticates; otherwise, when an
 * invite is given, it enrolls with it. Trying the plain connection first matters: enrolling an already-known device
 * fails, and a plain attempt never spends the single-use invite.
 */
export async function connectRelayWithOptionalEnroll(
  identity: MobileDeviceIdentity,
  socketFactory: BinarySocketFactory,
  relayUrl: string,
  invite?: string,
  nowMs?: () => number,
): Promise<RelayAuthClient> {
  const plain = new RelayAuthClient(identity, socketFactory, nowMs);
  try {
    await plain.connect(relayUrl);
    return plain;
  } catch (err) {
    await plain.close().catch(() => {});
    if (!isRelayRejection(err, plain)) {
      throw new RelayPairingError(describeRelayFailure(err), err);
    }
    if (invite === undefined) {
      throw new RelayPairingError(describeRelayFailure(err), err);
    }
  }

  const enrolling = new RelayAuthClient(identity, socketFactory, nowMs);
  try {
    await enrolling.connectAndEnroll(relayUrl, invite);
    return enrolling;
  } catch (err) {
    await enrolling.close().catch(() => {});
    throw new RelayPairingError(
      isRelayRejection(err, enrolling) ? INVITE_REJECTED : describeRelayFailure(err),
      err,
    );
  }
}

/** Submits the dual-signed pair grant for a finished pairing (`sigA` belongs to `statement.deviceA`). */
export async function submitPairGrant(relay: RelayAuthClient, result: MobilePairingResult): Promise<void> {
  const pcIsA = result.statement.deviceA === result.pcDeviceId;
  await relay.createGrant(
    result.statement,
    pcIsA ? result.pcSignature : result.mobileSignature,
    pcIsA ? result.mobileSignature : result.pcSignature,
  );
}

/**
 * Pairs through the Relay named in the QR. On success the PC has stored the pairing (ping barrier) and the grant exists
 * (at least the PC's). The returned pairing channel is addressed to the rendezvous, which expires within two minutes:
 * close it and the Relay connection and reconnect with `Noise_KK`.
 */
export async function pairThroughRelay(
  identity: MobileDeviceIdentity,
  socketFactory: BinarySocketFactory,
  qrUri: string,
  confirmSas: (sasCode: string, pcDeviceId: string, pcFingerprint: string) => Promise<boolean>,
  options: RelayPairingOptions,
): Promise<RelayPairingOutcome> {
  const nowMs = options.nowMs ?? (() => Date.now());
  const parsed = parsePairingUri(qrUri, Math.floor(nowMs() / 1000));
  if (!parsed.ok) {
    throw new Error(`Invalid QR URI: ${parsed.error.code}`);
  }
  const {relayUrl, rendezvousId, relayInvite} = parsed.value;
  parsed.value.psk.fill(0);
  if (relayUrl === undefined || rendezvousId === undefined) {
    throw new Error('This pairing code does not include a server.');
  }

  const relay = await connectRelayWithOptionalEnroll(identity, socketFactory, relayUrl, relayInvite, nowMs);
  try {
    const result = await pairMobileWithQr(relay.asTransport(), identity, options.deviceName, options.platform, qrUri, confirmSas, {
      mode: 'relay',
      ...(options.crypto ? {crypto: options.crypto} : {}),
      nowMs,
    });
    await waitForPong(result.channel, options.barrierTimeoutMs ?? 5000);

    let grantSubmitted = false;
    try {
      await submitPairGrant(relay, result);
      grantSubmitted = true;
    } catch {
      // The PC submits the same grant; KK reconnect retries cover the short window until it lands.
    }
    return {result, relay, grantSubmitted};
  } catch (err) {
    await relay.close().catch(() => {});
    throw err;
  }
}

/**
 * After a pairing on the local network whose QR also offered the PC's Relay: enrolls this phone with the QR's invite
 * and submits the pair grant, so the phone can reach the PC through the Relay later (mobile data, other Wi-Fi).
 * Best effort: returns `false` instead of throwing.
 */
export async function registerWithRelayAfterLocalPairing(
  identity: MobileDeviceIdentity,
  socketFactory: BinarySocketFactory,
  relayUrl: string,
  invite: string | undefined,
  result: MobilePairingResult,
  nowMs?: () => number,
): Promise<boolean> {
  let relay: RelayAuthClient | undefined;
  try {
    relay = await connectRelayWithOptionalEnroll(identity, socketFactory, relayUrl, invite, nowMs);
    await submitPairGrant(relay, result);
    return true;
  } catch {
    return false;
  } finally {
    await relay?.close().catch(() => {});
  }
}

const INVITE_REJECTED: RelayFailure = {
  code: 'invite_rejected',
  message: 'Your server did not accept this pairing code. It may have expired or been used already.',
  hint: 'On your computer click "New QR" and scan the new code within two minutes.',
};

/** Maps a Relay connection error to a message and a fix the user can act on. */
export function describeRelayFailure(err: unknown): RelayFailure {
  if (err instanceof RelayPairingError) {
    return err.failure;
  }
  const text = (err instanceof Error ? err.message : String(err)).toLowerCase();
  if (/certificate|spki|pin mismatch|ssl|handshake_failure|trust anchor/.test(text)) {
    return {
      code: 'certificate',
      message: "Your server's security certificate did not match this pairing code.",
      hint: 'If the server was reinstalled or its address changed, connect your computer to it again and show a new QR.',
    };
  }
  // The Relay's refusal arrives either as an error reply (protocolError) or, when the close wins the race, only in the
  // message: "Relay closed during authentication (NOT_AUTHORIZED)".
  const protocolCode =
    (err as {protocolError?: {code?: string}} | null)?.protocolError?.code ??
    (err instanceof Error ? /\(([A-Z_]+)\)\s*$/.exec(err.message)?.[1] : undefined);
  if (protocolCode === 'AUTH_FAILED' || protocolCode === 'NOT_AUTHORIZED' || protocolCode === 'DEVICE_REVOKED') {
    return {
      code: 'auth_failed',
      message: 'Your server refused this phone.',
      hint: "Check that the phone's date and time are set automatically, then pair again with a new QR.",
    };
  }
  return {
    code: 'unreachable',
    message: 'Your server could not be reached.',
    hint: 'Check that the phone is online and the server is running, then try again.',
  };
}

function isRelayRejection(err: unknown, client: RelayAuthClient): boolean {
  if ((err as {protocolError?: unknown} | null)?.protocolError !== undefined || client.lastError !== undefined) {
    return true;
  }
  const text = err instanceof Error ? err.message : String(err);
  return text.startsWith('Relay closed during authentication');
}

async function waitForPong(channel: SecureChannelClient, timeoutMs: number): Promise<void> {
  const corr = `pair-barrier-${Date.now()}`;
  await channel.send('ping', {}, corr);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('Timed out waiting for the computer to confirm the pairing')), timeoutMs);
  });
  try {
    await Promise.race([
      (async () => {
        for (;;) {
          const msg = await channel.receive();
          if (msg === null) {
            throw new Error('The computer closed the pairing connection');
          }
          if (msg.kind === 'pong' && msg.corr === corr) {
            return;
          }
        }
      })(),
      timeout,
    ]);
  } finally {
    clearTimeout(timer);
  }
}

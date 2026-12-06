// Noise (revision 34) for exactly two suites: Noise_XXpsk3_25519_ChaChaPoly_SHA256 and Noise_KK_25519_ChaChaPoly_SHA256.
// Mirrors FreeRein.Connectivity.Security (.NET); both pass the official vectors and tests/interop/noise-interop-v1.json.
import {nobleCrypto, type NoiseCrypto} from './crypto';

export const DH_LENGTH = 32;
export const HASH_LENGTH = 32;
export const TAG_LENGTH = 16;
/** Largest Noise message (spec section 3). */
export const MAX_MESSAGE_LENGTH = 65535;
export const MAX_PLAINTEXT_LENGTH = MAX_MESSAGE_LENGTH - TAG_LENGTH;

export type NoiseFailure = 'MALFORMED_MESSAGE' | 'DECRYPT_FAILED' | 'UNEXPECTED_REMOTE_STATIC' | 'INVALID_PUBLIC_KEY' | 'INVALID_STATE';

/** A Noise failure. The message is constant: never key material or peer data. */
export class NoiseError extends Error {
  constructor(
    readonly failure: NoiseFailure,
    message: string,
  ) {
    super(message);
    this.name = 'NoiseError';
  }
}

export type NoisePattern = 'XXpsk3' | 'KK';

export const protocolName = (p: NoisePattern): string =>
  p === 'XXpsk3' ? 'Noise_XXpsk3_25519_ChaChaPoly_SHA256' : 'Noise_KK_25519_ChaChaPoly_SHA256';

const RESERVED_NONCE = 0xffff_ffff_ffff_ffffn;
const EMPTY = new Uint8Array(0);

const concat = (...parts: Uint8Array[]): Uint8Array => {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};

/** Constant-time equality for equal-length inputs. */
export const constantTimeEqual = (a: Uint8Array, b: Uint8Array): boolean => {
  if (a.length !== b.length) return false;
  let acc = 0;
  for (let i = 0; i < a.length; i++) acc |= a[i]! ^ b[i]!;
  return acc === 0;
};

/** An X25519 key pair. `dispose()` zeroes the private key; `toString()` never shows it. */
export class NoiseKeyPair {
  readonly publicKey: Uint8Array;
  #privateKey: Uint8Array;
  #disposed = false;

  private constructor(
    privateKey: Uint8Array,
    readonly crypto: NoiseCrypto,
  ) {
    this.#privateKey = privateKey;
    this.publicKey = crypto.x25519PublicKey(privateKey);
  }

  static generate(crypto: NoiseCrypto = nobleCrypto): NoiseKeyPair {
    return new NoiseKeyPair(crypto.randomBytes(DH_LENGTH), crypto);
  }

  /** The input is copied; the caller should zero its own copy. */
  static fromPrivateKey(privateKey: Uint8Array, crypto: NoiseCrypto = nobleCrypto): NoiseKeyPair {
    if (privateKey.length !== DH_LENGTH) throw new Error('an X25519 private key is 32 bytes');
    return new NoiseKeyPair(Uint8Array.from(privateKey), crypto);
  }

  /** @internal */
  agree(peerPublicKey: Uint8Array): Uint8Array {
    if (this.#disposed) throw new NoiseError('INVALID_STATE', 'key pair disposed');
    if (peerPublicKey.length !== DH_LENGTH) throw new NoiseError('MALFORMED_MESSAGE', 'public key has the wrong length');
    try {
      return this.crypto.x25519(this.#privateKey, peerPublicKey);
    } catch {
      throw new NoiseError('INVALID_PUBLIC_KEY', 'Diffie-Hellman result is invalid');
    }
  }

  /** @internal For key stores only. */
  exportPrivateKey(): Uint8Array {
    if (this.#disposed) throw new NoiseError('INVALID_STATE', 'key pair disposed');
    return Uint8Array.from(this.#privateKey);
  }

  dispose(): void {
    this.#privateKey.fill(0);
    this.#disposed = true;
  }

  toString(): string {
    return `X25519 key pair (public ${toHex(this.publicKey)}, private key hidden)`;
  }
}

const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

const nonceBytes = (n: bigint): Uint8Array => {
  const out = new Uint8Array(12);
  new DataView(out.buffer).setBigUint64(4, n, true);
  return out;
};

/** Noise CipherState (spec 5.1). @internal */
export class CipherState {
  #key: Uint8Array | undefined;
  nonce = 0n;

  constructor(private readonly crypto: NoiseCrypto) {}

  get hasKey(): boolean {
    return this.#key !== undefined;
  }

  initializeKey(key: Uint8Array): void {
    this.#key?.fill(0);
    this.#key = Uint8Array.from(key.subarray(0, 32));
    this.nonce = 0n;
  }

  encryptWithAd(ad: Uint8Array, plaintext: Uint8Array): Uint8Array {
    if (!this.#key) return Uint8Array.from(plaintext);
    if (this.nonce === RESERVED_NONCE) throw new NoiseError('INVALID_STATE', 'nonce exhausted');
    const out = this.crypto.aeadEncrypt(this.#key, nonceBytes(this.nonce), ad, plaintext);
    this.nonce++;
    return out;
  }

  /** On failure the nonce is not advanced (spec 5.1). */
  decryptWithAd(ad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
    if (!this.#key) return Uint8Array.from(ciphertext);
    if (this.nonce === RESERVED_NONCE) throw new NoiseError('INVALID_STATE', 'nonce exhausted');
    if (ciphertext.length < TAG_LENGTH) throw new NoiseError('MALFORMED_MESSAGE', 'ciphertext shorter than the tag');
    let out: Uint8Array;
    try {
      out = this.crypto.aeadDecrypt(this.#key, nonceBytes(this.nonce), ad, ciphertext);
    } catch {
      throw new NoiseError('DECRYPT_FAILED', 'decryption failed');
    }
    this.nonce++;
    return out;
  }

  /** Spec 11.3: k = ENCRYPT(k, 2^64-1, empty, zeros(32))[0..32]. The nonce is unchanged. */
  rekey(): void {
    if (!this.#key) throw new NoiseError('INVALID_STATE', 'rekey without a key');
    const next = this.crypto.aeadEncrypt(this.#key, nonceBytes(RESERVED_NONCE), EMPTY, new Uint8Array(32)).slice(0, 32);
    this.#key.fill(0);
    this.#key = next;
  }

  dispose(): void {
    this.#key?.fill(0);
    this.#key = undefined;
  }

  toString(): string {
    return `CipherState (n = ${this.nonce}, key ${this.#key ? 'set, hidden' : 'not set'})`;
  }
}

/** Noise SymmetricState (spec 5.2) with SHA-256 and the Noise HKDF (spec 4.3). */
class SymmetricState {
  #ck: Uint8Array;
  h: Uint8Array;
  readonly cipher: CipherState;

  constructor(
    name: string,
    private readonly crypto: NoiseCrypto,
  ) {
    const bytes = Uint8Array.from(name, (c) => c.charCodeAt(0)); // protocol names are ASCII; no TextEncoder (not in React Native types)
    this.h = bytes.length <= HASH_LENGTH ? concat(bytes, new Uint8Array(HASH_LENGTH - bytes.length)) : crypto.sha256(bytes);
    this.#ck = Uint8Array.from(this.h);
    this.cipher = new CipherState(crypto);
  }

  private hkdf(ikm: Uint8Array, n: 2 | 3): Uint8Array[] {
    const temp = this.crypto.hmacSha256(this.#ck, ikm);
    const o1 = this.crypto.hmacSha256(temp, Uint8Array.of(1));
    const o2 = this.crypto.hmacSha256(temp, concat(o1, Uint8Array.of(2)));
    const out = n === 2 ? [o1, o2] : [o1, o2, this.crypto.hmacSha256(temp, concat(o2, Uint8Array.of(3)))];
    temp.fill(0);
    return out;
  }

  mixKey(ikm: Uint8Array): void {
    const [ck, k] = this.hkdf(ikm, 2) as [Uint8Array, Uint8Array];
    this.#ck.fill(0);
    this.#ck = ck;
    this.cipher.initializeKey(k);
    k.fill(0);
  }

  mixHash(data: Uint8Array): void {
    this.h = this.crypto.sha256(concat(this.h, data));
  }

  mixKeyAndHash(ikm: Uint8Array): void {
    const [ck, th, k] = this.hkdf(ikm, 3) as [Uint8Array, Uint8Array, Uint8Array];
    this.#ck.fill(0);
    this.#ck = ck;
    this.mixHash(th);
    this.cipher.initializeKey(k);
    th.fill(0);
    k.fill(0);
  }

  encryptAndHash(plaintext: Uint8Array): Uint8Array {
    const ct = this.cipher.encryptWithAd(this.h, plaintext);
    this.mixHash(ct);
    return ct;
  }

  decryptAndHash(ciphertext: Uint8Array): Uint8Array {
    const pt = this.cipher.decryptWithAd(this.h, ciphertext);
    this.mixHash(ciphertext);
    return pt;
  }

  split(): [CipherState, CipherState] {
    const [k1, k2] = this.hkdf(EMPTY, 2) as [Uint8Array, Uint8Array];
    const c1 = new CipherState(this.crypto);
    const c2 = new CipherState(this.crypto);
    c1.initializeKey(k1);
    c2.initializeKey(k2);
    k1.fill(0);
    k2.fill(0);
    return [c1, c2];
  }

  dispose(): void {
    this.#ck.fill(0);
    this.cipher.dispose();
  }
}

type Token = 'e' | 's' | 'ee' | 'es' | 'se' | 'ss' | 'psk';
const MESSAGES: Record<NoisePattern, Token[][]> = {
  XXpsk3: [['e'], ['e', 'ee', 's', 'es'], ['s', 'se', 'psk']],
  KK: [['e', 'es', 'ss'], ['e', 'ee', 'se']],
};

export interface NoiseHandshakeOptions {
  readonly pattern: NoisePattern;
  readonly initiator: boolean;
  readonly prologue: Uint8Array;
  /** Not owned: the caller disposes it. */
  readonly localStatic: NoiseKeyPair;
  /** KK: required. XXpsk3: optional pin; the handshake fails at once if the peer's static key differs (constant time). */
  readonly remoteStatic?: Uint8Array;
  /** XXpsk3: required, 32 bytes. KK: not allowed. Copied. */
  readonly psk?: Uint8Array;
  /** Test hook for vectors: a fixed ephemeral. Never set in production. @internal */
  readonly fixedEphemeral?: NoiseKeyPair;
  readonly crypto?: NoiseCrypto;
}

/** The result of a completed handshake. */
export class NoiseHandshakeResult {
  /** @internal */
  constructor(
    readonly send: CipherState,
    readonly receive: CipherState,
    readonly handshakeHash: Uint8Array,
    readonly remoteStatic: Uint8Array,
    readonly initiator: boolean,
  ) {}

  dispose(): void {
    this.send.dispose();
    this.receive.dispose();
  }

  toString(): string {
    return 'NoiseHandshakeResult (transport keys hidden)';
  }
}

/** Noise HandshakeState (spec 5.3) for XXpsk3 and KK. Any failure poisons the object and zeroes its secrets. */
export class NoiseHandshake {
  readonly #sym: SymmetricState;
  readonly #messages: Token[][];
  readonly #initiator: boolean;
  readonly #pskMode: boolean;
  readonly #s: NoiseKeyPair;
  readonly #pin: Uint8Array | undefined;
  readonly #psk: Uint8Array | undefined;
  readonly #ownsEphemeral: boolean;
  readonly #crypto: NoiseCrypto;
  #e: NoiseKeyPair | undefined;
  #rs: Uint8Array | undefined;
  #re: Uint8Array | undefined;
  #index = 0;
  #failed = false;
  #finished = false;

  constructor(options: NoiseHandshakeOptions) {
    this.#crypto = options.crypto ?? nobleCrypto;
    this.#initiator = options.initiator;
    this.#s = options.localStatic;
    this.#e = options.fixedEphemeral;
    this.#ownsEphemeral = options.fixedEphemeral === undefined;
    this.#messages = MESSAGES[options.pattern];
    if (options.pattern === 'XXpsk3') {
      this.#pskMode = true;
      if (options.psk?.length !== 32) throw new Error('XXpsk3 needs a 32-byte PSK');
      this.#psk = Uint8Array.from(options.psk);
      if (options.remoteStatic !== undefined) this.#pin = checkedKey(options.remoteStatic);
    } else if (options.pattern === 'KK') {
      this.#pskMode = false;
      if (options.psk !== undefined) throw new Error('KK takes no PSK');
      if (options.remoteStatic === undefined) throw new Error('KK needs the remote static key');
      this.#rs = checkedKey(options.remoteStatic);
    } else {
      throw new Error('unknown pattern');
    }
    this.#sym = new SymmetricState(protocolName(options.pattern), this.#crypto);
    this.#sym.mixHash(options.prologue);
    if (options.pattern === 'KK') {
      // Pre-messages "-> s" then "<- s": the initiator's static key is hashed first on both sides.
      this.#sym.mixHash(this.#initiator ? this.#s.publicKey : this.#rs!);
      this.#sym.mixHash(this.#initiator ? this.#rs! : this.#s.publicKey);
    }
  }

  get isMyTurn(): boolean {
    return !this.#finished && !this.#failed && (this.#index % 2 === 0) === this.#initiator;
  }

  get isFinished(): boolean {
    return this.#finished;
  }

  get handshakeHash(): Uint8Array {
    return Uint8Array.from(this.#sym.h);
  }

  writeMessage(payload: Uint8Array): Uint8Array {
    this.#ensureUsable();
    if (!this.isMyTurn) throw this.#fail('INVALID_STATE', 'not this side\'s turn to write');
    return this.#guard(() => {
      const out: Uint8Array[] = [];
      for (const token of this.#messages[this.#index]!) {
        switch (token) {
          case 'e': {
            if (this.#ownsEphemeral) {
              this.#e?.dispose();
              this.#e = NoiseKeyPair.generate(this.#crypto);
            }
            const pub = this.#e!.publicKey;
            out.push(pub);
            this.#sym.mixHash(pub);
            if (this.#pskMode) this.#sym.mixKey(pub);
            break;
          }
          case 's':
            out.push(this.#sym.encryptAndHash(this.#s.publicKey));
            break;
          case 'psk':
            this.#sym.mixKeyAndHash(this.#psk!);
            break;
          default:
            this.#mixDh(token);
        }
      }
      out.push(this.#sym.encryptAndHash(payload));
      const message = concat(...out);
      if (message.length > MAX_MESSAGE_LENGTH) throw new NoiseError('MALFORMED_MESSAGE', 'handshake message too long');
      this.#advance();
      return message;
    });
  }

  readMessage(message: Uint8Array): Uint8Array {
    this.#ensureUsable();
    if (this.isMyTurn || this.#finished) throw this.#fail('INVALID_STATE', 'not this side\'s turn to read');
    if (message.length > MAX_MESSAGE_LENGTH) throw this.#fail('MALFORMED_MESSAGE', 'handshake message too long');
    return this.#guard(() => {
      let offset = 0;
      const take = (n: number): Uint8Array => {
        if (message.length - offset < n) throw new NoiseError('MALFORMED_MESSAGE', 'handshake message too short');
        const s = message.subarray(offset, offset + n);
        offset += n;
        return s;
      };
      for (const token of this.#messages[this.#index]!) {
        switch (token) {
          case 'e':
            this.#re = Uint8Array.from(take(DH_LENGTH));
            this.#sym.mixHash(this.#re);
            if (this.#pskMode) this.#sym.mixKey(this.#re);
            break;
          case 's': {
            const rs = this.#sym.decryptAndHash(take(DH_LENGTH + (this.#sym.cipher.hasKey ? TAG_LENGTH : 0)));
            if (this.#pin && !constantTimeEqual(rs, this.#pin)) throw new NoiseError('UNEXPECTED_REMOTE_STATIC', 'remote static key is not the expected key');
            this.#rs = rs;
            break;
          }
          case 'psk':
            this.#sym.mixKeyAndHash(this.#psk!);
            break;
          default:
            this.#mixDh(token);
        }
      }
      const payload = this.#sym.decryptAndHash(message.subarray(offset));
      this.#advance();
      return payload;
    });
  }

  /** Returns the transport keys and spends the handshake state. The initiator sends with the first Split key. */
  complete(): NoiseHandshakeResult {
    this.#ensureUsable();
    if (!this.#finished || !this.#rs) throw this.#fail('INVALID_STATE', 'handshake not finished');
    const [c1, c2] = this.#sym.split();
    const hash = Uint8Array.from(this.#sym.h);
    const result = this.#initiator ? new NoiseHandshakeResult(c1, c2, hash, this.#rs, true) : new NoiseHandshakeResult(c2, c1, hash, this.#rs, false);
    this.#failed = true;
    this.#wipe();
    return result;
  }

  dispose(): void {
    this.#failed = true;
    this.#wipe();
  }

  toString(): string {
    return `NoiseHandshake (message ${this.#index}, ${this.#finished ? 'finished' : this.#failed ? 'failed' : 'in progress'}, keys hidden)`;
  }

  #mixDh(token: Token): void {
    const I = this.#initiator;
    const pair: [NoiseKeyPair | undefined, Uint8Array | undefined] =
      token === 'ee' ? [this.#e, this.#re] : token === 'es' ? (I ? [this.#e, this.#rs] : [this.#s, this.#re]) : token === 'se' ? (I ? [this.#s, this.#re] : [this.#e, this.#rs]) : [this.#s, this.#rs];
    const [local, remote] = pair;
    if (!local || !remote) throw new NoiseError('INVALID_STATE', 'missing key for Diffie-Hellman');
    const shared = local.agree(remote);
    try {
      this.#sym.mixKey(shared);
    } finally {
      shared.fill(0);
    }
  }

  #advance(): void {
    this.#index++;
    if (this.#index === this.#messages.length) this.#finished = true;
  }

  #guard<T>(f: () => T): T {
    try {
      return f();
    } catch (e) {
      if (e instanceof NoiseError) throw this.#fail(e.failure, e.message);
      throw this.#fail('INVALID_STATE', 'handshake failed');
    }
  }

  #ensureUsable(): void {
    if (this.#failed) throw new NoiseError('INVALID_STATE', 'handshake state is no longer usable');
  }

  #fail(failure: NoiseFailure, message: string): NoiseError {
    this.#failed = true;
    this.#wipe();
    return new NoiseError(failure, message);
  }

  #wipe(): void {
    if (this.#ownsEphemeral) this.#e?.dispose();
    this.#psk?.fill(0);
    this.#sym.dispose();
  }
}

function checkedKey(key: Uint8Array): Uint8Array {
  if (key.length !== DH_LENGTH) throw new Error('a public key is 32 bytes');
  return Uint8Array.from(key);
}

export interface RekeyPolicy {
  readonly maxMessages: number;
  readonly maxAgeMs: number;
}
export const DEFAULT_REKEY_POLICY: RekeyPolicy = {maxMessages: 10_000, maxAgeMs: 30 * 60 * 1000};

/**
 * The transport phase (protocol doc section 4). Fail closed: the first decryption failure zeroes both keys and every later call
 * throws. Rekey: when `isSendRekeyDue`, send an inner `rekey` message, then call `rekeySend()`; the receiver calls
 * `rekeyReceive()` after decrypting a `rekey` message.
 */
export class NoiseTransportSession {
  #failed = false;
  #sentSinceRekey = 0;
  #sendKeySince: number;

  constructor(
    private readonly keys: NoiseHandshakeResult,
    private readonly policy: RekeyPolicy = DEFAULT_REKEY_POLICY,
    private readonly now: () => number = Date.now,
  ) {
    this.#sendKeySince = now();
  }

  get handshakeHash(): Uint8Array {
    return this.keys.handshakeHash;
  }

  get remoteStatic(): Uint8Array {
    return this.keys.remoteStatic;
  }

  get isFailed(): boolean {
    return this.#failed;
  }

  get isSendRekeyDue(): boolean {
    return !this.#failed && (this.#sentSinceRekey >= this.policy.maxMessages || this.now() - this.#sendKeySince >= this.policy.maxAgeMs);
  }

  encrypt(ad: Uint8Array, plaintext: Uint8Array): Uint8Array {
    this.#ensureUsable();
    if (plaintext.length > MAX_PLAINTEXT_LENGTH) throw new Error('plaintext exceeds the Noise message limit');
    const ct = this.keys.send.encryptWithAd(ad, plaintext);
    this.#sentSinceRekey++;
    return ct;
  }

  decrypt(ad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
    this.#ensureUsable();
    try {
      if (ciphertext.length > MAX_MESSAGE_LENGTH) throw new NoiseError('MALFORMED_MESSAGE', 'transport message exceeds the Noise message limit');
      return this.keys.receive.decryptWithAd(ad, ciphertext);
    } catch (e) {
      this.#failClosed();
      const failure: NoiseFailure = e instanceof NoiseError && e.failure === 'MALFORMED_MESSAGE' ? 'MALFORMED_MESSAGE' : 'DECRYPT_FAILED';
      throw new NoiseError(failure, e instanceof NoiseError ? e.message : 'decryption failed');
    }
  }

  rekeySend(): void {
    this.#ensureUsable();
    this.keys.send.rekey();
    this.#sentSinceRekey = 0;
    this.#sendKeySince = this.now();
  }

  rekeyReceive(): void {
    this.#ensureUsable();
    this.keys.receive.rekey();
  }

  dispose(): void {
    this.#failClosed();
  }

  toString(): string {
    return `NoiseTransportSession (${this.#failed ? 'closed' : 'open'}, keys hidden)`;
  }

  #ensureUsable(): void {
    if (this.#failed) throw new NoiseError('INVALID_STATE', 'session is closed');
  }

  #failClosed(): void {
    this.#failed = true;
    this.keys.dispose();
  }
}

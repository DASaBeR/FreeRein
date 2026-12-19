/**
 * Encrypted key-value storage for the browser app (remote access plan 11, decision D11-1).
 *
 * Values are encrypted with AES-256-GCM under a **non-extractable** WebCrypto key that lives in the same backend
 * (IndexedDB can store `CryptoKey` objects; the raw key bytes are never exposed to JavaScript). This keeps the device's
 * private keys out of plain storage dumps (disk forensics, sync tools, devtools copy of the database). It does **not**
 * stop script running in the page (XSS or a malicious server operator): such script can call `get()` like the app does.
 * That residual risk is accepted and documented in the threat model; the defence is a strict CSP and revocation.
 */

/** Minimal storage backend; the browser app implements it with IndexedDB, tests with a Map. */
export interface KeyValueBackend {
  get(key: string): Promise<unknown>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
}

const WRAP_KEY_ID = '__freerein_wrap_key_v1';
const RECORD_VERSION = 1;
const IV_BYTES = 12;
const UTF8 = new TextEncoder();
const UTF8_DEC = new TextDecoder();

interface EncryptedRecord {
  readonly v: number;
  readonly iv: Uint8Array;
  readonly ct: Uint8Array;
}

export class EncryptedKeyValueStore {
  private keyPromise: Promise<CryptoKey> | undefined;

  constructor(
    private readonly backend: KeyValueBackend,
    private readonly subtle: SubtleCrypto = globalThis.crypto.subtle,
    private readonly randomBytes: (length: number) => Uint8Array = n => globalThis.crypto.getRandomValues(new Uint8Array(n)),
  ) {}

  /** Stores `value` encrypted. The key name is bound to the ciphertext (AAD), so records cannot be swapped. */
  async putBytes(key: string, value: Uint8Array): Promise<void> {
    const wrapKey = await this.wrappingKey();
    const iv = this.randomBytes(IV_BYTES);
    const ct = new Uint8Array(
      await this.subtle.encrypt({name: 'AES-GCM', iv: toBuffer(iv), additionalData: toBuffer(aad(key))}, wrapKey, toBuffer(value)),
    );
    const record: EncryptedRecord = {v: RECORD_VERSION, iv, ct};
    await this.backend.put(key, record);
  }

  /** Returns the decrypted value, `null` when absent. Throws when the record was tampered with or the key is gone. */
  async getBytes(key: string): Promise<Uint8Array | null> {
    const raw = await this.backend.get(key);
    if (raw === undefined || raw === null) {
      return null;
    }
    const record = raw as Partial<EncryptedRecord>;
    if (record.v !== RECORD_VERSION || !(record.iv instanceof Uint8Array) || !(record.ct instanceof Uint8Array)) {
      throw new Error('Stored record has an unknown format');
    }
    const wrapKey = await this.wrappingKey();
    const pt = await this.subtle.decrypt(
      {name: 'AES-GCM', iv: toBuffer(record.iv), additionalData: toBuffer(aad(key))},
      wrapKey,
      toBuffer(record.ct),
    );
    return new Uint8Array(pt);
  }

  async putJson(key: string, value: unknown): Promise<void> {
    await this.putBytes(key, UTF8.encode(JSON.stringify(value)));
  }

  async getJson<T>(key: string): Promise<T | null> {
    const bytes = await this.getBytes(key);
    return bytes ? (JSON.parse(UTF8_DEC.decode(bytes)) as T) : null;
  }

  async delete(key: string): Promise<void> {
    await this.backend.delete(key);
  }

  private wrappingKey(): Promise<CryptoKey> {
    this.keyPromise ??= this.loadOrCreateWrappingKey();
    return this.keyPromise;
  }

  private async loadOrCreateWrappingKey(): Promise<CryptoKey> {
    const existing = await this.backend.get(WRAP_KEY_ID);
    if (existing) {
      return existing as CryptoKey;
    }
    const created = await this.subtle.generateKey({name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
    await this.backend.put(WRAP_KEY_ID, created);
    return created;
  }
}

function aad(key: string): Uint8Array {
  return UTF8.encode(`FreeRein-Store/1:${key}`);
}

function toBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

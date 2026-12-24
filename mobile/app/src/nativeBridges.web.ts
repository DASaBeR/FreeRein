import {
  EncryptedKeyValueStore,
  generateMobileIdentity,
  normalizePairingLink,
  restoreMobileIdentity,
  webPairingLinkHost,
  type DiscoveredHost,
  type KeyValueBackend,
  type MobileDeviceIdentity,
  type NetworkAvailability,
  type NetworkTransportKind,
  type NoiseCrypto,
  type NonVpnNetworkMonitor,
} from '@freerein/connectivity';

/*
 * Browser implementations of the app's platform bridges (remote access plan 11). Same exports as nativeBridges.ts;
 * Vite picks this file for the web build (`.web.ts` first).
 */

const IDENTITY_KEY = 'identity_seed_v1';
const WEBAUTHN_KEY = 'webauthn_credential_v1';

/** How this browser names itself to the PC during pairing, e.g. "Safari on iPhone". */
export const DEVICE_NAME = describeBrowser();
export const DEVICE_PLATFORM = 'web';

/** Browsers cannot open ws:// connections to the PC from an https page; they use the server only. */
export const SUPPORTS_DIRECT_CONNECTIONS = false;

/**
 * The browser app may only talk to the server that served it: the page's CSP allows WebSocket connections to its own
 * origin only, and a pairing code for another server would hand that server's operator our session.
 */
export function relayUnsupportedReason(relayUrl: string): string | null {
  let relayHost: string;
  try {
    relayHost = new URL(relayUrl).host.toLowerCase();
  } catch {
    return 'This pairing code has an invalid server address.';
  }
  if (relayHost !== window.location.host.toLowerCase()) {
    return `This pairing code belongs to another FreeRein server (${relayHost}). Open https://${relayHost}/ and scan it there.`;
  }
  return null;
}

let initialPairingLink: string | null | undefined;

/**
 * Returns the `/pair#…` link this page was opened with, once, and removes it from the address bar and history so the
 * one-time pairing secret in the fragment is not kept in bookmarks or the back stack. The fragment never reaches the
 * server.
 */
export function takeInitialPairingLink(): string | null {
  if (initialPairingLink !== undefined) {
    const link = initialPairingLink;
    initialPairingLink = null;
    return link;
  }
  const href = window.location.href;
  initialPairingLink = null;
  if (window.location.pathname !== '/pair') {
    return null;
  }
  window.history.replaceState(null, '', '/');
  const host = webPairingLinkHost(href);
  if (!host || host !== window.location.host.toLowerCase()) {
    return null;
  }
  return normalizePairingLink(href);
}

// ---- Storage: IndexedDB, encrypted with a non-extractable AES-GCM key (decision D11-1) ----

const store = new EncryptedKeyValueStore(createIndexedDbBackend('freerein', 'kv'));

export async function loadOrCreateKeystoreIdentity(crypto: NoiseCrypto): Promise<MobileDeviceIdentity> {
  await requestPersistentStorage();
  const seed = await store.getBytes(IDENTITY_KEY);
  if (seed) {
    if (seed.length !== 64) {
      throw new Error('Corrupt identity stored in this browser');
    }
    const identity = restoreMobileIdentity(seed.subarray(0, 32), seed.subarray(32, 64), crypto);
    seed.fill(0);
    return identity;
  }
  const identity = generateMobileIdentity(crypto);
  const fresh = new Uint8Array(64);
  fresh.set(identity.staticPrivateKey, 0);
  fresh.set(identity.signingPrivateKey, 32);
  await store.putBytes(IDENTITY_KEY, fresh);
  fresh.fill(0);
  return identity;
}

export async function saveKeystoreJson(key: string, value: unknown): Promise<void> {
  await store.putJson(key, value);
}

export async function loadKeystoreJson<T>(key: string): Promise<T | null> {
  return store.getJson<T>(key);
}

/** Browsers cannot pin certificates; the browser app needs a server with a publicly trusted certificate (domain mode). */
export function setRelaySpkiPins(_pinsByHost: Record<string, string>): void {}

export function copyTextToClipboard(text: string): void {
  void navigator.clipboard?.writeText(text).catch(() => {});
}

/**
 * Local user verification before sensitive actions, like Android BiometricPrompt: a WebAuthn platform authenticator
 * (Face ID, Touch ID, Windows Hello, device PIN) with `userVerification: 'required'`. The check is local to this device,
 * exactly like the Android one. Without a platform authenticator it falls back to an explicit confirmation.
 */
export async function authenticateBiometric(title: string, subtitle: string): Promise<boolean> {
  try {
    if (await platformAuthenticatorAvailable()) {
      const credentialId = await ensureWebAuthnCredential();
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: globalThis.crypto.getRandomValues(new Uint8Array(32)),
          allowCredentials: [{type: 'public-key', id: toBuffer(credentialId)}],
          userVerification: 'required',
          timeout: 60_000,
        },
      });
      return assertion !== null;
    }
  } catch {
    return false;
  }
  return window.confirm(`${title}\n\n${subtitle}`);
}

/** Browsers do not do LAN discovery. */
export function startLocalHostDiscovery(_onDiscovered: (host: DiscoveredHost) => void): () => void {
  return () => {};
}

/** Browser network monitor: online/offline events and, where available, the Network Information API. */
export class PlatformNetworkMonitor implements NonVpnNetworkMonitor {
  private readonly listeners = new Set<(next: NetworkAvailability) => void>();
  private _current: NetworkAvailability = PlatformNetworkMonitor.read();

  constructor() {
    const update = () => {
      this._current = PlatformNetworkMonitor.read();
      for (const l of this.listeners) l(this._current);
    };
    window.addEventListener('online', update);
    window.addEventListener('offline', update);
    (navigator as NavigatorWithConnection).connection?.addEventListener?.('change', update);
  }

  get current(): NetworkAvailability {
    return this._current;
  }

  subscribe(listener: (next: NetworkAvailability) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private static read(): NetworkAvailability {
    const type = (navigator as NavigatorWithConnection).connection?.type;
    const transport: NetworkTransportKind =
      type === 'wifi' || type === 'ethernet' ? 'wifi_or_ethernet' : type === 'cellular' ? 'cellular' : 'unknown';
    return {available: navigator.onLine, transport: navigator.onLine ? transport : 'none'};
  }
}

interface NavigatorWithConnection extends Navigator {
  connection?: {type?: string; addEventListener?: (ev: string, cb: () => void) => void};
}

function describeBrowser(): string {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua)
    ? 'Edge'
    : /Firefox\//.test(ua)
      ? 'Firefox'
      : /Chrome\//.test(ua) || /CriOS\//.test(ua)
        ? 'Chrome'
        : /Safari\//.test(ua)
          ? 'Safari'
          : 'Browser';
  const device = /iPhone/.test(ua)
    ? 'iPhone'
    : /iPad/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)
      ? 'iPad'
      : /Android/.test(ua)
        ? 'Android'
        : /Windows/.test(ua)
          ? 'Windows'
          : /Macintosh/.test(ua)
            ? 'Mac'
            : /Linux/.test(ua)
              ? 'Linux'
              : 'web';
  return `${browser} on ${device}`;
}

async function requestPersistentStorage(): Promise<void> {
  try {
    // Asks the browser not to evict this site's storage (otherwise Safari may drop it after weeks without a visit).
    await navigator.storage?.persist?.();
  } catch {
    // Best effort.
  }
}

async function platformAuthenticatorAvailable(): Promise<boolean> {
  return (
    typeof PublicKeyCredential !== 'undefined' &&
    (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().catch(() => false))
  );
}

async function ensureWebAuthnCredential(): Promise<Uint8Array> {
  const existing = await store.getBytes(WEBAUTHN_KEY);
  if (existing) {
    return existing;
  }
  const created = (await navigator.credentials.create({
    publicKey: {
      challenge: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      rp: {name: 'FreeRein'},
      user: {id: globalThis.crypto.getRandomValues(new Uint8Array(16)), name: 'FreeRein', displayName: 'FreeRein'},
      pubKeyCredParams: [
        {type: 'public-key', alg: -7},
        {type: 'public-key', alg: -257},
      ],
      authenticatorSelection: {authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged'},
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;
  if (!created) {
    throw new Error('No credential created');
  }
  const id = new Uint8Array(created.rawId);
  await store.putBytes(WEBAUTHN_KEY, id);
  return id;
}

function toBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function createIndexedDbBackend(dbName: string, storeName: string): KeyValueBackend {
  let dbPromise: Promise<IDBDatabase> | undefined;
  const open = (): Promise<IDBDatabase> => {
    dbPromise ??= new Promise((resolve, reject) => {
      const req = indexedDB.open(dbName, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(storeName);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('IndexedDB is not available'));
    });
    return dbPromise;
  };
  const run = async <T>(mode: IDBTransactionMode, op: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> => {
    const db = await open();
    return new Promise<T>((resolve, reject) => {
      const tx = db.transaction(storeName, mode);
      const req = op(tx.objectStore(storeName));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error ?? req.error ?? new Error('IndexedDB request failed'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
    });
  };
  return {
    get: key => run('readonly', s => s.get(key)),
    put: async (key, value) => {
      await run('readwrite', s => s.put(value, key));
    },
    delete: async key => {
      await run('readwrite', s => s.delete(key));
    },
  };
}

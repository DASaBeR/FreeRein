import {NativeEventEmitter, NativeModules} from 'react-native';
import {
  decodeBase64Url,
  restoreMobileIdentity,
  type DiscoveredHost,
  type MobileDeviceIdentity,
  type NetworkAvailability,
  type NetworkTransportKind,
  type NoiseCrypto,
  type NonVpnNetworkMonitor,
} from '@freerein/connectivity';

const {FreeReinNet, FreeReinKeystore, FreeReinBiometric} = NativeModules;

/** How this device names itself to the PC during pairing. */
export const DEVICE_NAME = 'FreeRein Android';
export const DEVICE_PLATFORM = 'android';

/** Whether this platform can open direct LAN / private-network connections to the PC (browsers cannot: mixed content). */
export const SUPPORTS_DIRECT_CONNECTIONS = true;

/** Returns why a Relay URL cannot be used on this platform, or `null` when it can (always usable on Android). */
export function relayUnsupportedReason(_relayUrl: string): string | null {
  return null;
}

/** A pairing link the app was opened with that is not delivered through `Linking` (web only). */
export function takeInitialPairingLink(): string | null {
  return null;
}

/** Loads or creates the device's persistent X25519 + Ed25519 identity wrapped in Android Keystore. */
export async function loadOrCreateKeystoreIdentity(crypto: NoiseCrypto): Promise<MobileDeviceIdentity> {
  const b64: string = await FreeReinKeystore.loadOrCreateIdentitySeed();
  const seed = decodeBase64Url(b64, 64);
  if (!seed) {
    throw new Error('Corrupt identity seed returned by Android Keystore');
  }
  return restoreMobileIdentity(seed.subarray(0, 32), seed.subarray(32, 64), crypto);
}

export async function saveKeystoreJson(key: string, value: unknown): Promise<void> {
  await FreeReinKeystore.saveEncryptedJson(key, JSON.stringify(value));
}

export async function loadKeystoreJson<T>(key: string): Promise<T | null> {
  const raw: string | null = await FreeReinKeystore.loadEncryptedJson(key);
  return raw ? (JSON.parse(raw) as T) : null;
}

/** Configures mandatory SPKI pins for self-signed Relay TLS certificates. */
export function setRelaySpkiPins(pinsByHost: Record<string, string>): void {
  FreeReinNet.setPins(pinsByHost);
}

/** Copies plain text (such as a code block) to the Android system clipboard. */
export function copyTextToClipboard(text: string): void {
  try {
    FreeReinNet?.copyToClipboard?.(text);
  } catch {
    // Best-effort clipboard copy.
  }
}

/** Triggers Android BiometricPrompt / device credential unlock. */
export async function authenticateBiometric(title: string, subtitle: string): Promise<boolean> {
  return Boolean(await FreeReinBiometric.authenticate(title, subtitle));
}

/**
 * Starts Android NsdManager local LAN auto-discovery for `_freerein._tcp` hosts (ADR-011).
 * Returns an unsubscribe cleanup callback.
 */
export function startLocalHostDiscovery(onDiscovered: (host: DiscoveredHost) => void): () => void {
  if (!FreeReinNet?.startDiscovery) {
    return () => {};
  }
  const emitter = new NativeEventEmitter(FreeReinNet);
  const sub = emitter.addListener(
    'FreeReinMdnsResolved',
    (raw: {name?: string; port?: number; addresses?: string[]}) => {
      const addresses = Array.isArray(raw?.addresses) ? raw.addresses : [];
      const port = typeof raw?.port === 'number' && raw.port > 0 ? raw.port : 47321;
      const name = typeof raw?.name === 'string' && raw.name ? raw.name : 'FreeRein PC';
      for (const addr of addresses) {
        if (!addr || addr.startsWith('127.') || addr === '::1') continue;
        const formattedHost = addr.includes(':') ? `[${addr}]` : addr;
        onDiscovered({
          name,
          host: addr,
          port,
          url: `ws://${formattedHost}:${port}/ws`,
          discoveredAtMs: Date.now(),
        });
      }
    },
  );
  try {
    FreeReinNet.startDiscovery('_freerein._tcp');
  } catch {
    // Best-effort LAN discovery; QR and manual endpoints remain available.
  }

  return () => {
    sub.remove();
    try {
      FreeReinNet.stopDiscovery();
    } catch {
      // Ignore stop race on teardown.
    }
  };
}

/** Platform-neutral name used by App.tsx (the web build has its own implementation). */
export {AndroidNonVpnNetworkMonitor as PlatformNetworkMonitor};

/** Android non-VPN OS network monitor backed by `FreeReinNet` ConnectivityManager callback (ADR-013). */
export class AndroidNonVpnNetworkMonitor implements NonVpnNetworkMonitor {
  private _current: NetworkAvailability = {available: true, transport: 'unknown'};
  private readonly listeners = new Set<(next: NetworkAvailability) => void>();
  private readonly emitter = new NativeEventEmitter(FreeReinNet);

  constructor() {
    FreeReinNet.getNetworkState()
      .then((snap: {available: boolean; transport: NetworkTransportKind}) => {
        this._current = snap;
        this.emit(snap);
      })
      .catch(() => {});

    FreeReinNet.startNetworkWatch();
    this.emitter.addListener('FreeReinNetChange', (raw: unknown) => {
      const snap = raw as NetworkAvailability;
      this._current = snap;
      this.emit(snap);
    });
  }

  get current(): NetworkAvailability {
    return this._current;
  }

  subscribe(listener: (next: NetworkAvailability) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(next: NetworkAvailability): void {
    for (const l of this.listeners) {
      l(next);
    }
  }
}

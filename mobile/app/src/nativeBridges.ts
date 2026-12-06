import {NativeEventEmitter, NativeModules} from 'react-native';
import {
  decodeBase64Url,
  restoreMobileIdentity,
  type MobileDeviceIdentity,
  type NetworkAvailability,
  type NetworkTransportKind,
  type NoiseCrypto,
  type NonVpnNetworkMonitor,
} from '@freerein/connectivity';

const {FreeReinNet, FreeReinKeystore, FreeReinBiometric} = NativeModules;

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

/** Triggers Android BiometricPrompt / device credential unlock. */
export async function authenticateBiometric(title: string, subtitle: string): Promise<boolean> {
  return Boolean(await FreeReinBiometric.authenticate(title, subtitle));
}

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


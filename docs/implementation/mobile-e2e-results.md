# Production Mobile App E2E Results (Phase 8B)

**Date:** 2026-12-06 · **Device:** Xiaomi Redmi 9T (`M2010J19SG`, Android 12 / API 31, `arm64-v8a`) · **PC:** Windows 11 Pro (`.NET 10.0.9`) · **Transport:** USB `adb reverse tcp:47321 tcp:47321` (zero Windows Firewall modifications)

## App & Companion under test

- **Mobile:** `mobile/app/` (`com.freerein.mobile`, React Native `0.88.1`, `minSdkVersion 29`, `app-release.apk` `36.4 MB` `arm64-v8a`, `react-native-quick-crypto` native OpenSSL via `D:/.frcxx/qc-app`, `FreeReinKeystoreModule` AndroidKeyStore AES-256-GCM, `FreeReinNetModule` non-VPN ConnectivityManager + mandatory SPKI pinning, `FreeReinBiometricModule` BiometricPrompt, directly importing `@freerein/connectivity`).
- **PC Companion:** `src/FreeRein.Companion/` (`KestrelWebSocketListener`, `CompanionSessionHost`, `DpapiKeyStore`, `DpapiPairStore`, `FilePairPolicyStore`, `QrPairingService`, `PendingSasCoordinator`, `AppendOnlyAuditLog`).

## Verified end-to-end sequence

| Step | What ran on the real phone & PC | Observed result |
|---|---|---|
| 1. Install & boot | `adb -P 5038 install -r app-release.apk`, launched via `freerein://pair?...` deep-link Intent | `Success`; `FreeRein` booted cleanly with Android Keystore + native OpenSSL (`Mobile DeviceId=C2HGLDZCJXMPLWHCQSAOU73DTC`, `FP=168E-658F-224D-D8F5-D8E2`) |
| 2. Keystore persistence | Repeated cold launches of `com.freerein.mobile` | Identical `DeviceId` (`C2HGLDZCJXMPLWHCQSAOU73DTC`) reloaded from AndroidKeyStore AES-256-GCM storage across restarts |
| 3. QR Pairing (`Noise_XXpsk3`) | Tapped `Pair Now (XXpsk3)` against live `.NET 10` PC Companion (`PC DeviceId=COUD7HPVLBVCYSWF5MI7V65HNO`) | Both sides derived identical 6-digit SAS **`002827`** (`SAS MATCH VERIFIED: 002827`) |
| 4. Mutual SAS & `pair.confirm` | Approved SAS via PC REST API (`POST /api/pairing/sas/{id}`) and tapped `Approve SAS` on Redmi 9T | Mutual Ed25519 `PairStatement` verification succeeded; pairing persisted on PC (DPAPI) and phone (AndroidKeyStore) |
| 5. `Noise_KK` Reconnect | Switched to `Connect` tab → `Disconnect` → `Connect (KK)` | `KK RECONNECT SUCCESS: mode=lan pcDeviceId=COUD7HPVLBVCYSWF5MI7V65HNO` |
| 6. Encrypted `ping` / `pong` | Tapped `Ping` over active `Noise_KK` channel | **`ENCRYPTED PING/PONG SUCCESS: rttMs=7 ms`** |
| 7. Live PC Revoke | `POST /api/pairs/C2HGLDZCJXMPLWHCQSAOU73DTC/revoke` on PC Companion | Phone's active encrypted channel closed immediately (`channel_closed`) |

## Real-device bugs caught & fixed during 8B

1. **`parsePairingUri` unit mismatch (seconds vs milliseconds):** `pairMobileWithQr` (`mobile/packages/connectivity/src/secure-channel.ts`) and `MobileSessionController` (`mobile/app/src/sessionController.ts`) originally passed `Date.now()` (ms) instead of `Math.floor(Date.now() / 1000)` (s) to `parsePairingUri`, rejecting live QR codes as expired. Fixed in both places and re-verified on device.
2. **QR LAN query parameter name:** `MobileSessionController.extractFirstWsUrl` initially checked `ep=` instead of delegating to `parsePairingUri` (`lan=` / `relay=`). Fixed to use `parsePairingUri` directly.
3. **Android deep-link Intent support:** Registered `<data android:scheme="freerein" android:host="pair" />` in `AndroidManifest.xml` so scanning a PC Companion QR code with any Android camera/QR app opens FreeRein directly on the Pair tab.


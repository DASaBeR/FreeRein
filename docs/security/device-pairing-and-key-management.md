# Device Pairing and Key Management

**Status:** Proposed · **Last updated:** 2026-12-03

**Existing:** none (empty repository). Related decisions: [ADR-002, ADR-003, ADR-007, ADR-009](../architecture/connectivity-decisions.md).

## 1. Device identity

Each device (PC or Mobile) generates, **locally and on first run**:

| Key | Algorithm | Purpose |
|-----|-----------|---------|
| Static DH key | X25519 | Noise static key, used for E2E authentication |
| Signing key | Ed25519 | Relay connection authentication and signing pair statements |

- **Device ID** = `base32(SHA-256("FreeRein-DeviceId/1" ‖ X25519_pub ‖ Ed25519_pub))[0..26]`. It is public and non-secret, and is used as the routing ID. **(1B)** base32 is RFC 4648 (alphabet `A-Z 2-7`, uppercase, no padding), so the ID fits the header identifier alphabet. Implemented as `DeviceIdentity.ComputeIds` (.NET) and `deviceIds` (TypeScript), with vectors in `tests/interop/noise-interop-v1.json`.
- **Fingerprint (shown to users)** = the first 20 hex characters of the same hash, grouped `XXXX-XXXX-XXXX-XXXX-XXXX`. **(1B)** The hex is uppercase.
- Two separate keys are used instead of converting one key to the other. This avoids cross-protocol key reuse.

### Rules

- Private keys never leave the device. They are never sent to the Relay, never embedded in source code, never logged, never exported, and never backed up.
- In memory, keys live in pinned buffers that are zeroed on dispose wherever the library allows it.
- Secret-holding types have no `ToString()` or serialization path, and log redaction is enforced by tests.

## 2. Secure storage

| Platform | Mechanism | Notes |
|----------|-----------|-------|
| Windows (PC) | DPAPI `ProtectedData.Protect(..., DataProtectionScope.CurrentUser)` with app entropy. File in `%LOCALAPPDATA%\FreeRein\keys\device.key` with a user-only ACL. **(1B, `DpapiKeyStore`)** The entropy is `FreeRein-KeyStore/1`. The plaintext is `"FRK1" ‖ X25519 private (32) ‖ Ed25519 seed (32)`. The file is written to a temporary name and then moved into place. The directory and file have inheritance removed, and only the current user has access. A file that cannot be unprotected is an error, never silently replaced. | Protects against offline theft. Does **not** protect against same-user malware. |
| Android | A non-exportable AES-256-GCM key in Android Keystore (StrongBox when available). It wraps the X25519/Ed25519 private keys stored in app-private storage. | Minimum Android 10 / API 29 (decided 2026-12-04): AES wrapping is always used, and native Keystore X25519/Ed25519 is not relied on. Never stored in `SharedPreferences` as plaintext. |
| iOS (out of v1 scope) | Keychain item, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, not synchronizable | The Secure Enclave only supports P-256, so it can hold a wrapping key but not the X25519 key. |

`IKeyStore` hides these differences. Platform code lives only in `FreeRein.Connectivity.Security.Windows` and in the mobile native modules.

## 3. Pairing

### 3.1 QR payload

The PC creates a pairing session when the user clicks **Pair new device**. The QR encodes a URI:

```
freerein://pair?v=1
  &pc=<PC device ID>
  &pk=<PC X25519 public key, base64url>
  &sk=<PC Ed25519 public key, base64url>
  &s=<32-byte one-time pairing secret, base64url>
  &exp=<unix seconds, ≤ now+120>
  &lan=<host:port>[,<host:port>...]       (optional; IPv6 in brackets)
  &relay=<wss URL>&rv=<rendezvous ID>      (optional, Mode C)
```

- No long-lived or unrestricted token is included. The secret `s` is valid once, until `exp`.
- The PC keeps `s` only in memory and deletes it after success, failure, cancellation, or expiry.
- At most one pairing session is open per PC at a time, and at most 5 handshake attempts are allowed per session.

### 3.2 Pairing flow

```mermaid
sequenceDiagram
    actor U as User
    participant P as PC Companion
    participant R as Relay (optional)
    participant M as Mobile

    U->>P: "Pair new device"
    P->>P: generate s (32B CSPRNG), exp
    opt Relay mode
        P->>R: register rendezvous rv (signed, TTL=exp)
    end
    P-->>U: show QR (pc, pk, sk, s, exp, endpoints)
    U->>M: scan QR
    M->>M: check exp, version
    M->>P: Noise XXpsk3 msg1 (e)             [direct or via R using rv]
    P->>M: msg2 (e, ee, s, es)
    M->>M: verify received static == pk from QR, else abort
    M->>P: msg3 (s, se, psk) + payload{device name, Ed25519 pub, platform}
    P->>P: psk valid ⇒ initiator knew s
    P-->>U: SAS (6 digits from handshake hash) + Mobile name/fingerprint
    M-->>U: same SAS
    U->>P: Confirm
    U->>M: Confirm
    P->>M: pair.confirm (encrypted): signed pair statement
    M->>P: pair.confirm (encrypted): signed pair statement
    opt Relay mode
        P->>R: pair grant {statement signed by P, statement signed by M}
        R->>R: verify both signatures, same tenant ⇒ create grant
    end
    P->>P: store Mobile pubkeys + policy; burn s
    M->>M: store PC pubkeys + endpoints
```

### 3.3 Why the Relay cannot substitute identities

- The Mobile learns the PC's static key (`pk`) **from the QR code**, an out-of-band channel the Relay never sees. If the static key in msg2 differs from it, the handshake aborts.
- The PSK `s` is also only in the QR code. Without it, a Relay (or an attacker) posing as the Mobile cannot complete msg3.
- The SAS is derived from the final Noise handshake hash. **(1B) Exact definition:** `SAS = BE_u64(HKDF-SHA256(IKM = h, salt = empty, info = ASCII("FreeRein-SAS/1"), L = 8)) mod 10^6`, written as 6 decimal digits with leading zeros. The modulo bias is negligible: 2^64 mod 10^6 compared with 2^64. Vectors, including a leading-zero case, are in `tests/interop/noise-interop-v1.json`. It is a second, human-verified check. If any party altered the handshake, the codes differ.
- The Relay's pair grant only allows *routing*. Trust comes from keys pinned on both devices.

### 3.4 Pair statement

```
PairStatement = {
  v: 1,
  a: <device ID>, b: <device ID>,
  hh: <handshake hash, base64url>,
  iat: <unix seconds>
}
signature = Ed25519(sign_key, "FreeRein-Pair/1" ‖ canonical_json(PairStatement))
```

The Relay accepts a grant only with valid signatures from both `a` and `b`, both registered and in the same tenant.

### 3.5 Pairing without a camera (fallback): dropped

**Decision of 2026-12-04 (product owner): v1 pairs by QR only.** The typed-code fallback is dropped. The spike showed that one mistyped character put the phone in an empty room with no error, and a short code has low entropy. The design that was considered is kept here for the record, in case a no-camera need is shown later:

- an 8-character code plus the PC fingerprint, with the PSK derived by Argon2id;
- a strict attempt limit (5 attempts);
- mandatory SAS confirmation.

Any future no-camera path must reopen this decision and the threat model.

## 4. Persistent state after pairing

| Device | Stores |
|--------|--------|
| PC | For each paired Mobile: device ID, X25519 pub, Ed25519 pub, display name, paired-at time, pair policy, revoked flag |
| Mobile | For each paired PC: device ID, X25519 pub, Ed25519 pub, display name, endpoints (LAN/private/Relay URL), Relay enrollment |
| Relay | Device ID and Ed25519 pub per registered device, tenant, pair grants, revocations. **No private keys, no X25519 secrets, no content.** |

Public keys are not secret, but they are integrity-protected. On Windows they are stored in the DPAPI-protected store, so tampering is detected. **(2B)** `IPairStore`, `InMemoryPairStore`, and `DpapiPairStore` (`%LOCALAPPDATA%\FreeRein\keys\pairs.dat`, entropy `FreeRein-PairStore/1`, magic `FRP1`, user-only ACL, tamper throws `InvalidDataException`) are implemented.

## 5. Rotation

- **Session keys:** Noise `Rekey()` per the protocol doc, plus a new handshake on every reconnect.
- **Device identity rotation:**
  1. The device generates new keys.
  2. It sends `identity.rotate`, signed by both old and new Ed25519 keys, to each paired peer over an existing secure channel.
  3. Each peer replaces the pinned keys after the user confirms.
  4. The Relay registration is updated with a statement signed by the old key.
  5. Old keys are destroyed.
- If rotation fails partway, peers keep the old pinned keys and the device must re-pair. This is deliberate: there is no silent trust change.

## 6. Revocation

| Action | Effect |
|--------|--------|
| Revoke Mobile on the PC | The PC marks it revoked, so future KK handshakes from it fail and existing sessions close immediately. The PC sends a signed `grant.revoke` to the Relay. |
| Revoke PC on the Mobile | Same in reverse. |
| Operator removes a device on the Relay | Registration and all grants are deleted, and connections close. This does not change E2E trust, but stops Relay routing. |
| Lost Mobile | The user revokes it from the PC (and optionally the Relay admin CLI). Revocation on the PC is authoritative even if the Relay is malicious. |

Revocation is checked **at every handshake and before dispatching every message**. A revoked device's live session is torn down within one heartbeat interval at most.

## 7. Backup and restore

Keys are intentionally not backed up. A replaced phone or reinstalled PC means pairing again. Pair *metadata* (names, endpoints) may be exported later, but it is useless without keys.

## 8. Assumptions

- The QR code is displayed on and scanned from the real PC screen.
- The platform CSPRNG (`RandomNumberGenerator`, libsodium `randombytes`) is sound.

## 9. Open questions

1. ~~Keep or drop the typed-code fallback (§3.5)?~~ **Decided 2026-12-04: dropped; QR only.**
2. ~~Minimum Android version: does it allow native Keystore X25519, or is AES wrapping always required?~~ **Decided 2026-12-04: API 29; AES wrapping is always used.**
3. ~~Should a biometric or device PIN gate the use of the Mobile signing key?~~ **Decided 2026-12-06: configurable — per-session unlock by default, with an opt-in setting to require biometric/PIN before each permission approval.**

## 10. Security limitations

- DPAPI CurrentUser does not resist same-user malware.
- A user who confirms a mismatched SAS defeats the human check. The QR key pin still protects them in QR mode.
- Revocation through the Relay depends on the Relay's honesty. Revocation on the endpoints does not.

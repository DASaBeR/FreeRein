# Connectivity Threat Model

**Status:** Proposed · **Last updated:** 2026-12-03 · **Method:** assets → trust boundaries → adversaries → STRIDE → mitigations → tests → residual risk

**Existing:** none (empty repository). This models the proposed design in [connectivity-overview.md](../architecture/connectivity-overview.md). No mitigation listed here is implemented or verified yet.

## 1. Assets

| ID | Asset | Location |
|----|-------|----------|
| A1 | Device private keys (X25519 Noise static key, Ed25519 relay signing key) | Each device's secure store |
| A2 | Noise session keys | Device memory only |
| A3 | Pairing one-time secret (PSK) | QR code and PC memory, for ≤ 120 s |
| A4 | Application content: prompts, agent output, terminal output, file paths, permission requests | Endpoints only |
| A5 | Ability to cause actions on the PC (start agents, approve permissions) | PC Companion |
| A6 | Pair grants and device registrations | Relay SQLite and device pair stores |
| A7 | Relay availability | Relay host |
| A8 | Metadata: who talks to whom, when, how much | Relay, network |

## 2. Trust boundaries

```mermaid
flowchart LR
    M[Mobile app] -- TB1: network --> R[Relay]
    R -- TB1: network --> P[PC Companion]
    M -- TB2: LAN / private net --> P
    P -- TB3: process boundary --> AG[Agent processes]
    AG -- TB4: internet --> AI[AI providers]
    OP[Relay operator] -. TB5: admin .-> R
```

- **Trusted:** the PC Companion process (the execution boundary) and the Mobile app process for the user's own session.
- **Untrusted:** the network, the Relay (assumed possibly compromised, malicious, misconfigured, or run by a third party), other tenants, and discovery responses.
- **Out of scope:** agent processes and AI providers. FreeRein relays their output but does not sandbox them.

## 3. Adversaries

| ID | Adversary | Capabilities |
|----|-----------|--------------|
| T1 | Passive network observer | Sees packets on the LAN, ISP, or Wi-Fi |
| T2 | Active LAN attacker | Spoofs mDNS, MITMs TCP, runs a fake PC |
| T3 | Malicious or compromised Relay | Reads, drops, reorders, replays, and injects frames. Sees all metadata. Lies about routing. |
| T4 | Other Relay tenant | A legitimately registered device that tries to reach devices outside its pairs |
| T5 | Unregistered internet client | Connects to the Relay or a port-forwarded PC listener |
| T6 | Thief of an unlocked or locked phone | Physical access to a paired Mobile |
| T7 | Shoulder-surfer / QR photographer | Sees or captures the pairing QR |
| T8 | Local malware on the PC as the same user | Reads user files and process memory |

## 4. STRIDE by boundary

### TB1/TB2: Network and Relay

| Threat | Example | Mitigation | Test |
|--------|---------|------------|------|
| **S**poofing a PC | T2 runs a fake PC that the Mobile discovers | Discovery never authorizes. KK requires the pinned PC static key. First pairing pins the key from the QR. | `Sec_FakePcRejected` |
| Spoofing a Mobile | T5 connects to the PC listener | KK fails unless the initiator's static key is in the pair store. XXpsk3 is accepted only inside an open pairing window, with a valid PSK. | `Sec_UnpairedInitiatorRejected` |
| Relay impersonation | T3 / DNS hijack presents a fake relay | E2E trust never depends on the Relay. A fake Relay can only deny service. Optional TLS certificate pinning for the Relay. | `Sec_RelayCannotImpersonatePeer` |
| **T**ampering | T3 modifies a ciphertext | AEAD (ChaCha20-Poly1305). A failed tag closes the session. | `Sec_ModifiedFrameClosesSession` |
| Replay | T3 replays an old frame or handshake | Implicit Noise nonces: a replayed transport frame fails decryption. Fresh ephemeral keys in every handshake. App-level `seq` plus a dedupe window across resumes. | `Sec_ReplayedFrameRejected`, `Sec_ReplayedHandshakeFails` |
| Injection | T3/T4 injects a frame into a pair | No key → no valid AEAD tag. The Relay sets the source ID from the authenticated connection. | `Sec_InjectedFrameRejected` |
| Downgrade | T2/T3 strips the version or forces a weaker pattern | Version, pattern, and mode are bound into the Noise prologue. The minimum version is enforced. No plaintext mode exists. | `Sec_DowngradeFails` |
| **R**epudiation | "I didn't approve that permission" | The PC audit log records each remote action with the device ID and time. | `Audit_RecordsRemoteActions` |
| **I**nformation disclosure | T1/T3 read content | Noise E2E. WSS for metadata on the wire. No content in Relay logs. | `Sec_RelaySeesOnlyCiphertext` |
| Key leakage through logs | Developer logs a key or token | Logging redaction; `SecretBytes` types without `ToString`; a CI test that scans logs for key material. | `Sec_NoSecretsInLogs` |
| **D**oS | T5 floods handshakes; T4 floods frames | Per-IP handshake rate limits; per-device frame and byte rate limits; connection quotas; frame size cap; bounded queues; auth timeout. | `Relay_RateLimits`, `Relay_OversizedFrameClosed` |
| **E**levation (cross-tenant) | T4 sets `dst` to another tenant's device | Server-side check: `dst` must have a grant with the authenticated source. Otherwise the frame is dropped and an error counted. | `Sec_CrossTenantRoutingDenied`, `Sec_DestinationIdManipulation` |
| Unauthorized registration | T5 registers devices | One-time, expiring enrollment invites. Hashed at rest. | `Relay_InviteSingleUse`, `Relay_InviteExpiry` |
| Unauthorized pairing | T4 claims a pair with a victim's PC | A grant requires signatures from both devices plus a successful pairing handshake. Rendezvous IDs are single use. | `Sec_UnilateralPairGrantRejected` |
| Open-proxy abuse | Use the Relay to reach arbitrary hosts | The Relay has no forwarding or CONNECT feature. It only delivers frames to connected registered devices. | Design review, plus `Relay_NoArbitraryForwarding` |

### TB3: PC Companion → Agents

| Threat | Mitigation | Test |
|--------|------------|------|
| A remote message is interpreted as an OS command | Typed allowlist of message kinds. No shell-exec message. Agent Adapters build process arguments from validated fields (no string concatenation into a shell). | `Sec_UnknownKindRejected`, `Sec_NoShellInjection` |
| Silent permission approval | Agent permission prompts are always forwarded to the user. No auto-approve unless the user explicitly configures it in the agent itself. | `Perm_NeverAutoApproved` |
| A compromised Mobile does damage | Pair policy (projects, capabilities). Revocation from the PC. Audit log. | `Policy_EnforcedPerPair` |

## 5. Physical and pairing threats

| Threat | Mitigation |
|--------|-----------|
| T6 stolen phone | The app can require device biometric or PIN before sending commands (configurable). Revoke from the PC, plus Relay grant deletion. Keys are non-exportable on the Mobile. |
| T7 photographed QR | The QR expires in ≤ 120 s and is single use. A SAS confirmation on both screens is required. The PC shows the name and fingerprint of the device that paired. |
| T8 same-user malware on the PC | **Not mitigated.** DPAPI CurrentUser keys can be decrypted by any process running as that user. Documented as a residual risk. |

## 6. Metadata visible to the Relay

E2E encryption does not hide the following from the Relay. This is stated plainly in the user documentation.

- Device routing IDs and which devices are paired.
- Device and Relay IP addresses.
- Connection times, durations, and reconnect patterns.
- Frame count, sizes, and timing. These can reveal activity such as "agent is streaming large output".
- Tenant labels set by the operator.

Padding to hide frame sizes is **not** in v1 (see open questions).

## 7. Residual risks and out-of-scope items

1. A compromised PC or same-user malware: full compromise of the PC side.
2. Malicious agent output (for example, prompt injection that persuades the user to approve something). FreeRein shows it faithfully and cannot judge intent.
3. Relay availability: a malicious Relay can always drop traffic.
4. Metadata analysis (see §6).
5. Port-forwarded listener: the pre-authentication parser is internet-exposed, so it is fuzzed and kept minimal.
6. Supply chain of the crypto and React Native native libraries (ADR-003): pinned versions, lockfiles, review on upgrade.

## 8. Assumptions

- The Noise patterns provide the documented properties when implemented to spec, verified with test vectors.
- OS secure storage behaves as documented by the platform vendor.
- The user scans the QR code from the real PC screen. The QR channel is an authentic out-of-band channel.

## 9. Open questions

1. ~~Should frame-size padding (buckets) be offered as an opt-in privacy setting?~~ **Decided 2026-12-06: skip in v1** (defer as a later opt-in due to 3–6 KiB/s mobile paths).
2. ~~Should Relay TLS certificate pinning be on by default for self-signed deployments?~~ **Decided 2026-12-06: mandatory SPKI pinning for self-signed Relay certs** (no unpinned bypass); optional for CA-signed certs.
3. ~~Should the Mobile require a biometric before each permission approval, or only per session?~~ **Decided 2026-12-06: configurable — per-session unlock by default, with an opt-in setting to require biometric/PIN before each permission approval.**

## 10. Security limitations summary

This design protects content confidentiality and integrity, and command authorization, against the network and the Relay. It does **not** protect against: a compromised endpoint, metadata analysis, denial of service by the Relay operator, or same-user malware on the PC.

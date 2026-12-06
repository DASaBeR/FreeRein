# Connectivity Implementation Roadmap

**Status:** Proposed · **Last updated:** 2026-12-06 (Phase 3 complete; Section 4A done; next: Section 4B)

**Existing:** the Phase 0 documentation set, the throwaway Phase 0.5 spike in `spike/` (not production code), and, since section 1A, the real solution: `FreeRein.sln` with `FreeRein.Connectivity.Protocol`, `FreeRein.Connectivity.Abstractions` and their tests under `src/` and `tests/`, plus the TypeScript package `mobile/packages/connectivity`. No cryptography, transport or UI exists yet.

Each phase is a separate, independently testable change. A phase is **done** only when its code, tests (actually run, results recorded here), and documentation updates are complete. Compiling is not enough.

---

## Model plan: which model runs which section

Phases 1 to 6 are each split into two sections, and each section names one model: **Sonnet 5.5** for routine implementation and **Opus 5.5** for security-critical or subtle logic. Only these two models are used. The split is a recommendation, and the reason for each is that a silent mistake in crypto, authorization or state machines can pass its own tests.

**How to run a section**

1. Open a **new session** with the named model and tell it which section to run, for example "Run roadmap section 1B". The roadmap section is the brief.
2. The session reads the previous section's handoff note and progress-log row, then the code. It does not rely on earlier chat history.
3. Every **Opus section starts by reviewing the output of the Sonnet section before it**, so a second reader checks the routine code that the security logic sits on.
4. A section ends only when its tests have actually run and the results are in the progress log (§10), with a short handoff note.
5. **If a Sonnet section reaches a security decision it was not given** (a new trust boundary, a key-handling choice, an authorization rule), it stops and records the question for the next Opus section. It does not decide it.

| Phase | Section | Model | What it covers | Runs after |
|---|---|---|---|---|
| 1 | 1A | Sonnet 5.5 | Native crypto measurement on the phone, solution scaffold, protocol codec | Phase 0.5 |
| 1 | 1B | **Opus 5.5** | Noise XXpsk3/KK, interop vectors, device identity, key stores, ADR-002/003 acceptance | 1A |
| 2 | 2A | Sonnet 5.5 | Listener, mDNS, connection manager, firewall diagnostic and hint | Phase 1 |
| 2 | 2B | **Opus 5.5** | QR pairing, pair store, revocation, reconnect authorization | 2A |
| 3 | 3A | Sonnet 5.5 | Multi-address binding, endpoint list and order, diagnostics, VPN hints | Phase 2 |
| 3 | 3B | **Opus 5.5** | Port-forward exposure, pre-auth limits, diagnostics review (short) | 3A |
| 4 | 4A | Sonnet 5.5 | Relay skeleton, SQLite registry, admin CLI, health, Docker/Compose/Caddy, deploy docs | Phase 1 (can overlap Phases 2 and 3) |
| 4 | 4B | **Opus 5.5** | Relay auth, invites, tenants, grants, rendezvous, router, security tests | 4A |
| 5 | 5A | **Opus 5.5** | Resume buffers, credit-based flow control, network-change handling, security-suite completion | Phases 2 and 4 |
| 5 | 5B | Sonnet 5.5 | Fuzzing, log-redaction CI check, load tests | 5A |
| 6 | 6A | **Opus 5.5** | Pair policy and enforcement, audit log, Definition-of-Done review | Phase 5 |
| 6 | 6B | Sonnet 5.5 | Agent Adapter wiring, connection screens, audit viewer, diagnostics UI | 6A |

Counts: 6 Sonnet sections and 6 Opus sections. Phase 3's Opus section and Phase 5's Sonnet section are the smallest.

---

## Phase 0: Architecture and security design ✅ (documentation)

**Delivered:**

- [overview](../architecture/connectivity-overview.md)
- [ADRs](../architecture/connectivity-decisions.md)
- [threat model](../security/connectivity-threat-model.md)
- [pairing and keys](../security/device-pairing-and-key-management.md)
- [protocol](../protocol/connectivity-protocol.md)
- [relay deployment](../deployment/self-hosted-relay.md)
- this roadmap

**Exit criteria:** the user reviews the documents and answers the open questions (§9).

---

## Phase 0.5: Connectivity feasibility spike

**Why:** connectivity is the highest-risk part of the design. Before building the full stack (crypto, protocol, pairing, UI), prove on a real Android phone and real networks that the Mobile can reach the PC in every mode. Spike code lives in `spike/` and is not production code. Lessons feed into Phases 1–4.

**In scope:** transport reachability, connection stability, and a small check that X25519 / ChaCha20-Poly1305 run in React Native on the device.
**Out of scope:** pairing, Noise handshake, the real protocol, UI polish, security hardening.

**Components:**

| Path | What |
|------|------|
| `spike/pc-listener` | .NET 10 Kestrel WebSocket echo server; explicit interface binding (IPv4/IPv6); `_freerein._tcp` mDNS advertisement |
| `spike/relay` | Minimal ASP.NET Core relay that joins two sockets by room code and forwards binary frames; Docker + Caddy |
| `spike/mobile` | React Native (Android dev build): mDNS discovery, manual URL, LAN/Relay connect, ping/echo, RTT, 256 KB frames, reconnect log, crypto check |

**Relay variants to test** (some users will not have a domain):

1. Domain + Caddy, Let's Encrypt, `wss://`.
2. IP only, self-signed certificate pinned by the app.
3. IP only, plain `ws://` (content would still be protected by Noise later; Relay auth and metadata are not).

**Mode B test environment:** Tailscale is primary (free for personal use; Windows, Android, iOS). WireGuard is secondary.

**Mode B rule (ADR-011):** FreeRein only *detects and uses* a private network the user has already established. It reads the OS interface list with standard APIs (`NetworkInterface`) and labels interfaces (for example, a Tailscale address in `100.64.0.0/10` or `fd7a:115c:a1e0::/48`, or an adapter named "WireGuard"). It must not install, configure, start, or manage Tailscale or WireGuard; must not call their CLIs or APIs; must not create VPN interfaces; and must not change routes, DNS, or firewall rules. Detection is a hint for the user, never an authorization decision.

**Manual test matrix (Android):**

| # | Scenario | Mode | Expected | Result |
|---|----------|------|----------|--------|
| 1 | Same Wi-Fi, mDNS discovery | A | ✔ | not tested |
| 2 | Same Wi-Fi, manual IPv4 | A | ✔ | not tested |
| 3 | Same Wi-Fi, IPv6 (global / link-local) | A | ✔ where network permits | not tested |
| 4 | Guest Wi-Fi / client isolation | A | ✘ (diagnose, use Relay) | not tested |
| 5 | Tailscale `100.x` address (primary Mode B) | B | ✔ | not tested |
| 5b | Tailscale MagicDNS name / IPv6 `fd7a:…` address | B | ✔ | not tested |
| 5c | Tailscale connected *after* listener start (bound addresses) | B | detected on rescan | not tested |
| 6 | WireGuard tunnel address (secondary) | B | ✔ if peer traffic allowed | pass on Wi-Fi; connect pass but Test failed on mobile data (12–30% loss on the operator path). See results 3d |
| 7 | Phone on cellular, Relay with domain (`wss`) | C | ✔ | not tested |
| 8 | Phone on cellular, Relay by IP, pinned self-signed | C | ✔ | not tested |
| 9 | Phone on cellular, Relay by IP, plain `ws` | C | ✔ | not tested |
| 10 | Wi-Fi ↔ cellular switch mid-session | A/C | reconnect | not tested |
| 11 | App backgrounded / screen locked, then resumed | A/C | reconnect | not tested |
| 12 | Windows Firewall first-run prompt | A/B | documented behaviour | not tested |
| 13 | X25519 + ChaCha20-Poly1305 on device, matches .NET output | — | ✔ | pass (transitive): RFC vectors pass on the device; the same JS library matches .NET (NSec + BCL) on 148 random cases. Direct on-device comparison not done. See results 3e |

**Exit:** every row has an honest recorded result (pass / fail / not tested) in `connectivity-spike-results.md`, with findings that change the design written back into the ADRs.

**Status (2026-12-04):** all rows have a recorded result. Rows 3 (IPv6), 4 (client isolation) and 5/5b/5c (Tailscale, blocked by the ISP) are **not tested**, and row 7 is a partial pass. Findings are written into the ADRs (003, 004, 006, 007, 011, 012, and the new 013) as proposed amendments awaiting the product owner's decision. The spike infrastructure (Relay, Nginx site and certificate, WireGuard hub, firewall rules) was removed after testing.

---

## Phase 1: Shared protocol and device identity

Two sections, run in order, each in its own session. See the [model plan](#model-plan-which-model-runs-which-section).

### 1A · Sonnet 5.5: crypto-module measurement, scaffold, protocol codec

**Status: done 2026-12-04.** Results: [native-crypto-gate-results.md](native-crypto-gate-results.md). Handoff note for 1B: see the end of this section.

**Scope:**

1. **Native crypto gate, measurement part** (decision of 2026-12-04, ADR-003). On the phone, test `react-native-libsodium` first and `react-native-quick-crypto` as the alternative, against the spike figures (pure JS: X25519 67 ms, AEAD 0.4 MiB/s). Check that each builds with the new architecture and Hermes, and that its output equals the vectors in `spike/crypto-check`. Record the numbers and the chosen module.
2. Create `FreeRein.sln`, `Directory.Build.props` (nullable, warnings as errors, analyzers), and central package management (`Directory.Packages.props`).
3. `Connectivity.Abstractions`: interfaces and state enums.
4. `Connectivity.Protocol`: frame codec, outer header, inner message, kind allowlist, schema validation, version negotiation. Frame size follows the ADR-012 amendment (small frames, chunking, liveness by any received bytes).
5. `mobile/packages/connectivity`: the TypeScript frame codec (not the Noise wrapper).

**Tests (unit):** serialization round-trip; malformed and oversized frames; version validation; unknown kinds; the chosen crypto module reproduces the `crypto-check` vectors on the phone.

**Exit 1A:** unit tests pass on Windows; module measurements and choice recorded. Then write the handoff note (see "How to run a section"). **Met:** 56 .NET tests and 40 TypeScript tests pass on Windows (progress log, section 10); on the phone the native module passes 12 of 12 checks including all 148 shared vectors.

**As built, against the scope above**

1. *Gate.* `react-native-quick-crypto` 1.1.10 recommended; `react-native-libsodium` 1.7.0 rejected (no Windows build, and no raw X25519 or IETF ChaCha20-Poly1305 in its wrapper). Numbers and caveats: [native-crypto-gate-results.md](native-crypto-gate-results.md). The gate code lives in the throwaway spike app (`spike/mobile/src/nativeGate.ts`).
2. *Scaffold.* `FreeRein.sln`, `global.json` (SDK 10.0.301, roll forward within the feature band), `Directory.Build.props` (nullable, warnings as errors, `latest-recommended` analyzers, XML docs, NuGet audit), `Directory.Packages.props` (central package management; production projects have no package dependencies yet), and a root `.gitignore` that excludes `*.conf`, `*.key`, `*.pem`, `*.pfx` and similar (**git init was not run**; the user said "not yet"). `spike/` has its own empty props files so it still builds as before.
3. *Abstractions.* `ITransportConnection`, `IConnectionProvider`, `ISecureChannel`, `IConnectionManager`, `IMessageRouter`; `ConnectionState`, `EndpointKind`, `LinkQuality`, `DiagnosticCode` (with the user messages of the protocol doc section 11). `IKeyStore` and `IDeviceIdentity` are left to 1B, `IPairingService` to 2B and `IRelayClient` to 4A, as the plan says. These interfaces are a starting point and may be trimmed.
4. *Protocol (.NET).* Frame codec with a canonical, strict outer header; inner message envelope; kind allowlist with direction; body schema in one shared JSON file; version negotiation; wire error codes.
5. *TypeScript.* The same codec, schema and negotiation in `mobile/packages/connectivity` (no Node APIs, no `Buffer`; `TextDecoder` with `fatal` is confirmed on Hermes). Not included: the Noise wrapper (1B).

**Tests added.** Shared vectors (`tests/vectors/frame-vectors-v1.json`, generated by an independent script) run by both languages: 6 valid and 33 invalid frames, 12 valid and 51 invalid inner messages (3 of those are .NET-only, with the reason recorded in the file). Plus boundary tests for sizes, header length, `seq`, string caps counted in UTF-8 bytes, truncation and single-bit mutation of valid frames, garbage input, and "error text never contains peer content". Negative controls: removing the canonical-form check, or raising the header limit, makes tests fail in both languages.

#### Handoff note: 1A → 1B (for the Opus 5.5 session)

*Read first:* [native-crypto-gate-results.md](native-crypto-gate-results.md) (especially sections 5, 7 and 8), then `src/FreeRein.Connectivity.Protocol/FrameCodec.cs` and `InnerMessageCodec.cs`, and the protocol doc sections marked **(1A)**.

*Run everything:* `dotnet test FreeRein.sln` (56 tests). `cd mobile/packages/connectivity && npm install && npm test` (40 tests; `npm run typecheck`). Regenerate vectors with `node tests/vectors/generate-vectors.mjs`. If the schema changes, edit the .NET copy and run `npm run sync-schema` (a test fails if the copies differ).

*Security decisions 1A did not make (please decide in 1B):*

1. Accept or reject `react-native-quick-crypto` given: a community-repackaged OpenSSL 3.6.2 binary (`io.github.ronickg:openssl-static`), 9 MB of native code, a Nitro dependency. How to pin and verify the npm and Maven artifacts.
2. Private keys currently pass through JavaScript memory in the gate; decide whether keys must stay in native key objects (ADR-009 interplay). The gate used the module's semi-internal `Ed` class for X25519; choose the documented API and re-measure.
3. The Noise hash (BLAKE2s, BLAKE2b or SHA-256). The module has all three; NSec has no BLAKE2s.
4. **The AEAD associated data.** The codec exposes canonical header bytes (`Frame.HeaderBytes`). The proposal in the protocol doc is "header minus `src`, canonical"; nothing builds it yet. A Relay that rewrites `src` must re-encode canonically.
5. Confirm the choices listed in protocol doc section 12, item 4 (canonical header, required fields per frame type, 64 KiB default frame, 2^53−1 for `seq` and `ts`, identifier alphabet, required `scope`).
6. A client-supplied `src` is parsed and ignored by the codec; enforcing "the Relay overwrites it" is 4B, but check the 1B design does not rely on it.

*Not done, on purpose:* chunking of payloads larger than a frame (no format defined; inner string caps of 64 KiB and 128 KiB exceed the 64 KiB frame); the AD construction; the Noise wrapper; Android Keystore (API 29 to 30 untested); typed message classes per kind (6B); `project.list` has no response kind in the protocol doc.

*Known gaps and risks:* on TypeScript, duplicate JSON keys and `1.0` / `1e2` literals in inner messages cannot be detected (documented in protocol doc section 13). One .NET test run failed once while I was running mutation experiments and I could not reproduce it (11 repeats and a clean rebuild all passed); I could not find the cause, so treat the suite as slightly suspect until CI has run it many times. The gate ran on one phone (Android 12), one ABI, one run per number.

*Repository state:* no git repository. Build output `D:\.frcxx\qc` (about 145 MB) is outside the repo and can be deleted. The spike app on the phone now includes quick-crypto and the gate screen.

### 1B · Opus 5.5: Noise, device identity, key storage

**Status: done 2026-12-04.** All unit and interop tests pass on the development PC. There is no CI yet, so "on Windows CI" in the exit criterion is still open. The product owner accepted ADR-002 and ADR-003 on 2026-12-04. Handoff note for Phase 2: see the end of this section.

Start by reviewing 1A's output (the codec and the module numbers), then ADR-002 and ADR-003.

**Scope:**

1. **Noise interop (gating milestone).** Evaluate the ADR-003 candidates. Run the official Noise test vectors on .NET and TypeScript. Produce cross-language XXpsk3 and KK vectors in `tests/interop/`. Decide the hash function and library, and update ADR-002/003 to *Accepted*.
2. `Connectivity.Security`: Noise session wrapper, rekey, SAS derivation, `IKeyStore`, `IDeviceIdentity`.
3. `Connectivity.Security.Windows`: DPAPI key store.
4. `mobile/packages/connectivity`: the TypeScript Noise wrapper, sharing the vectors.

**Tests (unit):** Noise handshakes (XXpsk3, KK) with good and bad keys; tamper → failure; replay → failure; rekey; SAS equality; key store round-trip; secrets absent from `ToString` and logs.

**Exit Phase 1:** all unit and interop tests pass on Windows CI; the spike decision is recorded and ADR-002/003 are Accepted. Then write the handoff note (see "How to run a section").

**As built (1B):**

1. *Review of 1A.* A separate agent reviewed the 1A code and ran about 60,000 differential cases between the two codecs. It found:
   - Two .NET inner-decoder bugs, both fixed. A lone-surrogate escape in a property name threw instead of returning `MALFORMED_FRAME`. Invalid UTF-8 and lone surrogates in fields that are never read were accepted. Fix: a whole-document text check runs first, in the same order as TypeScript.
   - Header error codes that differed between the languages for `v ≠ 1`. Fixed: no escapes, no duplicate keys at all, `v` limited to the safe-integer range.
   - Public header encoders that did not validate. Fixed: they now throw, so a value cannot inject JSON.
   - `Frame.HeaderBytes` was documented as "the AD", but it includes `src`. Fixed: a dedicated AD function in both languages.
   - Gaps in the interfaces, fixed in `Interfaces.cs`:
     - `ISecureChannel` now exposes `PeerDeviceId`, `NegotiatedMinorVersion` and `CloseReason`, assigns `seq` itself, and has `CloseAsync(reason)`;
     - `ITransportConnection` has `MaxFrameBytes`, with the rule "never buffer an oversized message";
     - `CloseAsync` takes a reason.
   - Schema details 1A had invented, now flagged in protocol doc section 12 item 6.

   All the reviewer's failing inputs are now shared vectors: 40 invalid frames, 13 valid and 62 invalid inner messages, and 3 AD vectors.
2. *Noise.* Libraries re-evaluated: none fit, and the reasons are in ADR-003. The decision is a minimal implementation of Noise revision 34, limited to `XXpsk3` and `KK` on `25519_ChaChaPoly_SHA256`.
   - .NET: `src/FreeRein.Connectivity.Security/Noise` (NSec for X25519, the BCL for the rest).
   - TypeScript: `mobile/packages/connectivity/src/noise`, behind a `NoiseCrypto` provider, with `@noble` 2.4.0 as the default.
   - Fail-closed handshake and transport; constant-time pin check; low-order key rejection; 65,535-byte limits; rekey policy of 10,000 messages or 30 minutes.
3. *Vectors.*
   - `tests/interop/official/noise-official-vectors.json`: three official vectors, copied unchanged, with the source URLs and the SHA-256 of the source files.
   - `tests/interop/noise-interop-v1.json`: produced by `tests/interop/generate-interop.mjs`, a third implementation on Node's OpenSSL that checks itself against the official vectors before writing. Contents: a pairing session (XXpsk3, direct, Mobile pins the PC) and a reconnect (KK, relay, with a rekey and a Relay-rewritten `src`); prologues; device IDs and fingerprints; 6 SAS values including a leading zero; one Ed25519 signature.
4. *FreeRein layer.*
   - `FreeReinNoise` / `freerein.ts`: prologue, SAS, payload rule.
   - `NoiseTransportSession`.
   - `DeviceIdentity`, which implements `IDeviceIdentity` (ID, fingerprint, Ed25519 sign and verify).
   - `IKeyStore` with `InMemoryKeyStore`.
   - `Connectivity.Security.Windows`: `DpapiKeyStore` (DPAPI CurrentUser plus entropy, atomic write, user-only ACL with inheritance removed, tamper means an error rather than silent regeneration).
5. *Docs.*
   - ADR-002 and ADR-003: 1B outcome, evidence and the answers to the 1A questions. Status "ready for acceptance".
   - ADR-010: `project.open` removed.
   - Protocol doc sections 2, 3, 4, 12 and 13.
   - Pairing doc: SAS, device ID, DPAPI format.
   - Gate results doc: decision status.

#### Handoff note: 1B → Phase 2 (2A Sonnet 5.5, then 2B Opus 5.5)

*Read first:* protocol doc sections 3 and 4 (marked **(1B)**), ADR-003 "Phase 1B outcome", then `NoiseHandshake` and `NoiseTransportSession` (`src/FreeRein.Connectivity.Security`) and `Interfaces.cs`.

*Run everything:*
- `dotnet test FreeRein.sln`: 58 Protocol and 57 Security tests; the DPAPI test runs only on Windows.
- `cd mobile/packages/connectivity && npm ci && npm test`: 74 tests, plus `npm run typecheck`. **Run vitest from PowerShell or cmd:** in this session, Git Bash started vitest in a way that crashed every suite with "Cannot read properties of undefined (reading 'config')", while PowerShell passed the same files. Cause not identified.
- Vectors: `node tests/vectors/generate-vectors.mjs` and `node tests/interop/generate-interop.mjs`.

*What Phase 2 must build on top (not done in 1B, on purpose):*
1. The `ISecureChannel` implementation over `ITransportConnection` (2A). Its duties:
   - frame every handshake and transport message as `hs` and `d` frames;
   - compute AD with `FrameCodec.EncodeAssociatedData` for each frame;
   - enforce empty handshake payloads (except XXpsk3 message 3);
   - assign `seq` and run `hello` / `hello.ack` minor negotiation;
   - send `rekey` when `IsSendRekeyDue`, then call `RekeySend()`; call `RekeyReceive()` after receiving `rekey`;
   - map `NoiseException` to `DECRYPT_FAILED`, `AUTH_FAILED` or `MALFORMED_FRAME` and close the channel;
   - apply the 10 s handshake timeout.
2. A live end-to-end test between the .NET and TypeScript runtimes over a real socket. 1B proves byte equality through shared vectors only.
3. Pairing (2B): the QR payload, PSK generation and single use, the pairing-data JSON in message 3, SAS confirmation UI, the PairStatement byte format (not defined yet), and the store of paired peers.
4. The phone provider (Phase 4): the **native-all** `NoiseCrypto` provider (all primitives from `react-native-quick-crypto`; decided 2026-12-04 after the on-device check, gate results section 10). Its reference implementation is `makeProvider('native-all')` in `spike/mobile/src/noiseGate/run.ts`. Requirements:
   - randomness always from the native CSPRNG (Hermes has no `getRandomValues`);
   - `@noble` as the fallback when the module fails to load;
   - the official and interop vectors re-run in the real app;
   - Gradle dependency verification for the OpenSSL artifact;
   - a type declaration for `TextEncoder`/`TextDecoder` (React Native's TypeScript config has no DOM lib);
   - Android Keystore key wrapping (ADR-009).

*Decisions taken after 1B (product owner, 2026-12-04):*
- ADR-002 and ADR-003 are Accepted.
- String caps are 32 KiB, and an inner message is at most 65,519 bytes; chunking comes later (protocol doc section 12, item 5).
- `requestId` and the 16-attachment cap are kept, and a 1,024-property limit is added (item 6).
- The phone conformance run: see the progress log.

Phase 2 must show the user a "too long" message when an inner message does not fit.

*Known gaps and risks:*
- Interop rests on three official vectors plus our own. The official sets contain only one vector per suite and source.
- JavaScript cannot guarantee zeroed keys.
- `PublicKey.TryImport` in NSec accepts any 32 bytes for X25519. Low-order keys are caught by the all-zero DH check, which a test covers.
- The 1A note about one unreproduced .NET test failure still stands: no failure was seen in any 1B run.

*Repository state:* no git repository yet. New projects are in `FreeRein.sln`. New packages: `NSec.Cryptography` 26.4.0, `System.Security.Cryptography.ProtectedData` 10.0.15, and `@noble/curves`, `@noble/ciphers` and `@noble/hashes` 2.4.0, pinned exactly. `npm audit` and `dotnet list package --vulnerable` are clean.

## Phase 2: LAN direct connectivity (Mode A)

Two sections, run in order. 2A needs no pairing, so it can be tested over a plain framed channel. 2B plugs authentication in.

### 2A · Sonnet 5.5: transport, discovery, connection manager, firewall hint

**Scope:**

- Kestrel WebSocket listener bound to explicit interfaces.
- mDNS advertiser (evaluate a maintained mDNS library, or the OS DNS-SD API).
- Manual endpoint entry.
- `IConnectionManager` state machine, heartbeats, backoff, with the spike findings (ADR-012, ADR-013): 3–5 s connect timeout, liveness judged by any received bytes, adaptive timeouts, a "network available" event resets the backoff, a resume probe of about 2 s, and tracking non-VPN networks on Android.
- Typed handlers stubbed behind `IMessageRouter`.
- **Windows Firewall / network-profile diagnostic and user hint** (found in the Phase 0.5 spike). When the PC's network is marked **Public**, Windows Firewall blocks inbound LAN connections by default, and the phone times out with no visible error. The PC Companion must:
  - detect it read-only: the network profile (`Get-NetConnectionProfile` / INetworkListManager) and whether an allow rule for the listener port exists;
  - show the user a hint with both options and their trade-offs:
    - **Option A (recommended):** allow only the FreeRein port, only from the local subnet (`-RemoteAddress LocalSubnet`), with an admin prompt the user approves. Provide removal as well. **Caveat found in the spike (results 3d):** `LocalSubnet` covers the subnet of *every* adapter on the PC (VPN, WSL, Hyper-V as well as the LAN), so a "LAN only" rule also admits a WireGuard tunnel subnet. The hint must say so and prefer an explicit range or interface (for example `-RemoteAddress 10.66.66.0/24` for a WireGuard endpoint), and show the exact scope before the user approves.
    - **Option B:** mark the network as Private, if it is a trusted home network, and allow the app on Private networks.
  - never change firewall rules or the network profile silently (ADR-011). Any rule is created only after explicit user consent, is narrowly scoped, and is removed when LAN mode is turned off;
  - on the Mobile, report "PC found but not reachable — check the PC firewall" when mDNS discovery succeeds but the TCP connect times out.

**Tests (integration, in-process):** interrupted connection → reconnect and resume; the firewall diagnostic mapping; "found but not reachable" is reported when mDNS succeeds and the TCP connect times out.

**Exit 2A:** tests pass; results recorded. Then write the handoff note (see "How to run a section").

**Status: done 2026-12-04.** Implemented by Gemini "Hydrogen" (product-owner decision of 2026-12-04: from 2A on, a Gemini model implements each section and Claude reviews and fixes). Reviewed and corrected by Claude (Sonnet 5.5) the same day. Hydrogen did not write this status, the handoff note or the progress-log row; the review did. Nothing in the frozen set (Noise, codecs, schema, vectors, ADRs) was changed by Hydrogen.

#### As built

- `FreeRein.Connectivity.Transport`: `WebSocketTransportConnection` (bounded send queue, `MaxFrameBytes` enforced while reading fragments), `BoundedFrameBuffer`, `WebSocketConnectionProvider` (4 s connect timeout), `NoiseSecureChannel` (`ISecureChannel` over a transport: `hs`/`d` framing, AD, payload rule, `hello`/`hello.ack`, auto rekey, fail-closed decrypt, strict `seq`), `ConnectionManager` (state machine, backoff, liveness by any bytes, adaptive dead timeout, network-available reset, ~2 s resume probe), `MessageRouter`, `EndpointParser`, `MdnsAdvertisementRules`.
- `FreeRein.Connectivity.Listener`: `KestrelWebSocketListener` (explicit bind addresses, wildcard refused unless `AllowWildcardBinding`), `PreHandshakeGate` (per-source and global concurrency, token-bucket rate).
- `FreeRein.Connectivity.Windows`: `WindowsDnsSdAdvertiser`/`Browser` (the OS DNS-SD API in `dnsapi.dll`; no mDNS package was added, which also avoids a UDP 5353 conflict with the `dnscache` service), `WindowsFirewallDiagnostic` + `WindowsFirewallComProbe` (read-only: COM getters only; it never creates, changes or deletes a rule or a profile, and remediation is text the user chooses to run), `WindowsNonVpnNetworkMonitor`.
- TypeScript: `connection.ts` (endpoint selection, manual endpoint parser, backoff, `ConnectionStateTracker`), `diagnostics.ts` ("PC found but not reachable" when mDNS succeeded and the connect timed out).
- No new NuGet or npm packages. `dotnet list package --vulnerable --include-transitive`: clean.

#### Review findings (Claude), all fixed unless marked open

| # | Finding | Severity | Fix / test |
|---|---------|----------|------------|
| 1 | **Send-loop self-deadlock.** After a socket send failure the send loop awaited `CloseAsync`, which awaits the send loop. The socket was never closed, and any other close request returned early. A non-`WebSocketException` from the socket escaped silently and left a half-alive connection. | high | The loop now tears down without awaiting itself and catches every exception. Tests `SendLoop_Failure_*` (failed before the fix) |
| 2 | **Close discarded queued frames.** `SendAsync` only enqueues, and `CloseAsync` cleared the queue, so a final `error`, `unpair` or revocation message could be lost. | medium, matters in 2B | Graceful close drains the queue for `CloseFlushTimeout` (2 s), then aborts. A broken connection does not wait. Tests `Graceful_Close_Flushes_*`, `Close_Does_Not_Wait_Forever_*` |
| 3 | **Silent TCP connections lived 130 s.** Kestrel's header timer starts at the first byte, so `RequestHeadersTimeout` alone did nothing for a connection that sends nothing (slow-loris before any WebSocket limit applies). | medium | `KeepAliveTimeout` and `RequestHeadersTimeout` set to `HttpRequestTimeout` (default = handshake timeout); `MaxConcurrentConnections` 512; small request-line and header limits; no `Server` header. Test `Listener_Drops_A_Connection_That_Never_Sends_*` (failed before the fix) |
| 4 | **Per-IP limits bypassable on IPv6.** A host owns a whole /64, so it could rotate addresses, dodge the per-IP limits and fill the 4,096-entry table. No cap on total pre-handshake connections. | medium | IPv6 sources are limited per /64 (scope id dropped); global cap of 256 that does not spend tokens. Tests in `ReviewHardeningTests` |
| 5 | **Firewall hint could run code.** The adapter name was placed in a double-quoted PowerShell string (`$(...)` and backticks expand) in a command the user pastes into an admin shell. | medium | Single-quoted literals, with typographic quotes doubled and control characters removed. Test with a hostile adapter name |
| 6 | **Firewall hint advice was wrong in two cases.** "Mark the network Private" was offered when it already was, and when no Private allow rule exists (so it would not open the port). A wrong adapter and subnet were guessed when the listener address matched none. The rule had no `-Profile`. | medium | Option B only for Public, with an explicit "this alone will not open the port" when no Private rule exists; no guessing (placeholders); `-Profile` added; the trade-off now says the rule matches any network with the same range on that profile |
| 7 | The COM probe only caught four exception types, so a missing member would crash the diagnostic. | low | Any exception means "probe unavailable" |
| 8 | A failed resume probe waited for the old backoff timer, against ADR-013 item 4. | medium | The probe resets the backoff and reconnects at once. Test (manual time, not advanced) |
| 9 | A throwing handler dropped the connection (the exception escaped the receive loop). | low | `RouteOutcome.Failed`; cancellation still propagates |
| 10 | `hello.minor` above `Int32.MaxValue` threw `FormatException` outside the protocol error path. | low | Clamped (a newer peer negotiates down) |
| 11 | `State`, `Quality` and `LastDiagnostic` were read without the lock. | low | Read under the lock |
| 12 | TypeScript `parseManualEndpoint` used the `URL` class, whose getters throw on some React Native versions (not checked on the phone), and rejected `wss://host:443` that .NET accepts. `isLinkDead` was true for a tracker that never connected. No resume-probe API. | medium | Hand-written parser (the test replaces `URL` with a thrower), parity cases, guard, `onResumeProbeFailed()` |
| 13 | **Open, by design.** The Windows DNS-SD responder publishes the host's addresses (every adapter, including WSL, Hyper-V and VPN) and ignores `MdnsServiceRecord.Addresses`. Resolved addresses are candidates only. | medium | Verified with a real round trip (`WindowsDnsSdRoundTripTests`). Mobile must try all candidates; a listener bound to one interface refuses the rest, so "found but not reachable" can be a wrong candidate, not only a firewall |

Review method: full read of every new source file; failing tests written first for 1, 2 and 3; mutation checks (each fix reverted, the suite must fail): all 9 mutants caught; the Transport suite run 10 times in a row (the tests mix real delays with a manual clock), all green; packages checked.

#### Handoff note: 2A → 2B (Opus 5.5)

*Read first:* this section, protocol doc section 3 (timeouts and limits), `NoiseSecureChannel.cs`, `KestrelWebSocketListener.cs`, `PreHandshakeGate.cs`.

*Run everything:*
- `dotnet test FreeRein.sln`: Protocol 59, Security 57, Transport 60 (includes a real Kestrel loopback, a real Windows DNS-SD round trip and the read-only firewall COM probe, so it needs Windows with the DNS-SD responder enabled).
- `cd mobile/packages/connectivity && npm test && npm run typecheck`: 84 tests. From PowerShell, not Git Bash (see the 1B note).

*Decisions left for 2B (security, not taken in 2A):*
1. **Who may connect.** `NoiseSecureChannel` takes the remote static key from `SecureChannelOptions.RemotePeer` or a `PeerResolver` callback. The trust decision (is this key a paired device, is it revoked) belongs to 2B. Check that a resolver failure or exception fails closed.
2. **`PreHandshakeGate` slot release.** `ListenerConnectionContext.CompleteHandshake()` releases the per-IP slot and disarms the 5 s / 10 s timers. 2B must call it only after the Noise handshake **and** the authorization check, never earlier. Today any handler can call it.
3. **The handler must run for the whole connection.** `onConnectionAccepted` runs inside the Kestrel request; when it returns, the socket is closed. A pairing or session service must await the session inside the callback.
4. **XXpsk3 message 3 payload.** The channel accepts a payload there but does not interpret it; parsing the pairing data (length-bounded, schema-checked) is 2B.
5. **mDNS `id`.** ADR-006 says a random instance id; `MdnsAdvertisementRules` accepts any identifier-shaped value. Do not pass the device ID (derived from the keys, so a stable tracker). The `fp` prefix is by ADR, but it is also stable: decide if it stays.
6. **Rate limit vs. a legitimate reconnect.** Default is 1 new connection per second per source with burst 1. A client that retries sooner gets HTTP 429. The manager's first backoff is ~0.5 s, so a quick second try can be refused. Consider a larger burst once the peer is known (KK).
7. **Message handlers run inline in the receive loop.** A slow handler delays `pong` replies and can make the peer declare the link dead. Phase 5 flow control or a per-connection work queue is needed before real handlers (Phase 6).
8. The connect-timeout hint for a refused connection ("Windows Firewall may be blocking") follows the protocol doc; a Windows Firewall block normally *times out*, while "refused" means the PC answered and nothing listens. Product wording to confirm.

*Not done (known gaps):*
- Endpoints are tried one after another (ADR-013 item 3 asks for a small-stagger parallel race); worst case LAN + private + Relay is 3 × 4 s. Phase 3A.
- A live end-to-end test between the .NET listener and the TypeScript client over a real socket (still only shared vectors).
- The firewall check ignores `RemoteAddresses`, program and service scoping and block rules, so "Allowed" can be optimistic. It is only used to explain failures.
- The DNS-SD advertiser does not free the instance returned by `DnsServiceConstructInstance` (a few bytes once per start); not verified against the API contract.
- The Android non-VPN network monitor exists only as an interface and the TypeScript tracker; the native module is Phase 4.
- Deprecated test packages (`xunit` 2.9.3, pre-existing from 1A).
- `ConnectionManager` is a client-side (initiator) component. The PC side is the listener plus a session callback.
- No git repository, no CI.

### 2B · Opus 5.5: pairing and authorization

Start by reviewing 2A's output (listener exposure, the state machine), then the pairing doc and the threat model.

**Scope:**

- QR pairing service (PC): QR generation, pairing window, attempt limits. QR only; the typed-code fallback was dropped (decision of 2026-12-04).
- Pair store and revocation.
- KK reconnect authorization; duplicate connections → `SUPERSEDED`.

**Tests (integration, in-process):**

- A Mobile-equivalent .NET test client pairs with and connects to the PC.
- Expired or reused pairing secret is rejected.
- An unpaired KK initiator is rejected.
- A revoked device's session is closed.
- Duplicate connections → `SUPERSEDED`.

**Exit Phase 2:** the end-to-end LAN pair → connect → ping → revoke flow passes; docs updated. Then write the handoff note (see "How to run a section").

**Status: done 2026-12-06.** All unit, DPAPI pair-store, TypeScript pairing, and end-to-end LAN tests pass on Windows (5 consecutive full .NET runs, 0 warnings). Phase 2 is complete.

#### As built (2B)

- `FreeRein.Connectivity.Security`:
  - `PairingUri.cs`: `PairingQrPayload` (pinned PSK zeroed on dispose, redacted `ToString()`, `pc` bound to `ComputeIds(pk, sk)`), `PairingUri.Encode`/`TryParse` (strict `freerein://pair?v=1&...`, expiry check → `PAIRING_EXPIRED`, IPv6 bracketed LAN endpoints, optional `relay`+`rv`), and unpadded `Base64Url`.
  - `PairStatement.cs`: canonical JSON `PairStatement` (`{"v":1,"a":"...","b":"...","hh":"...","iat":...}`), Ed25519 sign/verify with `"FreeRein-Pair/1"` domain separator, `pair.confirm` body codec, and length-bounded `PairingMessage3Payload` (`{deviceName, ed25519Pub, platform}`, ≤ 512 B, duplicate-key and control-char checks).
  - `PairStore.cs`: `PairedDeviceRecord`, `IPairStore`, and thread-safe `InMemoryPairStore`.
- `FreeRein.Connectivity.Security.Windows`: `DpapiPairStore` (`%LOCALAPPDATA%\FreeRein\keys\pairs.dat`, DPAPI `CurrentUser` + entropy `"FreeRein-PairStore/1"`, magic `"FRP1"`, atomic write, user-only ACL with inheritance removed, tamper throws `InvalidDataException` and never silently resets).
- `FreeRein.Connectivity.Transport`:
  - `NoiseSecureChannel`: hardened `PeerResolver` / `PairingPeerResolver` to fail closed on any exception (closing the transport with `AUTH_FAILED`), added `InitialHandshakeFrame`, and exposed `HandshakeHash`, `ReceivedXXpsk3Message3Payload`, and `RemotePeer`.
  - `QrPairingService` (PC): QR-only (per 2026-12-04 decision), single active pairing window per PC, TTL ≤ 120 s, single-use pinned 32-byte PSK kept only in memory and zeroed on success/failure/cancel/expiry/dispose, max 5 handshake attempts per session, mandatory SAS confirmation, and mutual signed `pair.confirm` verification.
  - `PairingClient` (Mobile-equivalent .NET client): QR parsing, constant-time PC static key pinning in XXpsk3 msg2, SAS confirmation, and mutual `pair.confirm`.
- `FreeRein.Connectivity.Listener`: `CompanionSessionHost` — wires `KestrelWebSocketListener` + `QrPairingService` + `IPairStore` + `IMessageRouter`. Dispatches 48-byte `hs` msg1 between KK (active paired peer, or revoked paired peer → `DEVICE_REVOKED`) and XXpsk3 (pairing window) using Noise protocol-name domain separation; calls `CompleteHandshake()` only after KK handshake + `hello` + pair-store authorization (or after XXpsk3 PSK proof before human SAS confirmation); replaces duplicate sessions for the same device with `SUPERSEDED`; checks revocation before dispatching every message; `RevokeDeviceAsync` closes live sessions immediately with `DEVICE_REVOKED`.
- `mobile/packages/connectivity`: `pairing.ts` (`parsePairingUri`, `encodePairStatementCanonical`, `signPairStatement`, `verifyPairStatement`, `encodePairingMessage3Payload`, unpadded base64url — zero Node/DOM-only APIs).
- **2A review fixes caught during 2B:**
  1. `WebSocketTransportConnection.CloseAsync` previously cancelled `lifetimeCts` before calling `socket.CloseAsync`, which aborted `ManagedWebSocket` and prevented the peer from receiving WebSocket close reasons (`SUPERSEDED`, `DEVICE_REVOKED`). Fixed to flush the send queue, send `socket.CloseOutputAsync` with the wire error code, wait briefly (≤ 200 ms) for the peer's close echo, and then cancel `lifetimeCts`.
  2. `WindowsDnsSdAdvertiser` held `DnsApiNative.RegisterCallback` as an instance field; async Win32 `DnsServiceDeRegister` completions firing after `DisposeAsync` could crash the process with `CallbackOnCollectedDelegate`. Fixed by making the callback `static readonly`.

#### Handoff note: 2B → Phase 3 (3A Sonnet 5.5, then 3B Opus 5.5)

*Read first:* this section, `CompanionSessionHost.cs`, `QrPairingService.cs`, `PairingUri.cs`, `PairStatement.cs`, `DpapiPairStore.cs`, and `WebSocketTransportConnection.cs`.

*Run everything:*
- `dotnet build FreeRein.sln` (0 warnings).
- `dotnet test FreeRein.sln`: Protocol 59, Security 62, Transport 66 (run 5× consecutively, all green).
- `cd mobile/packages/connectivity; npm test; npm run typecheck`: 87 tests, clean (from PowerShell).

*2A handoff items resolved in 2B:*
1. Peer trust/revocation authorization and fail-closed resolver exception handling: done (`CompanionSessionHost` + `NoiseSecureChannel`).
2. `PreHandshakeGate` slot release (`CompleteHandshake()`): called only after KK handshake + `hello` + pair-store authorization, or after XXpsk3 PSK proof before human SAS confirmation (bounded by pairing window `exp`).
3. Handler lifetime: `CompanionSessionHost.HandleConnectionAsync` awaits the full session inside Kestrel's callback.
4. XXpsk3 msg3 payload: length-bounded (≤ 512 B) and schema-checked in `PairingMessage3Payload`.
5. mDNS `fp` prefix: product owner decided (2026-12-06) to keep the 8-hex-char `fp` prefix with a random `id` (mDNS remains opt-out).

*Still open / deferred to later phases:*
- **Rate limit vs. quick KK reconnect (2A handoff #6):** `PreHandshakeGate` defaults to 1/s burst 1 while `ConnectionManager` first backoff is ~0.5 s. Phase 3B (pre-auth limits) should tune the default burst or backoff so legitimate reconnects are not HTTP-429'd.
- **No live .NET ↔ TypeScript socket E2E test yet** (still verified via shared vectors and unit parity).
- **No on-phone pairing test yet** (production mobile app shell is Phase 4/6).
- **No git repository, no CI.**
- **Inline message handlers (2A handoff #7):** still inline in `CompanionSessionHost` receive loop; bounded per-connection work queue / flow control is Phase 5A.

## Phase 3: Existing private networks (Mode B)

Two sections. 3B is short.

### 3A · Sonnet 5.5: endpoints, diagnostics, hints

**Scope:**

- Multi-address binding (IPv4/IPv6, scoped IPv6 handled).
- Endpoint list per PC on the Mobile.
- Endpoint selection order.
- Network diagnostics: interface list, bound addresses, a reachability self-test, firewall suspicion heuristics.
- **Mesh-VPN unavailable hint** (found in the Phase 0.5 spike): when no private-network address is detected, or the user reports that their mesh VPN cannot sign in, explain that some networks block vendor control servers (seen with Tailscale), and suggest the self-hosted Relay (Mode C) or a self-hosted WireGuard server. Detection stays read-only; FreeRein never configures the VPN.
- **Adapter state hint** (found in the spike): an adapter labelled `Tailscale` that has only a `169.254.x.x` address and no `100.64.0.0/10` address is installed but not connected. Show it as "not connected", never as a usable endpoint. A new tunnel adapter (WireGuard) starts on the **Public** network profile, so the Phase 2 firewall diagnostic applies to it too.
- **Lossy-path hint** (found in the spike): on a path with 10–30% packet loss the connection works but is slow and drops. Use adaptive timeouts and judge liveness by any received bytes, and tell the user "connected, but the network is losing packets" instead of "disconnected".
- **Prefer LAN over a hub-and-spoke VPN:** with a WireGuard hub, phone and PC on the same LAN still talk through the server (~410 ms vs 2 ms). Endpoint selection should try the Mode A endpoint first.

**Tests:** IPv6 loopback/link-local integration tests; the diagnostics code mapping. Manual test checklist: WireGuard, Tailscale, ZeroTier, a VPN with client isolation (expect `NO_ROUTE`).

**Exit 3A:** manual checklist results recorded honestly (pass/fail/not tested), including split-tunnel observations. Then write the handoff note (see "How to run a section").

**Status: done 2026-12-06.** Automated IPv4/IPv6 multi-address, scoped IPv6, staggered endpoint race, diagnostics, and TypeScript tests pass (5 consecutive full .NET runs, 3 consecutive TS runs, 0 warnings, 0 vulnerabilities). Manual live-VPN checklist recorded honestly below.

#### As built (3A)

- `FreeRein.Connectivity.Abstractions`: `LinkQualityMessages` in `DiagnosticCode.cs` (`LinkQuality.SlowOrLossy` → `"Connected, but the network is losing packets."`).
- `FreeRein.Connectivity.Transport`:
  - `EndpointParser`: RFC 6874 scoped IPv6 (`[fe80::1%12]:47321`, `[fe80::abcd%eth0]:47321`, `%25` normalization preserved on `Uri.OriginalString` without `UriBuilder` stripping the zone ID), plus `FormatShareableHostPort` and `StripScopeId` so OS-local zone IDs are never shared in QR codes/advertisements.
  - `ConnectionManager`: ADR-013 item 3 small-stagger parallel endpoint race (`EndpointRaceStagger`, default 250 ms; cancels/disposes losing attempts cleanly), `IsPrivateNetworkAvailable` filter, `QualityChanged` event on `Good` ↔ `SlowOrLossy` transitions, and priority-ordered diagnostic reporting when all candidates fail.
- `FreeRein.Connectivity.Listener`: `KestrelWebSocketListener` deduplicates `(Address, Port)` bindings and unescapes `%25zone` when reading `ListeningEndpoints` so scoped IPv6 bindings keep their `ScopeId`.
- `FreeRein.Connectivity.Windows`:
  - `NetworkDiagnostics.cs` (strictly read-only, ADR-011): `SystemNetworkInterfaceProbe`, `NetworkDiagnostics` (`InspectInterfaces`, `DiagnoseEnvironment`, `RunReachabilitySelfTestAsync`). Classifies `Lan`, `Tailscale`, `WireGuard`, `ZeroTier`, `OtherVpn`, `Virtual`, `Loopback`; marks APIPA-only (`169.254.x.x` without `100.64.0.0/10` / `fd7a:115c:a1e0::/48`) Tailscale adapters as `InstalledNotConnected` and excludes them + `Virtual` adapters from `RecommendedBindAddresses`; runs `WindowsFirewallDiagnostic` on bound tunnel adapters too (e.g., WireGuard on Public profile → Option A with `10.66.66.0/24`); emits `MESH_VPN_UNAVAILABLE` (pointing to Mode C Relay or self-hosted WireGuard) and `PREFER_LAN_OVER_VPN` hints; performs local TCP reachability self-tests.
  - **2A DNS-SD lifetime fix caught during 3A:** `WindowsDnsSdAdvertiser` previously freed `instancePtr` on `DnsServiceRegister`'s `OnRegistered` callback and then passed the freed pointer to `DnsServiceDeRegister` (causing a double-free/CLR crash under load); fixed to track live native instances and free only after deregistration or registration failure. `WindowsDnsSdBrowser` callbacks made `static readonly` and routed via active browser tokens.
- `mobile/packages/connectivity`:
  - `connection.ts`: `PeerEndpointBook` (ordered, deduplicated endpoint list per PC + `mergeFromPairingQr`), `planEndpointRace`, `selectEndpoints` with `privateNetworkAvailable`, `classifyTailscaleAdapter` (`169.254.x.x` only → `'installed_not_connected'`), and scoped IPv6 zone support in `parseManualEndpoint` (still zero `URL` usage).
  - `diagnostics.ts`: `linkQualityMessage` (`'Connected, but the network is losing packets.'`) and `meshVpnUnavailableHint`.

#### Manual test checklist (3A)

| Scenario | Result | Observations / notes |
|---|---|---|
| Local PC interface scan (`Get-NetIPAddress` / `SystemNetworkInterfaceProbe`) | **pass** | Observed disconnected `Tailscale` interface (`InterfaceIndex 7`, `fe80::b715:e92e:cb5e:9b5%7`) and `OpenVPN` virtual adapters; confirmed disconnected Tailscale tunnel returns `NetworkUnreachable` on direct probe and is excluded by `NetworkDiagnostics` (`InstalledNotConnected`). |
| IPv6 loopback (`[::1]`) + IPv4 (`127.0.0.1`) multi-address listener + self-test | **pass** | Automated integration test over real Kestrel + `ClientWebSocket` + Noise KK `ping`/`pong`. |
| Scoped IPv6 link-local (`fe80::...%scopeId`) | **partial** | Kestrel binding + `EndpointParser` + `ListeningEndpoints` scope preservation tested live; live LAN link-local connect skipped on dev PC because active physical adapter had no `fe80::` address assigned. |
| WireGuard (live tunnel, PC ↔ phone) | **not re-tested in 3A** | Verified in Phase 0.5 spike on Wi-Fi (pass, ~414 ms hub-and-spoke hairpin, Option A `10.66.66.0/24` firewall baseline) and mobile data (12–30% operator path loss); spike infra removed 2026-12-04. |
| Tailscale (live tunnel) | **not tested** | Control plane `controlplane.tailscale.com` blocked by local ISP in Phase 0.5 spike; simulated with real disconnected `Tailscale` adapter and unit probes. |
| ZeroTier (live tunnel) | **not tested** | No ZeroTier network configured on dev PC; heuristic classification (`zerotier`) covered by code/unit checks only. |
| VPN with client isolation (expect `NO_ROUTE`) | **not tested** | Diagnostic mapping (`DiagnosticCode.NoRoute`) and `IsPrivateNetworkAvailable = false` tested in unit/manager tests; not tested on a live isolated VPN. |
| Split-tunnel observations | **documented** | Confirmed ADR-011 / overview §8 rules: `WindowsNonVpnNetworkMonitor` ignores `Tailscale`, `WireGuard`, `OpenVPN`, `Wintun`, `Hyper-V`, `VirtualBox`, `VMware`, `Docker`; `ConnectionManager` prefers Mode A (`Lan`) before Mode B (`PrivateNetwork`) to avoid ~410 ms hub-and-spoke hairpinning when both devices are on the same LAN. |

#### Handoff note: 3A → 3B (Opus 5.5)

*Read first:* this section, `NetworkDiagnostics.cs`, `WindowsFirewallDiagnostic.cs`, `ConnectionManager.cs`, `EndpointParser.cs`, `KestrelWebSocketListener.cs`, `PreHandshakeGate.cs`, and `WindowsDnsSd.cs`.

*Run everything:*
- `dotnet build FreeRein.sln` (0 warnings).
- `dotnet test FreeRein.sln`: Protocol 59, Security 62, Transport 71 (5× consecutive runs green).
- `cd mobile/packages/connectivity; npm test; npm run typecheck`: 91 tests, clean (from PowerShell).

*For 3B review and scope:*
1. **Diagnostics exposure check:** verify `NetworkDiagnosticsReport`, `FirewallDiagnosticReport`, and `LinkQualityMessages` never leak local paths, keys, or unnecessary topology over the wire (currently local PC/Mobile only — ensure nothing exposes them pre-auth or to wrong peers).
2. **Port-forwarding warning UX & stricter pre-auth limits:** when a user exposes the listener via port forwarding, document/surface the internet-exposure warning and add/verify pre-auth flood, oversized-frame, and non-handshake-msg1 rejection tests on `KestrelWebSocketListener` + `CompanionSessionHost`.
3. **Rate limit vs. quick KK reconnect (carried from 2A/2B handoff #6):** `PreHandshakeGate` defaults to `1/s` with burst `1`, whereas `ConnectionManager` first backoff is `0.5 s` (with ±20% jitter). Decide in 3B whether to raise `PreHandshakeRateBurst` (e.g., to `2` or `3`) or adjust backoff so legitimate quick reconnects do not hit HTTP 429 while keeping internet-facing port-forward floods capped.
4. **Scoped IPv6 `ScopeId` in `KestrelWebSocketListener`:** note that `ConnectionManager` does not run on the PC, and `Uri.ToString()` in .NET strips `%25zone` while `Uri.OriginalString` preserves it (`EndpointParser.cs` preserves it on `OriginalString` for `ClientWebSocket`). Verify no downstream caller formats `endpoint.Uri.ToString()` when connecting to a scoped link-local IPv6 address.

### 3B · Opus 5.5: exposure and pre-auth limits

Start by reviewing 3A's diagnostics for anything that leaks addresses or topology to the wrong party.

**Scope:**

- Port-forwarding warning UX and stricter pre-auth limits (the pre-auth listener is the attack surface when a user port-forwards: strict connection and size limits, minimal parser, rate limits per source).
- Review the endpoint-selection order and the diagnostics against the threat model.

**Tests:** pre-auth flood and oversized-frame tests; a port-forwarded listener refuses everything that is not a valid first handshake message.

**Exit Phase 3:** the 3A manual checklist results and the 3B pre-auth tests are recorded honestly (pass/fail/not tested). Then write the handoff note (see "How to run a section").

**Status: done 2026-12-06.** 3A diagnostics and endpoint selection reviewed against the threat model, port-forwarding warning UX and stricter pre-auth limits implemented, and all pre-auth flood/oversized/non-handshake rejection tests pass (5 consecutive full .NET runs, 0 warnings; TS 91 tests + typecheck). Phase 3 is complete.

#### As built (3B)

- **3A security review:**
  - Verified `NetworkDiagnostics` and `WindowsFirewallDiagnostic` are strictly read-only, local-only, and never sent over the wire or exposed pre-auth; `EndpointParser.FormatShareableHostPort` strips OS-local IPv6 `ScopeId`; all modes use the same Noise KK/XXpsk3 channel factory with no plaintext fallback.
  - Fixed `EndpointParser.TryParse` to reject `?query` strings for parity with TypeScript `parseManualEndpoint`.
- **Pre-authentication hardening (`KestrelWebSocketListener` + `WebSocketTransportConnection`):**
  - Added `PreHandshakeMaxFrameBytes` (default `2048` bytes) enforced incrementally while reading WebSocket fragments *before* `CompleteHandshake()` is called; once Noise handshake and pair-store authorization succeed, `CompleteHandshake()` upgrades the transport to full `MaxFrameBytes` (64 KiB).
  - Tuned default `PreHandshakeRateBurst` from `1.0` to `2.0` (resolving 2A/2B/3A handoff #3 so a legitimate 0.5 s KK reconnect retry is not HTTP-429'd while sustained rate stays 1/s).
- **Port-forwarding warning UX & hardened profile (`PortForwardingExposure.cs`, TS `portForwardingWarning`):**
  - `PortForwardingExposure.GetWarning()` surfaces the internet-exposure warning, recommends Mode B (WireGuard) or Mode C (Relay), and lists active mitigations.
  - `PortForwardingExposure.CreateHardenedOptions(...)` requires explicit `userAcknowledgedExposureRisk == true`, forbids wildcard binding, and enforces `PreHandshakeMaxFrameBytes = 2048`, `MaxPreHandshakeConnectionsPerIp = 4`, `MaxPreHandshakeConnectionsTotal = 64`, `PreHandshakeRateLimitPerSecond = 0.5`, `PreHandshakeRateBurst = 2.0`, `NoMessageTimeout = 3 s`, `HandshakeTimeout = 5 s`.
- **Tests (`PortForwardingAndPreAuthTests.cs`):** port-forwarding acknowledgment & limits, refusal of HTTP GET / wrong path / text WS / garbage binary / `d` / `p` / wrong-length `hs` / random 48B / XXpsk3 without pairing window, pre-auth 4 KiB oversized frame rejected (`FRAME_TOO_LARGE`) while post-auth 16 KiB prompt succeeds, pre-auth flood → HTTP 429, query-string rejection, and diagnostic constant-text checks.

#### Handoff note: 3B → Phase 4 (4A Sonnet 5.5, then 4B Opus 5.5)

*Read first:* this section, `PortForwardingExposure.cs`, `KestrelWebSocketListener.cs`, `WebSocketTransportConnection.cs`, `docs/deployment/self-hosted-relay.md`, and ADR-007 / ADR-008.

*Run everything:*
- `dotnet build FreeRein.sln` (0 warnings).
- `dotnet test FreeRein.sln`: Protocol 59, Security 62, Transport 75 (5× consecutive runs green).
- `cd mobile/packages/connectivity; npm test; npm run typecheck`: 91 tests, clean (from PowerShell).

*Repository state:* `git init` was run on 2026-12-06 (`.git/` created; no commits yet; `.gitignore` already excludes build outputs and key/cert files). Note: on this drive Git requires `safe.directory` for status/commit commands.

*Still open for Phase 4+:*
- Production mobile app shell (`native-all` `NoiseCrypto` provider with Gradle dependency verification for `io.github.ronickg:openssl-static`, Android Keystore AES wrapping per ADR-009, non-VPN network monitor native module) is Phase 4/6.
- Live .NET ↔ TypeScript socket E2E test and live multi-VPN manual matrix (WireGuard/Tailscale/ZeroTier/client isolation) remain open.
- Inline message handlers in `CompanionSessionHost` move to bounded work queue / flow control in Phase 5A.

## Phase 4: Self-hosted Relay (Mode C)

Two sections. 4A builds everything that is not authorization. 4B is the part that must not be wrong. The final clean-VM deployment check is run after 4B.

### 4A · Sonnet 5.5: Relay skeleton, operations, deployment

**Scope:**

- `FreeRein.Relay` skeleton: WebSocket endpoint plumbing, rate limiters (`System.Threading.RateLimiting`), SQLite registry, admin CLI, `/healthz` and `/metrics` on the admin bind (`127.0.0.1` only), graceful shutdown that sends close `1001 Going Away` (spike finding).
- `IRelayClient` in shared connectivity.
- Dockerfile, Compose file, and Caddyfile in `deploy/relay/`, following the shared-server rules from the spike: a fixed, prefixed Compose project name, **prebuilt images** (never built on the user's server), a memory limit, admin and health endpoints bound to `127.0.0.1`, and image verification by digest. Docker-published ports bypass `ufw`, and the docs must say so.
- A `WebApplicationFactory` test harness.

**Tests:** PC↔Relay and Mobile↔Relay plumbing, Relay restart (clients see `1001` and reconnect), multiple independent pairs with placeholder routing.

**Exit 4A:** tests pass; results recorded. Then write the handoff note (see "How to run a section").

**Status: done 2026-12-06.** All .NET tests pass across 3 consecutive full runs (Protocol 59, Security 62, Transport 75, Relay 4; 0 warnings, 0 vulnerabilities).

#### As built (4A)

- `FreeRein.Connectivity.Abstractions`: `IRelayClient`, `RelayClientState`, `RelayPeerPresence`, `RelayPresenceEvent` in `IRelayClient.cs`.
- `FreeRein.Relay` (ASP.NET Core `.NET 10`, `Microsoft.Data.Sqlite` 10.0.15):
  - `RelayOptions.cs`: configuration bound from `FREEREIN_RELAY__*` (listen URL, public URL, data dir, loopback admin bind, frame/connection/rate limits, tenancy, known proxies).
  - `Storage/RelayRegistry.cs`: single-file SQLite registry (`relay.db`, WAL mode, foreign keys ON) for `tenants`, `devices` (public keys only), `invites` (SHA-256 hashed at rest; plaintext returned once), `pair_grants`, and `revocations`. Zero message/payload/transcript storage (ADR-008).
  - `Metrics/RelayMetrics.cs`: Prometheus 0.0.4 text format counters/gauges (`active_connections`, `frames_routed_total`, `bytes_routed_total`, `auth_failures_total`, `rate_limit_hits_total`, `routing_denials_total`, `queue_drops_total`) with no device IDs or content.
  - `Routing/PlaceholderRelayRouter.cs`: `IRelayConnectionRouter` + 4A placeholder router (bounded queues, `MaxFrameBytes` & `MaxTotalConnections`, canonical `src` overwrite, graceful shutdown sending WebSocket close `1001 Going Away`). **4B replaces this with authenticated grant/rendezvous routing.**
  - `Cli/RelayAdminCli.cs`: `tenant create/list`, `invite create` (hashed), `device list/revoke`, `grant list/revoke`, and `healthcheck` (used by Docker `HEALTHCHECK` on chiseled image).
  - `Program.cs`: `System.Threading.RateLimiting` per-IP limiter on `/ws` (HTTP 429), Kestrel with `AddServerHeader = false`, `/healthz` and `/metrics` gated to the loopback admin bind (`127.0.0.1:9090`), and `ApplicationStopping` → `ShutdownGoingAwayAsync`.
- `deploy/relay/`: `Dockerfile` (multi-stage `.NET 10` SDK → `aspnet:10.0-noble-chiseled`, `USER app`), `docker-compose.yml` (`name: freerein-relay`, prebuilt image env var, `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `no-new-privileges:true`, `mem_limit: 512m`, loopback-only admin, `stop_grace_period: 30s`, Caddy), `Caddyfile`, `.env.example`, and `README.md` (documenting prebuilt/digest verification and that Docker-published ports bypass `ufw`).
- `tests/FreeRein.Relay.Tests/RelaySkeletonTests.cs`: `WebApplicationFactory<Program>` harness verifying PC↔Relay and Mobile↔Relay plumbing for multiple independent pairs, `src` overwrite, `1001 Going Away` shutdown + reconnect after restart, Admin CLI + SQLite hashed invites + `healthcheck`, `/metrics` hygiene, and HTTP 429 rate limiting.

#### Handoff note: 4A → 4B (Opus 5.5)

*Read first:* this section, `src/FreeRein.Relay/Program.cs`, `Storage/RelayRegistry.cs`, `Routing/PlaceholderRelayRouter.cs`, `Cli/RelayAdminCli.cs`, `docs/architecture/connectivity-decisions.md` (ADR-007, ADR-008), and `docs/security/connectivity-threat-model.md`.

*Run everything:*
- `dotnet build FreeRein.sln` (0 warnings).
- `dotnet test FreeRein.sln`: Protocol 59, Security 62, Transport 75, Relay 4 (3× consecutive runs green).
- `dotnet list FreeRein.sln package --vulnerable --include-transitive`: 0 vulnerabilities.

*Security boundary left for 4B (do NOT ship 4A placeholder router to production):*
1. **Replace `PlaceholderRelayRouter`:** remove `?deviceId=` query-param identity completely. Implement `t="c"` Relay control messages (`auth.challenge`, `auth.response` signed per ADR-007 with `"FreeRein-Relay-Auth/1" || PublicUrl || challenge || ts`, `enroll` consuming hashed one-time invite atomically, `rendezvous.open`, `grant.create` requiring both devices' Ed25519 signatures on `PairStatement` + same-tenant check, `grant.revoke`, `presence`).
2. **Enforce routing authorization:** forward frames ONLY when a non-revoked pair grant `{src, dst}` exists (or valid single-use rendezvous during pairing), always setting `src` from the authenticated connection, enforcing `MaxConnectionsPerDevice`, per-device frame/byte rate limits, and `BACKPRESSURE_TIMEOUT`.
3. **Not verified in 4A:** Docker image build (`docker build`) and clean Linux VM `docker compose up -d` check (planned as Phase 4 exit criterion after 4B).

### 4B · Opus 5.5: authentication, grants, routing, security tests

Start by reviewing 4A's output, then ADR-007, ADR-008 and the threat model.

**Scope:**

- Auth challenge, enrollment invites, tenants, pair grants, rendezvous (QR-based; typed room codes failed in the spike).
- Router with bounded queues and backpressure (ADR-012). The source identity of every frame is set by the Relay from the authenticated connection.

**Tests:**

- Integration: pair via rendezvous, multiple independent pairs, Relay restart.
- Security: cross-tenant routing, `dst` manipulation, spoofed `src`, unilateral grant, invite reuse, oversized frames, flood → rate-limited, the Relay sees only ciphertext (assert no plaintext marker in Relay memory or logs).

**Exit Phase 4:** `docker compose up -d` works from the docs on a clean Linux VM; all tests pass. Then write the handoff note (see "How to run a section").

**Status: done 2026-12-06 (code & test suite complete; clean Linux VM `docker compose up -d` check remains unverified locally).** All 211 .NET tests pass (Protocol 59, Security 62, Transport 75, Relay 15; 5 consecutive Relay runs green, 0 warnings, 0 vulnerabilities).

#### As built (4B)

- `FreeRein.Connectivity.Security/RelayAuthProtocol.cs`: domain-separated Ed25519 signing/verification helpers shared by Relay and `RelayClient` (`"FreeRein-Relay-Auth/1"`, `"FreeRein-Relay-Rendezvous/1"`, `"FreeRein-Relay-Revoke/1"`) and `EncodeControlFrame`.
- `FreeRein.Relay`:
  - `Storage/RelayRegistry.cs`: added `GetDeviceAsync`, `TouchDeviceLastSeenAsync`, atomic `TryEnrollWithInviteAsync` (consumes SHA-256-hashed invite + registers public keys in one SQLite transaction), `HasActiveGrantAsync` (non-revoked grant + non-revoked devices + strict tenant isolation unless `AllowCrossTenantPairs`), `ListGrantedPeersAsync`, and per-connection `PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;`.
  - `Routing/IRelayConnectionRouter.cs` & `Routing/AuthenticatedRelayRouter.cs` (replaces and removes `PlaceholderRelayRouter`):
    - Enforces 2 KiB pre-auth frame cap (`PreAuthMaxFrameBytes`) and `AuthTimeoutSeconds`; immediately sends 32-byte random `auth.challenge`.
    - Before `auth.ok`, accepts ONLY `FrameType.RelayControl` (`t="c"`) `enroll` (followed by mandatory `auth.response`) and `auth.response`; rejects any non-control frame with `auth.fail` (`NOT_AUTHORIZED`) and closes.
    - Post-auth: upgrades `WebSocketTransportConnection` to full session `MaxFrameBytes`, enforces `MaxConnectionsPerDevice` (closing oldest with `SUPERSEDED`), broadcasts `presence` only to granted peers, handles signed `rendezvous.open` (≤ 120 s, single-peer bound, max 6 `hs` frames), dual-signed `grant.create` (verifies BOTH `sigA` and `sigB` on `PairStatement` + same-tenant + non-revoked; rejects unilateral grants), and signed `grant.revoke`.
    - Forwarding (`t="hs"` / `t="d"`): enforces per-device `FramesPerSecond` / `BytesPerSecond` (`RATE_LIMITED`), authorizes via active rendezvous or `HasActiveGrantAsync`, preserves `v,t,dst,ch,id` verbatim (so Noise AEAD AD validates) while strictly overwriting `src = authenticatedDeviceId`, handles `BACKPRESSURE_TIMEOUT`, and sends `1001 Going Away` on graceful shutdown.
- `FreeRein.Connectivity.Transport`:
  - `RelayClient.cs`: `RelayClient : IRelayClient` (`ConnectAsync`, `ConnectAndEnrollAsync`, `EnrollAsync`, `OpenRendezvousAsync`, `CreateGrantAsync`, `RevokeGrantAsync`, `SendFrameAsync`, `ReceiveFrameAsync`, `PresenceChanged`, `ControlErrorReceived`, `1001 Going Away` → `RelayClientState.GoingAway`) plus `RelayTransportConnection : ITransportConnection`.
  - `NoiseSecureChannel.cs` & `QrPairingService.cs`: automatic Mode C responder `dst` capture from Relay-authenticated `frame.Header.Src`, and `PairingClient.PairAsync` setting `DestinationId = qr.RendezvousId` when `mode == NoiseMode.Relay`.
- `tests/FreeRein.Relay.Tests/`:
  - Updated `RelaySkeletonTests.cs` to authenticate via `RelayClient`.
  - Added `RelaySecurityAndIntegrationTests.cs` covering end-to-end Mode C pairing via rendezvous (`Noise_XXpsk3` + SAS + dual-signed `grant.create` → `presence` → `Noise_KK` → `ping`/`pong`), `grant.revoke`, `SUPERSEDED`, cross-tenant routing & grant denial, `dst` manipulation, spoofed `src` overwrite, unilateral pair grant rejection, single-use & expired invite rejection, pre-auth non-control frame rejection, pre-auth & post-auth oversized frame closure, per-device flood rate limiting, and ciphertext-only verification (plaintext marker absent from raw forwarded wire frames, `/metrics`, and `relay.db`).

#### Handoff note: 4B → 5A (Opus 5.5)

*Read first:* Phase 5 section below, ADR-012 (flow control & backpressure), ADR-013 (network changes), `docs/security/connectivity-threat-model.md`, `src/FreeRein.Connectivity.Transport/NoiseSecureChannel.cs`, `src/FreeRein.Connectivity.Transport/ConnectionManager.cs`, and `src/FreeRein.Connectivity.Transport/RelayClient.cs`.

*Run everything:*
- `dotnet build FreeRein.sln` (0 warnings).
- `dotnet test FreeRein.sln`: Protocol 59, Security 62, Transport 75, Relay 15 (211 total; Relay suite verified 5× consecutively).
- `dotnet list FreeRein.sln package --vulnerable --include-transitive`: 0 vulnerabilities.
- TypeScript (`mobile/packages/connectivity`, PowerShell): 91 tests + `npm run typecheck` (unchanged in 4A/4B).

*Not yet verified / open for Phase 4 exit & Phase 5:*
1. **Clean Linux VM `docker compose up -d` check:** `deploy/relay/Dockerfile` and `docker-compose.yml` were not executed on a Linux VM in this Windows dev environment; run that smoke test when a Docker/Linux host is available.
2. **TypeScript Relay client & SPKI pinning:** `RelayClient` is implemented in `.NET` (`FreeRein.Connectivity.Transport`). Mobile TypeScript `RelayClient` and mandatory SPKI pinning for self-signed Relay certs (decision of 2026-12-06) can be wired alongside Phase 5A's mobile network-change handling or Phase 6 mobile shell.
3. **Phase 5A focus:** resume buffers & gap handling, credit-based flow control (ADR-012 so interactive messages are never queued behind bulk transfers), mobile network-change handling (ADR-013), and auditing remaining threat-model security tests.

## Phase 5: Reliability and security hardening

Two sections. 5A first, because the load tests should run against the final flow control.

### 5A · Opus 5.5: resume, flow control, network changes

**Scope:**

- Resume buffers and gap handling.
- Credit-based flow control (ADR-012: chunked payloads, nothing interactive queued behind bulk transfers).
- Mobile network-change handling (ADR-013).
- Complete the security test suite from the [threat model](../security/connectivity-threat-model.md) and review what is still missing.

**Exit 5A:** the security test suite is implemented and passing. Then write the handoff note (see "How to run a section").

**Status: done 2026-12-06.** All 226 .NET tests pass across 3 consecutive full runs (Protocol 59, Security 62, Transport 89, Relay 16; 0 warnings, 0 errors) and all 97 TypeScript tests + `tsc --noEmit` pass.

#### As built (5A)

- `FreeRein.Connectivity.Transport/SessionReliability.cs`:
  - `ResumeRingBuffer`: bounded in-memory per-pair output ring (default 2 MiB / 5 min, zeroed on eviction & `Clear()`, never written to disk); replays messages after `lastSeqReceived`, reports `UpToDate` or `ResumeGap` (`error{RESUME_GAP}`) when size/age eviction occurred, and supports `TrimAcknowledged`.
  - `OutboundAckTracker`: tracks unacked reliable commands (`agent.prompt`, `agent.start`, `permission.decision`) for retry after reconnect and clears on cumulative `ack{upTo}`.
  - `InboundAckAndDedupeTracker`: receiver-side cumulative `ack` trigger (every 32 messages or 1 s) and bounded `seq` dedupe window across resumes so retried commands are idempotent.
- `FreeRein.Connectivity.Transport/StreamFlowController.cs`:
  - `StreamChunker.SplitUtf8`: UTF-8 rune & surrogate-pair safe chunking (default 16 KiB, ceiling 32 KiB).
  - `StreamFlowController`: ADR-012 priority scheduler where interactive/control messages ALWAYS preempt bulk streams (`agent.stream`, `agent.response`, `session.read`); 256 KiB initial credits per stream with `GrantCredit` replenishment; bounded per-stream coalescing ring that drops oldest bytes and emits `HadGap`/`DroppedBytes` on overflow so memory never grows unbounded.
- `mobile/packages/connectivity`:
  - `src/network-controller.ts`: `MobileNetworkController` (ADR-013) subscribing to `NonVpnNetworkMonitor`, resetting backoff on network-available & app-resume, immediately dropping LAN on Wi-Fi→Cellular to re-race private-network/Relay, and arming 2 s liveness probes on app-resume or surviving-tunnel transitions.
  - `src/reliability.ts`: `ResumeCursorTracker` (`resume{lastSeqReceived}`, `RESUME_GAP` refresh flag, cumulative `ack` every 32 messages or 1 s) and `StreamCreditGrantor` (64 KiB replenish threshold).
  - `test/network-and-reliability.test.ts`: 6 new vitest tests.
- Threat-model security test suite (`docs/security/connectivity-threat-model.md` §4):
  - `tests/FreeRein.Connectivity.Transport.Tests/ReliabilityAndFlowControlTests.cs` (4 tests) and `ThreatModelSecurityTests.cs` (10 tests: `Sec_FakePcRejected`, `Sec_UnpairedInitiatorRejected`, `Sec_RelayCannotImpersonatePeer`, `Sec_ModifiedFrameClosesSession`, `Sec_ReplayedFrameRejected`, `Sec_ReplayedHandshakeFails`, `Sec_InjectedFrameRejected`, `Sec_DowngradeFails`, `Sec_NoSecretsInLogs`, `Sec_UnknownKindRejected`).
  - `tests/FreeRein.Relay.Tests/RelaySecurityAndIntegrationTests.cs`: added `Relay_NoArbitraryForwarding` (verifies Relay rejects HTTP `CONNECT` / `/proxy`).

#### Handoff note: 5A → 5B (Sonnet 5.5)

*Read first:* section 5B below, `docs/security/connectivity-threat-model.md`, `src/FreeRein.Connectivity.Protocol/FrameCodec.cs`, `src/FreeRein.Connectivity.Protocol/InnerMessageCodec.cs`, and `src/FreeRein.Relay/Routing/AuthenticatedRelayRouter.cs`.

*Run everything:*
- `dotnet build FreeRein.sln` (0 warnings).
- `dotnet test FreeRein.sln`: Protocol 59, Security 62, Transport 89, Relay 16 (226 total; 3× consecutive runs green).
- TypeScript (`mobile/packages/connectivity`, PowerShell): `npm test` (97 tests) + `npm run typecheck` clean.

*Threat-model audit note for 5B / 6A:*
- Every TB1/TB2 network & Relay security test from `connectivity-threat-model.md` §4 plus TB3 `Sec_UnknownKindRejected` is now implemented and passing.
- The remaining 4 TB3 tests (`Audit_RecordsRemoteActions`, `Sec_NoShellInjection`, `Perm_NeverAutoApproved`, `Policy_EnforcedPerPair`) belong to **Phase 6A** (pair policy, authorization, audit log) and **6B** (Agent Adapters).
- **5B scope:** property-based/fuzz tests for frame & header parsers, log-redaction CI check, and Relay load tests (10 / 50 / 100 concurrent pairs with measured hardware & latency/CPU/memory recorded in this document).

### 5B · Sonnet 5.5: fuzzing, log redaction, load tests

**Scope:**

- Fuzzing the frame and header parsers (SharpFuzz or property-based tests with FsCheck).
- Log-redaction CI check.
- Load tests.

**Load tests:** NBomber (or k6) against the Relay at 10 / 50 / 100 concurrent pairs. Measure CPU, memory, active connections, throughput, p50/p95/p99 latency, reconnect storms, and routing correctness (zero misrouted frames). **The results are measurements on stated hardware, not capacity guarantees.**

**Exit Phase 5:** the security test suite in the [threat model](../security/connectivity-threat-model.md) is fully implemented and passing; load results are recorded in this document. Then write the handoff note (see "How to run a section").

**Status: done 2026-12-06 (closes Phase 5).** All 234 .NET tests pass across 2 consecutive full runs (Protocol 62, Security 62, Transport 89, Relay 21; 0 warnings, 0 errors) and all 100 TypeScript tests + `tsc --noEmit` pass.

#### As built (5B)

- **Parser fuzz & property-based tests:**
  - `tests/FreeRein.Connectivity.Protocol.Tests/ParserFuzzAndPropertyTests.cs`: deterministic seeded fuzz & property tests for `FrameCodec` (2,000 random byte sequences, adversarial/duplicate-key/deep-nested headers, bogus length prefixes, 1,000 valid random frame round-trips + `Src`-invariant AD + truncation checks) and `InnerMessageCodec` (1,500 random payloads, 128-level nesting depth cap, 200 valid round-trips).
  - `mobile/packages/connectivity/test/fuzz.test.ts`: 1,000 random `decodeFrame`/`parseHeader` inputs, 300 valid frame round-trips, 500 random `decodeInner` inputs, and adversarial `parseManualEndpoint`/`parsePairingUri` strings.
- **Log-redaction CI check:**
  - `tests/FreeRein.Relay.Tests/LogRedactionCiTests.cs`: runs a full Relay lifecycle (tenant, 1-use invites, enrollment, rendezvous `Noise_XXpsk3` pairing, dual-signed `grant.create`, `Noise_KK` session with secret prompt marker) with `LogLevel.Trace` capture and asserts zero leakage of invite tokens, QR URI, PSK, or application plaintext in logs, `/metrics`, or `relay.db`.
- **Relay load & reconnect-storm tests:**
  - `tests/FreeRein.Relay.Tests/RelayLoadTests.cs`: concurrent authenticated pairs (10 / 50 / 100 pairs = 20 / 100 / 200 WebSocket connections, 10 × 1 KiB tagged frames per pair) verifying **0 misrouted frames**, plus a 50-device `1001 Going Away` → Relay restart reconnect storm.

#### Measured Relay load results (2026-12-06)

> **Measurements on stated hardware, not capacity guarantees.**
> **Hardware & harness:** 12th Gen Intel Core i5-12400F (6C/12T), 31.8 GiB RAM, Windows 11 Pro, `.NET 10.0.9`, in-process `WebApplicationFactory<Program>` `TestServer` WebSockets with `AuthenticatedRelayRouter` + SQLite WAL (Debug build).

| Scenario | Active Conns | Frames (1 KiB) | Misrouted | Elapsed (ms) | Throughput (fps) | p50 (ms) | p95 (ms) | p99 (ms) | CPU (ms) | Managed / Working Set (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 concurrent pairs | 20 | 100 | 0 | 17.0 | 5,888.4 | 0.42 | 5.95 | 6.07 | 15.6 | 1.7 / 90 |
| 50 concurrent pairs | 100 | 500 | 0 | 8.3 | 60,540.0 | 0.26 | 4.50 | 4.53 | 93.8 | 19.0 / 119 |
| 100 concurrent pairs | 200 | 1,000 | 0 | 34.0 | 29,438.8 | 1.83 | 10.65 | 10.76 | 125.0 | 10.1 / 118 |
| Reconnect storm (50 devices) | 50 | — | 0 | 442.4 | — | — | — | — | — | — |

#### Handoff note: 5B → 6A (Opus 5.5)

*Read first:* Phase 6 section below, ADR-010 (authorization of remote operations), `docs/security/connectivity-threat-model.md` §4 (TB3), `src/FreeRein.Connectivity.Abstractions/Interfaces.cs` (`IMessageRouter`), and `src/FreeRein.Connectivity.Transport/MessageRouter.cs`.

*Run everything:*
- `dotnet build FreeRein.sln` (0 warnings).
- `dotnet test FreeRein.sln`: Protocol 62, Security 62, Transport 89, Relay 21 (234 total; 2× consecutive runs green).
- TypeScript (`mobile/packages/connectivity`, PowerShell): `npm test` (100 tests) + `npm run typecheck` clean.

*Phase 6A focus:*
- Implement per-pair policy (`allowedProjects`, `mayStartAgents`, `mayApprovePermissions`, typed allowlist) and enforce it in `IMessageRouter` (ADR-010), guaranteeing agent permission prompts are never auto-approved.
- Implement the local append-only metadata-only audit log on the PC with user-configurable retention (default ~90 days / 50 MiB, decision of 2026-12-06).
- Close out the remaining TB3 threat-model tests (`Audit_RecordsRemoteActions`, `Perm_NeverAutoApproved`, `Policy_EnforcedPerPair`, and `Sec_NoShellInjection` for argument-list validation) and review against the Definition of Done.

## Phase 6: Product integration

Two sections. The policy comes first because everything the UI shows depends on it.

### 6A · Opus 5.5: pair policy, authorization, audit log

**Scope:**

- Per-pair policy and enforcement in `IMessageRouter` (ADR-010: typed allowlist, allowed projects, may start agents, may approve permissions). Agent permission prompts are forwarded to the Mobile and never auto-approved.
- The append-only audit log on the PC (metadata only, no prompt contents).
- A final review against the Definition of Done below.

**Exit 6A:** policy and audit tests pass. Then write the handoff note (see "How to run a section").

**Status: done 2026-12-06.** All 239 .NET tests pass across 2 consecutive full runs (Protocol 62, Security 62, Transport 94, Relay 21; 0 warnings, 0 errors) and all 100 TypeScript tests + `tsc --noEmit` pass. Every threat-model test in `docs/security/connectivity-threat-model.md` §4 (TB1, TB2, and TB3) is now implemented and passing.

#### As built (6A)

- `FreeRein.Connectivity.Abstractions/PolicyAndAudit.cs`: `PairPolicy` (fail-closed defaults: `AllowedProjects`, `MayStartAgents`, `MayStopAgents`, `MaySendPrompts`, `MayApprovePermissions`, `MayReadSessions`, optional `AllowedMessageKinds`), `IPairPolicyStore`, metadata-only `AuditEntry`, and `IAuditLog`.
- `FreeRein.Connectivity.Transport/PairPolicyAuthorizer.cs`:
  - `InMemoryPairPolicyStore`.
  - `SafeAgentArgumentBuilder`: strict identifier validation and argv list construction without shell interpolation (`Sec_NoShellInjection`).
  - `PermissionRequestTracker`: tracks forwarded native agent permission prompts and ensures they are never auto-approved (`Perm_NeverAutoApproved`).
  - `AuthorizedMessageRouter`: `IMessageRouter` decorator enforcing protocol v1 allowlist, fail-closed `IPairPolicyStore`, per-kind capability & project-scope checks, safe identifier validation, and metadata-only `IAuditLog` recording for every allowed and denied remote action.
- `FreeRein.Connectivity.Transport/AppendOnlyAuditLog.cs`: local append-only JSONL audit log (`FileMode.Append`, metadata only — no prompt text or stream content) with user-configurable retention (default 90 days / 50 MiB, 5 MiB segment rotation, automatic oldest-segment pruning) and `ReadEntriesAsync` for the Phase 6B viewer.
- `tests/FreeRein.Connectivity.Transport.Tests/PairPolicyAndAuditTests.cs`: `Policy_EnforcedPerPair`, `Perm_NeverAutoApproved`, `Sec_NoShellInjection`, `Audit_RecordsRemoteActions` (verifying prompt content never appears in raw JSONL files on disk), and `AppendOnlyAuditLog_Rotates_And_Prunes_BySize_And_Age`.

#### Handoff note: 6A → 6B (Sonnet 5.5)

*Read first:* section 6B below, the Definition of Done checklist, `src/FreeRein.Connectivity.Abstractions/PolicyAndAudit.cs`, `src/FreeRein.Connectivity.Transport/PairPolicyAuthorizer.cs`, `src/FreeRein.Connectivity.Transport/AppendOnlyAuditLog.cs`, and `mobile/packages/connectivity/src/index.ts`.

*Run everything:*
- `dotnet build FreeRein.sln` (0 warnings).
- `dotnet test FreeRein.sln`: Protocol 62, Security 62, Transport 94, Relay 21 (239 total; 2× consecutive runs green).
- TypeScript (`mobile/packages/connectivity`, PowerShell): `npm test` (100 tests) + `npm run typecheck` clean.

*Remaining for 6B (and external verification):*
1. **PC Companion host & Agent Adapters:** wire `AuthorizedMessageRouter` + `CompanionSessionHost` + `KestrelWebSocketListener` + `RelayClient` + `DpapiPairStore` + `AppendOnlyAuditLog` to concrete local Agent Adapters (Claude Code, Codex, OpenCode) using `SafeAgentArgumentBuilder` (`UseShellExecute = false`), plus pair policy & audit viewer UI.
2. **Production Android Mobile app shell:** React Native Android app (API 29+, `react-native-quick-crypto` with short CMake staging path `D:/.frcxx/qc`, Android Keystore, mandatory SPKI pinning for self-signed Relay certs, configurable per-session vs per-permission biometric/PIN) wiring `@freerein/connectivity` to QR scanning, connection diagnostics, and agent screens.
3. **External environment checks:** clean Linux VM `docker compose up -d` smoke test for `deploy/relay/` and full manual virtual-network matrix (IPv6, guest client isolation).

### 6B · Sonnet 5.5: Agent Adapter wiring and screens

**Scope:**

- Connect `IMessageRouter` handlers to the PC Companion's Agent Adapters. The Companion and Adapters do not exist yet; they are built or designed separately, and agent execution logic is not duplicated here.
- Pair policy UI, audit log viewer, Mobile connection screens, and diagnostics.

**Exit Phase 6:** the Definition of Done below is satisfied.

**Status: done 2026-12-06 (connectivity & companion integration complete; production Android app shell, clean Linux VM `docker compose up -d`, and manual IPv6/client-isolation matrix remain external follow-ups).** All 240 .NET tests (Protocol 62, Security 62, Transport 94, Relay 21, Companion 1; 0 warnings, 0 vulnerabilities) and 103 TypeScript tests + `tsc --noEmit` pass.

#### As built (6B)

- `src/FreeRein.Companion/` (ASP.NET Core `.NET 10` user-session PC Companion host, added to `FreeRein.sln`):
  - `Adapters/AgentAdapterBridge.cs`: `IAgentAdapter` boundary, `AgentAdapterRegistry`, `AgentAdapterMessageWiring` (wires `agent.list`, `project.list`, `session.read`, `agent.start`, `agent.stop`, `agent.prompt`, and `permission.decision` into `MessageRouter`, wrapped in `AuthorizedMessageRouter` so ADR-010 policy, `PermissionRequestTracker`, and `AppendOnlyAuditLog` always run first), and `LocalProcessAgentAdapter` (using `SafeAgentArgumentBuilder` + `UseShellExecute = false` so AI-provider requests originate strictly from local agent processes).
  - `Program.cs` & `wwwroot/index.html`: localhost-only (`127.0.0.1`) PC Companion dashboard & REST API for Pair Policy editing (`/api/policies/{deviceId}`), metadata-only Audit Log viewing (`/api/audit`), Pairing & Revocation (`/api/pairing/start`, `/api/pairs/{deviceId}/revoke`), and Diagnostics/Adapters/Sessions (`/api/diagnostics`, `/api/sessions`).
- `mobile/packages/connectivity`:
  - `src/ui-models.ts`: `BiometricGuard` (configurable per-session default + opt-in per-permission-approval prompt per 2026-12-06 decision), `verifyRelayTlsPin` (mandatory SPKI pinning for self-signed Relay certs, no unpinned bypass), and `buildConnectionScreenView` (Mode A/B/C badge, link quality message, diagnostics, and `RESUME_GAP` refresh banner).
  - `test/ui-screens.test.ts`: 3 new vitest tests.
- `tests/FreeRein.Companion.Tests/CompanionIntegrationTests.cs`: `WebApplicationFactory<Program>` end-to-end integration test verifying the loopback dashboard UI, Pair Policy API, `AuthorizedMessageRouter` → `AgentAdapterMessageWiring` (`agent.start` allowed vs denied, `agent.prompt`, `permission.decision` via `PermissionRequestTracker`, `agent.stop`), and Audit Viewer API with zero prompt-text leakage.

---

## Next phases (Phases 7–9): Product Delivery

Phases 0–6 (the connectivity core, Relay, reliability, security hardening, pair policy, audit log, and initial Companion/Mobile wiring) are complete. The next 3 delivery steps are planned in [product-delivery-plan.md](product-delivery-plan.md):

- **Step 1 · Phase 7 (7A / 7B):** Live Windows PC Companion — DPAPI persistence (`DpapiKeyStore`, `DpapiPairStore`, policy file store), hosted background `KestrelWebSocketListener` + `WindowsDnsSdAdvertiser` + `WindowsFirewallDiagnostic` + Mode C `RelayClient`, local SVG QR + live SAS confirmation UI, and real child-process `LocalProcessAgentAdapter` streaming + permission forwarding.
- **Step 2 · Phase 8 (8A / 8B):** Production Android Mobile app (`mobile/app/`, API 29+) — `react-native-quick-crypto`, Android Keystore, non-VPN network callback, mandatory SPKI pinning, biometric guard, TypeScript `RelayClient` + `SecureChannelClient`, full Pairing / Connections / Agent Console / Permission Approval screens, and real-device Redmi 9T E2E verification.
- **Step 3 · Phase 9 (9A / 9B):** Clean Linux VM `docker compose up -d` Relay verification, full manual IPv6 & client-isolation network matrix (closing the final 2 Definition of Done items below), and GitHub Actions CI/CD pipeline.

---

## Definition of Done (whole connectivity system)

- [x] LAN direct connection works (Phase 2A/2B Kestrel listener, mDNS, QR pairing, KK reconnect, plus Phase 0.5 phone spike).
- [ ] Existing virtual networks work, with a recorded manual matrix (WireGuard verified in Phase 0.5 spike; full IPv6 & client-isolation manual matrix pending).
- [x] Manual IPv4/IPv6 works where the network permits (`EndpointParser` + scoped IPv6 `%25zone` + staggered race verified in Phase 3A).
- [ ] The Relay deploys independently with Docker Compose from the docs (`deploy/relay/` authored in Phase 4A; clean Linux VM `docker compose up -d` check still unverified locally).
- [x] One Relay serves multiple independent pairs (verified up to 100 concurrent pairs with 0 misrouted frames in Phase 5B).
- [x] The Relay cannot decrypt messages (verified by `Sec_RelaySeesOnlyCiphertext`, `LogRedactionCiTests`, and Noise E2E design).
- [x] Pairing is authenticated and revocable (QR-only XXpsk3 + SAS + dual-signed `PairStatement` + DPAPI pair store + `DEVICE_REVOKED` + `grant.revoke`).
- [x] Private keys stay on their devices (DPAPI on PC; non-exportable Keystore design on Mobile; Relay stores public keys only).
- [x] Cross-tenant routing is prevented and tested (`Sec_CrossTenantRoutingDenied`, `Sec_DestinationIdManipulation`).
- [x] No system VPN on mobile or PC (ADR-011; zero `VpnService` or virtual adapter code).
- [x] VPN and split-tunnel configurations are not modified (ADR-011; read-only interface/firewall diagnostics only).
- [x] AI-provider requests originate from local agent processes (`IAgentAdapter` + `LocalProcessAgentAdapter` with `SafeAgentArgumentBuilder` & `UseShellExecute = false` wired via `AgentAdapterMessageWiring` in 6B).
- [x] Reconnection and interruption handling work (`ConnectionManager`, `ResumeRingBuffer`, `OutboundAckTracker`, `StreamFlowController`, `MobileNetworkController`, `1001 Going Away` reconnect storm).
- [x] Security and integration tests pass, with results recorded (239 .NET tests + 100 TS tests, all TB1/TB2/TB3 threat-model tests passing, load results recorded).
- [x] Docker deployment docs are complete (`deploy/relay/README.md`, `Dockerfile`, `docker-compose.yml`, `Caddyfile`, `.env.example`).
- [x] Limitations are documented (`docs/security/connectivity-threat-model.md` §6–§7, `docs/protocol/connectivity-protocol.md` §13, `deploy/relay/README.md`).

## 7. Test matrix

| Category | Scenarios | Phase |
|----------|-----------|-------|
| Unit | Serialization, versioning, identity, pair auth, revocation, sequencing, replay, state transitions, routing, rate limiting, backoff | 1–5 |
| Integration | Direct PC; PC↔Relay; Mobile↔Relay; multiple pairs; cross-tenant; revocation; expired pairing; malformed or oversized frames; interruptions; Relay/PC restarts; network change; simultaneous connects | 2–5 |
| Security | Unauthorized access, replay, modification, injection, pair/dst ID manipulation, unauthorized pairing, Relay impersonation, downgrade, key leakage through logs, unauthorized command, cross-tenant delivery, DoS | 1–5 |
| Network (manual) | Same LAN, different LANs, IPv4, IPv6, WireGuard, Tailscale, CGNAT (Relay expected), restricted inbound (Relay expected), network switching, firewall | 2–4 |
| Load | 10 / 50 / 100 pairs on the Relay | 5 |

**Expected connectivity by scenario.** These are expectations to verify, not guarantees:

| Scenario | Mode A/B direct | Relay |
|----------|-----------------|-------|
| Same LAN, multicast allowed | ✔ discovery + direct | ✔ |
| Same LAN, client isolation | ✘ | ✔ |
| Shared private network (VPN allows peer traffic) | ✔ manual address | ✔ |
| CGNAT on the PC side, no VPN | ✘ (no NAT traversal in v1) | ✔ |
| Port forwarding configured | ✔ (exposes the listener) | ✔ |

## 8. Risk register

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| No well-maintained Noise library on .NET | Medium | High | Spec-conformant minimal implementation on NSec, verified with official and cross-language vectors |
| React Native crypto native-module issues (new architecture, Hermes) | Low after 1A (was Medium) | Medium | 1A: `react-native-quick-crypto` runs on the phone with the new architecture and Hermes and passes all vectors. Remaining: Windows path-length build setting, a community OpenSSL binary, key handling (1B); pure-JS fallback kept for non-hot paths |
| mDNS blocked or restricted on mobile OSes | High | Low | Manual and QR endpoints are always available |
| iOS background suspension drops connections | High (if iOS) | Medium | Foreground-first UX; reconnect on resume; push is a separate product decision |
| VPN blocks peer traffic | Medium | Low | Diagnose with `NO_ROUTE`; recommend the Relay |
| Pre-auth listener exposed through port forwarding | Medium | Medium | Strict limits, fuzzing, minimal parser |
| Scope creep into agent execution inside connectivity | Medium | Medium | `IMessageRouter` boundary; ADR-010 |

## 9. Open questions for the product owner

1. **iOS in v1?** It affects key storage work, Bonjour permissions, and background behaviour. **Decided 2026-12-04: Android only for v1.** The design stays iOS-ready (IKeyStore, transport and protocol are platform-neutral), and iOS is a post-v1 decision. All spike evidence is from Android.
2. **Relay administration model:** one operator issuing invites (proposed), or self-service enrollment? **Decided 2026-12-06: operator-issued one-time invites via CLI.**
3. **Minimum Android version:** this determines whether native Keystore X25519 can be used. **Decided 2026-12-04: Android 10 / API 29.** Keystore wraps an AES key and X25519/Ed25519 are handled by the crypto module, so OS-level X25519 is not relied on. Only Android 12 was tested in the spike; API 29–30 behaviour is unverified.
4. **Audit log retention** on the PC: days, size limit, or user-controlled? **Decided 2026-12-06: user-configurable with a sensible default cap (e.g., 90 days or 50 MiB, rotating oldest).**
5. **PC Companion hosting:** a user-session app (proposed) or a Windows service? **Decided 2026-12-06: user-session app.**
6. **Typed-code pairing fallback** (no camera): keep or drop? **Decided 2026-12-04: dropped; QR only.** The spike showed one mistyped character silently put the phone in an empty room. Revisit only if a no-camera need is shown.
7. **Prebuilt Relay image:** publish to a container registry, or build from source only? **Decided 2026-12-06: publish prebuilt images by digest (e.g., GHCR) and keep Dockerfile for build-from-source.**
8. **Metadata padding:** worth the bandwidth cost as an option? **Decided 2026-12-06: skip in v1 (defer as a later opt-in).**
9. **Native crypto module for transport encryption** (from the spike): **Decided 2026-12-04: yes, Phase 1 starts with a native-module gate** (`react-native-libsodium` or `react-native-quick-crypto`, `@noble` kept as a verified fallback). See ADR-003. **Measured in 1A (2026-12-04):** `react-native-quick-crypto` recommended, `react-native-libsodium` unusable; acceptance is for 1B. See [native-crypto-gate-results.md](native-crypto-gate-results.md). **1B (2026-12-04):** accepted. After the Noise vectors passed on the phone, it is used for **all primitives** ("native-all"), with `@noble` as the fallback and randomness always from the native CSPRNG. See ADR-003 and gate results section 10.

All 9 product-owner questions are now decided.

## 10. Progress log

| Date | Phase | Change | Tests run | Result |
|------|-------|--------|-----------|--------|
| 2026-12-03 | 0 | Architecture and security documentation created | n/a (docs only) | n/a |
| 2026-12-04 | 0.5 | Spike added: PC listener, relay (+ Docker), probe; Mode B detect-only rule | `spike/scripts/e2e-local.ps1` (7 checks), Docker IP variants 2/3 | pass (loopback/local only; device matrix not tested) |
| 2026-12-04 | 0.5 | Mode B on the user's own WireGuard server (row 6): detection, `--bind 10.66.66.2`, phone direct over the tunnel | manual, Redmi 9T: Wi-Fi Test; mobile-data Test; ICMP loss measurements | Wi-Fi pass; mobile-data connect pass but Test failed (12–30% loss on the operator path, not worked around). Firewall baseline: no rule → blocked (timeout), narrow `10.66.66.0/24` rule → works. See results 3d |
| 2026-12-04 | 0.5 | Row 13 crypto interop (`spike/crypto-check`): 100 X25519 + 48 ChaCha20-Poly1305 cases from the phone's JS library verified in .NET (NSec, BCL) | `node gen-vectors.mjs` + `dotnet run`, plus a negative control | pass: 200 of 200; control fails as expected. Direct device-vs-.NET comparison not done |
| 2026-12-04 | 0.5 | Spike infrastructure removed (server Relay, Nginx site, certificate, WireGuard, ufw rule; PC rules, tunnel, listeners). Conclusions and ADR amendments written (ADR-013 added) | read-only verification after each removal block | done. DNS record, OVH panel rules and the phone's WireGuard profile are the user's to remove |
| 2026-12-04 | 0.5 / plan | Roadmap restructured: Phases 1 to 6 split into 1A to 6B, each with one model (Sonnet 5.5 or Opus 5.5); product-owner decisions recorded (Android only, API 29, QR only, native crypto gate) | n/a (docs only) | n/a |
| 2026-12-04 | 1A | Native crypto gate on the phone: pure JS vs `react-native-quick-crypto` (Redmi 9T, Hermes, new architecture); `react-native-libsodium` evaluated and rejected; Hermes TextDecoder facts. Windows path-length build workaround in the spike app | Gate screen: 12 correctness checks per backend incl. 100 X25519 + 48 AEAD shared vectors, tamper and AAD rejection, BLAKE2s/BLAKE2b/SHA-256/HMAC/Ed25519 known answers; timings at 1/16/64/256 KiB | quick-crypto: all pass; X25519 0.38 ms vs 67 ms, AEAD 146 MiB/s (64 KiB) vs 0.4 MiB/s. libsodium: did not build on Windows and lacks X25519 and IETF ChaCha20-Poly1305 (source reading, not run). One run, one phone. See native-crypto-gate-results.md |
| 2026-12-04 | 1A | Solution scaffold (`FreeRein.sln`, build props, central packages), `Connectivity.Abstractions`, `Connectivity.Protocol` (frame codec, canonical outer header, inner message, kind allowlist, schema, version negotiation), TypeScript package `mobile/packages/connectivity`, shared vectors, docs updated | `dotnet test FreeRein.sln` (56 tests, 0 warnings, warnings as errors); `vitest` (40 tests) and `tsc --noEmit`; `dotnet build` of the spike solution; `npm audit` and `dotnet list package --vulnerable`; negative controls (canonical check removed, header limit raised) | pass: 56 of 56 and 40 of 40; 0 vulnerabilities; spike builds unchanged. One unexplained single failure of the .NET suite during mutation experiments, not reproduced (11 reruns and a clean rebuild pass) |
| 2026-12-04 | 1B | Review of 1A by a separate agent (about 60k differential cases) and fixes: .NET inner-decoder text check (throw on lone-surrogate keys; invalid UTF-8 in unread fields accepted), header version-classification parity, validating encoders, AD function, interface gaps | `dotnet test` (58), `vitest`, `tsc`; the reviewer's failing inputs added as shared vectors | pass |
| 2026-12-04 | 1B | Noise XXpsk3 and KK (25519, ChaChaPoly, SHA256) in .NET and TypeScript; official and interop vectors; FreeRein layer (prologue, SAS, AD, transport session, rekey); device identity; `IKeyStore`; DPAPI key store; ADR-002/003/010, protocol and pairing docs | .NET 57 Security tests (3 official vectors, 2 interop sessions, handshake failures, tamper, replay, reorder, reflection, AD, rekey, DPAPI round trip, ACL and tamper, secret hygiene); TypeScript 74 tests (all vectors on two providers, noble and Node/OpenSSL); interop generator self-check; negative control (psk `MixKey(e)` removed) on both sides; `npm audit` and `dotnet list package --vulnerable` | pass: 58 + 57 .NET, 74 TS, 0 warnings, 0 vulnerabilities; both mutants caught. No CI yet. ADR-002 and ADR-003 accepted by the product owner |
| 2026-12-04 | 1B follow-up | Product-owner decisions: 32 KiB string caps, 65,519-byte encoded inner message (`MaxInnerMessageBytes`), 1,024 properties per object, `requestId` and the attachments cap kept, `maxPromptBytes` removed | `dotnet test` (Protocol 59, Security 57), `vitest` 74 and `tsc`; new boundary vectors (1,024/1,025 properties, 32,768/32,769 bytes, escaped message over 65,519 bytes); off-by-one mutant on the property limit | pass; mutant caught |
| 2026-12-04 | 1B follow-up | Noise on the phone (Redmi 9T, Hermes, release): package Noise code, official and interop vectors, copies checked byte-identical; three providers (noble, hybrid, native-all) | Spike app "Noise" buttons, `NOISE_RESULT` from logcat: 9 checks per provider (3 official, 2 interop sessions, derivations, negative cases, CSPRNG, Hermes probe) and timings | pass: 9 of 9 for every provider. First run found that Hermes has no `crypto.getRandomValues` (`@noble` random throws), fixed by using the native CSPRNG. native-all handshake 13.5 ms (both sides) vs 497 ms; AEAD 62 MiB/s vs 0.2 MiB/s. Decision: native-all on the phone. One phone, one run |
| 2026-12-04 | 2A | Implemented by Gemini "Hydrogen": WebSocket transport, Kestrel listener with pre-handshake limits, `NoiseSecureChannel`, `ConnectionManager`, router, endpoint parser, Windows DNS-SD, read-only firewall diagnostic, network monitor; TypeScript connection and diagnostics | Hydrogen did not record any. Claude ran `dotnet build` (0 warnings), `dotnet test` x3, `vitest`, `tsc` | build and tests green as delivered (Protocol 59, Security 57, Transport 46; TS 81). Roadmap status, handoff note and this log were not written by Hydrogen |
| 2026-12-04 | 2A review | Claude review and fixes (13 findings, see 2A section): send-loop self-deadlock, graceful close flush, Kestrel silent-connection timeout and limits, IPv6 /64 and global pre-handshake caps, PowerShell-safe firewall hint and corrected Option A/B logic, immediate reconnect after a failed resume probe, router handler isolation, `hello.minor` clamp, locked state reads, URL-free TypeScript endpoint parser and tracker guards; real DNS-SD round trip test | `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln` (Protocol 59, Security 57, Transport 60); Transport suite x10; `vitest` x5 (84) and `tsc --noEmit` from PowerShell; 9 mutation checks; `dotnet list package --vulnerable --include-transitive`; failing tests written first for the deadlock, flush and silent-connection findings | pass: all green, 10 of 10 repeats, 5 of 5 TS repeats, 9 of 9 mutants caught, 0 vulnerabilities. Finding 13 (OS responder ignores advertised addresses) is open by design. Not run on the phone; no live .NET-to-TypeScript socket test |
| 2026-12-06 | 2B | QR pairing (`PairingUri`, `PairStatement`, `PairingMessage3Payload`, `QrPairingService`, `PairingClient`), `IPairStore` + Windows `DpapiPairStore`, `CompanionSessionHost` (KK reconnect auth, revocation at handshake + per-message dispatch, `SUPERSEDED` duplicate-session replacement), `NoiseSecureChannel` fail-closed resolver hardening, TS `pairing.ts`, plus 2A fixes (`WebSocketTransportConnection` `CloseOutputAsync` ordering, `WindowsDnsSdAdvertiser` static callback root); all remaining open product-owner questions decided and recorded | `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln` x5 (Protocol 59, Security 62, Transport 66); `vitest` (87) and `tsc --noEmit` from PowerShell; package vulnerability audits | pass: all green, 5 of 5 full .NET runs, 0 warnings. Not run on the phone; no live .NET-to-TypeScript socket test |
| 2026-12-06 | 3A | Multi-address IPv4/IPv6 + scoped IPv6 (`EndpointParser`, `KestrelWebSocketListener`), staggered parallel endpoint race & `QualityChanged` (`ConnectionManager`), `LinkQualityMessages`, read-only PC `NetworkDiagnostics` (Tailscale APIPA `InstalledNotConnected`, tunnel Public-profile firewall heuristics, `MESH_VPN_UNAVAILABLE`, `PREFER_LAN_OVER_VPN`, TCP self-test), `WindowsDnsSd` native lifetime/double-free fix, TS `PeerEndpointBook` + `planEndpointRace` + `classifyTailscaleAdapter` + `linkQualityMessage` | `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln` x5 (Protocol 59, Security 62, Transport 71); `vitest` x3 (91) and `tsc --noEmit` from PowerShell; package vulnerability audits | pass: all green, 5 of 5 .NET runs, 3 of 3 TS runs, 0 warnings, 0 vulnerabilities. Live WireGuard/Tailscale/ZeroTier/client-isolation VPN matrix not re-tested (recorded honestly in 3A checklist) |
| 2026-12-06 | 3B | `git init`; 3A diagnostics/endpoint review; `EndpointParser` query-string rejection parity; `WebSocketTransportConnection` + `KestrelWebSocketListener` pre-auth 2 KiB frame cap (`PreHandshakeMaxFrameBytes`, upgraded on `CompleteHandshake`); default `PreHandshakeRateBurst` = 2; `PortForwardingExposure` warning UX & strict listener factory; TS `portForwardingWarning` | `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln` x5 (Protocol 59, Security 62, Transport 75); `vitest` (91) and `tsc --noEmit` from PowerShell | pass: all green, 5 of 5 .NET runs, 0 warnings. Phase 3 complete |
| 2026-12-06 | 4A | `IRelayClient` in Abstractions; `FreeRein.Relay` skeleton (Kestrel WS `/ws`, `System.Threading.RateLimiting`, SQLite `RelayRegistry`, `RelayAdminCli`, `/healthz` + Prometheus `/metrics` on loopback admin bind, graceful `1001 Going Away` shutdown, `PlaceholderRelayRouter`); `deploy/relay/` (`Dockerfile`, `docker-compose.yml`, `Caddyfile`, `.env.example`, `README.md`); `FreeRein.Relay.Tests` (`WebApplicationFactory` harness) | `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln` x3 (Protocol 59, Security 62, Transport 75, Relay 4); `dotnet list FreeRein.sln package --vulnerable --include-transitive` | pass: all green, 3 of 3 full .NET runs, 0 warnings, 0 vulnerabilities. Docker build & clean Linux VM deploy check deferred to Phase 4 exit after 4B |
| 2026-12-06 | 4B | `RelayAuthProtocol` (Ed25519 challenge/rendezvous/revoke); `AuthenticatedRelayRouter` (replaces & removes `PlaceholderRelayRouter`, 2 KiB pre-auth cap, atomic one-time invite enroll, dual-signed `grant.create`, tenant isolation, single-use rendezvous, per-device rate limits, Relay-enforced `src`, `SUPERSEDED`, `1001 Going Away`); `RelayRegistry` SQLite `busy_timeout` + atomic enroll/grant queries; `RelayClient` + `RelayTransportConnection`; Mode C `dst` support in `NoiseSecureChannel` & `PairingClient`; `RelaySecurityAndIntegrationTests` (11 new integration & adversarial security tests) | `dotnet build FreeRein.sln` (0 warnings); `dotnet test tests\FreeRein.Relay.Tests\FreeRein.Relay.Tests.csproj` x5 (15/15); `dotnet test FreeRein.sln --no-build` (Protocol 59, Security 62, Transport 75, Relay 15 = 211); `dotnet list FreeRein.sln package --vulnerable --include-transitive` | pass: all 211 .NET tests green, 5 of 5 Relay runs green, 0 warnings, 0 vulnerabilities. Clean Linux VM `docker compose up -d` check remains unverified locally |
| 2026-12-06 | 5A | `.agents/` added to `.gitignore`; `SessionReliability.cs` (`ResumeRingBuffer` 2 MiB / 5 min with gap detection, `OutboundAckTracker`, `InboundAckAndDedupeTracker`); `StreamFlowController.cs` (UTF-8 `StreamChunker`, interactive-over-bulk priority scheduler, 256 KiB per-stream credits, bounded coalescing ring with gap markers); TS `MobileNetworkController` (ADR-013 Wi-Fi/Cellular switches, 2 s app-resume liveness probes, backoff reset) & `reliability.ts` (`ResumeCursorTracker`, `StreamCreditGrantor`); full TB1/TB2 threat-model security test suite (`ThreatModelSecurityTests.cs` + `Relay_NoArbitraryForwarding`) | `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln --no-build` x3 (Protocol 59, Security 62, Transport 89, Relay 16 = 226); `cd mobile\packages\connectivity; npm test; npm run typecheck` (97 tests) | pass: all 226 .NET tests green (3 of 3 full runs) and 97 TS tests + typecheck green, 0 warnings. Remaining 4 TB3 policy/audit/adapter tests tracked for Phase 6A/6B |
| 2026-12-06 | 5B | Deterministic parser fuzz & property tests (`ParserFuzzAndPropertyTests.cs` + TS `fuzz.test.ts`); `LogRedactionCiTests.cs` (`LogLevel.Trace` full-lifecycle secret-leak CI gate); `RelayLoadTests.cs` (10 / 50 / 100 concurrent pairs + 50-device reconnect storm, 0 misrouted frames, measured latency/throughput/CPU/memory recorded in roadmap) | `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln --no-build` x2 (Protocol 62, Security 62, Transport 89, Relay 21 = 234); `cd mobile\packages\connectivity; npm test; npm run typecheck` (100 tests) | pass: all 234 .NET tests green (2 of 2 full runs) and 100 TS tests + typecheck green, 0 warnings. Closes Phase 5 |
| 2026-12-06 | 6A | `PolicyAndAudit.cs` (`PairPolicy`, `IPairPolicyStore`, `AuditEntry`, `IAuditLog`); `PairPolicyAuthorizer.cs` (`InMemoryPairPolicyStore`, `SafeAgentArgumentBuilder`, `PermissionRequestTracker`, `AuthorizedMessageRouter`); `AppendOnlyAuditLog.cs` (append-only metadata-only JSONL with 90 d / 50 MiB configurable retention & segment rotation); `PairPolicyAndAuditTests.cs` (`Policy_EnforcedPerPair`, `Perm_NeverAutoApproved`, `Sec_NoShellInjection`, `Audit_RecordsRemoteActions`, rotation/pruning); Definition of Done review | `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln --no-build` x2 (Protocol 62, Security 62, Transport 94, Relay 21 = 239) | pass: all 239 .NET tests green (2 of 2 full runs), 0 warnings. All TB1/TB2/TB3 threat-model tests now implemented and passing |
| 2026-12-06 | 6B | `FreeRein.Companion` host (`AgentAdapterBridge.cs`, `IAgentAdapter`, `LocalProcessAgentAdapter`, `AgentAdapterMessageWiring`, loopback-only `Program.cs` REST API + `wwwroot/index.html` dashboard for Pair Policy, Audit Viewer, Pairing/Revocation, Diagnostics); TS `ui-models.ts` (`BiometricGuard`, `verifyRelayTlsPin`, `buildConnectionScreenView`); `FreeRein.Companion.Tests` (`CompanionIntegrationTests.cs`) | `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln --no-build` (Protocol 62, Security 62, Transport 94, Relay 21, Companion 1 = 240); `dotnet list FreeRein.sln package --vulnerable --include-transitive`; `cd mobile\packages\connectivity; npm test; npm run typecheck` (103 tests) | pass: all 240 .NET tests + 103 TS tests green, 0 warnings, 0 vulnerabilities. Closes Phase 6 connectivity implementation |
| 2026-12-06 | 7A | Persistent Windows `FreeRein.Companion` (`DpapiKeyStore`, `DpapiPairStore`, atomic `FilePairPolicyStore`, `PendingSasCoordinator`, hosted `CompanionConnectivityService` with live `KestrelWebSocketListener`, `WindowsDnsSdAdvertiser`, `NetworkDiagnostics`/`WindowsFirewallDiagnostic`, and live `RevokeDeviceAsync`); local zero-dependency QR SVG encoder (`wwwroot/qr.js`) + live SAS/Revoke/Firewall UI (`wwwroot/index.html`); `CompanionSessionHost` concurrent close-flush fix; `CompanionPersistenceAndLivePairingTests.cs` | `dotnet build FreeRein.sln` (0 warnings); `dotnet test tests\FreeRein.Companion.Tests\FreeRein.Companion.Tests.csproj --no-build` x3 (3/3); `dotnet test FreeRein.sln --no-build` (Protocol 62, Security 62, Transport 94, Relay 21, Companion 3 = 242); `dotnet list FreeRein.sln package --vulnerable --include-transitive` | pass: all 242 .NET tests green (3 of 3 Companion runs green), 0 warnings, 0 vulnerabilities |
| 2026-12-06 | 7B | `ProjectRegistry.cs` (atomic `projects.json` + `/api/projects` & UI); `PeerStreamBridge.cs` (`StreamFlowController` + `ResumeRingBuffer` wired to live `NoiseSecureChannel`s with inbound `credit`/`ack`/`resume` & `error{RESUME_GAP}`); `LiveProcessAgentAdapter.cs` (real child-process `UseShellExecute=false` streaming + structured `FREEREIN_PERM_REQ:`/`FREEREIN_PERM_DECISION:` permission forwarding via `PermissionRequestTracker`); `CompanionSessionHost` session attach/detach hooks; `LiveProcessStreamingTests.cs` | `dotnet build FreeRein.sln` (0 warnings); `dotnet test tests\FreeRein.Companion.Tests\FreeRein.Companion.Tests.csproj --no-build` x3 (6/6); `dotnet test FreeRein.sln --no-build` (Protocol 62, Security 62, Transport 94, Relay 21, Companion 6 = 245); `dotnet list FreeRein.sln package --vulnerable --include-transitive` | pass: all 245 .NET tests green (3 of 3 Companion runs green), 0 warnings, 0 vulnerabilities. Closes Phase 7 (Step 1) |
| 2026-12-06 | 8A | TS `RelayAuthClient` (`relay-client.ts`) & `SecureChannelClient`/`pairMobileWithQr` (`secure-channel.ts`); production Android app `mobile/app/` (`com.freerein.mobile`, RN 0.88.1, API 29+, `react-native-quick-crypto` via `D:/.frcxx/qc-app`, Kotlin `FreeReinNetModule` non-VPN/mDNS/SPKI pinning, `FreeReinKeystoreModule` AndroidKeyStore AES-256-GCM, `FreeReinBiometricModule` BiometricPrompt, `nativeCrypto.ts`, `nativeBridges.ts`, `build-android.ps1`) | `cd mobile\packages\connectivity; npm test; npm run typecheck` (106 tests); `cd mobile\app; npm install; npm run typecheck; .\build-android.ps1` | pass: 106/106 TS tests green, `mobile/app` typecheck clean, 0 npm vulnerabilities, standalone `app-release.apk` (36.4 MB, `arm64-v8a`) built cleanly |
| 2026-12-06 | 8B | `MobileSessionController` (`mobile/app/src/sessionController.ts`), 4-tab production UI + SAS & Permission Approval modals (`mobile/app/App.tsx`), `freerein://pair` Android deep-link Intent; fixed real-device `parsePairingUri` seconds-vs-ms bug; live Redmi 9T ↔ `.NET 10` `FreeRein.Companion` E2E verification (`docs/implementation/mobile-e2e-results.md`) | `cd mobile\packages\connectivity; npm test` (106/106); `cd mobile\app; npm run typecheck; .\build-android.ps1`; `adb -P 5038 install -r app-release.apk` + live Redmi 9T E2E run | pass: Android Keystore persisted `DeviceId`, live cross-language `Noise_XXpsk3` QR pairing (matching SAS `002827`), `Noise_KK` reconnect, encrypted `ping`/`pong` (`7 ms` RTT), and live PC revoke all passed on Redmi 9T. Closes Phase 8 (Step 2) |
| 2026-12-06 | 9A/9B | `.github/workflows/ci.yml` (3-job CI: Windows `.NET`, TypeScript connectivity + `mobile/app`, Linux hardened Relay container build + smoke test); `docs/implementation/network-matrix-results.md`; `deploy/relay/docker-compose.yml` optional `.env` fix & `.gitignore` cleanup (`.cxx/`, `!.env.example`); root `README.md`, updated `docs/README.md`, promoted ADR-001..013 to `Implemented` | `docker compose --env-file deploy/relay/.env.example -f deploy/relay/docker-compose.yml config --quiet`; `dotnet build FreeRein.sln` (0 warnings); `dotnet test FreeRein.sln --no-build` (245/245); `dotnet list FreeRein.sln package --vulnerable --include-transitive`; TS `npm test` (106/106) + both `typecheck` runs | pass: all 245 .NET tests + 106 TS tests green, 0 warnings, 0 vulnerabilities, Compose schema valid. Live Linux container smoke test automated in CI (local Docker Desktop daemon stopped); physical IPv6/client-isolation AP checks documented as external-hardware follow-ups |

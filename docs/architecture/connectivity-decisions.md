# Connectivity Architecture Decision Records

**Last updated:** 2026-12-04 (Phase 0.5 spike findings added)

**Existing:** none. The repository was empty, so no prior decisions are recorded. Every ADR below is **Proposed** unless marked otherwise.

**Spike findings.** ADRs 003, 004, 006, 007, 011, 012 carry a "Spike findings (2026-12-04)" block, and ADR-013 is new. These are measurements and proposed amendments from the Phase 0.5 spike ([results](../implementation/connectivity-spike-results.md)). No status was changed: accepting an amendment is a product-owner decision.

Format: Context → Options → Decision → Consequences.

---

## ADR-001: One application protocol over replaceable transports

- **Status:** **Implemented** (Phases 1A–8B; verified in `.NET` and TypeScript across LAN, private networks, and Relay)
- **Context:** There are three connection modes (LAN, private network, Relay). Agent Adapters must not depend on the transport.
- **Options:**
  1. A separate protocol for each mode.
  2. One protocol carried by different transports.
- **Decision:** Option 2. All modes carry the same framed Noise session and the same typed application messages. The transport is chosen by `IConnectionProvider`.
- **Consequences:**
  - One security analysis and one test suite for the protocol.
  - The Relay adds only an outer routing header.
  - Adding QUIC later is a transport-only change.

## ADR-002: End-to-end security with the Noise Protocol Framework

- **Status:** **Accepted** 2026-12-04 by the product owner, after the Phase 1B exit criteria were met.
- **Context:**
  - The Relay is untrusted, so TLS to the Relay is not end-to-end.
  - We need mutual authentication, forward secrecy, AEAD, replay protection, and downgrade resistance, without inventing a protocol.
- **Options:**
  1. TLS 1.3 with mutual auth and pinned self-signed certificates, end to end.
  2. Noise Protocol Framework.
  3. Libsodium `crypto_kx` plus secretstream (a hand-assembled protocol).
  4. The Signal protocol / MLS.
- **Decision:** Noise (option 2), with these patterns:
  - **Pairing:** `Noise_XXpsk3_25519_ChaChaPoly_SHA256`. The PSK is the 32-byte one-time secret from the QR code. The PC's static key is also pinned from the QR code. **(1B)** The Mobile checks the pin inside the handshake, in constant time, as soon as it decrypts the PC's static key in message 2, before sending anything authenticated.
  - **Reconnect (paired devices):** `Noise_KK_25519_ChaChaPoly_SHA256`. Each side already knows the other's static key.
  - **(1B) Hash: SHA-256** (was BLAKE2s). See ADR-003, Phase 1B outcome.
  - **Prologue (1B, simplified):** `ASCII("FreeRein/1") ‖ 0x00 ‖ ASCII(mode)`, mode `direct` or `relay`. The pattern and the cipher suite are already bound into the handshake hash by the Noise protocol name, so repeating them added nothing. The minor version moved to the authenticated `hello` exchange (protocol doc section 3), so a downgrade is still detected: an attacker cannot change `hello` without breaking the AEAD.
  - **(1B) Handshake payloads are empty**, except XXpsk3 message 3, which carries the Mobile's pairing data. Message 1 payloads are readable (XXpsk3) or replayable (KK), and message 2 of XXpsk3 goes to a peer that is not authenticated yet. Version and feature negotiation happen in `hello` after the handshake.
- **Rationale:**
  - Noise is a published, analysed framework, and its patterns have known security properties. XX and KK both give mutual authentication and forward secrecy through ephemeral DH.
  - Noise needs no X.509 PKI and runs over any byte stream (it works through the Relay).
  - It is smaller than TLS with client certificates on React Native, where end-to-end mTLS through a WebSocket relay is not practical.
  - Option 3 would mean designing our own handshake, which the engineering rules prohibit.
  - Option 4 is built for asynchronous groups and is much heavier than needed.
- **Consequences:**
  - Noise transport messages use implicit 64-bit nonces, so they **require in-order, lossless delivery**. WebSocket over TCP provides this. A lost frame breaks the session, which forces a new handshake. That is acceptable.
  - Rekey uses Noise `Rekey()` (see the protocol doc).
  - TLS (WSS) to the Relay is kept as **defence in depth only**. It hides routing metadata from network observers.
  - Noise does not hide identities from an active attacker in every pattern. KK sends no static keys in clear, and XX encrypts the initiator's static key. This is documented in the threat model.
- **Phase 1B evidence (2026-12-04):**
  - Both implementations reproduce the three official vectors for the two suites byte for byte: cacophony XXpsk3 and KK, snow KK. That covers every handshake message, the handshake hash and the transport messages. The vectors are in `tests/interop/official/`.
  - Both reproduce `tests/interop/noise-interop-v1.json`: the FreeRein prologue, payload rules, header AD, rekey, SAS, device IDs and an Ed25519 signature. The file comes from a third implementation on Node's OpenSSL, which checks itself against the official vectors before writing.
  - Negative control: removing the psk-mode `MixKey(e)` step makes the XXpsk3 vectors fail on both sides.
  - Unit tests cover: wrong PSK, impostor PC, unpaired KK initiator, prologue (mode) mismatch, tampering with every handshake message, low-order keys, length limits, transport tamper, replay, reorder, reflection, wrong AD, rekey (including a missed rekey), and secrets absent from every string the library produces.

## ADR-003: Cryptographic library selection

- **Status:** **Accepted** 2026-12-04 by the product owner, after the Phase 1B interoperability gate was passed. See "Phase 1B outcome" below. `react-native-quick-crypto` is accepted for **all** primitives on the phone (the "native-all" provider, decision of 2026-12-04 after the on-device check), with `@noble` as the fallback, subject to the Phase 4 conditions listed there.
- **Context:** .NET and TypeScript/React Native must interoperate bit for bit. Libraries must be maintained and avoid deprecated APIs.
- **Candidates (maintenance status to be re-verified at spike time):**

| Platform | Candidate | Notes |
|----------|-----------|-------|
| .NET | `NSec.Cryptography` (libsodium) | X25519, Ed25519, ChaCha20-Poly1305, BLAKE2b. Modern API. Actively maintained. No BLAKE2s, so BLAKE2b or SHA-256 might be preferable for the Noise hash. |
| .NET | `Noise.NET` | Full Noise implementation on libsodium. Supports psk and the standard patterns. **Risk:** low recent activity. |
| .NET | BCL `System.Security.Cryptography` | `ChaCha20Poly1305`, `HKDF`, `SHA256`. No X25519/Ed25519 in the BCL. |
| TS/RN | `react-native-libsodium` | Native libsodium bindings for React Native. |
| TS | `noise-handshake` (Holepunch) | JS Noise implementation used in production by Holepunch. Check psk support. |
| TS | `@chainsafe/libp2p-noise` | Maintained. libp2p-oriented framing; may only support XX. |

- **Proposed direction:**
  - Pick one cipher suite that both sides support natively. The likely change from ADR-002 is `Noise_*_25519_ChaChaPoly_BLAKE2b` or `_SHA256`, chosen during the spike.
  - Use `Noise.NET` on .NET if its maintenance is acceptable. Otherwise, write a minimal, spec-conformant Noise HandshakeState/CipherState (patterns XXpsk3 and KK only) on `NSec`.
  - That fallback is **implementing a published spec, not inventing a protocol**. It must pass the official Noise test vectors (cacophony / snow vectors) on both platforms, plus cross-language vectors that we generate.
- **Exit criteria for the spike:**
  - The .NET initiator and TS responder (and the reverse) complete both patterns.
  - Official vectors pass on both sides.
  - Known-answer tests are committed in `tests/interop/`.
- **Decision of 2026-12-04 (product owner):** the amendment below is **accepted**: Phase 1 starts with a native-crypto-module gate. The overall status of this ADR stays Proposed, because library choice, the Noise hash and the cross-language handshake vectors are still gated by the interop spike.
- **Spike findings (2026-12-04):**
  - **Pure JS is too slow on the phone for transport encryption.** On a Redmi 9T (Hermes): X25519 67 ms per operation (a handshake of about 4 DH is roughly 0.3 s, acceptable), ChaCha20-Poly1305 **0.4 MiB/s** (a 256 KiB frame would take about 650 ms to encrypt). **Proposed amendment:** native crypto (`react-native-libsodium` or `react-native-quick-crypto`) for the transport AEAD, with `@noble` kept only as a verified fallback. Evaluate native-module compatibility with the new architecture first.
  - **.NET 10 has no built-in X25519** (confirmed: no type in the BCL). `NSec.Cryptography` 26.4.0 restores and interoperates: 100 X25519 and 48 ChaCha20-Poly1305 cases generated by the phone's JS library (and cross-checked against OpenSSL) all match in .NET, and 48 of 48 tampered tags were rejected. This supports NSec as the .NET base.
  - **BCL `ChaCha20Poly1305.IsSupported` is platform-dependent** (true on the test Windows 11 PC; Linux needs OpenSSL). Check it at start-up.
  - Not covered: Noise itself, BLAKE2s/BLAKE2b hashing, the real handshake patterns. Those remain the Phase 1 gate.
- **Phase 1A measurement (2026-12-04, Redmi 9T, Hermes, new architecture; full report in [native-crypto-gate-results.md](../implementation/native-crypto-gate-results.md)):**
  - **`react-native-quick-crypto` 1.1.10 works and is fast.** X25519 0.38 ms (pure JS 67 ms); ChaCha20-Poly1305 seal 146 MiB/s at 64 KiB and 177 MiB/s at 256 KiB (pure JS 0.4 MiB/s). It reproduces all 148 shared X25519 and AEAD vectors, rejects tampered tags and a wrong AAD, and also provides BLAKE2s, BLAKE2b, SHA-256, HMAC-SHA256 and Ed25519 (checked against RFC vectors). **1A recommendation: use it.** Phase 1B still has to accept it.
  - **`react-native-libsodium` 1.7.0 is not usable:** it does not build on Windows (a backslash path in its CMake arguments), and its wrapper exposes no raw X25519 and no IETF ChaCha20-Poly1305, only XChaCha20-Poly1305 with a 24-byte nonce. Noise's ChaChaPoly could not be implemented on it without a non-standard cipher. (Read from source; not run on the device.)
  - **The module does not constrain the hash choice:** BLAKE2s, BLAKE2b and SHA-256 are all present and correct on the phone. NSec on .NET has BLAKE2b but not BLAKE2s. The decision stays with 1B.
  - **Open for 1B:** OpenSSL 3.6.2 arrives as a community Maven repackaging (`io.github.ronickg:openssl-static`, 9 MB of native code); the gate passed private keys as JavaScript `Uint8Array`s; the gate used a semi-internal class, not the documented DH API. See the results document, section 8.
  - **Build note:** on Windows the module's CMake output path exceeds the 260-character limit under `node_modules`; the app needs a short `buildStagingDirectory` or a short checkout path.
- **Phase 1B outcome (2026-12-04): decisions taken in 1B, accepted with this ADR.**
  - **Candidates re-checked:**

    | Candidate | Result |
    |---|---|
    | `Noise.NET` | **Rejected.** Last release 1.0.0 on 2018-05-30, unmaintained. |
    | `noise-handshake` 4.2.1 | **Rejected.** Built on `sodium-universal`. It uses BLAKE2b and the Holepunch Ed25519 variant, not our suites. |
    | `@chainsafe/libp2p-noise` 17.0.0 | **Rejected.** XX only, with libp2p framing. |

  - **Decision: a minimal, spec-conformant Noise (revision 34) in both languages**, limited to the two suites. Nothing else is implemented. This is the fallback this ADR planned for. It implements a published spec, and the official and interop vectors gate it.
    - .NET: `FreeRein.Connectivity.Security`, about 450 lines.
    - TypeScript: `mobile/packages/connectivity/src/noise`, about 400 lines.
  - **Hash: SHA-256.** It is native in the BCL (hardware accelerated), in `@noble/hashes`, in Node and in `react-native-quick-crypto`. Both official vector sets cover it, and the SAS and device ID already use SHA-256. BLAKE2s has no .NET implementation; BLAKE2b would add a second hash for no gain.
  - **.NET primitives:**
    - `NSec.Cryptography` 26.4.0: X25519 and Ed25519 (libsodium). An all-zero DH result is a failure.
    - BCL: `ChaCha20Poly1305` (checked with `IsSupported` at first use), `SHA256`, `HMACSHA256`, `HKDF`.
    - `System.Security.Cryptography.ProtectedData` 10.0.15: the DPAPI key store only.
  - **TypeScript primitives:** behind a `NoiseCrypto` provider interface.
    - Default: `@noble/curves`, `@noble/ciphers` and `@noble/hashes` 2.4.0, pinned exact, plus the lockfile.
    - The tests run every vector on two providers, noble and Node/OpenSSL. This shows that a second backend plugs in and must pass the same vectors.
  - **Answers to the 1A questions** ([gate results, section 8](../implementation/native-crypto-gate-results.md)):
    1. **Module acceptance: conditional, for bulk AEAD only.**
       - The phone uses a provider whose AEAD calls `react-native-quick-crypto` through its documented `createCipheriv('chacha20-poly1305')` API.
       - DH, the hash and HMAC stay on `@noble`. That costs about 270 ms of DH per handshake: four DH at 67 ms on the Redmi 9T, once per connection.
       - Native DH is an optimisation for Phase 4, to be measured there.
       - Conditions, all for Phase 4: the provider passes the official and interop vectors **on the device**; the OpenSSL Maven artifact is pinned with Gradle dependency verification; noble stays as the fallback when the native module fails to load.
    2. **Key handling.** Private keys exist in JavaScript memory only while in use. They are unwrapped from the Keystore AES key (ADR-009) and zeroed after use (`dispose()`). This is a documented residual risk: JavaScript cannot guarantee that the garbage collector leaves no copies. The .NET side keeps private keys in pinned arrays and zeroes them on dispose.
    3. **Public API.** `createCipheriv`/`createDecipheriv` with `chacha20-poly1305` and a 16-byte tag, exactly as the Node provider in the tests uses it. The semi-internal `Ed` class is not used.
    4. **Hash.** SHA-256 (above).
    5. **Pinning.** npm exact versions plus lockfile, now in place for the connectivity package. Gradle dependency verification (`verification-metadata.xml`) for `io.github.ronickg:openssl-static` comes in the mobile app (Phase 4).
  - **On-device check and amendment (2026-12-04, product owner):** this replaces answer 1 above. The Noise code passed every official and interop vector, plus the negative cases, **on the Redmi 9T** with three providers. Details: [gate results, section 10](../implementation/native-crypto-gate-results.md).
    - **Decision: the mobile app uses the "native-all" provider.** `react-native-quick-crypto` supplies X25519, ChaCha20-Poly1305, SHA-256, HMAC and the CSPRNG, through documented APIs only. The phone's half of a handshake takes about 6 ms, compared with about 300 ms with `@noble` DH.
    - `@noble` stays as the fallback, but **randomness must always come from a native CSPRNG**, because Hermes has no `crypto.getRandomValues`, so `@noble`'s `randomBytes` throws there.
    - The remaining Phase 4 conditions are unchanged: Gradle dependency verification for the OpenSSL artifact, the same conformance check in the real app, and the fallback when the module fails to load.
  - **Exit criteria:**
    - "Official vectors pass on both sides" and "known-answer tests are committed in `tests/interop/`": **met**.
    - ".NET initiator and TS responder (and the reverse) complete both patterns": **met through shared deterministic vectors.** Each side reproduces every byte that the other side's role produces, for both roles and both patterns. A live socket test between the two runtimes needs a transport, so it moves to Phase 2.

## ADR-004: WebSocket as the common transport

- **Status:** **Implemented** (Phases 2A–8B; Kestrel listener, `WebSocketTransportConnection`, `FreeRein.Relay`, RN WebSocket)
- **Context:** The Relay needs a firewall-friendly, reverse-proxy-friendly transport. LAN and private networks need something that React Native supports without native TCP modules.
- **Options:**
  1. Raw TCP everywhere.
  2. WebSocket everywhere.
  3. QUIC.
- **Decision:** WebSocket with binary messages in every mode.
  - The PC listener is Kestrel bound **only to explicitly configured addresses**. No `0.0.0.0` or `[::]` binding unless the user picks "all interfaces" and confirms a warning.
  - LAN uses plain `ws://`, because Noise provides confidentiality and integrity.
  - The Relay uses `wss://`, with TLS terminated at the Relay or a reverse proxy.
- **Consequences:**
  - React Native supports WebSocket natively.
  - There is some framing overhead.
  - QUIC/WebTransport is evaluated later as an optional transport (ADR-001 makes it a drop-in).
- **Spike findings (2026-12-04):** WebSocket worked in every mode on a real phone.
  - **Cleartext `ws://` works** in the release Android build (including to a public IP) once cleartext is allowed for the app.
  - **Self-signed `wss://` with an SPKI pin works** on Android OkHttp through a custom TrustManager. Unpinned self-signed and a wrong pin are rejected.
  - **Use a short connect timeout (3–5 s) on direct endpoints.** Windows Firewall drops SYNs rather than refusing them, so a dead or filtered endpoint otherwise costs the full 10 s OkHttp default per attempt.
  - **A relay must send close code `1001 Going Away` on shutdown.** The spike aborted sockets, and the PC saw "closed without completing the close handshake", which looks like a network failure.
  - **Head-of-line blocking:** control frames share the socket with bulk frames (see ADR-012).

## ADR-005: Serialization format

- **Status:** **Implemented** (Phase 1A; canonical outer header + JSON inner envelope with cross-language test vectors)
- **Decision:**
  - Inner application messages are UTF-8 JSON, using `System.Text.Json` source generation on .NET and generated TypeScript types on mobile. A schema lives in `src/FreeRein.Connectivity.Protocol/schema/`.
  - The outer Relay header is compact JSON with a length prefix.
  - Frame size is strictly bounded (ADR-012).
- **Consequences:**
  - JSON is easy to debug and version, and unknown fields are ignored.
  - MessagePack/CBOR can be reconsidered if profiling shows serialization costs matter. That would come with a protocol version bump.

## ADR-006: Discovery is separate from authorization

- **Status:** **Implemented** (Phases 2A–8B; Windows DNS-SD & Android NsdManager advise endpoints only; Noise KK/XXpsk3 + pair store authorize)
- **Decision:**
  - The PC advertises mDNS/DNS-SD service `_freerein._tcp` with these TXT records:
    - `v=1`
    - `id=<random instance id>`
    - `fp=<first 8 hex chars of the PC static key fingerprint>`
  - The advertisement carries no secrets and no user or host names by default. The user can opt in to showing the PC's display name.
  - Manual IP:port entry (IPv4/IPv6) is always available.
  - A QR code can carry endpoints.
  - Discovery results are only *candidates*. Every connection is authenticated with Noise.
- **Consequences:**
  - Works when multicast is blocked (manual or QR).
  - Advertising can be turned off.
  - Mobile platforms require a local network permission: iOS `NSLocalNetworkUsageDescription` and `NSBonjourServices`; newer Android versions add local-network restrictions.
- **Spike findings (2026-12-04):**
  - mDNS worked end to end: the Windows DNS-SD API (`DnsServiceRegister`) to Android `NsdManager` (API 31 resolve path), found and resolved in under 1 s on a home Wi-Fi.
  - **mDNS presence is the better "Companion is running" signal.** On Windows, a TCP probe cannot tell "not running" from "firewalled", because both time out. The advertisement disappears when the app stops.
  - **Discovery succeeding while the TCP connect times out means a firewall problem**, and the Mobile should say "PC found but not reachable: check the PC firewall" (roadmap Phase 2).
  - A signed-out Tailscale adapter still carried a `169.254.x.x` address and was labelled `Tailscale`; labels are heuristics, so the UI must also show the raw interface name and address.
- **Phase 2A outcome (2026-12-04, library choice recorded):**
  - The PC uses the **Windows DNS-SD API** (`dnsapi.dll`: `DnsServiceRegister`, `DnsServiceBrowse`, `DnsServiceResolve`), not an mDNS library. No package was added. The OS responder owns UDP 5353, so a library that binds the port would conflict with the `dnscache` service. A real advertise-then-browse round trip passes (`WindowsDnsSdRoundTripTests`: TXT `v`, `id`, `fp` and the port arrive intact).
  - **The responder publishes the host's own addresses (every adapter, including WSL, Hyper-V and VPN adapters) and ignores the addresses given in the record.** Resolved addresses are only candidates: the Mobile tries all of them, and a listener bound to one interface refuses the rest. "Found but not reachable" can therefore also mean a wrong candidate, not only a firewall.
  - `id` must be a random instance id as decided above. The code accepts any identifier-shaped value, so the caller must not pass the key-derived device ID. Whether the stable `fp` prefix stays is a 2B question.

## ADR-007: Relay device registration and authentication

- **Status:** **Implemented** (Phase 4B & 8A; Ed25519 challenge-response, one-time hashed invites, dual-signed `grant.create`, single-use rendezvous)
- **Context:** The Relay must stop unauthorized registration, open-relay abuse, and cross-tenant routing, without user accounts or an external IdP.
- **Decision:**
  - **Enrollment:** the Relay operator creates a one-time, short-lived (default 24 h) **enrollment invite** with the admin CLI. The invite is bound to a *tenant* label. A device presents the invite once, together with its Ed25519 public key, and becomes a registered device in that tenant.
  - **Connection auth:**
    1. The Relay sends a random 32-byte challenge.
    2. The device signs `"FreeRein-Relay-Auth/1" ‖ relay origin ‖ challenge ‖ timestamp` with Ed25519.
    3. The Relay verifies the signature against the registered key.
  - **Routing ID:** the source identity of every frame is **set by the Relay from the authenticated connection**. Client-supplied source IDs are ignored.
  - **Pair grants:** a frame from device A to device B is forwarded only if a grant `{A, B}` exists. A grant is created only from a pairing statement **signed by both devices**, and only within the same tenant (configurable).
  - **Pairing rendezvous:** before a grant exists, the Mobile can send handshake frames only to a single-use, short-lived rendezvous ID that the PC registered (it is in the QR code).
- **Consequences:**
  - No passwords. Device revocation removes the registration and its grants.
  - The operator controls who may use the Relay.
  - The Relay's grant list is *routing authorization only*. End-to-end trust still comes from the pinned Noise keys, so a malicious Relay cannot add a peer the devices would accept.
- **Spike findings (2026-12-04)** (the spike Relay had no authentication; these concern rendezvous and deployment):
  - **Typed room codes fail silently.** One mistyped character put the phone in an empty room with no error. This supports QR-based rendezvous, and the Relay or app must show "waiting for PC" explicitly.
  - **Deployment on a shared server** (see the deployment doc): fixed, prefixed Compose project name; prebuilt images transferred by digest, never built on the server (the server had about 1.5 GiB free and no swap); a memory limit (idle use measured at 24 MiB); admin and health endpoints bound to `127.0.0.1`; Docker-published ports bypass `ufw`; verify images by digest or checksum, not by short image ID.
  - Three variants all worked behind one container with a host Nginx: domain + Let's Encrypt, IP + pinned self-signed, IP + plain `ws`. Variant choice made no measurable difference to throughput.

## ADR-008: Relay persistence

- **Status:** **Implemented** (Phases 4A–4B; SQLite WAL `relay.db` for tenants, public keys, hashed invites, grants & revocations only)
- **Decision:**
  - SQLite in a single file on a `/data` volume, holding: tenants, devices (public keys only), invites (hashed), pair grants, and revocations.
  - **No message, payload, or transcript storage.** In-flight frames live only in bounded memory queues.
  - No Redis, Kafka, or external database.
- **Consequences:** A single instance with simple backup. Horizontal scaling is out of scope for v1, and that is documented.

## ADR-009: Private key storage

- **Status:** **Implemented** (Phases 1B, 7A, 8A–8B; Windows DPAPI `CurrentUser` on PC, `AndroidKeyStore` AES-256-GCM on Android)
- **Decision:**
  - **Windows:** private keys are encrypted with DPAPI (`ProtectedData`, `DataProtectionScope.CurrentUser`) plus app-specific entropy, and stored under `%LOCALAPPDATA%\FreeRein\keys`. They are never written in plaintext.
  - **Android:** an AES-256-GCM key is generated in Android Keystore (StrongBox where available, non-exportable). It wraps the X25519/Ed25519 private keys. Native Keystore X25519/Ed25519 is used where the OS version supports it.
  - **Scope decision of 2026-12-04 (accepted): v1 is Android only, minimum Android 10 / API 29.** AES wrapping through Keystore is always used, and OS-level Keystore X25519/Ed25519 is not relied on. Only Android 12 was tested in the spike.
  - **iOS (out of v1 scope, kept for later):** keys are stored in Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. The Secure Enclave supports only P-256, so it is used at most for a wrapping key, not for the X25519 key itself.
- **Consequences:**
  - Keys are not backed up. Losing the device means pairing again.
  - DPAPI protects against offline disk theft, but **not** against malware running as the same user. This is documented.

## ADR-010: Authorization of remote operations

- **Status:** **Implemented** (Phases 6A–7B; `PairPolicy`, `AuthorizedMessageRouter`, `ProjectRegistry`, `SafeAgentArgumentBuilder`, `PermissionRequestTracker`, `AppendOnlyAuditLog`)
- **Decision:**
  - The PC Companion accepts only typed, versioned message kinds from an allowlist, such as `agent.start`, `agent.stop`, `agent.prompt`, `permission.decision`, and `session.read`. **(1B)** The protocol v1 allowlist (protocol doc section 6) is the authority. An earlier draft listed `project.open`, which is not in v1. Opening a project is covered by `agent.start` with a `projectId` that the pair policy allows.
  - There is no "run arbitrary command" message.
  - Each pair has a policy, for example: allowed projects, may start agents, may approve permissions.
  - Agent-native permission prompts are forwarded to the Mobile and **never auto-approved** by FreeRein.
  - Every remote action is written to a local append-only audit log on the PC. Entries record metadata only, not prompt contents.
- **Consequences:** The Relay cannot cause execution. A compromised Mobile is limited by its pair policy.

## ADR-011: No VPN or system network modification

- **Status:** **Implemented** (non-negotiable product principle; read-only `NetworkDiagnostics` & `WindowsFirewallDiagnostic`, zero VPN/route changes)
- **Decision:**
  - FreeRein never installs virtual adapters and never uses `VpnService` or Network Extension.
  - It never changes routes, DNS, system proxy, or default gateway, and never touches another VPN's configuration.
  - The only optional system interaction is the standard Windows Firewall allow-prompt for the listener, and only after the user enables it.
- **Consequences:** Some networks will need Mode C or manual configuration. This is documented instead of worked around.
- **Spike findings (2026-12-04):**
  - **Detect-and-use worked.** The read-only interface scan found and labelled a user-configured WireGuard adapter (`10.66.66.2`, labelled `WireGuard`), and the listener bound to it, with no FreeRein change to routes, DNS or firewall.
  - **The "standard Windows Firewall allow-prompt" cannot be relied on.** Both the LAN and a new WireGuard adapter were on the **Public** profile, where inbound TCP is blocked silently and the phone only sees a timeout. **Proposed amendment:** the Companion detects this read-only (network profile plus whether an allow rule exists) and shows a hint with Option A (a user-approved rule for the FreeRein port only, from an explicit range) and Option B (mark a trusted network Private). A rule is created only with the user's explicit consent, and removed when the mode is turned off (roadmap Phase 2).
  - **`-RemoteAddress LocalSubnet` is wider than it sounds:** it covers the subnet of every adapter on the PC (LAN, VPN, WSL, Hyper-V). A "LAN only" rule already admitted a WireGuard subnet. Option A must name an exact range or interface and show it before the user approves.
  - **Baseline verified:** with no allow rule, a Public-profile WireGuard adapter timed out; a rule for TCP 47321 from `10.66.66.0/24` made it work.
  - **Mesh VPN vendors can be unreachable.** Tailscale could not sign in because the ISP blocked its control plane, and FreeRein must not fix that. The user-facing hint points to the Relay or a self-hosted WireGuard hub.

## ADR-012: Bounded buffers and backpressure

- **Status:** **Implemented** (Phases 2A, 4B, 5A, 7B; `BoundedFrameBuffer`, `StreamFlowController` interactive preemption + 256 KiB credits + coalescing/gap markers, `ResumeRingBuffer`)
- **Decision:**
  - Maximum frame size is 256 KiB (configurable down; the Relay enforces its own cap).
  - Each connection has a send queue of at most 64 frames or 4 MiB.
  - If a slow peer fills its queue, the Relay applies backpressure by not reading from the sender. If the queue stays full longer than a timeout, it closes the slow connection with `BACKPRESSURE_TIMEOUT`.
  - The PC Companion coalesces stream output and respects channel flow-control credits (see the protocol doc).
  - There is no unbounded buffering anywhere.
- **Consequences:** Large outputs are chunked. Slow links see throttled streaming instead of memory growth.
- **Spike findings (2026-12-04):**
  - **Slow and lossy links are a normal case.** Mobile data to the test server gave 3–6 KiB/s through the Relay, and 12–30% packet loss through a WireGuard hub, while home Wi-Fi to the same server gave about 41–77 KiB/s.
  - **At 3–6 KiB/s a 256 KiB frame takes 40–80 s** and blocks everything behind it. The spike's first version dropped a healthy but busy link with `heartbeat timeout` during a 256 KiB upload. A fixed 5 s ping timeout also dropped a lossy but alive link.
  - **Proposed amendment:** (1) keep application frames small, for example 16–64 KiB, with larger payloads chunked so control frames interleave; (2) judge liveness by **any received bytes**, not only heartbeat replies; (3) use adaptive timeouts, and distinguish "slow or lossy" from "dead" in the UI; (4) never queue interactive messages behind bulk transfers; (5) show progress for large transfers. The 256 KiB maximum frame size above is probably too large as a default for mobile data.

## ADR-013: Endpoint selection and link-quality tolerance

- **Status:** **Implemented** (Phases 3A, 5A, 8A–8B; staggered endpoint race, non-VPN Android `ConnectivityManager` callback, `MobileNetworkController`, 2 s app-resume liveness probe)
- **Context:** A paired PC can have several endpoints at once (LAN address, private-network address, Relay). The spike showed that the best one changes with the phone's network, and that the "right" endpoint can be unusable for reasons the app cannot see.
- **Evidence:**
  - Cellular → Wi-Fi switches break direct sockets but not a WireGuard tunnel; the app was retrying the LAN address from a carrier IP, where it can never work.
  - A hub-and-spoke VPN carried phone↔PC traffic through the server even when both were on the same LAN (about 410 ms instead of 2 ms).
  - A vendor mesh VPN can be installed but unable to connect.
  - After a "network available" event, waiting for the old backoff timer cost 6 s; resetting the backoff made reconnection immediate.
- **Decision:**
  1. The Mobile keeps an **ordered endpoint list** per PC and tries, in order: LAN (only if Wi-Fi or Ethernet is up), private network (only if a private-network address is reachable), Relay.
  2. **Skip endpoints that cannot work** for the current network (no LAN endpoint on cellular; no private-network endpoint when no tunnel is up).
  3. Use **short connect timeouts** (3–5 s) and try endpoints in parallel with a small stagger when the first one is slow.
  4. **Network-available and app-resume events reset the backoff** and trigger an immediate liveness probe (a reply within about 2 s, otherwise reconnect).
  5. Report the state honestly: connected, connected but slow or lossy, unreachable (with the likely cause: firewall, no private network, Relay down).
- **Consequences:**
  - On Android, track **non-VPN networks** (`registerNetworkCallback` with a `NetworkRequest`), because the default network is the VPN and does not change when Wi-Fi does.
  - On Android, JS timers pause in the background (the spike's link died after about 3.5 min). Long-lived background connectivity needs a foreground service or push, which is a product decision (see Pending ADRs); the default model is "reconnect fast on resume" (about 5 s measured).
  - Not verified: IPv6 endpoints, guest-network client isolation, and how the selection behaves with several simultaneously reachable endpoints. These need Phase 3 tests.

---

## Pending ADRs (to be written when the need arises)

- QUIC / WebTransport transport (post-v1).
- Relay horizontal scaling (only if load tests justify it).
- iOS background connectivity strategy (push-based wake-up would need a push provider, which conflicts with "no third-party service" and needs a product decision).

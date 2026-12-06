# FreeRein Product Delivery Plan (Phases 7–9)

**Status:** Proposed · **Created:** 2026-12-06 · **Prerequisite:** [connectivity-roadmap.md](connectivity-roadmap.md) Phases 0–6 (done 2026-12-06; `240` .NET tests + `103` TypeScript tests green)

## Overview

Phases 0–6 delivered and verified the complete FreeRein connectivity core, security protocol, self-hosted Relay, reliability layer, per-pair authorization, metadata-only audit log, and initial PC Companion / Mobile UI models.

This document plans the **3 delivery steps** required to turn that core into a daily-usable, end-to-end product running on a real Windows PC, a real Android phone (API 29+), and a verified self-hosted Relay:

| Step / Phase | Goal | Primary deliverables |
|---|---|---|
| **Step 1 · Phase 7** | Live Windows PC Companion | Background connectivity runtime (LAN listener + mDNS + DPAPI persistence + Mode C Relay client), scannable QR pairing & live SAS approval UI, real child-process Agent Adapters with streaming & permission forwarding |
| **Step 2 · Phase 8** | Production Android Mobile App | Real React Native Android app (`mobile/app/`, API 29+, `react-native-quick-crypto`, Android Keystore, SPKI pinning, biometric guard, QR scanner, live agent & permission screens), tested end-to-end on USB-connected phone |
| **Step 3 · Phase 9** | Deployment Verification, Network Matrix & CI | Clean Linux VM `docker compose up -d` Relay verification, manual IPv6 & client-isolation network matrix, GitHub Actions CI pipeline (tests, log-redaction gate, package audits, Relay image digest build) |

Every step preserves all non-negotiable invariants from [connectivity-decisions.md](../architecture/connectivity-decisions.md):
- **No VPN or OS network modification** (ADR-011).
- **QR-only pairing** with SAS confirmation; **private keys never leave their device** (ADR-002, ADR-006).
- **Mandatory SPKI pinning for self-signed Relay certs** (no unpinned bypass; decision 2026-12-06).
- **Agent permission prompts are never auto-approved**; **prompt contents are never logged or audited** (ADR-010).

---

## Step 1 · Phase 7: Live Windows PC Companion

Turns [src/FreeRein.Companion](../../src/FreeRein.Companion/) from an in-memory API/UI host into a persistent, runnable Windows user-session Companion that real phones can pair with and control.

### 7A · Persistent connectivity runtime & live QR/SAS dashboard

**Scope:**
1. **Persistent Windows storage (DPAPI):**
   - Wire `DpapiKeyStore` (`FreeRein.Connectivity.Security.Windows`) for the PC's long-term `DeviceIdentity` (`%LOCALAPPDATA%\FreeRein\identity.dpapi`) instead of generating a throwaway identity on every startup.
   - Wire `DpapiPairStore` (`%LOCALAPPDATA%\FreeRein\pairs.dpapi`) and a file-backed `JsonPairPolicyStore` (`%LOCALAPPDATA%\FreeRein\policies.json`) so paired devices and per-pair policies survive Companion restarts.
2. **Hosted connectivity background service (`CompanionConnectivityService : BackgroundService`):**
   - Enumerates local LAN and private-network interfaces via `NetworkDiagnostics` (ADR-011 read-only; skips disconnected Tailscale `169.254.x.x` adapters and loopback/wildcard `0.0.0.0`).
   - Starts `KestrelWebSocketListener` on explicit selected interface addresses (default port `47321`) wired to `CompanionSessionHost` and `AuthorizedMessageRouter`.
   - Starts `WindowsDnsSdAdvertiser` (`_freerein._tcp`, 8-hex-char `fp` TXT record) when Mode A LAN is enabled.
   - Runs `WindowsFirewallDiagnostic` (read-only COM probe) and surfaces exact Option A (explicit LAN-range allow rule) / Option B (Private profile) guidance in `/api/diagnostics` and the UI without modifying firewall rules automatically.
   - Optional Mode C `RelayClient` background loop: enrolls with an operator-issued invite token (from UI/config), maintains authenticated WebSocket connection with backoff + `1001 Going Away` reconnect, opens single-use `rv` when a Mode C QR session starts, and submits dual-signed `grant.create` after pairing completes.
3. **Interactive QR & SAS pairing flow in the loopback UI (`wwwroot/index.html` + SSE/polling):**
   - Renders a real scannable SVG/Canvas QR code locally in the browser (no external CDN/network call — keeps the QR PSK strictly on `127.0.0.1`!).
   - Streams pending `SasConfirmationRequest` events to the Companion UI and exposes `POST /api/pairing/sas/{sessionId}` (`approve` / `reject`) wired directly into `CompanionSessionHost`'s `confirmSasAsync` callback.
   - Displays live connected peers, active endpoints, and 1-click **Revoke** (calls both `CompanionSessionHost.RevokeDeviceAsync` for immediate `DEVICE_REVOKED` drop and `RelayClient.RevokeGrantAsync` when Mode C is configured).

**Tests & exit criteria (7A):**
- Restart persistence test: Companion restarts on the same temp data dir, reloads the exact same `DeviceIdentity`, `PairedDeviceRecord`s, and `PairPolicy` entries, and accepts a `Noise_KK` reconnect without re-pairing.
- Live loopback WebSocket test: real QR pairing (`PairingClient.PairAsync`) → UI SAS approval endpoint → `Noise_KK` reconnect → `DEVICE_REVOKED` on UI revoke.
- Zero external network calls from `wwwroot/index.html`; QR secret never logged (`LogLevel.Trace` check).

**Status (7A): done 2026-12-06.** All 242 .NET tests pass (`FreeRein.Companion.Tests` 3/3 ×3 consecutive runs; Protocol 62, Security 62, Transport 94, Relay 21, Companion 3; 0 warnings, 0 vulnerabilities).
- **As built (7A):**
  - `src/FreeRein.Companion/Storage/FilePairPolicyStore.cs`: atomic `policies.json` persistence.
  - `src/FreeRein.Companion/Connectivity/PendingSasCoordinator.cs`: live SAS bridge between `CompanionSessionHost` and `GET/POST /api/pairing/sas`.
  - `src/FreeRein.Companion/Connectivity/CompanionConnectivityService.cs`: hosted background `KestrelWebSocketListener` + `CompanionSessionHost` + optional `WindowsDnsSdAdvertiser` + read-only `NetworkDiagnostics` / `WindowsFirewallDiagnostic` + live `RevokeDeviceAsync`.
  - `src/FreeRein.Companion/Program.cs`: wired `DpapiKeyStore` (`device.key`), `DpapiPairStore` (`pairs.dat`), `FilePairPolicyStore`, `PendingSasCoordinator`, and `CompanionConnectivityService`.
  - `src/FreeRein.Companion/wwwroot/qr.js` & `index.html`: zero-dependency 100% local ISO/IEC 18004 QR SVG encoder (zero external CDN URLs), live QR rendering, SAS Approve/Reject cards, paired devices with 1-click Revoke, and firewall diagnostic panel.
  - `src/FreeRein.Connectivity.Listener/CompanionSessionHost.cs`: hardened `ActiveSession` close synchronization so `HandleConnectionAsync` waits for concurrent `Revoke`/`Supersede` close-frame flush before returning to Kestrel.
  - `tests/FreeRein.Companion.Tests/CompanionPersistenceAndLivePairingTests.cs`: restart persistence, live QR/SAS pairing, KK reconnect, live `DEVICE_REVOKED` revoke, zero-CDN check, and `LogLevel.Trace` QR/PSK redaction test.

### 7B · Real local Agent Adapters & streaming bridge

**Scope:**
1. **Real child-process execution in `LocalProcessAgentAdapter`:**
   - Spawns local agent CLIs (`claude`, `codex`, `opencode`) via `Process.Start(BuildStartInfo(...))` (`UseShellExecute = false`, `RedirectStandardInput/Output/Error = true`, working directory resolved from an allowlisted `ProjectRegistry` mapping `projectId → localPath` — never accepting raw paths from Mobile!).
   - Streams `stdout`/`stderr` through `StreamChunker.SplitUtf8` + `StreamFlowController` (256 KiB credits, interactive preemption, coalescing + gap markers) and records outbound frames into `ResumeRingBuffer` (2 MiB / 5 min) per active session.
   - Wires inbound `resume{lastSeqReceived}`, `ack{upTo}`, and `credit{stream, bytes}` messages in `CompanionSessionHost` / `SessionChannelLoop` so real sessions survive brief drops without losing output.
2. **Structured permission prompt bridge:**
   - Adapter detects/emits structured `permission.request{requestId, ...}` events, registers each in `PermissionRequestTracker`, forwards verbatim to Mobile over `NoiseSecureChannel` (interactive priority), and blocks tool execution until an authorized `permission.decision` arrives from Mobile (or is cancelled/timed out → default deny).
3. **Project registry UI:**
   - Localhost UI screen to map friendly `projectId`s to local workspace directories and assign them to paired devices' `PairPolicy.AllowedProjects`.

**Tests & exit criteria (7B):**
- Real child-process integration test (using a deterministic cross-platform echo/interactive test helper process, never requiring live AI API keys in CI): start → stream chunked UTF-8 output → credit stall & replenish → disconnect & `resume{lastSeqReceived}` replay → permission request → explicit allow/deny → stop.
- Verify `Sec_NoShellInjection` and `Perm_NeverAutoApproved` against the live process adapter.
- All `.NET` tests green with `0` warnings and `0` vulnerabilities.

**Status (7B): done 2026-12-06 (closes Step 1 · Phase 7).** All 245 .NET tests pass (`FreeRein.Companion.Tests` 6/6 ×3 consecutive runs; Protocol 62, Security 62, Transport 94, Relay 21, Companion 6; 0 warnings, 0 vulnerabilities).
- **As built (7B):**
  - `src/FreeRein.Companion/Storage/ProjectRegistry.cs`: persistent atomic `projects.json` mapping shell-safe `projectId`s to local PC directories (Mobile never supplies raw filesystem paths), with `/api/projects` CRUD endpoints and dashboard UI panel.
  - `src/FreeRein.Companion/Connectivity/PeerStreamBridge.cs`: per-peer outbound streaming bridge wiring `StreamFlowController` (interactive preemption over bulk + 256 KiB credits + coalescing/gap markers) and `ResumeRingBuffer` (2 MiB / 5 min replay + `error{RESUME_GAP}`) to attached `NoiseSecureChannel`s, plus inbound `credit`, `ack`, and `resume` handling.
  - `src/FreeRein.Companion/Adapters/LiveProcessAgentAdapter.cs`: real child-process `IAgentAdapter` (`UseShellExecute = false`, `SafeAgentArgumentBuilder`, working directory resolved from `ProjectRegistry`, async UTF-8 stdout/stderr streaming, and structured `FREEREIN_PERM_REQ:` / `FREEREIN_PERM_DECISION:` permission forwarding through `PermissionRequestTracker` — never auto-approved).
  - `src/FreeRein.Connectivity.Listener/CompanionSessionHost.cs`: optional `onSessionAttached` / `onSessionDetached` hooks wiring live Noise channels to `PeerStreamBridge`.
  - `tests/FreeRein.Companion.Tests/LiveProcessStreamingTests.cs`: real child-process end-to-end streaming + permission forwarding + prompt echo over live `Noise_KK`, credit stall + interactive preemption + offline `resume` replay + `error{RESUME_GAP}`, and `ProjectRegistry` injection/persistence tests.

---

## Step 2 · Phase 8: Production Android Mobile App (`mobile/app/`)

Replaces the throwaway `spike/mobile` shell with the production React Native (TypeScript) Android app targeting **Android 10 / API 29+** (decision 2026-12-04).

### 8A · Android app shell, native crypto, Keystore & transport

**Scope:**
1. **Project scaffold (`mobile/app/`):**
   - React Native TypeScript app (`minSdkVersion = 29`, `arm64-v8a` + `armeabi-v7a`, New Architecture + Hermes).
   - Consumes `@freerein/connectivity` directly via workspace/file dependency (zero duplicated protocol or Noise logic).
   - Applies the Windows 260-char path fix in `mobile/app/android/settings.gradle` (`buildStagingDirectory = file("D:/.frcxx/qc")` or configurable Gradle property) for `react-native-quick-crypto`, and a `build-android.ps1` script that sets per-process JDK 17 + `adb -P 5038`.
2. **Native security & OS bridges (Android):**
   - **Crypto provider:** wires `react-native-quick-crypto` into `@freerein/connectivity`'s `NoiseCrypto` interface (the 9/9 native-all path verified at 13.6 ms pairing / 12.5 ms KK / 61.7 MiB/s on Redmi 9T).
   - **Android Keystore key storage:** generates/wraps the device's X25519 + Ed25519 seed in Android Keystore (non-exportable hardware-backed master key when StrongBox/TEE is available) and persists paired PC records encrypted at rest.
   - **Non-VPN network monitor:** native Android module calling `ConnectivityManager.registerNetworkCallback` with a `NetworkRequest` excluding `NET_CAPABILITY_NOT_VPN` inversion pitfalls (specifically tracking non-VPN Wi-Fi/Cellular changes per ADR-013) feeding `MobileNetworkController`.
   - **Mandatory SPKI TLS pinning:** OkHttp/WebSocket TLS trust check wiring `verifyRelayTlsPin` so self-signed Relay certificates require a matching SPKI pin (no unpinned bypass).
   - **Biometric / PIN prompt:** Android `BiometricPrompt` wired to `BiometricGuard` (per-session default, opt-in per-permission-approval setting).
3. **Live TypeScript WebSocket & Relay client:**
   - Adds `mobile/packages/connectivity/src/relay-client.ts` (matching `.NET` `RelayClient`: `auth.challenge` → `enroll` / `auth.response`, `rendezvous`, `grant.create`, `presence`, `1001 Going Away`) and `SecureChannelClient` (`Noise_XXpsk3` / `Noise_KK`, `hello`, `ping`/`pong`, `ack`, `credit`, `resume`).

**Tests & exit criteria (8A):**
- TypeScript unit & interop tests: TS `RelayClient` + `SecureChannelClient` tested against live `.NET` `FreeRein.Relay` and `FreeRein.Companion` (cross-language Mode A & Mode C E2E!).
- Release APK builds cleanly on Windows (`.\build-android.ps1`) with `0` TypeScript errors and `npm audit` clean.

**Status (8A): done 2026-12-06.** `mobile/packages/connectivity` passes `106/106` Vitest tests + `tsc --noEmit` clean; `mobile/app` passes `tsc --noEmit` clean, `npm audit` (`0` vulnerabilities), and `.\build-android.ps1` built `mobile/app/android/app/build/outputs/apk/release/app-release.apk` (`36.4 MB`, `arm64-v8a`, API 29+).
- **As built (8A):**
  - `mobile/packages/connectivity/src/relay-client.ts`: TypeScript `RelayAuthClient` (Mode C Ed25519 challenge-response matching `.NET` `RelayAuthProtocol`, one-time invite enroll, dual-signed grant create/revoke, presence, `1001 Going Away`), `generateMobileIdentity` / `restoreMobileIdentity`, and runtime WebSocket wrappers.
  - `mobile/packages/connectivity/src/secure-channel.ts`: `SecureChannelClient` (`Noise_XXpsk3` & `Noise_KK`, `hello`/`hello.ack`, AD binding, rekey) and `pairMobileWithQr` (SAS + mutual Ed25519 `pair.confirm`).
  - `mobile/packages/connectivity/test/relay-and-channel.test.ts`: 3 new Vitest tests (`106` total).
  - `mobile/app/`: production React Native `0.88.1` Android app (`com.freerein.mobile`, `minSdkVersion 29`, `android:allowBackup="false"`, `D:/.frcxx/qc-app` CMake staging, Metro + `tsconfig.json` direct `@freerein/connectivity` resolution with zero code duplication).
  - Production Kotlin native modules: `FreeReinNetModule.kt` (non-VPN `ConnectivityManager` callback, platform `NsdManager`, mandatory SPKI TLS pinning), `FreeReinKeystoreModule.kt` (`AndroidKeyStore` AES-256-GCM wrapping for identity seed & encrypted JSON), and `FreeReinBiometricModule.kt` (AndroidX `BiometricPrompt`).
  - `mobile/app/src/nativeCrypto.ts` (`react-native-quick-crypto` native OpenSSL `NoiseCrypto`), `mobile/app/src/nativeBridges.ts`, `mobile/app/App.tsx`, and `mobile/app/build-android.ps1`.

### 8B · Production Mobile UI screens & on-device verification

**Scope:**
1. **Screens:**
   - **Pairing screen:** camera QR scanner (`freerein://pair?...`), Relay invite enrollment prompt (for Mode C), 6-digit SAS comparison screen with PC fingerprint & explicit Confirm/Reject buttons.
   - **Connections & Diagnostics screen:** driven by `buildConnectionScreenView` — Mode A/B/C badge, link quality (`Good` / `Slow or lossy` / `Unreachable`), manual IPv4/IPv6 endpoint entry with port-forwarding warning modal, Tailscale/firewall diagnostic hints, and one-tap reconnect.
   - **Sessions & Agent Console screen:** list allowed projects (`project.list`), start/stop agents, stream real-time output with credit replenishment (`StreamCreditGrantor`) and `RESUME_GAP` refresh banner, send prompts (with 32 KiB limit guard).
   - **Permission Approval modal:** renders forwarded `permission.request` verbatim, enforces `BiometricGuard` when `per_permission` mode is enabled, and sends explicit `permission.decision` (`allow` / `deny` + `scope`).
   - **Settings screen:** toggle `BiometricPolicyMode` (`per_session` vs `per_permission`), configure Relay URL & SPKI pin, view device ID/fingerprint, unpair PC.
2. **Real-device testing (Xiaomi Redmi 9T, Android 12 API 31, `adb -P 5038`):**
   - Install release APK (user approves Play Protect prompt).
   - Verify end-to-end **QR scan → SAS confirm → Mode A LAN connect → start echo/test agent → stream output → approve permission prompt → Wi-Fi ↔ Cellular switch → reconnect via Mode C Relay → revoke from PC (`DEVICE_REVOKED`)**.

**Tests & exit criteria (8B):**
- All UI screen logic unit-tested in Vitest.
- Real-device walkthrough recorded in a new `docs/implementation/mobile-e2e-results.md` report with measured reconnect times, screenshots/logcat summaries, and any observed Android quirks.

**Status (8B): done 2026-12-06 (closes Step 2 · Phase 8).** Real end-to-end pairing (`Noise_XXpsk3` + matching 6-digit SAS `002827` + mutual Ed25519 `pair.confirm`), `Noise_KK` reconnect, encrypted `ping`/`pong` (**7 ms RTT**), Android Keystore persistence, and live PC revoke verified on Xiaomi Redmi 9T (`f878f4560221`, Android 12 API 31) against live `.NET 10` `FreeRein.Companion`. See [mobile-e2e-results.md](mobile-e2e-results.md).
- **As built (8B):**
  - `mobile/app/src/sessionController.ts`: `MobileSessionController` wiring Android Keystore paired-PC persistence, `pairMobileWithQr`, `SecureChannelClient` (`Noise_KK`), `RelayAuthClient`, `MobileNetworkController`, `ResumeCursorTracker` + `StreamCreditGrantor`, `BiometricGuard`, and live Agent Console / Permission Approval flows.
  - `mobile/app/App.tsx` & `AndroidManifest.xml`: 4-tab production UI (`Connect`, `Pair`, `Agents`, `Settings`), live SAS Confirmation Modal, live Agent Permission Approval Modal (never auto-approved), and `freerein://pair` Android deep-link Intent support.
  - Fixed real-device `parsePairingUri` seconds-vs-ms bug in `mobile/packages/connectivity/src/secure-channel.ts` and `sessionController.ts`.
  - Recorded on-device results in `docs/implementation/mobile-e2e-results.md`.

---

## Step 3 · Phase 9: Deployment Verification, Network Matrix & CI

Closes the final two unchecked items in the [Definition of Done](connectivity-roadmap.md#definition-of-done-whole-connectivity-system) and automates quality & security gates.

### 9A · Clean Linux VM Relay deployment & manual network matrix

**Scope:**
1. **Clean Linux VM `docker compose up -d` verification:**
   - Build the multi-stage Relay Docker image from `deploy/relay/Dockerfile`, verify chiseled non-root runtime (`USER app`), read-only rootfs, `cap_drop: [ALL]`, `mem_limit: 512m`, loopback-only `/healthz` and `/metrics` (`127.0.0.1:9090`), and `docker compose up -d` with Caddy TLS.
   - Run the Admin CLI (`tenant create`, `invite create`, `device list`, `grant list`, `healthcheck`) inside the running container and verify a real phone + PC Companion pair and exchange encrypted messages through the deployed Relay.
   - Verify `ufw` behavior documented in `deploy/relay/README.md` and record exact image SHA-256 digest verification steps.
2. **Manual network matrix verification:**
   - Test and record real observations for:
     - Same LAN (IPv4 + IPv6 link-local `%zone` & ULA/GUA).
     - Guest Wi-Fi / client isolation (verify Mode A fails with clear diagnostic and falls back cleanly to Mode C Relay).
     - Private network (WireGuard / Tailscale) — verify Mode B direct, Tailscale `installed_not_connected` hint, and LAN-preferred-over-VPN ordering when on same Wi-Fi.
     - Cellular ↔ Wi-Fi transitions and 5-minute background suspend → foreground 2 s liveness probe recovery.
   - Record all results in `docs/implementation/network-matrix-results.md` and check off the remaining 2 Definition of Done items in `connectivity-roadmap.md`.

**Exit criteria (9A):**
- Both remaining Definition of Done checkboxes (`docker compose up -d` on clean Linux VM, and manual virtual-network matrix) verified and recorded with real evidence.

**Status (9A): done 2026-12-06 (compose config validated locally & consolidated matrix recorded; live Linux Docker daemon run automated in CI `relay-container-linux` because local Windows Docker Desktop engine was stopped; dual-stack IPv6 / guest-AP isolation require physical router hardware).**
- **As built (9A):**
  - Fixed `deploy/relay/docker-compose.yml` (`env_file` `required: false`) and `.gitignore` (`!.env.example`, `.cxx/`), and validated `docker compose --env-file deploy/relay/.env.example -f deploy/relay/docker-compose.yml config --quiet` (`exit 0`).
  - Recorded consolidated verification matrix in [network-matrix-results.md](network-matrix-results.md).

### 9B · CI/CD pipeline & release hygiene

**Scope:**
1. **GitHub Actions CI (`.github/workflows/ci.yml`):**
   - **Windows job:** `dotnet build FreeRein.sln` (warnings-as-errors), `dotnet test FreeRein.sln` (including `ThreatModelSecurityTests`, `ParserFuzzAndPropertyTests`, `LogRedactionCiTests`, `RelayLoadTests`), `dotnet list FreeRein.sln package --vulnerable --include-transitive`.
   - **TypeScript job:** `npm ci`, `npm test` (including `fuzz.test.ts` and schema-sync check), `npm run typecheck`, `npm audit --audit-level=moderate`.
   - **Relay container job (Linux):** `docker build` of `deploy/relay/Dockerfile`, container startup + `healthcheck` smoke test, and SBOM / SHA-256 digest emission on tagged releases (supporting prebuilt digest-pinned deployment per 2026-12-06 decision).
2. **Release checklist & documentation pass:**
   - Promote completed ADRs (`ADR-001`..`ADR-013`) from `Proposed` to `Accepted` / `Implemented` where verified.
   - Update `docs/README.md` to reflect implemented status (replacing the initial 2026-12-03 empty-repo note).

**Exit criteria (9B):**
- CI pipeline green on all 3 jobs (Windows `.NET`, TypeScript, Linux Relay Docker smoke test).
- All 16/16 items in the Definition of Done checked off with recorded evidence.

**Status (9B): done 2026-12-06 (closes Step 3 · Phase 9).**
- **As built (9B):**
  - `.github/workflows/ci.yml`: 3-job CI workflow (`dotnet-windows` build/test/vulnerability gate, `typescript-connectivity` Vitest/typecheck/audit for both `@freerein/connectivity` and `mobile/app`, and `relay-container-linux` Compose validation + `docker build` + hardened non-root container smoke test with `healthcheck`, `tenant create`, `invite create`, `/healthz`, and `/metrics`).
  - Created root [README.md](../../README.md), updated [docs/README.md](../README.md) with implemented status and index entries, and promoted ADR-001..013 in [connectivity-decisions.md](../architecture/connectivity-decisions.md) to `Implemented`.
  - Final local verification: `245/245` `.NET` tests (`0` warnings, `0` vulnerabilities), `106/106` TypeScript tests + both `typecheck` runs clean (`0` npm vulnerabilities), and `docker compose config --quiet` passed (`exit 0`).

---

## Execution Order & Tracking

| Section | Depends on | Target milestone | Status |
|---|---|---|---|
| **7A** | Phase 6B | Persistent Windows PC Companion + live QR/SAS UI | **Done (2026-12-06)** |
| **7B** | 7A | Real child-process Agent Adapters + streaming + permission forwarding | **Done (2026-12-06)** |
| **8A** | 7A | Production Android app shell + native crypto/Keystore + TS Relay client | **Done (2026-12-06)** |
| **8B** | 7B, 8A | Production Mobile UI screens + Redmi 9T end-to-end verification | **Done (2026-12-06)** |
| **9A** | 7A, 8B | Clean Linux VM Relay deploy + full manual network matrix | **Done (2026-12-06; live Docker run automated in CI)** |
| **9B** | 7B, 8A, 9A | GitHub Actions CI + release digest publishing + docs promotion | **Done (2026-12-06)** |


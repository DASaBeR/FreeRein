# FreeRein

FreeRein is a self-hosted, privacy-first platform for controlling AI coding agents (Claude Code, Codex, OpenCode, and others) running on your own PC from an Android mobile app.

## Architecture & Security Highlights

- **End-to-End Encrypted (Noise Protocol Framework):** `Noise_XXpsk3_25519_ChaChaPoly_SHA256` for QR-only pairing with 6-digit SAS confirmation and mutual Ed25519 `PairStatement` signing; `Noise_KK_25519_ChaChaPoly_SHA256` for reconnects.
- **Three Connection Modes (Zero VPN Modification, ADR-011):**
  - **Mode A (LAN Direct):** Kestrel WebSocket listener + Windows DNS-SD (`_freerein._tcp`) + read-only Windows Firewall diagnostics.
  - **Mode B (Existing Private Network):** Works over user-managed WireGuard/Tailscale tunnels with multi-address & scoped IPv6 racing.
  - **Mode C (Self-Hosted Relay):** Optional ASP.NET Core Relay (`FreeRein.Relay`) forwarding encrypted frames only — Ed25519 challenge-response auth, atomic one-time hashed invites, strict tenant isolation, dual-signed pair grants, per-device rate limits, and mandatory SPKI TLS pinning for self-signed Relay certificates.
- **Device-Local Keys:** Windows DPAPI (`CurrentUser`) on the PC (`DpapiKeyStore`, `DpapiPairStore`); Android Keystore (`AES-256-GCM`) + native OpenSSL (`react-native-quick-crypto`) on Android (`minSdkVersion 29`).
- **Least-Privilege Execution & Metadata-Only Audit (ADR-010):** Per-pair `PairPolicy`, allowlisted `ProjectRegistry` (Mobile never supplies raw filesystem paths), `SafeAgentArgumentBuilder` (`UseShellExecute = false`), `PermissionRequestTracker` (never auto-approved), and local append-only JSONL audit logging (prompt contents never recorded).

## Repository Layout

```text
FreeRein.sln                             .NET 10 solution (warnings as errors)
src/
  FreeRein.Connectivity.Protocol/        Outer frame & inner message codecs, v1 schema, version negotiation
  FreeRein.Connectivity.Abstractions/    Transport, security, relay, policy, and audit contracts
  FreeRein.Connectivity.Security/        Noise XXpsk3/KK, DeviceIdentity, PairStatement, RelayAuthProtocol
  FreeRein.Connectivity.Security.Windows/ DPAPI key store & pair store
  FreeRein.Connectivity.Transport/       WebSocket transport, NoiseSecureChannel, RelayClient, reliability, flow control, policy & audit
  FreeRein.Connectivity.Listener/        Kestrel WebSocket listener, PreHandshakeGate, CompanionSessionHost
  FreeRein.Connectivity.Windows/         Windows DNS-SD, firewall diagnostics, network diagnostics
  FreeRein.Relay/                        Self-hosted Mode C Relay service + Admin CLI
  FreeRein.Companion/                    User-session PC Companion host + localhost dashboard UI (127.0.0.1)
mobile/
  packages/connectivity/                 Shared TypeScript protocol, Noise, Relay client, network controller, UI models (Vitest)
  app/                                   Production React Native Android app (com.freerein.mobile, API 29+)
deploy/relay/                            Dockerfile (chiseled non-root), docker-compose.yml, Caddyfile, deployment docs
docs/                                    Architecture, ADRs, threat model, protocol spec, roadmaps, and test reports
tests/                                   Unit, integration, interop vectors, fuzzing, log-redaction CI, and load tests
```

## Quick Start (PowerShell on Windows)

### 1. Build & Test `.NET 10`
```powershell
dotnet build FreeRein.sln
dotnet test FreeRein.sln
dotnet list FreeRein.sln package --vulnerable --include-transitive
```

### 2. Run the PC Companion (localhost UI on `http://127.0.0.1:47322`)
```powershell
dotnet run --project src\FreeRein.Companion\FreeRein.Companion.csproj
```

### 3. Test TypeScript Connectivity Package
```powershell
cd mobile\packages\connectivity
npm ci
npm test
npm run typecheck
```

### 4. Build Production Android APK (API 29+)
```powershell
cd mobile\app
npm ci
npm run typecheck
.\build-android.ps1           # outputs android\app\build\outputs\apk\release\app-release.apk
.\build-android.ps1 -Install  # build & install to USB-connected Android device (adb -P 5038)
```

### 5. Deploy Self-Hosted Relay (Docker Compose)
See [deploy/relay/README.md](deploy/relay/README.md) and [docs/deployment/self-hosted-relay.md](docs/deployment/self-hosted-relay.md).

## Documentation

Start with [docs/README.md](docs/README.md), [docs/implementation/connectivity-roadmap.md](docs/implementation/connectivity-roadmap.md), and [docs/implementation/product-delivery-plan.md](docs/implementation/product-delivery-plan.md).


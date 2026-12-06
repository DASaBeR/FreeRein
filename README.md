<div align="center">

<p>
  <img src="docs/assets/brand/github/github-banner.png" alt="FreeRein — Your AI Agents. Anywhere. Under Your Control." width="100%" />
</p>

# FreeRein

**Self-hosted, end-to-end encrypted mobile remote control for AI coding agents running on your PC.**

Monitor live agent runs, approve or deny tool permissions from anywhere, and send follow-up prompts to **Claude Code**, **Codex**, **OpenCode**, and local CLI agents on your Windows PC from your Android phone — without handing your code, prompts, or keys to any third-party cloud.

[![FreeRein CI](https://github.com/DASaBeR/FreeRein/actions/workflows/ci.yml/badge.svg)](https://github.com/DASaBeR/FreeRein/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4)
![Android API 29+](https://img.shields.io/badge/Android-API%2029%2B-3DDC84)
![React Native 0.88](https://img.shields.io/badge/React%20Native-0.88-61DAFB)
![Noise Protocol](https://img.shields.io/badge/Crypto-Noise%20XXpsk3%20%2F%20KK-black)

</div>

---

## Why FreeRein?

AI coding agents run best directly on your own workstation, inside your real Git repositories, toolchains, and terminals. Stepping away from your desk shouldn't force you to choose between pausing an agent or exposing your machine through a hosted SaaS tunnel.

**FreeRein gives you full control from your pocket while keeping your workstation sovereign:**

- **Zero third-party cloud dependency** — runs entirely between your Android phone, your Windows PC, and (optionally) a container you host yourself.
- **No VPN tampering** — never modifies your OS network stack, routing tables, or firewall automatically.
- **Never auto-approves permissions** — file edits and shell commands wait for an explicit **Allow** or **Deny** tap from your phone.
- **Zero prompt logging** — audit logs record only operational metadata; your prompts, code snippets, and secrets stay private.

---

## How It Works

```mermaid
flowchart LR
    Mobile["Android App (API 29+)<br/>React Native + Kotlin + Android Keystore"]
    PC["Windows PC Companion (.NET 10)<br/>Kestrel WebSocket + DPAPI + Dashboard"]
    Agents["Local AI Agents<br/>Claude Code · Codex · OpenCode"]

    Mobile <-->|"Mode A: LAN Direct<br/>mDNS (_freerein._tcp)"| PC
    Mobile <-->|"Mode B: Private Network<br/>Tailscale / WireGuard"| PC
    Mobile <-.->|"Mode C: Self-Hosted Relay<br/>Encrypted frames only (Blind Relay)"| Relay["FreeRein.Relay Container<br/>SQLite WAL + Rate Limits"]
    Relay <-.->|"Noise_XXpsk3 / Noise_KK E2EE"| PC
    PC <-->|"Allowlisted ProjectRegistry<br/>No shell execution"| Agents
```

### Three Connectivity Modes

| Mode | When to Use | How It Connects |
|---|---|---|
| **Mode A — LAN Direct** | Phone & PC on the same Wi-Fi / home network | Kestrel WebSocket listener (`:47321`) + Windows DNS-SD (`_freerein._tcp`) + read-only Windows Firewall diagnostics |
| **Mode B — Private Network** | Already using Tailscale or WireGuard | Connects directly across your existing VPN tunnel using multi-address & scoped IPv6 racing without modifying VPN config |
| **Mode C — Self-Hosted Relay** | Away from home / behind NAT or cellular | Optional chiseled Docker container (`FreeRein.Relay`) you host on your own VPS — sees **only encrypted Noise frames**, never plaintext |

---

## Security & Architecture Highlights

- **Noise Protocol End-to-End Encryption:**
  - **QR Pairing:** `Noise_XXpsk3_25519_ChaChaPoly_SHA256` with a local-only single-use QR pre-shared key, a 6-digit **Short Authentication String (SAS)** verified on both screens, and mutual Ed25519 `PairStatement` signatures.
  - **Fast Reconnects:** `Noise_KK_25519_ChaChaPoly_SHA256` mutual authentication with explicit cipher rekeying and zero plaintext fallback.
- **Hardware-Backed Key Storage:**
  - **Windows PC:** Windows DPAPI (`CurrentUser`) protects device identity and pair records (`DpapiKeyStore`, `DpapiPairStore`).
  - **Android Mobile:** Android Keystore (`AES-256-GCM` wrapping) + native OpenSSL (`react-native-quick-crypto`) + optional `BiometricPrompt` gating. Private keys **never leave their device**.
- **Strict Relay Isolation (Mode C):**
  - Ed25519 challenge-response auth, one-time hashed invite tokens, dual-signed pair grants (`Mobile` + `PC`), tenant-isolated routing, per-device token buckets, and **mandatory SPKI TLS pinning** for self-signed Relay certificates.
- **Least-Privilege Agent Execution:**
  - Mobile selects only pre-approved `projectId` aliases from `ProjectRegistry` (never raw filesystem paths).
  - Child processes spawn via `SafeAgentArgumentBuilder` (`UseShellExecute = false`, zero shell interpolation).
  - Structured permission requests (`FREEREIN_PERM_REQ`) are tracked individually and default to **deny** on timeout or disconnect.
- **Resilient Streaming over Flaky Mobile Networks:**
  - Per-stream 256 KiB backpressure credits, interactive preemption for permission prompts, bounded coalescing, and a 2 MiB / 5-minute replay ring buffer (`resume` / `ack`) across seamless Wi-Fi ↔ Cellular switches.

---

## Verification & Real-Device Status

Every layer is verified across automated unit/integration/fuzz/load tests and live Android hardware:

| Component | Status | Verified Coverage |
|---|---|---|
| **`.NET 10` Solution (`FreeRein.sln`)** | Passing | **245 / 245** tests across Protocol (62), Security (62), Transport (94), Relay (21), and Companion (6); **0 warnings**, **0 vulnerable packages** |
| **TypeScript Core (`@freerein/connectivity`)** | Passing | **106 / 106** Vitest tests (`Noise` cross-language vectors, fuzzing, Relay auth, UI state, network switching); **0 audit vulnerabilities** |
| **Live Phone ↔ PC E2E** | Verified | Tested on **Xiaomi Redmi 9T** (Android 12 / API 31) ↔ Windows 11 PC Companion: Keystore persistence, live QR `Noise_XXpsk3` pairing (matching SAS), `Noise_KK` reconnect, **7 ms** encrypted `ping/pong`, and live PC-side revoke ([report](docs/implementation/mobile-e2e-results.md)) |
| **Self-Hosted Relay Container** | CI Verified | Non-root chiseled .NET 10 Docker image validated in `.github/workflows/ci.yml` (`--read-only`, `--cap-drop ALL`, `512m` limit, healthcheck, Admin CLI) |

---

## Quick Start

### Prerequisites

- **Windows 10 / 11** with the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) (for the PC Companion)
- **Node.js 22+**, **JDK 17**, and the **Android SDK (API 29+)** (only needed if building the Android APK from source)
- **Docker** (optional, for hosting the Mode C Relay on a Linux server or VPS)

### 1. Start the Windows PC Companion

```powershell
git clone https://github.com/DASaBeR/FreeRein.git
cd FreeRein
dotnet run --project src\FreeRein.Companion\FreeRein.Companion.csproj
```

Then open **`http://127.0.0.1:47322`** in your browser on the PC:
1. Register an allowed project directory in **Projects** (assigns a safe `projectId`).
2. Start a pairing session to display the **100% local QR code** (no external network requests).
3. Keep the dashboard open to confirm the matching **6-digit SAS** code when your phone pairs.

### 2. Build & Install the Android App

Connect your Android phone (Android 10 / API 29+) via USB with USB Debugging enabled:

```powershell
cd mobile\app
npm ci
npm run typecheck
.\build-android.ps1 -Install
```

- Or run `.\build-android.ps1` without `-Install` to build the standalone APK at `mobile\app\android\app\build\outputs\apk\release\app-release.apk`.
- Open **FreeRein** on your phone (or scan the PC Companion QR code via Android camera/`freerein://pair`), verify the identical **6-digit SAS** on both screens, and tap **Approve**.

> **Note:** `build-android.ps1` accepts `-Jdk`, `-Sdk`, `-AdbPort`, and `-Abi` parameters (defaults: `C:\Program Files\Java\jdk-17`, `D:\Programming\Android\Sdk`, port `5038`, `arm64-v8a`). If building on Windows without a `D:` drive, update `buildStagingDirectory` in [mobile/app/android/settings.gradle](mobile/app/android/settings.gradle) to a short path on an available drive.

### 3. (Optional) Self-Host the Mode C Relay

Deploy the hardened container with Docker Compose and Caddy TLS termination in [deploy/relay/README.md](deploy/relay/README.md) and [docs/deployment/self-hosted-relay.md](docs/deployment/self-hosted-relay.md):

```bash
cd deploy/relay
cp .env.example .env
# Edit .env with your Relay public endpoint & admin settings
docker compose up -d
```

### 4. Run Tests & Security Checks

```powershell
# .NET 10 build, full test suite & NuGet vulnerability check
dotnet build FreeRein.sln
dotnet test FreeRein.sln
dotnet list FreeRein.sln package --vulnerable --include-transitive

# TypeScript connectivity library tests & audit
cd mobile\packages\connectivity
npm ci
npm test
npm run typecheck
npm audit --audit-level=moderate
```

---

## Repository Structure

```text
FreeRein.sln                              .NET 10 solution (warnings treated as errors)
src/
  FreeRein.Connectivity.Protocol/         Outer frame & inner message codecs, v1 schema, negotiation
  FreeRein.Connectivity.Abstractions/     Transport, security, relay, policy, and audit contracts
  FreeRein.Connectivity.Security/         Noise XXpsk3/KK, DeviceIdentity, PairStatement, RelayAuthProtocol
  FreeRein.Connectivity.Security.Windows/ Windows DPAPI key & pair stores
  FreeRein.Connectivity.Transport/        WebSocket transport, NoiseSecureChannel, RelayClient, reliability, policy & audit
  FreeRein.Connectivity.Listener/         Kestrel WebSocket listener, PreHandshakeGate, CompanionSessionHost
  FreeRein.Connectivity.Windows/          Windows DNS-SD, firewall diagnostics, network diagnostics
  FreeRein.Relay/                         Self-hosted Mode C Relay service + Admin CLI
  FreeRein.Companion/                     User-session PC Companion + local dashboard (127.0.0.1:47322)
mobile/
  packages/connectivity/                  Shared TypeScript protocol, Noise, Relay client, network controller, UI models
  app/                                    Production React Native Android app (com.freerein.mobile, API 29+)
deploy/relay/                             Chiseled non-root Dockerfile, docker-compose.yml, Caddyfile, setup guide
docs/                                     Architecture, ADRs, threat model, protocol spec, roadmaps & test reports
tests/                                    Unit, integration, interop vectors, fuzzing, log-redaction CI & load tests
```

---

## Documentation

| Guide | What You'll Find |
|---|---|
| [Documentation Index](docs/README.md) | Full reading order, glossary, and design conventions |
| [Connectivity Overview](docs/architecture/connectivity-overview.md) | System topology, 3 connection modes, and VPN coexistence |
| [Architecture Decisions (ADRs)](docs/architecture/connectivity-decisions.md) | ADR-001 through ADR-013 explaining protocol & crypto trade-offs |
| [Threat Model](docs/security/connectivity-threat-model.md) | Trust boundaries, STRIDE analysis, mitigations, and residual risks |
| [Pairing & Key Management](docs/security/device-pairing-and-key-management.md) | QR pairing, SAS verification, key rotation, and revocation |
| [Protocol Specification](docs/protocol/connectivity-protocol.md) | Wire framing, message envelope, handshakes, and stream flow control |
| [Self-Hosted Relay Guide](docs/deployment/self-hosted-relay.md) | Running your own Mode C Relay on Docker / VPS |
| [Real-Device E2E Results](docs/implementation/mobile-e2e-results.md) | Live Redmi 9T ↔ Windows 11 PC verification report |

---

## Contributing & Security

Contributions, bug reports, and architecture feedback are welcome! Please open an issue or pull request, and keep private keys, pairing URIs, or `.env` files out of any logs or submissions.

## License

Licensed under the [MIT License](LICENSE).

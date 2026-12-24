<div align="center">

<p>
  <img src="docs/assets/brand/github/github-banner.png" alt="FreeRein — Your AI Agents. Anywhere. Under Your Control." width="100%" />
</p>

# FreeRein

**Self-hosted, end-to-end encrypted mobile remote control for AI coding agents running on your PC.**

Monitor live agent runs, approve or deny tool permissions from anywhere, and send follow-up prompts to the coding agents on your Windows PC from your Android phone (live today: **Google Antigravity**; **Claude Code**, **Codex**, and **OpenCode** adapters are planned) — without handing your code, prompts, or keys to any third-party cloud.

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
| **`.NET 10` Solution (`FreeRein.sln`)** | Passing | **253 / 253** tests across Protocol (62), Security (62), Transport (94), Relay (21), and Companion (14); **0 warnings**, **0 vulnerable packages** |
| **TypeScript Core (`@freerein/connectivity`)** | Passing | **117 / 117** Vitest tests (`Noise` cross-language vectors, fuzzing, Relay auth, UI state, network switching); **0 audit vulnerabilities** |
| **Live Phone ↔ PC E2E** | Verified | Tested on **Xiaomi Redmi 9T** (Android 12 / API 31) ↔ Windows 11 PC Companion: Keystore persistence, live QR `Noise_XXpsk3` pairing (matching SAS), `Noise_KK` reconnect, **7 ms** encrypted `ping/pong`, and live PC-side revoke ([report](docs/implementation/mobile-e2e-results.md)) |
| **Self-Hosted Relay Container** | CI Verified | Non-root chiseled .NET 10 Docker image validated in `.github/workflows/ci.yml` (`--read-only`, `--cap-drop ALL`, `512m` limit, healthcheck, Admin CLI) |

---

## Getting Started (Windows PC + Android Phone)

This is the guide for **using** FreeRein. No developer tools are needed: you download two files from the [latest release](https://github.com/DASaBeR/FreeRein/releases/latest) and follow the steps below. (Want to build from source instead? See [Build from Source](#build-from-source-developers).)

### What you need

| Item | Requirement |
|---|---|
| **PC** | Windows 10 / 11, 64-bit. Nothing else to install: the `.exe` carries its own .NET runtime. |
| **Phone** | Android 10 or newer (API 29+), 64-bit ARM (`arm64-v8a`, which is almost every phone made since 2017). |
| **Network** | PC and phone on the **same Wi-Fi** for the first setup. Away from home you can add a [self-hosted Relay](#optional-use-it-away-from-home-mode-c-relay) later. |
| **An AI agent on the PC** | See [Supported agents](#supported-agents). Today the live integration is **Google Antigravity (`agy`)**. |

### Step 1: Install the PC Companion (one file)

1. Download **`FreeRein-Companion-win-x64.exe`** from the [latest release](https://github.com/DASaBeR/FreeRein/releases/latest) and put it somewhere permanent, for example `C:\Tools\FreeRein\`.
2. Double-click it. A console window opens and the Companion starts. **Keep that window open**: closing it stops FreeRein.
3. Windows may show a blue **SmartScreen** warning because the beta is not code-signed: click **More info → Run anyway**. You can compare the file with `SHA256SUMS.txt` from the release page first.
4. Windows Firewall will ask whether to allow FreeRein on networks. Tick **Private networks** and click **Allow**. This is what lets your phone reach the PC over your home Wi-Fi.
5. Open **http://127.0.0.1:47322** in your PC browser. This dashboard only listens on your own PC (loopback) and is never reachable from the network.

> **Tip:** if your Wi-Fi is set to the **Public** network profile in Windows, the firewall blocks your phone. Set it to **Private** under *Settings → Network & internet → Wi-Fi → your network → Network profile type*.

### Step 2: Install the Android app

1. On your phone, download **`FreeRein-android-arm64-v8a.apk`** from the same release page (or download it on the PC and send it to the phone).
2. Open the file. Android will ask you to allow installs from this source (your browser or file manager): allow it. If **Google Play Protect** shows a prompt, choose **Install anyway**. The beta APK is signed with a test key and is not on the Play Store yet.
3. Open **FreeRein**. You will see the welcome card.

### Step 3: Add the project folder an agent may work in

FreeRein never lets the phone browse your disk. You decide which folders are allowed.

1. In the PC dashboard open **Projects → Approved Workspace Folders**.
2. Fill in:
   - **Short Workspace ID**: for example `my-app`
   - **Friendly Name** (optional): for example `My Web App`
   - **Folder Path on This PC**: for example `D:\Projects\MyApp`
3. Click **Add Workspace**.

### Step 4: Pair your phone (one time per phone)

1. In the dashboard open **Devices & Pairing** and click **Show Pairing QR**. A one-time QR code appears (valid for about 2 minutes).
2. In the FreeRein app on the phone, tap **Scan QR code**, allow camera access (used only for this scan), and point the camera at the QR code on your PC screen. FreeRein reads it and starts pairing right away.
   *Prefer not to use the camera?* Click **Copy Pairing Link** on the PC, send it to your phone (for example in a note-to-self chat), and paste it into the **Pair with QR or One-Time Link** box, then tap **Connect & Verify Code**. Scanning the QR with your phone's own camera app also works: tap the `freerein://pair…` link it shows.
3. A **6-digit code** appears on both the phone and the PC. If the two codes **match**, click **Approve** on the PC. If they differ, click **Reject**: someone else may be intercepting.
4. Under **Device Access Control**, choose which workspace folders this phone may use and what it may do (start/stop agents, send prompts, approve permissions), then **Save**. A new phone has **no access until you save this**.

**Pairing more than one phone:** each QR code works for **one phone only**. After a phone pairs, the dashboard says *"That QR code was used"*. Click **Pair another phone** to generate a fresh code for the next phone, and repeat steps 2-4. Every paired phone is listed under **Devices**, and you can revoke any of them at any time.

### Step 5: Run an agent on your project and control it from your phone

1. In the dashboard's session view, click **Start an Agent Session**, choose the **Agent** and the **Workspace Folder** you added, optionally name the session, and click **Start Session**. (If you just want to look around first, click **Try Interactive Demo**.)
2. On the phone the session appears in the list. Open it to:
   - **watch** the live output,
   - **answer questions** the agent asks (each in its own tab),
   - **Allow** or **Deny** permission requests. Nothing is ever auto-approved, and a request left unanswered is denied,
   - **send follow-up prompts**.
3. Done for the day? Stop the session from the phone or the dashboard.

### Supported agents

| Agent | Status |
|---|---|
| **Google Antigravity (`agy`)** | **Live.** Install the Antigravity CLI so that `agy.exe` is on your `PATH` or at `%USERPROFILE%\.gemini\bin\agy.exe`. To use another location, set the environment variable `FREEREIN_COMPANION__AntigravityExecutable` to the full path before starting the Companion. |
| **Claude Code**, **Codex CLI**, **OpenCode** | **Planned.** They are listed in the Companion but are placeholders: starting one does not yet launch the real CLI. Live adapters are on the roadmap. |
| **Interactive Demo** | Built in. A scripted agent that shows questions and permission prompts, useful to try the phone UI without installing anything. |

### Optional: use it away from home (Mode C Relay)

On the same Wi-Fi the phone talks straight to the PC. To reach your PC from mobile data, host the small **Relay** on any Linux server you control (it only ever sees encrypted data). One command installs it:

```bash
curl -fsSL https://github.com/DASaBeR/FreeRein/releases/latest/download/install.sh | sudo sh
```

It prints a one-time enrollment link for your PC (details: [deploy/relay/README.md](deploy/relay/README.md)). In the Companion dashboard open **Devices & Pairing → Connect to Server** and paste it. From then on every pairing QR also works from mobile data or another Wi-Fi: the phone joins your server using a one-time code inside the QR, and you still compare the 6-digit code. The server only forwards encrypted traffic. Phones paired before connecting the server need to pair once more to be reachable through it. Already using **Tailscale** or **WireGuard**? Phone and PC can connect across that tunnel with no Relay.

### Troubleshooting

| Problem | Fix |
|---|---|
| **Scan QR code** says camera permission was denied | Allow *Camera* for FreeRein in Android *Settings → Apps → FreeRein → Permissions*, or use the paste-link option. |
| Phone says the PC was not found | Same Wi-Fi? Wi-Fi network profile set to **Private**? Firewall prompt allowed for Private networks? Some guest/hotel Wi-Fi blocks device-to-device traffic, so use the Relay there. |
| *"That QR code was used"* or *expired* | Normal: every code is single-use and lasts about 2 minutes. Click **Pair another phone** / **New QR**. |
| *"A phone is waiting for your approval"* | Approve or reject the pending 6-digit code in the dashboard, then generate the next QR. |
| The 6-digit codes do not match | Click **Reject** and start again. Do not approve. |
| *"Antigravity CLI was not found"* | Install `agy`, or set `FREEREIN_COMPANION__AntigravityExecutable`. |
| Lost or sold a phone | Dashboard → **Devices** → **Revoke**. That phone is cut off immediately. |
| Start over completely | Close the Companion and delete `%LOCALAPPDATA%\FreeRein` (keys, paired phones, policies). You will need to pair again. |

Your keys and paired phones live in `%LOCALAPPDATA%\FreeRein`, encrypted with your Windows account (DPAPI). Audit logs there contain metadata only, never your prompts or code.

---

## Build from Source (Developers)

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

# FreeRein Remote Access Plan (Phases 10–12)

> Status: **10A** and **10B** (PC side 10B-1, phone side 10B-2) **implemented** (2026-12-17). **Phase 11** (browser client) **implemented** (2026-12-19). **Phase 11C** (Claude Code questions and approvals from the browser) **planned** (2026-12-23); the Android app is parked. Open: real-browser test on a domain Relay, then Phase 12. Written 2026-12-17. Follows [product-delivery-plan.md](product-delivery-plan.md) (Phases 7–9, done; v0.2.0-beta.1).

## Goal

A user can control every AI agent on their computer (Claude Code, Codex, Antigravity, OpenCode) from **any device on any network**: the Android app, or **any browser** (iPhone, iPad, laptop). Setup is:

1. One command on a server the user owns installs the FreeRein Relay.
2. The PC Companion (Windows, later Linux and macOS) connects to that server by pasting one link.
3. A phone or browser pairs by scanning the PC's QR code, through the server. The phone and the PC do not need to share a network.

This is Mode C (Relay) turned into a product. The Relay stays **blind**: it forwards Noise-encrypted frames only.

## Decisions (2026-12-17)

| # | Decision |
|---|----------|
| D10-1 | Order: Phase 10 server and remote pairing → Phase 11 browser/PWA client → Phase 12 Linux/macOS Companion and OpenCode. The browser client can only connect through the Relay (no mDNS, no self-signed `wss://` to the PC), so the Relay must be easy first. |
| D10-2 | The **user's own Relay serves the PWA** files. For web clients, the Relay operator is trusted to deliver unmodified code. The threat model must say so. Native-app pairs keep the fully blind Relay property. |
| D10-3 | The native Android app stays (LAN mode, Android Keystore). The PWA covers iOS and desktop. Both share `@freerein/connectivity`. |
| D10-4 | The server install is a **Docker install script** reusing `deploy/relay` (Compose + Caddy). It pulls a prebuilt, digest-pinned image and never builds on the server. |

## Findings from the 2026-12-17 review

- The Relay already implements single-use pairing rendezvous (`rendezvous.open`, TTL ≤ 120 s, max 6 handshake frames) in `src/FreeRein.Relay/Routing/AuthenticatedRelayRouter.cs`.
- **No workflow published the Relay image.** `docker-compose.yml` and `.env.example` defaulted to `ghcr.io/zeroone/freerein-relay:latest`, which `release.yml` never pushed (it only ran `docker build`). Fixed in 10A.
- Android pins the **leaf** certificate SPKI (`sha256/<base64>`, `FreeReinNetModule.kt`). An IP-only Relay therefore needs a **stable leaf key**, which rules out Caddy `tls internal` because that leaf rotates.
- The .NET side (`RelayClient`) has **no SPKI pinning** today, so the Companion can only use a Relay whose certificate chains to a public CA. 10B fixes this.
- Browsers cannot accept a pinned self-signed certificate. **The web client (Phase 11) requires a Relay with a real domain** (Let's Encrypt via Caddy).

---

## Phase 10 — One-command server, remote enrollment and pairing

### 10A — Install script, image publishing, `setup` command (routine) — **Implemented 2026-12-17**

Scope:
1. **Publish the Relay image** to GHCR on tagged releases (`release.yml`): multi-arch `linux/amd64` and `linux/arm64`. Record the digest in the release notes and in `SHA256SUMS.txt`.
2. **Relay CLI `setup` command** (`src/FreeRein.Relay/Cli/RelayAdminCli.cs`):
   - creates tenant `default` if missing (idempotent),
   - creates a single-use PC enrollment invite (default TTL 30 min),
   - prints the enrollment link `freerein+server://<host>[:port]/?v=1&url=<wss url>&invite=<token>[&pin=sha256/…]` as text and as a terminal QR,
   - writes no token to logs.
3. **`deploy/relay/install.sh`** (POSIX `sh`):
   - Docker check, with a prompt before installing it,
   - domain mode (Caddy + Let's Encrypt) or IP mode (an openssl self-signed P-256 leaf whose SPKI pin is computed and printed, mounted into Caddy),
   - writes `.env` with `chmod 600`, pulls by digest, then runs `compose up -d --no-build`, waits for health and calls `setup`,
   - idempotent re-runs (`install.sh --new-code` only issues a new invite),
   - `--uninstall`.

Exit: on a clean Ubuntu container or VM, one command gives a healthy Relay and prints a working enrollment link. Re-running changes nothing except issuing a new code.

### 10B — Companion and phone enrollment, pairing over the Relay (security-critical)

- Companion dashboard **"Connect to server"**: paste the enrollment link, enroll with the invite, and persist the relay URL and pin in the DPAPI store, replacing the env var. The env var stays as an override.
- **.NET SPKI pinning** in `RelayClient` for IP-mode Relays, with the same semantics as Android: the system trust check first, then the leaf pin.
- **PC-minted phone invites**: an enrolled PC requests a single-use device invite for its own tenant. The request is signed with the PC's Ed25519 key, rate-limited, has a short TTL and is audited.
- **Pairing QR carries the Relay**: `relay`, `rv`, `pin` and the phone invite, per [device-pairing-and-key-management.md](../security/device-pairing-and-key-management.md). A phone on cellular then pairs via rendezvous: XXpsk3, SAS, then the dual-signed grant.
- Android: scanning the QR fills in the Relay settings, so the manual card becomes an advanced fallback.
- Diagnostics and hints: relay unreachable, cert/pin mismatch, invite expired or used, clock skew.

Exit: the Companion connects by pasting a link. A Redmi 9T **on cellular with Wi-Fi off** pairs by scanning the QR, gets matching SAS, controls an agent session, and is revoked. No env vars and no manual admin CLI.

## Phase 11 — Browser / PWA client

- **11A:** a WebCrypto Noise provider in `@freerein/connectivity`: non-extractable X25519/Ed25519 keys in IndexedDB, @noble ChaChaPoly/SHA-256, and `crypto.getRandomValues`. Interop vectors must pass in Chrome, Firefox and Safari.
- **11B:** a Vite PWA in `mobile/web/` (try react-native-web first to reuse the `mobile/app/src/components` screens). It is served by the Relay with a strict CSP. The pairing link is `https://<relay>/pair#<payload>`, and the fragment never reaches the server. Browser pairs get a separate **device class** that PC policy can restrict. The threat model is updated.

## Phase 12 — Linux and macOS Companion, OpenCode

- **12A:** cross-platform key and pair stores: macOS Keychain, Linux Secret Service, and a 0600 file fallback with a hint. mDNS stays optional off Windows, and the firewall diagnostics stay Windows-only. Per-OS CLI paths go in `BridgeCliLocator`. Single-file releases for linux-x64/arm64 and osx-x64/arm64, plus a CI matrix.
- **12B:** an OpenCode session bridge provider on the pattern of the Claude Code and Codex providers.

### 10A result (2026-12-17, implemented by Claude at the user's request instead of the Gemini prompt)

What exists now:

| Piece | Where |
|---|---|
| `freerein+server://` link builder/strict parser (`EnrollmentLink`, `ServerEnrollment`) | `src/FreeRein.Connectivity.Security/EnrollmentLink.cs` |
| Relay CLI `setup` (tenant if missing, single-use invite, 30 min default / 24 h max, link + terminal QR via QRCoder 1.9.0) | `src/FreeRein.Relay/Cli/RelayAdminCli.cs` |
| Installer: modes, Docker check with consent, digest-only images, self-signed P-256 + pin in IP mode, health wait, TLS self-check, `--new-code`, `--update`, `--uninstall`, single-install guard, validation before any disk write | `deploy/relay/install.sh` |
| Mode files: Caddy ports moved out of the base compose file (compose appends `ports`, it cannot replace them) | `deploy/relay/docker-compose.{domain,ip}.yml`, `Caddyfile.ip` |
| Release: multi-arch GHCR push, `relay-image.txt`, `freerein-relay-deploy.tar.gz`, `install.sh` as assets, smoke test of the pushed digest on native amd64 **and arm64** runners | `.github/workflows/release.yml` |
| CI: both compose modes validated, ShellCheck, installer end-to-end against a local registry | `.github/workflows/ci.yml`, `tests/deploy/install-e2e.sh` |

**Bug found and fixed (it was already there before 10A):** the chiseled image never created `/data`, so on a real Linux engine the named volume was root-owned and the non-root Relay crash-looped with `SQLite Error 14: unable to open database file`. That means every documented `docker compose up -d` deployment would have failed. CI hid it with a `chmod 777` bind mount, and so did Docker Desktop. The Dockerfile now ships `/data` owned by UID 1654, and the release smoke test runs on a fresh named volume.

Tests:
- .NET: 264 → **318** (Security 62 → 103: `EnrollmentLinkTests`; Relay 21 → 34: `SetupCommandTests`). 0 warnings, 0 vulnerable packages (14/14 projects).
- Five mutants (authority check, unknown-parameter check, TTL cap, single use ×2) were all killed.
- `install-e2e.sh`: **30/30** in a `docker:dind` "fresh server" against a digest-pinned image from a local registry. That covers install, a re-run from the installed copy, `--new-code`, pin stability, a WebSocket 101 through Caddy with the pin, a wrong pin refused, 600 permissions, no secrets in container logs, the second-install refusal, the tag-only image refusal, invalid options writing nothing, uninstall, and a busy port.
- Run by hand: the interactive prompts under a pseudo-tty, and a domain-mode smoke run (warns, still issues a code).

Not verified:
- **arm64 on real hardware.** Under QEMU, .NET segfaults and times out, so the native `ubuntu-24.04-arm` smoke job in the release workflow is the first real check.
- **A real Let's Encrypt issuance.** This needs a public domain.
- **The curl-piped download path** (`releases/latest/download/…`). It needs a published release.
- **The new CI and release workflow steps.** They have not run on GitHub yet.

### 10A → 10B handoff

- **Do not cut a release between 10A and 10B.** The `setup` output tells the user to paste the link into the Companion's "Connect to server", which 10B adds.
- Parse with `EnrollmentLink.TryParse` (Security project, already referenced by the Companion). Its error strings are user-facing and never contain the token.
- In IP mode the link carries `pin=sha256/<base64>`, the same format Android pins (leaf SPKI). The .NET `RelayClient` needs the matching check: system trust first, then the leaf pin. Without it the Companion cannot reach an IP-mode Relay.
- The invite from `setup` is a normal Relay invite (single use). The PC enrolls with it through the existing `TryEnrollWithInviteAsync` path, and nothing in `AuthenticatedRelayRouter` was changed.
- Open questions for 10B:
  1. Should `setup` invites be marked PC-only? Today any device class can use them.
  2. Where are the relay URL and pin persisted (DPAPI pair store, or a separate file)?
  3. TTL and rate limits for PC-minted phone invites.

### 10B decisions (user, 2026-12-17)

- **D10B-1 Who may mint phone invites:** only devices enrolled with an operator-issued invite (`setup` / admin CLI), i.e. the user's PCs. A phone enrolled with a PC-minted invite can never mint one. Invites are single use, at most 5 minutes, at most 10 per hour per PC.
- **D10B-2 Delivery:** two commits. 10B-1 is the PC side, tested end to end in .NET with a simulated phone through a real Relay. 10B-2 is the TS package and Android app.

### Phase 11 decisions (user, 2026-12-17)

- **D11-1 Browser key storage: encrypted raw keys.** The browser keeps its X25519/Ed25519 private keys in IndexedDB, encrypted with a non-extractable AES-GCM key. The shared Noise code stays synchronous. Accepted risk: script injected into the page (XSS, or a malicious server operator) can copy the keys and impersonate that browser until it is revoked. Mitigations: strict CSP, no third-party code, and revoke from the PC dashboard.
- **D11-2 Browser rights: same defaults as phones.** Browsers report platform `web` so the dashboard shows them, but policy defaults are unchanged.
- **D11-3 UI: reuse the Android app's screens** via react-native-web, with platform files (`*.web.ts[x]`) for storage, pins, camera and biometrics.
- **D11-4 Delivery: one commit.**

### 10B-1 result (2026-12-17, PC side)

- **Relay:**
  - New control message `invite.create` → `invite.ok {invite, exp}` to the sender only.
  - Schema migration, idempotent via `pragma_table_info`:
    - `invites.created_by` (NULL means operator-issued).
    - `devices.can_invite`. Existing devices default to 1, because all pre-10B devices were operator-enrolled. Phones enrolled with a device invite get 0.
  - Limits are enforced in `RelayRegistry.CreateDeviceInviteAsync` inside one transaction: TTL clamped to 5 min, 10/hour per creator. A refusal is `NotAuthorized` (routing-denial metric); the rate limit is `RateLimited` (rate-limit metric).
- **.NET SPKI pinning:** `RelayClientOptions.SpkiPin` + `RelayCertificatePinning.IsTrusted`.
  - System trust is checked first.
  - Otherwise the leaf SPKI pin (`sha256/…`, constant-time compare) is accepted only for a present certificate within its validity period.
  - With no pin, an untrusted certificate is rejected.
- **Pairing QR:** two new optional fields, both allowed only with `relay`+`rv`:
  - `rp`: the relay SPKI pin.
  - `ri`: a one-time phone invite, redacted in `ToString`.
- **Companion:**
  - `CompanionRelayHub` keeps one authenticated Relay connection with 1 s→60 s backoff.
  - It demultiplexes frames by `Src` into one `RelayPeerConnection` per phone (a new handshake on a new channel supersedes the old one) and hands each to `CompanionSessionHost` in Relay mode (`ListenerConnectionContext.Mode`).
  - When showing a QR it opens the rendezvous and mints the phone invite, and falls back to LAN-only if that fails.
  - After a pairing in Relay mode it creates the dual-signed grant (`CompanionSessionHost.PairingCompleted`). Revoking a phone also revokes the grant.
  - The server is saved in `relay.json` (URL, pin, date; no secrets: the PC authenticates with its device key). The old `FREEREIN_COMPANION__RelayUrl` is used only when nothing is saved.
- **Dashboard:**
  - **Devices & Pairing → Connect to Server** card: paste the link, then see status, problem and hint, plus a Disconnect button.
  - The QR is labelled "Works from anywhere" or "Same network only".
  - API: `GET /api/relay`, `POST /api/relay/connect`, `POST /api/relay/forget` (loopback-only like the rest).
- **Hints** (`CompanionRelayHub.Describe`): certificate/pin mismatch, invite used/expired, auth/clock skew, protocol/version, unreachable, rate limited, connection lost.
- **Fixed pre-existing bugs:**
  - The Companion never actually connected to a configured Relay (Mode C was dead on the PC side).
  - `/api/pairing/start` threw when a Relay URL was set (missing `rv`).
- **Verification:**
  - .NET **340/340** (was 318). New tests: `DeviceInviteTests` (9), `RelayCertificatePinningTests` (5, including a real TLS server with a pinned self-signed certificate), `PairingUriRelayFieldsTests` (4) and `RelayRemotePairingTests` (4).
  - The end-to-end test runs the Companion hub plus a real in-process Relay. A simulated phone enrolls with the QR's `ri`, pairs through the rendezvous with matching SAS, and gets its grant. The QR invite is single use. The phone reconnects with KK through the Relay (ping/pong), and a revoke removes the grant. A restart reuses the saved server, Forget removes it, and bad or used links give hints.
  - Mutants: 6/6 killed (can_invite check, rate limit, phone can_invite, cert validity, pin compare, grant creation).
  - 0 warnings; no vulnerable packages.
- **Not verified:** a real IP-mode Relay from the installer with a real Companion (the TLS pinning test uses a local Kestrel server), and the dashboard card in a browser (`node --check` only).

### 10B-1 → 10B-2 handoff (phone side)

- **Current app behaviour:** it treats a `wss://` relay URL in the QR like a LAN socket, never enrolls, and ignores `rv`.
- **Needed:**
  - TS `parsePairingUri` must accept `rp`/`ri`, with the same rules as .NET: only with relay+rv, a valid pin and a 32-byte invite.
  - Pairing through the Relay:
    1. Set the pin from `rp`.
    2. Connect to the Relay. If the device is not enrolled yet, enroll with `ri`: an already-enrolled phone must try a plain authenticated connect first, because enrolling twice fails.
    3. Run XXpsk3 in Relay mode with dst=`rv`.
    4. After pairing, close the channel and reconnect with KK (dst = PC device id). The rendezvous expires after at most 120 s, and the PC creates the grant right after pairing.
  - After a **LAN** pairing whose QR also had relay+`ri`: the phone enrolls with `ri` and submits `grant.create` itself, since it holds both signed statements. The phone is then reachable through the Relay later.
  - Save the relay URL and pin per paired PC. The manual relay card stays as an advanced fallback.
- **Open:** the on-device test (Redmi 9T on cellular, Wi-Fi off) against a real installed Relay.

### 10B-2 result (2026-12-17, phone side)

- **`@freerein/connectivity`:**
  - `parsePairingUri` accepts `rp`/`ri` with the same rules as .NET: only with relay+rv, `sha256/<44 base64>` pin, 32-byte invite.
  - New exports: `isValidSpkiPin` and the new `relay-pairing.ts` module:
    - `connectRelayWithOptionalEnroll` tries a plain authenticated connect first, so the invite is never spent by an enrolled phone, then enrolls with `ri`.
    - `pairThroughRelay` runs XXpsk3 in Relay mode to `rv`, then a ping barrier (the PC has saved the pair), then submits the grant itself. `grant.create` is an upsert, so it is idempotent with the PC's submission and removes the race before KK.
    - `registerWithRelayAfterLocalPairing`: after a LAN pairing whose QR offered the Relay, enroll and submit the grant, best effort.
    - `submitPairGrant` and `describeRelayFailure`, which gives a message plus hint for certificate, invite_rejected, auth_failed and unreachable. It also reads the refusal code when the close wins the race against the error reply.
- **Android app (`sessionController.ts`):**
  - Pairing tries LAN endpoints first, then the PC's server.
  - Via the server, it closes the rendezvous-bound pairing channel and reconnects with `Noise_KK` addressed to the PC through the Relay.
  - Via LAN, if the QR offered the server, it registers with it in the background.
  - The server URL and pin are stored with the paired PC and in settings. All known pins are pushed to the native TrustManager (it replaces the whole set). The pin from a scanned QR is applied before connecting.
  - `connectPairedPc(url)` keeps the stored endpoint kind.
  - The manual card is now "Your Server (Advanced)".
- **Verification:**
  - TS 131/131 (+10 in `relay-pairing.test.ts`, with an in-memory fake Relay and fake PC that enforce single-use invites, rendezvous binding, grant signatures and grant-based routing).
  - Typecheck of the package and the app; `npm audit` clean for both.
  - TS mutants 4/4 killed (rp/ri without relay, pin format, enroll-before-plain-connect, grant signature order). The ping-barrier mutant survives in TS because the fake PC has no save race; the real race is covered by the .NET end-to-end test.
- **Not verified (open):**
  - The app on a device: Redmi 9T on cellular with Wi-Fi off, against a real installed Relay in both domain and IP mode. Steps: scan → SAS → session control → revoke.
  - The cross-language path is covered only by shared formats and the .NET end-to-end test, not by a TS phone talking to the .NET Relay.
- **Release:** still on hold until the on-device test passes. The 10A items above (arm64 hardware, real Let's Encrypt, first CI/release run) are also open.

### Phase 11 result (2026-12-19, browser client)

Differences from the 11A/11B outline above, following the user's decisions: keys are encrypted raw keys, not non-extractable WebCrypto keys (D11-1). Browsers get no separate device class (D11-2). The web app lives in `mobile/app/web/` and reuses the app's screens (D11-3).

| Piece | Where |
|---|---|
| Relay serves the browser app from the same origin as `/ws`. `/` and `/pair` return `index.html`, other files are served as is, and everything else is 404. Strict CSP (`default-src 'none'`, `script-src 'self'`, `connect-src` only this host) plus nosniff, `X-Frame-Options: DENY`, `no-referrer`, COOP/CORP and a Permissions-Policy. `index.html` is `no-cache`; `/assets` are immutable. New option `Relay:WebRoot` (default `web/` next to the binary); without `index.html` only `/ws` is served. | `src/FreeRein.Relay/Web/RelayWebApp.cs`, `RelayOptions.cs`, `Program.cs` |
| Image: a Node stage builds the web app (`npm ci --ignore-scripts`, lockfiles) on the build platform and copies `dist` into the image. New `.dockerignore`. | `deploy/relay/Dockerfile`, `.dockerignore` |
| Web pairing link `https://<relay>/pair#<payload>` (`PairingUri.ToWebLink`). The Companion shows it only when the Relay has no SPKI pin (domain mode), and the dashboard labels it "Works from anywhere · iPhone too". | `PairingUri.cs`, Companion `Program.cs`, `wwwroot/app.js` |
| `normalizePairingLink` / `webPairingLinkHost`. `parsePairingUri` accepts both forms, so the Android app reads web links too. | `mobile/packages/connectivity/src/pairing.ts` |
| `EncryptedKeyValueStore`: AES-256-GCM under a non-extractable key in IndexedDB, with the record name bound as AAD. | `mobile/packages/connectivity/src/secure-store.ts` |
| Browser bridges: identity and settings in the encrypted store, `navigator.storage.persist()`, WebAuthn platform check for sensitive actions (falls back to a confirmation dialog), online/offline network monitor, no LAN discovery, no direct connections, refusal of pairing codes for another server, the `/pair#` fragment removed from history after reading. jsQR camera scanner. | `mobile/app/src/*.web.ts[x]` |
| App: platform constants (`DEVICE_NAME`, `DEVICE_PLATFORM`, `SUPPORTS_DIRECT_CONNECTIONS`). Pairing and reconnect skip LAN endpoints on web. Deep links accept both link forms. | `sessionController.ts`, `nativeBridges.ts`, `App.tsx` |
| Vite + react-native-web build (`npm run build:web`), PWA manifest and icons. | `mobile/app/web/`, `package.json` |
| Threat model: browser exception to the blind Relay, adversary T9, §4 "TB6: Browser client", residual risks 7–8, §11. | `docs/security/connectivity-threat-model.md` |

Verification:
- .NET **361/361** (was 340): `RelayWebAppTests` (12) and `PairingWebLinkTests` (9).
- TS **137/137** (was 131): `web-client.test.ts` (6).
- App typecheck clean; `npm run build:web` succeeds.

Not verified (open):
- **The app in a real browser** against a Relay with a real domain and Let's Encrypt certificate: scan or open the link → SAS → session control → revoke. **Safari on iPhone** is the important one (IndexedDB eviction, camera, WebAuthn). Browsers cannot use the self-signed IP-mode certificate.
- **The image build** with the new web stage (`docker build`) and the first GitHub run of it.
- **The Android app reading a web-form QR** on a device (covered only by the shared parser tests).
- **Bundle size:** 680 KB (221 KB gzip) is over Vite's 500 KB warning. Accepted for now; code splitting is optional.

## Phase 11C — Claude Code questions and approvals from the browser

> Status: **planned 2026-12-23**. Client: the browser app served by the Relay only; Android app work is parked (user, 2026-12-23).

### Goal

When Claude Code runs in VS Code (or the CLI) and asks a question (`AskUserQuestion`) or needs a tool approval, the user can answer from the browser through their Relay. Answering looks like the VS Code extension: one tab per question, radio buttons or checkboxes, a "(Recommended)" badge, an "Other" text box, and Allow / Deny for tools.

### Findings (2026-12-23)

- **Today the Claude Code bridge only mirrors.** `ClaudeCodeTranscriptParser` turns `AskUserQuestion` into a plain `Tool: AskUserQuestion` row. Nothing answers it, and Claude Code approvals are not bridged at all. `QuestionTabs.tsx` already renders single, multiple and "Other" input (built for Antigravity), and the web app reuses it.
- **The transcript has everything needed for display.** The `tool_use` input holds `questions[]` (`question`, `header`, `options[{label, description}]`, `multiSelect`). The `toolUseResult` holds `answers{questionText: label}`. Multi-select answers are labels joined with `", "`.
- **Hook spike passed** (Claude Code 2.1.316, VS Code extension, a live session, no restart). A `PreToolUse` hook on `AskUserQuestion` returns `permissionDecision: "allow"` plus `updatedInput: {questions, answers}`. Claude Code uses those answers and **shows no dialog, only its spinner, while the hook waits**. This was confirmed by the user watching a 15 s wait. The settings watcher picked up a new `.claude/settings.local.json` mid-session.
- **Documented hook behavior** ([hooks](https://code.claude.com/docs/en/hooks.md)):
  - When a `PreToolUse` hook times out, the call goes ahead to the normal dialog. A hook is therefore not a security gate.
  - Command and http hooks time out after 600 s by default. No maximum is documented.
  - A `PermissionRequest` hook answers approvals with `decision: {behavior: "allow"|"deny", updatedInput?, message?}`. In `-p` mode an unapproved call is denied unless such a hook approves it.
  - An `http` hook can POST the hook input straight to a URL.
- **No documented way** to put a prompt into an open VS Code panel, or to stop its running turn, from outside. See 11C-7.
- **Codex** has a `PermissionRequest` hook (allow/deny, no `updatedInput`). No equivalent for questions was found.
- **Anthropic's Remote Control** (`/rc`) already forwards approvals and `AskUserQuestion` to a browser for claude.ai-plan users. FreeRein's case is different: self-hosted, no claude.ai dependency, and several agents in one place.
- **Pre-existing local API gap.** The Companion's management API (`127.0.0.1:47321`) checks only that the caller is on loopback. It has no Host or Origin check, so a DNS-rebinding web page is a plausible way to call it, including the approval endpoints. Fixed in 11C-0.

### Decisions (user, 2026-12-23)

- **D11C-1 Client:** the browser via the Relay. The Android app is parked, not dropped.
- **D11C-2 Scope:** questions first, then tool approvals, a phone prompt shown live in the open VS Code panel, stopping a running turn, and the same for Codex where its hooks allow.
- **D11C-3 Waiting: long wait, then ask again.**
  - The hook waits for the browser (default 60 min, adjustable). The question stays open the whole time.
  - The Companion keeps the open question and sends it to the browser again on every reconnect, with a "Claude is waiting for you" badge.
  - It can also be answered on the PC: the Companion dashboard shows it, and an **"Answer in VS Code instead"** button releases the hook so the native dialog appears.
  - When the wait finally runs out, the hook returns `deny` with the reason "The user has not answered yet; the question is still open. End your turn and ask it again when the user next writes." Claude then asks again on the next message.
  - Approvals are never auto-allowed. An unanswered approval is denied with a message.
- **D11C-4 Away switch, both modes.** VS Code cannot show its own dialog while a hook waits, and its dialog cannot be answered from outside, so a question can never be open in VS Code and the browser at once.
  - **Away ON:** the question opens in the browser **and** in a FreeRein window on the PC (with a Windows notification) at the same time. The first answer wins and the other closes. VS Code shows its spinner, with status text pointing to where to answer.
  - **Away OFF:** the hook returns at once and VS Code asks as usual. The browser shows the question **view-only** (from the transcript) and closes it when the transcript shows the answer.
  - The switch is in the browser and in the Companion.
- **D11C-5 Hook location: the user's `~/.claude/settings.json`** (every project and session on this PC). Install and uninstall are one click, idempotent, back up the file first and leave other hooks untouched.
- **D11C-6 Implementer: Claude**, step by step from 11C-0, with tests, one commit per step.

### Steps

**11C-0 — Harden the local API (security, first).**
- Host-header allowlist (`127.0.0.1:<port>`, `localhost:<port>`) on every request, against DNS rebinding.
- Origin check on state-changing requests.
- Tests: wrong Host and wrong Origin are refused; the dashboard still works.
- **Done 2026-12-23** (see "11C-0 result"). The hook secret moved to 11C-1, together with the endpoints it protects.

**11C-1 — Companion hook endpoints and installer.**
- `POST /hooks/claude/pre-tool-use` (`AskUserQuestion`) and `POST /hooks/claude/permission-request`.
- The hook endpoints need a per-install secret (created by the Companion, stored for the current user only) and refuse requests without it or with a wrong one.
- Each request is held open until the answer arrives, the user releases it, or the wait runs out.
- The dashboard offers "Connect Claude Code" / "Disconnect": it writes or removes the hook entries (D11C-5: user settings) and backs up the settings file first.
- When the Companion is not running, the hook fails at once and Claude Code shows its normal dialog.
- With Away OFF the endpoints answer at once with no decision, so VS Code asks as usual.

- **Done 2026-12-23** (see "11C-1 result").

**11C-2 — Map questions.**
- One `AskUserQuestion` call (1–4 questions) becomes one **question set** (new set id) in `QuestionRequestTracker`. Each question becomes an `AgentQuestion`:
  - `header` → `TabLabel`
  - `multiSelect` → input mode `multiple`
  - options → `AgentQuestionOption`, with `IsRecommended` when the label ends in "(Recommended)"
  - `AllowOther` = true
- The hook returns only when every question in the set has an answer.
- Answer mapping: label; labels joined with `", "`; or the Other text.
- **Done 2026-12-23** (see "11C-2 result").
- If the transcript shows the tool already resolved (answered in VS Code, or the turn interrupted with Esc), the browser card closes. A dropped hook connection also closes it.

**11C-3 — Waiting behavior (D11C-3).**
- Configurable wait.
- Open sets are re-delivered to the browser on reconnect.
- With Away ON, a FreeRein window on the PC (and a Windows notification) shows the open set next to the browser. The first answer wins, the other side closes, and the window also has "Answer in VS Code instead".
- The final-timeout reasons are the ones in D11C-3.
- Needs verification:
  - Claude Code accepts a hook `timeout` of 3600 s.
  - A `deny` reason on `AskUserQuestion` makes Claude end the turn and ask again.
  - The hook's `statusMessage` text shows in the VS Code spinner.
  - With Away OFF, the `AskUserQuestion` `tool_use` is in the transcript while the VS Code dialog is open, so the view-only browser card appears in time.
- **Done 2026-12-23** (see "11C-3 result"). The browser's own Away switch moved to 11C-5 (it needs a new protocol kind).

**11C-4 — Approvals (`PermissionRequest`).**
- `AskUserQuestion` also goes through `PermissionRequest`, right after `PreToolUse` (seen live in 11C-1). The approval handler must recognise it and pass it through or hand it to the question flow; it must never show it as a tool approval.
- Map `tool_name` / `tool_input` to the existing permission card (tool, command or file, short diff).
- Allow once / Deny with a message. "Always allow" (`updatedPermissions`) comes later.
- Rights come from the device's pair policy (`PairPolicyAuthorizer`). Allow asks for the browser's existing sensitive-action check (WebAuthn, falling back to a confirmation dialog).
- Every decision is written to the audit log.
- **Done 2026-12-23** (see "11C-4 result"), except the live check with a real tool approval.

**11C-5 — Browser UI.**
- A question set renders like VS Code: tabs by header, radio or checkbox, "(Recommended)" badge, Other text, one Submit.
- An approval card has Allow / Deny.
- The session list shows a "waiting for you" badge.
- An Away switch. With Away OFF, questions show view-only.
  - Needs a new device-to-PC message kind (for example `claude.away`, gated on `maySendPrompts`) in both schema copies and the protocol doc, plus a PC-to-device state message. Moved here from 11C-3.
  - The view-only card comes from the transcript's `AskUserQuestion` chat item (verified in 11C-3 to be there while the VS Code dialog is open).
- Reuse `QuestionTabs.tsx`.
- Close an approval card on `agent.response` `{type: "permission_state"}` (decided elsewhere, expired, moved to VS Code), and keep several approvals at once instead of one `pendingPermission` (added in 11C-4).
- **Done 2026-12-23** (see "11C-5 result"), except the test on a real phone.

**11C-6 — Codex approvals** through its `PermissionRequest` hook (allow/deny only).
- **Done 2026-12-23** (see "11C-6 result"), except the test with a real Codex session.

**11C-7 — Spike: live view in VS Code and Stop.** This is the risky part, done separately. Ideas to test (unverified):
- **Live view:** while Away, a `Stop` hook waits for the next browser prompt and returns `decision: "block"` with the prompt as the reason, so Claude goes on in the same VS Code panel.
- **Stop:** the next hook call returns `continue: false`, which stops at the next tool call, not instantly.
- If these fail, keep the current separate `claude --print --resume` path for browser prompts.
- **Spike done 2026-12-23** (see "11C-7 result"). Live view through a Stop hook is not viable. Stop works at the next tool call.

**11C-7b — Stop from the browser** for a Claude Code session in VS Code, through the hooks (user decision 2026-12-23). **Done 2026-12-23** (see "11C-7b result").

**11C-8 — Threat model.** New trust boundary "TB7: agent hooks" covering:
- the local hook endpoint and its secret,
- the fact that a hook is not a security gate (a timeout falls back to the local dialog),
- who may answer questions and approvals, and the audit trail.
- **Done 2026-12-23** (see "11C-8 result").

### Exit criteria

On Chrome on Android (the user's phone) and on desktop, through a domain-mode Relay, for a Claude Code session in VS Code:
1. Answer a single-choice, a multi-choice and an "Other" question. VS Code shows no dialog, and Claude continues with those answers.
2. Allow one Bash command and deny another.
3. Close the browser, wait, and reopen it: the open question is still there and can be answered.
4. Let the wait run out: Claude says the question is unanswered and asks again on the next message.
5. With the Companion stopped, VS Code asks as usual with no delay.
6. Revoking the browser stops it from answering.
7. With Away ON, the question is open in the browser and the PC window at once; answering in one closes the other. With Away OFF, VS Code asks as usual and the browser shows the question view-only until it is answered.

.NET and TS tests cover the mapping, the endpoints (token, Host, Origin), the timeouts (`TimeProvider`) and re-delivery.

### 11C-0 result (2026-12-23)

- `LocalApiGuard` (`src/FreeRein.Companion/Connectivity/LocalApiGuard.cs`) runs first in the pipeline, ahead of static files:
  - loopback peer only (as before);
  - the Host must be `127.0.0.1`, `localhost` or `[::1]`, any port, otherwise **421** (DNS rebinding);
  - POST, PUT, PATCH and DELETE with an Origin header must be exactly `http://<Host>`, otherwise **403**. `null`, other ports and `https` are refused.
- Requests without an Origin are allowed: browsers always send one on cross-site POSTs, while curl, hooks and tests do not.
- Also closed: body-less endpoints (revoke, relay forget, pairing cancel, self-test) could be triggered by a plain cross-site POST from any web page, with no CORS preflight.
- Tests: `LocalApiGuardTests` (21). Both pipeline tests fail when the old loopback-only check is put back.
- .NET **387/387**.
- Live check on a throwaway Companion (port 47390, scratch data folder):
  - allowed (200): dashboard by IP, dashboard by `localhost`, same-origin POST;
  - refused: rebinding Host (421), `https://evil.example` POST (403), `http://localhost:3000` POST (403).
- Not checked: the dashboard in a real browser after this change. Its fetches are same-origin, so they should pass.

### 11C-1 result (2026-12-23)

| Piece | Where |
|---|---|
| Per-install hook secret: 32 random bytes, base64url, in `<DataDir>/hooks/claude-hook-secret`, compared in constant time. It also sits in the user's Claude Code settings in plain text, where Claude Code reads it; both files are readable only by the current Windows user. | `src/FreeRein.Companion/Hooks/ClaudeHookSecretStore.cs` |
| Installer: adds or refreshes one `PreToolUse` (`AskUserQuestion`) and one `PermissionRequest` (all tools) `http` hook to `http://127.0.0.1:<UiPort>/hooks/claude/…`, with the secret in `X-FreeRein-Hook-Token`, `timeout` 3600 and a spinner status message. Entries are recognised by that header, so other hooks are never touched and a port or secret change replaces them. Strict JSON only (comments or trailing commas are refused, file unchanged). Timestamped backup and atomic replace on every change. Idempotent; uninstall also removes the containers it emptied. | `Hooks/ClaudeHookInstaller.cs` |
| Gateway: `POST /hooks/claude/pre-tool-use` and `/hooks/claude/permission-request`. Requires the secret (401), a body of at most 1 MiB (413) and the matching `hook_event_name` (400). Answers `{}` (no decision) for now. Records only the event, tool name, session id and time of the last call per event, never the content. | `Hooks/ClaudeHookGateway.cs` |
| Options `ClaudeSettingsPath` (default `~/.claude/settings.json`) and `ClaudeHookTimeoutSeconds` (3600). Dashboard API `GET /api/hooks/claude` and `POST /api/hooks/claude/install` and `/uninstall` (409 with the reason when the file is refused). | `Connectivity/CompanionConnectivityService.cs`, `Program.cs` |
| Dashboard card "Claude Code questions & approvals" (Workspaces & Agents): state pill, settings path, last hook call, Connect / Update / Disconnect, backup path. | `wwwroot/index.html`, `wwwroot/app.js` |

Verification:
- `ClaudeHookTests` (16).
- The secret test fails with the gateway's secret check removed.
- .NET **403/403**.
- **Live with Claude Code 2.1.316 in VS Code:** a throwaway Companion (port 47390) installed its hooks through its own API into the project's `.claude/settings.local.json`. One `AskUserQuestion` reached `PreToolUse` and then `PermissionRequest` (8 ms apart). Both got `{}`, and the VS Code dialog appeared at once (confirmed by the user). Uninstall through the API restored the file (plus a backup). Test files were removed afterwards.

Findings:
- Claude Code accepts the http hook shape, the header, `timeout: 3600` and an empty-object reply.
- `AskUserQuestion` also triggers `PermissionRequest` (noted under 11C-4).

Not checked:
- The `PermissionRequest` hook for a real tool approval (auto mode rarely prompts). Left for 11C-4.
- The dashboard card in a browser.

### 11C-2 result (2026-12-23)

| Piece | Where |
|---|---|
| Mapper: one `AskUserQuestion` input becomes a question set `cq-…` with one card per question (`<set>:q<i>`, options `o<n>`). Header becomes the tab label ("Question N" if there is none), `multiSelect` becomes `multiple`, "(Recommended)" sets `IsRecommended`, and Other is always offered. Input it cannot answer faithfully is refused, and then the dialog shows in VS Code as usual: 1–4 questions with unique text, 1–8 options with unique labels, length caps. Answers use Claude Code's format: the original labels, plus the Other text, joined with `", "`. | `src/FreeRein.Companion/Hooks/ClaudeQuestionMapper.cs` |
| Broker: answers from the browser only while the **Away switch** is on (in memory for now; 11C-3 makes it persistent). It also needs the session's `cwd` to be inside an approved workspace and at least one paired device that is not revoked and whose policy allows reading sessions, sending prompts and that workspace. Otherwise it returns no decision and VS Code asks. Cards are pushed only to those devices. The hook waits until every card is answered, then returns `allow` with the original `questions` and an `answers` map. If the hook request drops, the cards are marked `cancelled`. If nobody answers within `ClaudeHookTimeoutSeconds − 30` s, the cards are marked `expired` and the hook returns `deny` with a reason that asks Claude to ask again later (the wait-and-re-ask behaviour is finished in 11C-3). | `Hooks/ClaudeQuestionBroker.cs` |
| Tracker: `Answered` event (raised outside the lock) and `TryEnd(id, status)`. | `Models/AgentInteractionModels.cs` |
| Device answers: an `agent.prompt` that carries a `questionAnswer` for a broker card is checked against the card's workspace policy (`NotAuthorized` otherwise) and session, goes to the tracker and is **never** sent on as a prompt. Answers from the local dashboard (`/api/questions/{id}/answer`) work the same way. | `Adapters/AgentAdapterBridge.cs`, `Program.cs` |
| Gateway: `PreToolUse` for `AskUserQuestion` goes to the broker. `PermissionRequest` for `AskUserQuestion` is always passed through. Dashboard API `GET`/`POST /api/hooks/claude/away`. | `Hooks/ClaudeHookGateway.cs`, `Program.cs` |

Verification:
- `ClaudeQuestionTests` (20): mapping, refusals, answer format, Away off, outside a workspace, device filtering (other workspace, revoked, no prompt permission), allow output with partial answers still waiting, cancel, expiry deny, and the device answer path with a device from another workspace refused.
- .NET **423/423**.

Not checked:
- Live end to end with a real browser. That needs the browser UI (11C-5) and a paired device. The reply format itself was proven by the hook spike.
- The mutation run for the workspace check was cut off when Claude Code restarted. The source was restored and checked.

### 11C-3 result (2026-12-23)

| Piece | Where |
|---|---|
| Away switch, wait (5–180 min, default 60, option `ClaudeDefaultWaitMinutes`) and "Windows notification" choice, remembered in `<DataDir>/hooks/claude-forwarding.json`. A damaged file falls back to Away off. Claude Code's hook `timeout` is the wait plus 60 s; changing the wait marks the installed hooks "outdated" until "Update" is clicked. Replaces the 11C-1 option `ClaudeHookTimeoutSeconds`. | `src/FreeRein.Companion/Hooks/ClaudeForwardingSwitch.cs`, `Hooks/ClaudeHookInstaller.cs` |
| Broker: the wait comes from the switch. "Answer in VS Code instead" (`Release(setId)`) and turning Away off both end the cards (`cancelled`, "Moved to VS Code.") and return no decision, so VS Code shows its own dialog. Open cards are sent again when a device connects (only unanswered cards, only to devices allowed for the workspace, including a device paired while Claude waits, which then also gets the "answered" states). `ListOpen()` feeds the dashboard. | `Hooks/ClaudeQuestionBroker.cs`, `Program.cs` (`onSessionAttached`) |
| Windows notification when a question arrives while away: Windows PowerShell's toast API with XML-escaped text passed base64-encoded (question text can never become script). Clicking opens the dashboard. Off in tests and on other platforms. | `Hooks/ClaudeDesktopAlert.cs` |
| Dashboard: a "Claude Code is waiting for you" panel above every view, with tabs, radio buttons or checkboxes, the recommended option marked, Other with a text box, "Send answer" and "Answer in VS Code instead". Choices survive the 3-second refresh. The Claude Code card has the Away switch ("I'm away" / "I'm back"), the wait and the notification checkbox. API: `GET`/`POST /api/hooks/claude/away` (`away`, `waitMinutes`, `pcNotifications`; omitted fields unchanged), `GET /api/hooks/claude/questions`, `POST /api/hooks/claude/questions/{setId}/release` (404 when not waiting). | `wwwroot/index.html`, `wwwroot/app.js`, `Program.cs` |
| Spinner text now says where to answer ("FreeRein: answer on your phone or in the FreeRein dashboard"). | `Hooks/ClaudeHookInstaller.cs` |

Verification:
- 11 new tests: switch persistence, clamping and damaged file, wait-driven hook timeout, toast escaping, dashboard API with restart, release, Away off, reconnect re-delivery, open list, notification on/off.
- .NET **434/434**. `node --check` on `app.js`.
- **Live, Claude Code 2.1.316 in VS Code:**
  - The Windows notification appears (confirmed by the user).
  - With no hook deciding, the `AskUserQuestion` `tool_use` is in the transcript the moment the dialog opens (watched once a second for 10 minutes; no answer was written meanwhile). So the Away-OFF view-only card can come from the transcript.
  - A `deny` with the "still open" reason reaches Claude word for word (as a hook error on the tool call).
  - The `timeout` of 3600 s was already accepted in 11C-1.

Findings:
- **VS Code does not show the hook's `statusMessage`.** The user saw only the generic spinner. The text is kept (the terminal may show it), but in VS Code the notification and the dashboard panel are what point to where to answer.

Not checked:
- The dashboard panel in a browser with a real waiting question (needs a paired device; done with 11C-5).
- Clicking the notification to open the dashboard.

Moved:
- The browser's own Away switch and the "Claude is waiting for you" badge go to 11C-5. The switch needs a new message kind in the protocol schema, which is best added with the browser code that sends it.

### 11C-4 result (2026-12-23)

| Piece | Where |
|---|---|
| Approval broker: a `PermissionRequest` call is forwarded only while Away is on, for a session in an approved workspace, to paired unrevoked devices whose policy has `mayApprovePermissions` for that workspace. `AskUserQuestion` is never forwarded as an approval. Each approval gets an id `cp-<random>` and goes out as the existing `permission.request` (tool and summary). The first explicit decision counts: Allow returns `decision.behavior: "allow"`, Deny returns `deny` with "The user denied this in FreeRein." No decision within the wait returns `deny` with "…it was not run. End your turn and ask again when the user next writes."; nothing is ever allowed without a decision. "Decide in VS Code instead", Away off or a dropped hook request return no decision, so VS Code asks. Every device gets the end state (`agent.response` `{type: "permission_state"}`). Waiting approvals are resent on reconnect. | `src/FreeRein.Companion/Hooks/ClaudeApprovalBroker.cs` |
| Summary: Bash/PowerShell command and description, file and a short `-`/`+` diff for Edit, file and start of content for Write, edit count for MultiEdit, address for WebFetch, query for WebSearch, compact JSON otherwise; capped at 2,000 characters. | `ClaudeApprovalMapper` in the same file |
| Audit: every outcome is written as `claude.approval` with project, session, tool, request id, decision, the deciding device (or `LOCAL_COMPANION`) and a reason for timeouts, releases and drops. Metadata only: never the command or file. Device messages are also audited by `AuthorizedMessageRouter` as before. | same |
| Device decisions: `permission.decision` for a `cp-` id is checked against the approval's workspace and `mayApprovePermissions` (fail closed without a policy store; the same stricter check now also covers 11C-2 answers). Unknown or already-decided ids fail. `scope: "always"` is treated as once. | `Adapters/AgentAdapterBridge.cs` |
| Gateway routes `PermissionRequest` (except `AskUserQuestion`) to the broker. Workspace and device checks are shared with the question broker. | `Hooks/ClaudeHookGateway.cs`, `Hooks/ClaudeHookScope.cs` |
| Dashboard: approvals appear first in the "Claude Code is waiting for you" panel with the summary, **Allow once** (after a confirmation), **Deny** and **Decide in VS Code instead**. API: `GET /api/hooks/claude/approvals`, `POST /api/hooks/claude/approvals/{id}/decision` (`allow`/`deny`; 400 otherwise, 404 when not waiting), `POST /api/hooks/claude/approvals/{id}/release`. | `wwwroot/app.js`, `Program.cs` |

The browser already shows `permission.request` as an Allow/Deny card and asks for its sensitive-action check (WebAuthn or a confirmation) before Allow; closing the card on `permission_state` and showing several at once are added to 11C-5.

Verification:
- `ClaudeApprovalTests` (10): summaries and cap, the forwarding conditions (Away, workspace, right, revoked, other workspace, `AskUserQuestion`), allow with first-decision-wins and audit, deny, timeout deny with no later allow, release / dropped / Away off, reconnect and dashboard list, device decision rights, dashboard API.
- Removing the right check from the device decision path fails the rights test.
- .NET **444/444**. `node --check` on `app.js`.

Not checked:
- **Live with a real tool approval.** The test needed a temporary local hook that approves a harmless `echo` by itself. Claude Code's auto mode blocked setting that up ("undermining oversight"), so the reply format (`decision.behavior`, `message`) is still taken from the documentation. Allow it when asked, or check it together with 11C-5 from the browser.

### 11C-5 result (2026-12-23)

| Piece | Where |
|---|---|
| Protocol: new kind **`claude.away`** (M→P, `{away?}`), in both schema copies and the protocol doc. It needs `maySendPrompts` (authorizer and handler). Without `away` it only asks for the state. The PC answers on `agent.response` `{type: "claude_away", away, waitMinutes}`, sends it on every connect, and sends it to every device with `maySendPrompts` whenever the switch changes (also from the dashboard). | `src/FreeRein.Connectivity.Protocol/schema/inner-message-v1.json`, `docs/protocol/connectivity-protocol.md`, `PairPolicyAuthorizer.cs`, `Adapters/AgentAdapterBridge.cs`, `Hooks/ClaudeQuestionBroker.cs`, `Program.cs` |
| Transcript: an `AskUserQuestion` call reads "Claude asks: <first question> (+N more)", with each question and its options (○ single, ☐ multiple, with descriptions). This is what the browser shows while VS Code asks. | `Bridge/ClaudeCodeTranscriptParser.cs` |
| Browser, Away switch: "Claude Code: I'm away" bar with a switch at the top of Chat (shown once the PC reports the state). The hint shows the wait. | `mobile/app/App.tsx`, `src/sessionController.ts` |
| Browser, questions: while a question waits in another session (a VS Code session asking while away), the Question Tabs show every session's questions, so nothing waits unseen. After an answer the next unanswered tab opens. The duplicate "(Recommended)" suffix is dropped next to the Recommended badge. | `src/sessionController.ts`, `components/QuestionTabs.tsx`, `packages/connectivity/src/questions.ts` |
| Browser, approvals: several can wait ("1 of N"), a re-delivered one is not shown twice, and a card closes when it was decided on another device or the PC, expired, or moved to VS Code. The status line says which. The summary sits in a scrollable monospace box. Allow still asks for the browser's sensitive-action check. | `packages/connectivity/src/approvals.ts`, `src/sessionController.ts`, `App.tsx` |
| Browser, waiting: a "Claude is waiting for you" banner with the counts, the Chat tab badge counts questions and approvals, and session rows show "Waiting for you". | `App.tsx`, `components/ProjectSessionsScreen.tsx` |
| Browser, Away off: a running `AskUserQuestion` in the chat shows as a read-only "Claude is asking in VS Code" card with the questions and options, and a hint to answer in VS Code. It turns into a normal tool row once answered. | `components/ChatTranscriptView.tsx` |

Verification:
- .NET **448/448**: new tests for `claude.away` rights and state reply, the broadcast on change and on connect (no state for devices without the right or revoked), the transcript format, and the authorizer rule. One test (live revoke) had to read the Away state sent on connect first: otherwise the close could land while nothing was reading, and the client lost its "device revoked" reason.
- TS **145/145** (new: `PendingApprovalsStore`, cross-session question helpers, the kind list). App typecheck and web build clean.

Not checked:
- The whole flow on a phone browser through the Relay. That needs the new Companion running on the PC and a Relay image with the new web build. This is the final phone test of Phase 11C, and it also covers the 11C-4 live approval check.

### 11C-6 result (2026-12-23)

Facts about Codex hooks (official docs, codex-cli 0.123.0 installed here):
- Codex runs only `command` hooks (and `mcp_tool`), never `http`.
- The user hooks file is `$CODEX_HOME/hooks.json`, else `~/.codex/hooks.json`.
- `PermissionRequest` has the same input fields and the same answer shape as Claude Code's (`tool_name`, `tool_input`, `cwd`, `session_id`; `decision.behavior` allow/deny with a `message`). Patches come as `apply_patch` with the patch text in `tool_input.command`.
- Codex runs a non-managed hook only after the user trusts it (`/hooks` in the CLI, Settings > Hooks in the app). Trust is tied to the hook's content.

| Piece | Where |
|---|---|
| Shared settings-file helper: strict JSON, timestamped backup, atomic replace, removal of emptied containers. The Claude Code installer now uses it too. | `Hooks/HookSettingsFile.cs`, `Hooks/ClaudeHookInstaller.cs` |
| Forwarder: a Windows PowerShell script in `<DataDir>/hooks/freerein-codex-permission-request.ps1` (UTF-8 with BOM, for PowerShell 5.1). It reads the hook secret from its file at run time, so the secret is not in `hooks.json`. It posts the input to the Companion and prints the answer. On any error, or with no decision, it prints nothing and exits 0, so Codex asks as usual. | `Hooks/CodexHookInstaller.cs` |
| Installer: one `PermissionRequest` entry (no matcher, `command` runs the forwarder). The entry is recognised by the script's file name. Its timeout is fixed at the longest wait plus the margin (10 860 s), because a changing timeout would make the user trust the hook again. The broker still ends the wait at the user's own wait. Status is Installed/Outdated/NotInstalled/Unreadable, and also checks that the script is there and unchanged. Option `CodexHooksPath`. | `Hooks/CodexHookInstaller.cs`, `CompanionOptions` |
| Endpoint `POST /hooks/codex/permission-request` (same secret and checks) goes to the approval broker as agent "Codex". Its last call is shown on its own (`/api/hooks/codex`). | `Hooks/ClaudeHookGateway.cs` |
| Broker: an agent label per approval. Device cards show `Codex: <tool>` (the phone needs no change), the dashboard says "Codex wants to use…", `ClaudeOpenApproval.Agent`, audit kind `codex.approval`. The summary shows the patch for `apply_patch`. Same rules as Claude Code: Away on, approved workspace, devices with the approval right, deny on timeout. | `Hooks/ClaudeApprovalBroker.cs` |
| Dashboard: "Codex approvals" card with Connect/Update/Disconnect and the trust step. APIs `GET /api/hooks/codex`, `POST /api/hooks/codex/install`, `POST /api/hooks/codex/uninstall`. | `wwwroot/index.html`, `wwwroot/app.js`, `Program.cs` |

Verification:
- .NET **459/459**. New tests cover:
  - the installer: fresh file, other hooks kept, backup, idempotent, uninstall restoring the structure, outdated after a port change or an edited script, refusing non-strict files;
  - the endpoint: secret, no decision, metadata only;
  - the dashboard API;
  - Codex labelling and audit in the broker, and the `apply_patch` summary;
  - the real forwarder run by Windows PowerShell against a raw local HTTP server: it sends the body and the secret header, prints the answer with non-ASCII text intact, and prints nothing (exit 0) when the Companion is down or has no decision.
- Live on a throwaway Companion (port 47390, scratch data folder and hooks file): Connect wrote the entry, and the exact `command` string from `hooks.json` reached the Companion when launched through `cmd.exe /c` and when launched directly. Disconnect removed the entry and the script.

Not checked:
- A real Codex session. The user has to trust the hook in Codex first, and the session runs on their Codex account.
- Which shell Codex uses for hook commands on Windows (undocumented). cmd and a direct launch work; a PowerShell host was not confirmed.
- What Codex does when the hook times out or exits non-zero for `PermissionRequest` (undocumented). The forwarder always exits 0.
- If the user's `config.toml` also has a `[hooks]` table, Codex warns that one layer uses both files. FreeRein doesn't check for this.

### 11C-7 result (2026-12-23, spike)

Setup: temporary hooks in the project's `.claude/settings.local.json` (git-ignored, removed afterwards), driven by a scratch script. They acted only on new sessions, never on the session running the spike. The user ran three prompts in new Claude Code panels in VS Code (Claude Code 2.1.316). The headless CLI could not be used because its sign-in had expired.

Docs (code.claude.com/docs/en/hooks):
- A Stop hook keeps the turn going with `decision: "block"` and a `reason`. `stop_hook_active` is true on the next stop.
- Claude Code ends the turn after **8 continuations in a row**; the count resets when Claude calls a tool (`CLAUDE_CODE_STOP_HOOK_BLOCK_CAP` raises it).
- `continue: false` "doesn't block a PreToolUse tool call", so to block one, also return `permissionDecision: "deny"`.
- The `Interrupt` event needs 2.1.335 and later. Its output is ignored, so it is not a control channel.
- There is no documented way for another program to type a prompt into, or stop, a running interactive session.

| Test | What happened | Verdict |
|---|---|---|
| **Live view:** a Stop hook queued two "phone prompts" (reply PONG1, then PONG2) | The same VS Code panel continued twice, so the mechanism works. Claude Code stored each reason as "Stop hook feedback" (`isMeta`, `rowSource: "hook"`), wrapped in a notice that text a hook only relays is data, not a message from the user. Claude replied each time that it could not tell whether the user had sent it, and did not follow it. The panel did not show the injected text. | **Not viable, by design.** A hook can't speak as the user, and making the text look more like the user would defeat a safety measure. Prompts from the browser keep the separate `claude --print --resume` path. |
| **Stop, `continue: false` only** (PreToolUse on Bash) | The command **still ran**. Then the turn ended without the final reply. The transcript has `hook_stopped_continuation` with the stop reason; VS Code showed no message. | Not enough on its own. |
| **Stop, `continue: false` plus `permissionDecision: "deny"`** | The command did **not** run. The panel showed "PreToolUse: Bash hook error: Stopped from FreeRein (spike)", and the turn ended with no further model call. | **Works.** Stop takes effect at Claude's next tool call. Text Claude is already writing finishes first. |

What this means for FreeRein:
- **Live view in VS Code:** dropped. The browser keeps showing the session from its transcript, and browser prompts run as a resumed headless turn (Phase 9 path).
- **Stop from the browser:** possible. It needs a PreToolUse hook for every tool (today it matches only `AskUserQuestion`). The hook answers deny plus `continue: false` for a session the user stopped from a device. Every tool call then makes a short loopback request; if the Companion is down, Claude Code goes on as usual. Implementing it is a separate decision (proposed 11C-7b).

### 11C-7b result (2026-12-23)

No protocol change: the browser's existing Stop sends `agent.stop`, which the authorizer allows only with `mayStopAgents`, and the handler checks the workspace.

| Piece | Where |
|---|---|
| Stop answers, as verified in the spike. `PreToolUse`: `continue: false` plus `permissionDecision: "deny"`. `PermissionRequest`: `continue: false` plus a deny. Both use one reason, shown in the panel and to Claude. | `Hooks/ClaudeSessionStopper.cs` (`ClaudeStopOutput`) |
| `ClaudeSessionStopper`. If the session is waiting in a hook on a question or an approval, that wait ends at once with the stop answer. Otherwise a stop is armed for the session's next tool call, for 3 minutes, so a turn that ended without another tool call doesn't stop a later turn started at the PC. It is refused when the Claude Code hooks are not installed. The requesting device is told `requested`, then `stopped` or `expired`. | `Hooks/ClaudeSessionStopper.cs` |
| The brokers have `HasPending(session)` and `StopSession(session)`. A stopped question card or approval card closes as cancelled ("Stopped from FreeRein."). The approval is audited as `deny` with the reason "stopped by user". | `Hooks/ClaudeQuestionBroker.cs`, `Hooks/ClaudeApprovalBroker.cs` |
| The `PreToolUse` hook now runs for **every tool** (it used to match only `AskUserQuestion`). An armed stop is checked first; any other tool call gets "no decision" at once. An install from before this change shows **Needs update**, and "Update Claude Code connection" widens the entry. Status text: "FreeRein: checking for your answer or a Stop from your phone". | `Hooks/ClaudeHookInstaller.cs`, `Hooks/ClaudeHookGateway.cs` |
| `agent.stop` for a bridged Claude Code session first tries FreeRein's own run, as before. If none is running, it stops through the hooks. A VS Code session now reports `canStop` while it runs or waits on the user, so the browser shows Stop. | `Adapters/AgentAdapterBridge.cs`, `Bridge/ClaudeCodeSessionBridgeProvider.cs`, `Program.cs` |
| PC to device: `agent.response {type: "claude_stop", sessionId, status, message}`. The browser shows it in the status line (`describeClaudeStop`). | `Connectivity/PeerStreamBridge.cs`, `packages/connectivity/src/approvals.ts`, `src/sessionController.ts` |

Verification:
- .NET **467/467**. New tests cover:
  - the stopper (refused without hooks; once-only; lapse; ends a waiting approval or question at once without arming);
  - the installer (no matcher; the old layout is outdated and gets widened);
  - end to end with a VS Code-style transcript: `canStop` true, `agent.stop` refused for an unauthorised device and handled for the phone, the next real `PreToolUse` call answered with the stop, and the call after it not stopped. Without hooks, `agent.stop` fails as before.
- TS **146/146** (one flaky QR timing test passed on rerun). App typecheck and web build clean.

Not checked:
- Stop from the phone through the Relay against a live VS Code session. Part of the final phone test. The hook answer itself was verified live in the 11C-7 spike (Test 3).
- The `PermissionRequest` stop answer (`continue: false` on that event) was not tried live. If Claude Code ignored it, the call would still be denied.
- What VS Code shows on each tool call while the Companion is stopped now that `PreToolUse` runs for every tool. Check during the phone test (exit criterion 5).

### 11C-8 result (2026-12-23)

`docs/security/connectivity-threat-model.md` now has:
- new assets: A9 (hook secret) and A10 (the user's agent settings files);
- a new adversary: T10 (a web page or another local program calling loopback);
- **TB7: agent hooks** in the diagram, the trust notes and a full STRIDE table (§4.4);
- residual risks 9 to 11;
- a short summary (§12).

The TB7 table covers:
- fake hook calls and DNS rebinding (secret, loopback, Host and Origin guard);
- where the secret lives, and the Codex forwarder reading it at run time;
- "a hook is not a gate": fall back to the local window, deny on timeout, never auto-allow;
- per-right, per-workspace device checks (questions, approvals, Away, Stop);
- first decision wins, and the audit kinds `claude.approval` and `codex.approval` (metadata only);
- why device text never reaches Claude through a Stop hook (11C-7);
- safe edits of the settings files;
- the forwarder and Codex trust;
- Stop limits;
- PC notification content;
- Relay metadata.

Every test named in the table exists in the repository (checked by script).

## Progress log

| Date | Section | Result |
|------|---------|--------|
| 2026-12-17 | Plan | Written; decisions D10-1…D10-4 by the user. |
| 2026-12-17 | 10A | Implemented (see "10A result"). .NET 318/318, installer e2e 30/30, ShellCheck clean. Fixed the pre-existing `/data` volume-ownership crash. Open: arm64 on hardware, real LE, first CI/release run. Phone not needed. |
| 2026-12-17 | 10B-1 | PC side implemented (see "10B-1 result"). .NET 340/340, 6/6 security mutants killed. |
| 2026-12-17 | 10B-2 | Phone side implemented (see "10B-2 result"). TS 131/131, app typecheck, audits clean. Open: on-device cellular test against a real Relay. |
| 2026-12-19 | 11 | Browser client implemented (see "Phase 11 result"). .NET 361/361, TS 137/137, typecheck and web build clean. Threat model updated. Open: real-browser test on a domain Relay (Safari on iPhone), image build. |
| 2026-12-23 | 11C | Planned (see "Phase 11C"). Hook spike passed in a live VS Code session (answers injected, no dialog shown). Decisions D11C-1…6 by the user. Found the local API Host/Origin gap (fix in 11C-0). |
| 2026-12-23 | 11C-0 | Local API guard implemented (see "11C-0 result"): Host allowlist (421) and same-origin state changes (403). .NET 387/387; live probe on a throwaway Companion. |
| 2026-12-23 | 11C-1 | Hook secret, installer, gateway and dashboard card (see "11C-1 result"). .NET 403/403. Live: VS Code session called both hooks; dialog unaffected. |
| 2026-12-23 | 11C-2 | Questions mapped to FreeRein cards; answers from authorised devices go back to the waiting hook (see "11C-2 result"). .NET 423/423. |
| 2026-12-23 | 11C-3 | Remembered Away switch and wait, re-delivery on reconnect, "Answer in VS Code instead", dashboard panel, Windows notification (see "11C-3 result"). .NET 434/434. Live: notification shown, transcript timing and deny reason confirmed; VS Code ignores the hook status text. |
| 2026-12-23 | 11C-4 | Tool approvals to devices and the dashboard with first-decision-wins, deny on timeout and audit (see "11C-4 result"). .NET 444/444. Live approval check blocked by auto mode; still open. |
| 2026-12-23 | 11C-5 | Browser Away switch (new `claude.away` kind), questions across sessions, several approvals closing on decisions elsewhere, waiting badges, read-only VS Code question card (see "11C-5 result"). .NET 448/448, TS 145/145, web build clean. Phone test open. |
| 2026-12-23 | 11C-6 | Codex approvals through a `PermissionRequest` command hook and a PowerShell forwarder; dashboard Connect card with the Codex trust step; shared settings-file helper (see "11C-6 result"). .NET 459/459. Live: forwarder reached a throwaway Companion via cmd and a direct launch. Real Codex session open. |
| 2026-12-23 | 11C-7 | Spike in VS Code: a Stop hook can keep a turn going, but Claude rightly treats the injected text as data, so live view through hooks is dropped. Stop works at the next tool call with PreToolUse deny plus `continue: false` (see "11C-7 result"). Temporary hooks removed. |
| 2026-12-23 | 11C-7b | Stop from the browser for VS Code sessions: ends a hook wait at once, else denies the next tool call and ends the turn; PreToolUse hook widened to every tool (see "11C-7b result"). .NET 467/467, TS 146/146, web build clean. Phone test open. |
| 2026-12-23 | 11C-8 | Threat model: TB7 agent hooks with STRIDE table, assets A9/A10, adversary T10, residual risks 9–11, summary §12 (see "11C-8 result"). Phase 11C code complete; final phone test open. |

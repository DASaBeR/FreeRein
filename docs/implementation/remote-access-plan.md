# FreeRein Remote Access Plan (Phases 10–12)

> Status: **10A implemented** (2026-12-17); 10B next. Written 2026-12-17. Follows [product-delivery-plan.md](product-delivery-plan.md) (Phases 7–9, done; v0.2.0-beta.1).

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

## Progress log

| Date | Section | Result |
|------|---------|--------|
| 2026-12-17 | Plan | Written; decisions D10-1…D10-4 by the user. |
| 2026-12-17 | 10A | Implemented (see "10A result"). .NET 318/318, installer e2e 30/30, ShellCheck clean. Fixed the pre-existing `/data` volume-ownership crash. Open: arm64 on hardware, real LE, first CI/release run. Phone not needed. |

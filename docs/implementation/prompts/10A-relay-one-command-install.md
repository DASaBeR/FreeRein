# Section 10A prompt: one-command Relay install (for the implementing model)

> **Not used:** on 2026-12-17 the user had Claude implement 10A directly. The prompt is kept as the 10A spec; the result and the 10B handoff are in [remote-access-plan.md](../remote-access-plan.md).

You are implementing **section 10A** of the FreeRein project. You have no earlier chat history: everything you need is in this prompt and in the files it lists. A separate reviewer will check your work, run every test, and try to break it.

## Read first (in this order)

1. `README.md`: what FreeRein is.
2. `docs/implementation/remote-access-plan.md`: **the plan for this section**, its decisions (D10-1…D10-4) and the 2026-12-17 findings.
3. `deploy/relay/README.md`, `deploy/relay/docker-compose.yml`, `deploy/relay/Caddyfile`, `deploy/relay/Dockerfile`, `deploy/relay/.env.example`.
4. `src/FreeRein.Relay/Cli/RelayAdminCli.cs`, `src/FreeRein.Relay/Storage/RelayRegistry.cs` (`CreateTenantAsync`, `CreateInviteAsync`, `ListTenantsAsync`), `src/FreeRein.Relay/Program.cs`, `src/FreeRein.Relay/RelayOptions.cs`.
5. `.github/workflows/release.yml` and `.github/workflows/ci.yml` (the `relay-container-linux` job).
6. `mobile/app/android/app/src/main/java/com/freerein/mobile/FreeReinNetModule.kt`: how Android checks a pin (leaf certificate, `sha256/` + base64 of SHA-256 over the DER SubjectPublicKeyInfo).
7. `tests/FreeRein.Relay.Tests/`: existing test style.

## Goal

A user runs **one command** on a fresh Linux server and gets a healthy, TLS-protected FreeRein Relay. The command prints a one-time **enrollment link** (and a terminal QR) that the PC Companion will consume in section 10B.

## Scope (do all of it)

### 1. Publish the Relay image (`.github/workflows/release.yml`)
- On tagged releases, build `deploy/relay/Dockerfile` for `linux/amd64` and `linux/arm64` (buildx) and push it to GHCR as `ghcr.io/${{ github.repository_owner }}` lowercased + `/freerein-relay:<tag>`. Use `GITHUB_TOKEN` with `packages: write` only on that job.
- Output the pushed **digest** and add `freerein-relay@sha256:…` to the release notes and `SHA256SUMS.txt`.
- Replace the stale default `ghcr.io/zeroone/freerein-relay:latest` in `docker-compose.yml` and `.env.example` with a placeholder that fails clearly when unset (for example `${FREEREIN_RELAY_IMAGE:?set FREEREIN_RELAY_IMAGE to a digest-pinned image}`).

### 2. Relay CLI `setup` command (`RelayAdminCli.cs`)
`dotnet FreeRein.Relay.dll setup [--tenant default] [--ttl 30m] [--public-url wss://host/ws] [--pin sha256/…] [--no-qr]`
- Creates the tenant if it does not exist (idempotent; a second run must not fail or duplicate it).
- Creates **one single-use** invite (`MaxUses = 1`), default TTL 30 minutes, maximum 24 hours.
- The public URL defaults to `FREEREIN_RELAY__PUBLICURL`; fail with a clear message if neither is set or it is not `wss://`.
- Prints the enrollment link
  `freerein+server://<host>[:port]/?v=1&url=<percent-encoded wss url>&invite=<token>[&pin=<percent-encoded sha256/…>]`
  and, unless `--no-qr`, the same link as a **terminal QR** (use the MIT-licensed `QRCoder` package via `Directory.Packages.props` with an ASCII/Unicode-block renderer; it must pass `dotnet list package --vulnerable`).
- Put link building and parsing in a small pure class (for example `EnrollmentLink` with `Build` and `TryParse`) so 10B can reuse the parser. `TryParse` rejects: wrong scheme, missing/unknown `v`, non-`wss` url, empty invite, a malformed pin, and duplicated parameters.
- The invite token is printed **only to stdout of this command**. It must never reach an `ILogger` or any file.

### 3. `deploy/relay/install.sh` (POSIX `sh`, passes `shellcheck`)
Run as `curl -fsSL https://raw.githubusercontent.com/<owner>/FreeRein/main/deploy/relay/install.sh | sh` or `sh install.sh [options]`.
- `set -eu`. Read prompts from `/dev/tty` so it works when piped. Every prompt has a flag equivalent for non-interactive use: `--domain <name>` | `--ip <addr>`, `--image <ref@sha256:…>`, `--dir /opt/freerein-relay`, `--yes`.
- **Docker**: if `docker` or the Compose plugin is missing, **ask before installing**. Use Docker's official convenience script, and print what it will do. Never install silently.
- **Domain mode**: Caddy + Let's Encrypt (the current Caddyfile). Check that the domain resolves to this server's public IP and warn, without failing, if it does not.
- **IP mode**: generate a self-signed **P-256** leaf with `openssl` (SAN = the IP, validity 825 days, key `chmod 600`). Mount it into Caddy with an IP-mode Caddyfile (`tls /certs/cert.pem /certs/key.pem`), compute the leaf SPKI pin exactly as Android does (`openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`, prefixed `sha256/`), and pass it to `setup --pin`. Keep the key on re-runs so the pin stays stable. Print a note that browsers (Phase 11) need domain mode.
- Write `.env` in the install dir with `umask 077` / `chmod 600`. The image must be **digest-pinned**: reject a tag-only `--image`. **Never build images on the server.**
- Run `docker compose up -d --no-build`, wait (bounded, about 120 s) for the relay health check, then run `docker compose exec -T relay dotnet FreeRein.Relay.dll setup …` and show its output.
- **Idempotent**: a re-run with the same options changes nothing except issuing a new code. `--new-code` only issues a new invite. `--uninstall` runs `compose down` and asks before deleting volumes and the install dir.
- On every failure, print a short hint with the fix: ports 80/443 in use, DNS mismatch, the health check timing out (show `docker compose logs --tail 50 relay`), or the shell not being root and lacking sudo.

### 4. Docs
- `deploy/relay/README.md`: a "One-command install" section at the top, with domain mode vs IP mode and what each supports.
- `docs/deployment/self-hosted-relay.md`: the same, briefly, and how to rotate the code.
- `docs/implementation/remote-access-plan.md`: set 10A's status, add a row to the progress log with real test counts, and write a **10A→10B handoff** note (what exists, the link format, known gaps).

## Hard rules

- **Do not decide security questions you were not given.** Examples: invite TTL limits beyond the ones above, any change to authentication or enrollment semantics in `AuthenticatedRelayRouter`, or exposing the admin port. Write them under "Open questions for review" in the handoff and continue with the rest.
- No secrets (invite tokens, private keys, `.env` contents) in logs, test output or committed files. Extend `LogRedactionCiTests` if needed.
- Do not touch the Companion, the mobile app, or `AuthenticatedRelayRouter.cs`. Those belong to 10B.
- Warnings are errors (`Directory.Build.props`). Keep central package management.
- Repo files use LF line endings, and `install.sh` must stay LF (add a `.gitattributes` rule).

## Required tests (failure paths, not just happy paths)

- `setup`: first run creates the tenant and invite; a second run reuses the tenant; the invite is single-use (a second enrollment with it fails at `TryEnrollWithInviteAsync`); an expired invite fails; it errors on a missing or non-`wss` public URL and on TTL over 24 h; and the token does not appear in captured logs.
- `EnrollmentLink`: round trip, plus a rejection test for each malformed case listed above.
- CI: a new job (or a step in `relay-container-linux`) runs `shellcheck deploy/relay/install.sh`. It then runs `install.sh --ip 127.0.0.1 --image <locally built image@digest> --yes` inside the runner against a locally built image (no push), checks `/healthz` through Caddy with the pin, re-runs it to prove idempotency (same pin, new code), and runs `--uninstall --yes`.

## Commands to run before you report

```powershell
dotnet build FreeRein.sln
dotnet test FreeRein.sln
dotnet list FreeRein.sln package --vulnerable --include-transitive
```
Also run `shellcheck deploy/relay/install.sh` (via Docker `koalaman/shellcheck` if not installed). If you have Docker locally, do a dry run of the IP-mode install against a locally built image.

## Report format

1. Files changed (grouped: CI, Relay, deploy, docs, tests).
2. Test results with exact counts (before → after).
3. Anything you could not run, and why.
4. Open questions for review.
5. The 10A→10B handoff note (also written into the plan doc).

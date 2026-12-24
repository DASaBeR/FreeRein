<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo/dark/freerein-logo-dark-horizontal.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/brand/documentation/documentation-logo.svg" />
  <img alt="FreeRein" src="assets/brand/documentation/documentation-logo.png" height="44" />
</picture>

# FreeRein Documentation

FreeRein is a self-hosted, privacy-first platform for controlling AI coding agents (Claude Code, Codex, OpenCode, and others) that run on the user's own PC, from a mobile app. This folder holds the architecture, security design, implementation roadmaps, and real-device verification reports for FreeRein.

## Repository status (updated 2026-12-06)

Phases 0–9 have been implemented and verified across `.NET 10` (`245` tests, `0` warnings, `0` vulnerabilities), `@freerein/connectivity` TypeScript (`106` tests, `0` vulnerabilities), the production Android app (`mobile/app/`, `36.4 MB` release APK live-verified on Redmi 9T against `FreeRein.Companion`), and GitHub Actions CI (`.github/workflows/ci.yml`).

*Historical note:* when Phase 0 design docs were first written on 2026-12-03, the repository was empty; sections in older design docs that describe "Proposed" behaviour have since been implemented and verified per [connectivity-roadmap.md](implementation/connectivity-roadmap.md) and [product-delivery-plan.md](implementation/product-delivery-plan.md).

## Reading order

| # | Document | Purpose |
|---|----------|---------|
| 1 | [architecture/connectivity-overview.md](architecture/connectivity-overview.md) | System shape, connection modes, layering, proposed solution layout, VPN coexistence |
| 2 | [architecture/connectivity-decisions.md](architecture/connectivity-decisions.md) | Architecture Decision Records (ADR-001 … ADR-013; spike findings added 2026-12-04) |
| 3 | [security/connectivity-threat-model.md](security/connectivity-threat-model.md) | Assets, trust boundaries, adversaries, STRIDE, mitigations, residual risk |
| 4 | [security/device-pairing-and-key-management.md](security/device-pairing-and-key-management.md) | Device identity, QR pairing, key storage, rotation, revocation |
| 5 | [protocol/connectivity-protocol.md](protocol/connectivity-protocol.md) | Framing, envelope, handshake, message kinds, lifecycle, limits |
| 6 | [deployment/self-hosted-relay.md](deployment/self-hosted-relay.md) | Planned Relay deployment with Docker Compose, configuration, operations |
| 7 | [implementation/connectivity-roadmap.md](implementation/connectivity-roadmap.md) | Phases 0–6 (connectivity core, completed 2026-12-06), exit criteria, test matrix, risks, open questions, progress log and handoff notes |
| 8 | [implementation/product-delivery-plan.md](implementation/product-delivery-plan.md) | Phases 7–9: 3-step delivery plan for the live Windows PC Companion, production Android Mobile app, and Linux VM Relay verification / network matrix / CI |
| 9 | [implementation/connectivity-spike-results.md](implementation/connectivity-spike-results.md) | Phase 0.5 connectivity spike: what was measured on a real phone and real networks |
| 10 | [implementation/native-crypto-gate-results.md](implementation/native-crypto-gate-results.md) | Phase 1A native crypto module measurements and the recommended module |
| 11 | [implementation/mobile-e2e-results.md](implementation/mobile-e2e-results.md) | Phase 8B live Redmi 9T ↔ `.NET 10` PC Companion end-to-end verification results |
| 12 | [implementation/network-matrix-results.md](implementation/network-matrix-results.md) | Phase 9A consolidated network & deployment verification matrix |
| 13 | [assets/brand/README.md](assets/brand/README.md) | Brand identity kit, color palette tokens, and production asset inventory |
| 14 | [implementation/remote-access-plan.md](implementation/remote-access-plan.md) | Phases 10–12 (planned 2026-12-17): one-command Relay install, remote pairing over the Relay, browser/PWA client (iOS), Linux/macOS Companion, OpenCode |

## Status legend

Each decision or section is marked with one of these statuses:

| Status | Meaning |
|--------|---------|
| **Proposed** | Designed, not yet approved or implemented |
| **Accepted** | Approved; implementation may start |
| **Implemented** | Code exists and the listed tests have actually been run and passed |
| **Superseded** | Replaced by a later decision (linked) |

As of 2026-12-06, ADR-001 through ADR-013 are **Implemented** and verified across `.NET 10`, TypeScript, and the production Android app (see [connectivity-decisions.md](architecture/connectivity-decisions.md), [connectivity-roadmap.md](implementation/connectivity-roadmap.md), and [product-delivery-plan.md](implementation/product-delivery-plan.md)).

## Section convention

Each document separates its content into these labelled parts:

- **Existing**: what is in the repository today (currently nothing)
- **Proposed**: the new design
- **Decisions**: links to ADRs
- **Assumptions**: things taken as true without verification
- **Open questions**: items that need a decision or a spike
- **Security limitations**: what the design does *not* protect against

## Glossary

| Term | Meaning |
|------|---------|
| **PC Companion** | The .NET 10 application on the user's PC. It hosts the connection listener and Agent Adapters, and launches agents locally. It is the trusted execution boundary. |
| **Mobile** | The React Native (TypeScript) app, which acts as the remote-control interface. It never runs agents. |
| **Relay** | An optional, user-hosted ASP.NET Core service that forwards *encrypted* frames between devices that cannot reach each other directly. |
| **Agent Adapter** | A PC-side component that translates typed protocol commands into actions on a specific agent (for example, Claude Code). |
| **Device Identity** | A device's long-term key pair, generated on and kept on that device. |
| **Pair** | An authorized, mutually authenticated relationship between two device identities (usually one Mobile and one PC). |
| **Secure Channel** | An end-to-end encrypted session between two paired devices, established with the Noise Protocol Framework. |
| **Routing ID** | A non-secret identifier the Relay uses to deliver frames. It is derived from the device's public key. |
| **SAS** | Short Authentication String: a short code derived from the handshake that both screens show, so the user can confirm the pairing. |

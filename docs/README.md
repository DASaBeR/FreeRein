# FreeRein Documentation

FreeRein is a self-hosted, privacy-first platform for controlling AI coding agents (Claude Code, Codex, OpenCode, and others) that run on the user's own PC, from a mobile app. This folder holds the **Phase 0** architecture and security design for FreeRein's connectivity infrastructure.

## Repository audit (2026-12-03)

The repository was audited before these documents were written. **It was empty**: no source code, solution, projects, README, tests, CI/CD configuration, or existing documentation.

As a result:

- **Existing functionality: none.** Every component, interface, project name, and behaviour in these documents is a **proposed design**.
- No existing abstractions could be reused or refactored, and none were assumed.
- Statements such as "the Relay does X" mean "the Relay is designed to do X". They do not describe running code.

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

## Status legend

Each decision or section is marked with one of these statuses:

| Status | Meaning |
|--------|---------|
| **Proposed** | Designed, not yet approved or implemented |
| **Accepted** | Approved; implementation may start |
| **Implemented** | Code exists and the listed tests have actually been run and passed |
| **Superseded** | Replaced by a later decision (linked) |

As of 2026-12-04, all documents and ADRs are **Proposed**, except ADR-002 and ADR-003, which are **Accepted**. The Phase 1A code (frame codec, message schema, version negotiation) and the Phase 1B code (Noise XXpsk3 and KK with SHA-256, SAS, device identity, key stores) are implemented in .NET and TypeScript, and their tests and the official and cross-language Noise vectors pass. ADR-002 (Noise) and ADR-003 (crypto libraries) were accepted on 2026-12-04.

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

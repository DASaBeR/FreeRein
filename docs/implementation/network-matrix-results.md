# FreeRein Network & Deployment Verification Matrix (Phase 9A)

**Last updated:** 2026-12-06

This document consolidates every network and deployment scenario measured across Phases 0.5–9A, distinguishing what has been **directly verified** from what requires external infrastructure or hardware.

## 1. Verified Connectivity Matrix

| Scenario | Mode | Verified in | Evidence & observed behavior |
|---|---|---|---|
| Same Wi-Fi LAN (IPv4) | Mode A | Phase 0.5 spike, Phase 2A/2B, Phase 7A | Measured ~2 ms LAN RTT on Redmi 9T; Windows DNS-SD `_freerein._tcp` round-trip verified; Windows Firewall Public-profile block detected read-only by `WindowsFirewallDiagnostic` with explicit Option A/B hints |
| USB `adb reverse` loopback (production app ↔ `.NET 10` Companion) | Mode A | Phase 8B ([mobile-e2e-results.md](mobile-e2e-results.md)) | Redmi 9T (`com.freerein.mobile`) ↔ `FreeRein.Companion`: Android Keystore persisted `DeviceId`, live `Noise_XXpsk3` QR pairing (matching SAS `002827`), `Noise_KK` reconnect, **7 ms encrypted ping/pong RTT**, live PC revoke |
| IPv4 + scoped IPv6 (`[fe80::1%2512]:47321`) & staggered endpoint race | Mode A / B | Phase 3A (`PrivateNetworkAndDiagnosticsTests.cs`, `connection.ts`) | `EndpointParser` preserves RFC 6874 `%25zone` on `Uri.OriginalString` and strips `ScopeId` in shareable QR endpoints; staggered race cancels losing attempts cleanly |
| WireGuard private network | Mode B | Phase 0.5 spike ([connectivity-spike-results.md](connectivity-spike-results.md)), Phase 3A | Detect-and-use worked with zero FreeRein VPN/route edits (`10.66.66.2` labelled `WireGuard`); Public-profile firewall rule scoped to `10.66.66.0/24` verified; LAN preferred over hub-and-spoke VPN (2 ms vs 410 ms) |
| Tailscale installed-not-connected (`169.254.x.x`) | Mode B diagnostic | Phase 0.5 spike, Phase 3A | Detected as `InstalledNotConnected` in both `.NET` `NetworkDiagnostics` and TS `classifyTailscaleAdapter`; never advertised as usable; surfaces honest hint pointing to Mode C Relay |
| Cellular ↔ Wi-Fi transitions & 3.5 min background suspend | Mode A / B / C | Phase 0.5 spike, Phase 5A (`MobileNetworkController`) | Non-VPN `ConnectivityManager.registerNetworkCallback` tracks underlying transport beneath VPNs; Wi-Fi→Cellular immediately drops LAN and re-races private/Relay; app resume arms 2 s liveness probe & resets backoff |
| Self-hosted Relay (Mode C, multi-pair, load, restart storm) | Mode C | Phase 4A/4B, Phase 5B (`RelaySecurityAndIntegrationTests.cs`, `RelayLoadTests.cs`) | Full rendezvous `XXpsk3` pairing + dual-signed `grant.create` + `presence` + `Noise_KK` + `grant.revoke`; 10 / 50 / 100 concurrent pairs with **0 misrouted frames** (p50 `0.26–1.83 ms`, p99 `4.53–10.76 ms`); 50-device `1001 Going Away` reconnect storm recovered in `442.4 ms` |
| Port-forwarded PC listener hardening | Mode A / B | Phase 3B (`PortForwardingAndPreAuthTests.cs`) | 2 KiB pre-auth frame cap (`PreHandshakeMaxFrameBytes`), pre-auth non-handshake rejection, per-IP rate limiting, explicit UI port-forwarding warning |

## 2. Deployment & External-Hardware Matrix

| Scenario | Status | Notes |
|---|---|---|
| `deploy/relay/docker-compose.yml` syntax & schema | **Verified locally (2026-12-06)** | `docker compose --env-file deploy/relay/.env.example -f deploy/relay/docker-compose.yml config --quiet` passed (`exit 0`) |
| Linux Relay container `docker build` + `docker run` (`--read-only`, `--cap-drop ALL`, `512m`, `healthcheck`, Admin CLI) | **Automated in CI (`.github/workflows/ci.yml`)** | Local Windows Docker Desktop engine was stopped during Phase 9A; full Linux container smoke test runs automatically in the `relay-container-linux` GitHub Actions job and is ready for any Linux VPS (`deploy/relay/README.md`) |
| Dual-stack public IPv6 & guest-Wi-Fi client isolation | **Not verified on physical AP** | Endpoint parsing, scoped IPv6, and Relay fallback logic are unit-tested; physical AP verification requires an IPv6-routed / client-isolated Wi-Fi router |


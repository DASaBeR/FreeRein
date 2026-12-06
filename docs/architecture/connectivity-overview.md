# Connectivity Overview

**Status:** Proposed · **Last updated:** 2026-12-03

## 1. Existing

The repository is empty (audited 2026-12-03). There are no existing Mobile, PC Companion, Agent Adapter, protocol, transport, authentication, or pairing implementations, and no tests or CI. **Everything below is proposed.**

## 2. Goals and non-goals

### Goals

- A Mobile device controls AI coding agents running on the user's own PC, from anywhere.
- No mandatory FreeRein-operated or third-party infrastructure.
- End-to-end encryption between devices, independent of the transport and of the Relay.
- One application protocol across three connection modes.
- One user-hosted Relay serves many users, PCs, and mobile devices, with strict isolation between pairs.
- Agents and AI-provider traffic stay on the PC, in the PC's existing network environment.

### Non-goals

- Not a VPN, remote desktop, remote shell, file server, or general-purpose proxy.
- No system VPN (Android `VpnService`, iOS Network Extension, Windows virtual adapters).
- No changes to routes, DNS, proxy settings, or other VPN clients' configuration.
- No cloud-side AI execution or AI proxy.

## 3. System context

```mermaid
flowchart LR
    subgraph Phone["Mobile device"]
        M[FreeRein Mobile<br/>React Native / TS]
    end

    subgraph Net["Transport (one of)"]
        A[Mode A: LAN direct]
        B[Mode B: existing private network<br/>WireGuard / Tailscale / ZeroTier / corp VPN / port forward]
        C[Mode C: self-hosted Relay<br/>ASP.NET Core, WSS]
    end

    subgraph PC["User's PC"]
        P[PC Companion<br/>.NET 10]
        AA[Agent Adapters]
        AG[Agent processes<br/>Claude Code, Codex, OpenCode, ...]
    end

    AI[(AI providers)]

    M <-->|Noise E2E session| A & B & C
    A & B & C <-->|Noise E2E session| P
    P --> AA --> AG
    AG -->|PC's own network,<br/>incl. user's VPN / split tunnel| AI
```

The Relay sees only ciphertext plus the routing metadata it needs (see [threat model §6](../security/connectivity-threat-model.md#6-metadata-visible-to-the-relay)).

## 4. Layering

| # | Layer | Responsibility | Proposed component |
|---|-------|----------------|--------------------|
| 1 | Discovery | Find candidate endpoints (mDNS, manual entry, Relay URL). Never authorizes. | `FreeRein.Connectivity.Discovery` |
| 2 | Transport | Move opaque binary frames (WebSocket over LAN, private network, or Relay) | `FreeRein.Connectivity.Transport.WebSockets` |
| 3 | Device authentication | Relay: signed challenge. Direct: covered by the Noise handshake. | `Security`, `Relay` |
| 4 | Secure channel | Noise handshake, AEAD transport, rekey, replay protection | `FreeRein.Connectivity.Security` |
| 5 | Application protocol | Typed, versioned messages: commands, streams, permissions, acks | `FreeRein.Connectivity.Protocol` |
| 6 | Lifecycle | States, heartbeats, reconnects, resume, backpressure | `IConnectionManager` |

Agent Adapters only use layer 5, through `IMessageRouter`. Replacing a transport never touches them.

## 5. Connection modes

### Mode A: Local network direct (default)

1. The user turns on "Local network" in the PC Companion and picks the interface(s) to listen on. The default is **no listener** until the user enables it.
2. The PC listens with Kestrel (WebSocket) on the chosen interface addresses and port (configurable; proposed default 47321/tcp).
3. The PC advertises `_freerein._tcp` through mDNS/DNS-SD. The advertisement holds only an instance ID and a public-key fingerprint prefix.
4. The Mobile discovers the PC. If multicast is blocked, the user enters the IP address and port (IPv4 or IPv6), or the address comes from the QR code.
5. First time: QR pairing ([pairing doc](../security/device-pairing-and-key-management.md)). Afterwards: a Noise KK handshake using the pinned keys.

The design must handle multicast being unavailable (AP/client isolation, guest Wi-Fi) and Windows Firewall prompts. The diagnostics separate "not discovered" from "discovered but unreachable".

### Mode B: Existing private network

Mode B uses the same listener and protocol as Mode A. The only difference is the address: the user binds the listener to the VPN interface address (for example, a Tailscale `100.x` address or a WireGuard tunnel address), or enters it manually on the Mobile.

- FreeRein does not install, configure, or query third-party VPN clients.
- Some VPNs block device-to-device traffic. Diagnostics report "route unavailable" and suggest Mode C.
- **Router port forwarding** is supported but documented as *exposing a listener to the internet*. Mitigations:
  - Only KK handshakes from already-paired keys are accepted.
  - Pairing is allowed only during an explicit, short pairing window.
  - Handshake attempts are rate-limited per source IP.

### Mode C: Self-hosted Relay

- The PC and Mobile each open an outbound WSS connection to the user's Relay and authenticate with their device signing key.
- The Relay forwards frames only between devices that have a server-side **pair grant**, and only after a separate E2E Noise session exists between the endpoints.
- This mode works through CGNAT and restricted inbound ports, because both connections are outbound.
- See [self-hosted-relay.md](../deployment/self-hosted-relay.md).

### Mode selection

The Mobile keeps a list of endpoints for each paired PC (LAN, private address, Relay). The connection manager tries them in a user-configurable order: LAN, then private network, then Relay by default. Each attempt has a short timeout.

**Every mode uses the same Noise authentication.** Switching modes never weakens security, and there is no plaintext fallback.

## 6. Proposed solution layout

```
FreeRein.sln
src/
  FreeRein.Connectivity.Abstractions/     interfaces, state enums, diagnostics codes
  FreeRein.Connectivity.Protocol/         envelope, typed messages, validation, versioning
  FreeRein.Connectivity.Security/         Noise handshake/transport, replay window, IKeyStore
  FreeRein.Connectivity.Security.Windows/ DPAPI key store (platform-isolated)
  FreeRein.Connectivity.Transport.WebSockets/  client + server framing, bounded queues
  FreeRein.Connectivity.Discovery/        mDNS/DNS-SD advertiser, manual endpoints
  FreeRein.Relay/                         ASP.NET Core relay (router, registry, ACL, admin CLI)
  FreeRein.Companion.Connectivity/        host integration into PC Companion (Phase 6)
mobile/
  packages/connectivity/                  TypeScript implementation of the same protocol
tests/
  FreeRein.Connectivity.*.Tests/          unit
  FreeRein.Connectivity.IntegrationTests/ in-process PC <-> client <-> relay
  FreeRein.Connectivity.SecurityTests/    adversarial scenarios
  FreeRein.Relay.LoadTests/               10 / 50 / 100 pairs
  interop/                                .NET <-> TS Noise and protocol test vectors
deploy/relay/                             Dockerfile, docker-compose.yml, Caddyfile sample
```

### Core interfaces (in `Abstractions`)

| Interface | Responsibility |
|-----------|----------------|
| `IConnectionProvider` | Produces an `ITransportConnection` for one endpoint kind (LAN, Direct, Relay) |
| `ITransportConnection` | Sends and receives opaque frames, with bounded queues and cancellation |
| `ISecureChannel` | A Noise session over a transport: `SendAsync`/`ReceiveAsync` of plaintext app messages, rekey |
| `IDeviceIdentity` | Public keys, device ID, and sign/DH operations. Private keys are not exposed. |
| `IKeyStore` | Platform secure storage (DPAPI, Keystore, Keychain) |
| `IPairingService` | Creates pairing sessions (QR), completes pairing, revokes pairs |
| `IConnectionManager` | Endpoint selection, state machine, reconnects, diagnostics |
| `IRelayClient` | Relay authentication, presence, pairing rendezvous, frame forwarding |
| `IMessageRouter` | Dispatches typed app messages to handlers (Agent Adapters) and enforces authorization |

These interfaces are a starting point. They will be trimmed during Phase 1 if any turns out to be unnecessary.

## 7. Connection state model

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> NetworkAvailable: OS reports network
    NetworkAvailable --> TransportConnected: TCP/WS open
    TransportConnected --> DeviceAuthenticated: relay challenge OK (Mode C) / skipped (A,B)
    DeviceAuthenticated --> SecureChannelEstablished: Noise handshake OK
    SecureChannelEstablished --> PairAuthorized: peer key ∈ local pair store, not revoked
    PairAuthorized --> AgentSessionAvailable: PC reports agent session(s)
    TransportConnected --> Failed: timeout / error
    DeviceAuthenticated --> Failed
    SecureChannelEstablished --> Failed
    Failed --> Backoff
    Backoff --> NetworkAvailable: exponential backoff + jitter
    AgentSessionAvailable --> Disconnected: graceful close
```

- A successful WebSocket connection **does not** mean the device is authenticated. The UI and APIs report each state separately.
- Any failure in the authentication or crypto layers moves to `Failed` (fail closed) with a typed diagnostic code. There is no downgrade path.

## 8. VPN and split-tunneling coexistence

### Rules

- The PC Companion uses ordinary .NET socket APIs (`Socket`, Kestrel, `ClientWebSocket`). It does not change routes, DNS, proxy settings, firewall rules (beyond the optional, user-approved Windows Firewall prompt for the listener), or virtual adapters.
- Agents are launched as normal child processes of the PC Companion. They inherit the user's environment, including `HTTP(S)_PROXY` variables, through `ProcessStartInfo`. FreeRein never routes AI-provider traffic through the Relay or through itself.
- The Mobile app uses normal app networking. It never uses `VpnService` or a Network Extension.

### Known limitations

These must be documented to users, not hidden:

| Split-tunnel mechanism | Effect on agents launched by FreeRein |
|------------------------|---------------------------------------|
| Route-based (full or partial tunnel) | Agents follow the routing table like any other process. Expected to work. |
| Process/app-based (by executable path) | Rules usually match the agent executable (`claude.exe`, `node.exe`). A child launched by FreeRein normally still matches its own executable. Rules keyed on the *parent* process may not apply. |
| Windows Filtering Platform (WFP) per-app filters | Depends on the vendor. Cannot be verified by FreeRein. |
| Proxy-based (system or env proxy) | Env proxies are inherited. A system proxy (WinINET/WinHTTP) applies only if the agent uses it. |
| Helper processes / local proxies started by the agent | Outside FreeRein's control. Behave as the agent intends. |

### Diagnostics

The design includes a "Network environment" panel on the PC. It shows:

- the agent executable path and PID;
- the listener's bound interfaces;
- the selected transport.

It does **not** claim that agent traffic goes through a given VPN. FreeRein cannot verify that.

## 9. Decisions

See [connectivity-decisions.md](connectivity-decisions.md): ADR-001 (single protocol), ADR-002/003 (Noise), ADR-004 (WebSocket transport), ADR-006 (discovery), ADR-011 (no network modification).

## 10. Assumptions

- The PC Companion targets Windows 10/11 first. Linux and macOS are possible later because the core libraries are cross-platform; only the key store is Windows-specific.
- Mobile is React Native with TypeScript. v1 is **Android only, minimum Android 10 / API 29** (decided 2026-12-04); iOS is a post-v1 decision.
- One PC can pair with several Mobiles, and one Mobile with several PCs.
- The agent CLIs are installed and authenticated by the user on the PC, outside FreeRein.

## 11. Open questions

1. ~~Is iOS in scope for v1?~~ **Decided 2026-12-04: no, Android only for v1.** iOS (background connectivity, Bonjour permission work) is revisited after v1.
2. ~~Should the PC Companion run as a user-session app (proposed) or as a Windows service?~~ **Decided 2026-12-06: user-session app** (keeps CurrentUser DPAPI, user env, and VPN split-tunnel rules).
3. ~~Should Linux or macOS PC Companion support be planned for v1?~~ **Decided 2026-12-06: Windows 10/11 only for v1**; core libraries stay cross-platform for Linux/macOS later.

## 12. Security limitations

- A compromised PC or a compromised agent is outside the protection of this design.
- The Relay necessarily sees metadata: IP addresses, timing, sizes, and pair relationships.
- Port forwarding exposes a pre-authentication attack surface on the PC listener.

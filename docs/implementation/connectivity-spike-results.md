# Connectivity Spike Results (Phase 0.5)

**Status:** Complete except rows 3, 4 and 5/5b/5c (see section 4) · **Last updated:** 2026-12-04

Results are recorded honestly: **pass**, **fail**, or **not tested**. Local tests prove the code paths. They do **not** prove that real networks or the Android phone work. Only the manual device matrix below proves that.

## 1. Automated local checks (loopback, Windows 11, .NET 10.0.301)

Script: `spike/scripts/e2e-local.ps1`. Run on 2026-12-04.

| Check | Result |
|-------|--------|
| Direct IPv4 (`ws://127.0.0.1`): 50 pings + 256 KiB binary echo | pass |
| Direct IPv6 (`ws://[::1]`) | pass |
| Relay, plain `ws` | pass |
| Relay, `wss` with self-signed certificate + SPKI pin | pass |
| Relay, `wss` with wrong pin → rejected | pass |
| Relay, `wss` self-signed without pin → rejected (`UntrustedRoot`) | pass |
| PC reconnects to Relay after Relay restart (backoff) | pass |
| mDNS registration via Windows DNS-SD API (`DnsServiceRegister`) | pass (registration only; discovery from the phone not tested) |

### Relay in Docker (same PC, `--profile ip`)

| Check | Result |
|-------|--------|
| Image build (`aspnet:10.0`, non-root, read-only rootfs, `cap_drop: ALL`) | pass |
| `gen-cert` inside container writes to the `/data` volume | pass |
| PC → `wss://…:8443` pinned, probe → `ws://…:8080` (variant 3) | pass |
| PC and probe both via pinned `wss` (variant 2) | pass |
| Variant 1 (domain + Caddy + Let's Encrypt) | not tested (needs a real domain and server) |

## 2. Observations so far

- **Interface detection works read-only.** On the dev PC, the scan found a WireSock (WireGuard-based) adapter, which the first version labelled `Unknown`, and labelled the WSL Hyper-V adapter as LAN. Both are fixed: WireSock is labelled `WireGuard`, and Hyper-V / Docker / VM adapters are labelled `Virtual` and excluded from `--bind auto`. **Implication for Phase 2:** labels are heuristics and will be wrong sometimes. The UI must show the raw interface name and address and let the user choose.
- **Binding to specific addresses misses VPNs that connect later.** `--bind any` covers them, but it also listens on every interface. Phase 2/3 must decide between rebinding on network change (`NetworkChange.NetworkAddressChanged`) and listening on any address with a per-connection check of the local address.
- **Self-signed certificates for IP-only Relays work in .NET with SPKI pinning.** Android (OkHttp) still needs to be verified (matrix row 8).

## 3. Manual device matrix (Android)

See the [roadmap Phase 0.5](connectivity-roadmap.md#phase-05-connectivity-feasibility-spike) for the scenario list. Summary as of 2026-12-04 (details in 3b and 3c). Device: Xiaomi Redmi 9T, Android 12.

| # | Scenario | Result | Notes |
|---|----------|--------|-------|
| 1 | Same Wi-Fi, mDNS discovery | pass | < 1 s |
| 2 | Same Wi-Fi, manual IPv4 | pass | needed a firewall rule (Public profile) |
| 3 | Same Wi-Fi, IPv6 | not tested | |
| 4 | Guest Wi-Fi / client isolation | not tested | |
| 5 / 5b / 5c | Tailscale | **blocked**, not tested end-to-end | ISP blocks the Tailscale control plane |
| 6 | WireGuard tunnel address | **pass** (Wi-Fi); **connect pass, Test failed** (mobile data) | user's own WireGuard server; direct `ws://10.66.66.2:47321`, no relay. Mobile leg lost 12–30% of packets, see 3d |
| 7 | Cellular, Relay with domain (`wss`) | **partial** | connect + pings pass; 256 KiB timed out (~3 KiB/s mobile path) |
| 8 | Cellular, Relay by IP, pinned self-signed | pass (slow) | pin works on device; ~6 KiB/s |
| 9 | Cellular, Relay by IP, plain `ws` | pass (slow) | ~4–5 KiB/s |
| 10 | Wi-Fi ↔ cellular mid-session | pass | Mode A: Wi-Fi off/on; Mode C: both directions, back 1.9 s after Wi-Fi loss |
| 11 | Backgrounded / locked, then resumed | pass | Mode A: link died at ~3.5 min, back ~5 s after resume. Mode C (cellular): link survived 7 min 49 s |
| 12 | Windows Firewall first-run behaviour | documented | Public profile blocks inbound silently; diagnostic + Option A/B hint required |
| 13 | X25519 + ChaCha20-Poly1305 on device | **pass (transitive)** | RFC vectors pass on the device; the same JS library's output matches .NET on 148 random cases (section 3e). Direct device-vs-.NET comparison not done. Pure JS too slow for bulk (X25519 67 ms, AEAD 0.4 MiB/s) |

## 3a. Android app build (2026-12-04)

| Check | Result |
|-------|--------|
| React Native 0.88.1 (new architecture, Hermes) release APK, `arm64-v8a`, 18.2 MB | pass (`BUILD SUCCESSFUL`) |
| Kotlin native module (NsdManager, SPKI pin TrustManager via `WebSocketModule.setCustomClientBuilder`, network callbacks) compiles | pass (runtime on device: not tested) |
| TypeScript type check | pass |
| Crypto check vectors (RFC 7748 / 8439) under Node | pass (on device: not tested) |

Dev-environment findings:
- On this PC, Windows reserves TCP 4938–5037 (Hyper-V/WinNAT), which blocks `adb`'s default port 5037. Workaround: `adb -P 5038` (the build script does this). Permanent fix, needs admin: reserve 5037 for `adb` before WinNAT starts.
- A failed NDK install (disk full) leaves an `ndk/<ver>` folder without `source.properties`, and Gradle then fails with `CXX1101`. Fix: delete that folder and rebuild.

## 3b. Device tests — Xiaomi Redmi 9T (M2010J19SG), Android 12 (API 31)

| Step | Result | Notes |
|------|--------|-------|
| APK install over USB (`adb -P 5038`) | pass | |
| Phone (192.168.1.3, Wi-Fi) → PC (192.168.1.2, Ethernet) TCP 47321, PC network profile **Public**, no firewall rule | **fail** (timeout) | Windows Firewall blocks inbound on Public networks by default |
| Same, after adding a narrow rule (port 47321, `RemoteAddress LocalSubnet`) | pass | `/info` returned `remoteAddress 192.168.1.3, detectedVia lan` |

**Product requirement from this finding:** firewall / network-profile diagnostic with an Option A / Option B user hint. See roadmap Phase 2.

**Mode A in the app (same Wi-Fi), 2026-12-04.** The phone also had a third-party VPN active (`tun0 10.10.14.1`, active network `wifi+vpn`).

| # | Check | Result | Measurement |
|---|-------|--------|-------------|
| 1 | mDNS discovery (Windows DNS-SD → Android NsdManager, API 31 resolve path) | pass | found + resolved in < 1 s |
| 2 | Direct connect to `ws://192.168.1.2:47321` (cleartext in release build) | pass | transport open 157 ms |
| 2 | 20 pings | pass | min 2 / median 2 / p95 4 / max 40 ms |
| 2 | 256 KiB binary echo | pass | intact, 295 ms |
| — | LAN works while a phone VPN is active | pass | LAN traffic not captured by that VPN (depends on the VPN's LAN-bypass setting) |
| 13 | Crypto vectors on Hermes (RFC 7748 §5.2, §6.1; RFC 8439 §2.8.2; tamper) | pass | |
| 13 | Crypto speed, pure JS (@noble) on Hermes | measured | **X25519 67 ms/op; ChaCha20-Poly1305 0.4 MiB/s** (Node on PC: 2.2 ms, 38 MiB/s) |

**Reconnect (PC listener stopped for ~21 s, then restarted):** pass. The phone detected the close immediately, retried with backoff (1.2 → 2.3 → 4.3 s), and reconnected 7 s after the listener returned (`recovered 27.9 s after loss`). Finding: while nothing was listening, each attempt took the full **10 s OkHttp connect timeout**, because Windows Firewall drops (rather than RST-rejects) SYNs to the allowed port when no process listens. Implications for Phase 2:
- use a shorter connect timeout (3–5 s) on direct endpoints;
- diagnostics cannot tell "Companion not running" from "unreachable" on Windows by TCP alone. mDNS presence (the advertisement disappears when the app stops) is the better signal.

**Wi-Fi off → on (row 10, partial: Wi-Fi only):** pass. Wi-Fi loss aborted the socket immediately ("Software caused connection abort"). Backoff 1.0 → 2.0 → 4.0 s, and the app was back on LAN **15.8 s after loss** (~5 s after Wi-Fi returned).

**Background ~20 min, then resume (row 11):** pass, with findings.
- While backgrounded, JS timers were paused (no heartbeats). After ~3.5 min the connection died (the PC saw an abort at 229 s), but the frozen app did not see it.
- On resume, the heartbeat probe found the link dead after 4 s, and the app reconnected in 1.4 s: **~5 s from resume to pc-ready**.
- Phase 2/6 implication: long-lived background connectivity on Android needs a foreground service (or push), which is a product decision. Otherwise "reconnect quickly on resume" is the model, and the resume probe timeout could be shorter (~2 s).

**Bug found: network-change events never fired while a phone VPN was active.** `registerDefaultNetworkCallback` follows the *default* network, which is the VPN, and that does not change when Wi-Fi changes underneath. Fixed in the spike by using `registerNetworkCallback` with a `NetworkRequest` (non-VPN networks). Also fixed: OkHttp connect timeout 10 s → 5 s, and a duplicate reconnect when the resume probe and the heartbeat both fired. 

**Re-test after the fix (Wi-Fi off → on):** network events now arrive with the phone VPN active (`lost wifi`, `available cellular`, `available wifi`, `lost cellular`), and the connect timeout is 5 s. Two new findings:
- While on cellular, the app kept retrying the LAN address (from the carrier IP), which can never work. **Phase 2 endpoint selection** must skip LAN endpoints when Wi-Fi/Ethernet is down and go to the Tailscale/Relay endpoints.
- Wi-Fi returned at 14:14:18, but the app waited for its 8 s backoff timer and reconnected at 14:14:24 (6 s lost). Fixed: a "network available" event now resets the backoff and retries immediately.

**Re-test after the second fix:** pass. Wi-Fi became available at 14:17:31; the backoff reset, the transport opened in 89 ms, and the app was pc-ready **in the same second** (previously 6 s). **Mode A on a real device: complete.**

**Mode B — Tailscale (row 5): blocked by the network, not tested end-to-end (2026-12-04).**
- On the PC, Tailscale 1.106.4 could not sign in: `fetch control key: … controlplane.tailscale.com … context deadline exceeded`. The GUI sign-in button did nothing visible.
- Cause, confirmed: the direct ISP path to `controlplane.tailscale.com` times out (curl bound to the Ethernet address: timeout after 20 s), while the same request through the user's full-tunnel OpenVPN returns 200 in 0.4 s. Tailscale on Windows binds its own traffic to the physical interface (by design, to avoid routing loops), so another VPN does not help it.
- DERP/STUN (UDP) were reachable (`netcheck`: nearest DERP Frankfurt 89 ms). Only the control plane was unreachable.
- **Product implications:**
  - Mode B with a vendor mesh VPN depends on that vendor's control server being reachable from the user's network. FreeRein cannot and must not fix this (ADR-011).
  - Hint for users (Phase 3 diagnostics): if a mesh VPN cannot sign in or stays "connecting", the PC and phone are not on a private network, so use the **self-hosted Relay (Mode C)** or a **self-hosted WireGuard** server (no third-party control plane).
  - This supports keeping Mode C first-class, and the goal of no mandatory third-party infrastructure.

**Decision input for Phase 1 (ADR-003):** pure-JS crypto is correct on device but too slow for bulk AEAD: a 256 KiB frame would take about 650 ms to encrypt. The handshake cost is acceptable (about 4 DH ≈ 0.3 s). Use a native crypto module (libsodium or react-native-quick-crypto) for transport encryption, keeping pure JS only as a verified fallback.

## 3c. Mode C — Relay on a real server (2026-12-04)

**Server:** the user's VPS (OVH, Ubuntu, Docker 28+ with the containerd image store, host Nginx already serving other production sites, SQL Server in Docker). Deployed with `spike/relay/DEPLOY-nginx.md`: one container (`--profile nginx`) serves all three variants.

### Deployment findings (shared server)

| Finding | Action taken | Product implication (Phase 4) |
|---|---|---|
| Compose names a project after its folder (`relay`); on a shared server, `docker compose down` could hit another project with the same name | `name: freerein-spike` in the compose file | Production compose file must set a fixed, prefixed project name |
| Server had ~1.5 GiB free RAM, no swap, SQL Server running. Building the image (.NET SDK) on the server risked the OOM killer taking another service | Image built on the PC, transferred with `docker save` / `docker load`; `docker compose up --no-build` | **Ship prebuilt images** (registry or tarball); never require a build on the user's server. Document memory needs |
| Relay idle memory in the container: **24 MiB** | `mem_limit: 256m` on the relay | Set a memory limit in the production compose file |
| Docker-published ports bypass ufw (Docker writes its own iptables rules) | none (spike ports removed after testing) | Deploy docs must say so; bind admin/health endpoints to `127.0.0.1` only |
| The containerd image store shows the **manifest** digest as image ID; classic Docker Desktop shows the **config** digest, so IDs differ for the same image | verified via `index.json` / `manifest.json` in the saved image | Docs must verify images by digest or checksum, not by the short ID |
| Existing Nginx: new server block only, prefixed `map` variable, `nginx -t` before reload | — | Keep this pattern for "add to existing reverse proxy" docs |
| On relay restart the PC saw "remote party closed the WebSocket connection without completing the close handshake": the spike relay aborts sockets on shutdown instead of sending a close frame | none (spike) | Graceful shutdown must send close `1001 Going Away`, so clients can tell "relay restarting" (retry soon, no alarm) from a network failure |

### PC → Relay (probe + `pc-listener --no-lan --relay`, both on the PC, path via full-tunnel OpenVPN)

Both ends run on the PC, so each ping crosses the PC↔server path **twice** (about 2 RTT).

| Check | Result | Measurement |
|---|---|---|
| DNS for the relay domain | pass | |
| `healthz` v2 (`https://IP:8443`) / v3 (`http://IP:8080`) from the PC | pass | 0.6 s / 0.4 s |
| v2 IP + pinned self-signed: PC + probe | pass | open 690 ms; 50 pings median 393 / p95 404 / max 726 ms; 256 KiB echo intact, 3.8 s |
| v2 wrong pin → rejected | pass | |
| v2 unpinned self-signed → rejected (`UntrustedRoot`) | pass | |
| v3 IP plain `ws`: PC + probe | pass | open 439 ms; median 391 / p95 398 ms; 256 KiB echo intact, 4.9 s |
| `healthz` v1 (`https://domain`, Let's Encrypt via host Nginx + certbot) | pass | 0.6–1.5 s |
| v1 domain + Let's Encrypt via host Nginx: PC + probe | pass | open 682 ms; 50 pings median 396 / p95 418 ms; 256 KiB echo intact, 3.8 s |
| All three variants in one run (same container, separate rooms) | pass | v2 / v3 256 KiB echo varied 3.8–8.7 s between runs (TCP ramp-up at ~400 ms double RTT) |
| PC with OpenVPN off (direct ISP path) | not tested (user decision, 2026-12-04) | whether the ISP's direct path to the relay works is unknown |
| PC reconnect after relay restart (`docker compose restart`, v1 via Nginx) | pass | PC saw the drop at once, one retry after 1.5 s, reconnected **~2 s** after the drop; a fresh probe then passed (256 KiB intact) |
| Phone on mobile data (rows 7–9), reconnect (rows 10–11) | see below | |

### Phone (Redmi 9T) on mobile data → Relay → PC (PC side via OpenVPN)

**Row 7 — v1 domain + Let's Encrypt (`wss://domain`), Wi-Fi off, phone VPN off:**

| Check | Result | Measurement |
|---|---|---|
| Connect, relay join, PC `hello` | pass | transport open 1.0–1.3 s |
| 20 pings (app JSON ping through relay to PC and back) | pass | min 409 / median 483 / p95 922 ms |
| 64 KiB binary echo | pass (intact) but **very slow** | **45.1 s (~3 KiB/s round trip)** |
| 256 KiB binary echo | **fail** (timeout) | timeout after 120 s (at ~3 KiB/s it needed ~170 s); link stayed up (heartbeats late, not lost) |
| Auto-reconnect after an app-side drop | pass | back 2.5 s after the drop |

Same row with the **phone VPN on** (first attempt): connect pass (2.3 s), but the first attempt failed with `Unable to resolve host` (DNS) after 13 s; the second attempt worked. The transfer test did not complete there either (stalled until the user disconnected).

**Row 8 — v2 IP + pinned self-signed (`wss://IP:8443` + SPKI pin), Wi-Fi off, phone VPN off:**

| Check | Result | Measurement |
|---|---|---|
| SPKI pin accepted by the Kotlin TrustManager on a real device (OkHttp) | pass | first on-device run of the pinning code |
| Connect, relay join, PC `hello` | pass | |
| 64 KiB binary echo | pass (intact), slow | 22.2 s (~6 KiB/s round trip) |
| 256 KiB binary echo | pass (intact), slow | 82.2 s (~6 KiB/s round trip) |
| Whole test | pass | `all steps passed`; link kept through late heartbeats |

**Row 9 — v3 IP plain `ws://IP:8080` (no TLS), Wi-Fi off, phone VPN off:**

| Check | Result | Measurement |
|---|---|---|
| Cleartext `ws://` to a public IP in the release build | pass | |
| Connect, relay join, PC `hello` | pass | |
| 64 KiB binary echo | pass (intact), slow | 32.6 s (~4 KiB/s round trip) |
| 256 KiB binary echo | pass (intact), slow | 101.7 s (~5 KiB/s round trip) |
| Whole test | pass | `all steps passed` |

Ping figures for rows 8 and 9 were scrolled off screen and not captured (row 7: median 483 ms).

**Comparison:** bulk throughput was 3–6 KiB/s in all three variants (v1 domain + TLS, v2 IP + TLS, v3 no TLS). TLS and the domain name make no clear difference, so the slowness is not specific to encrypted or domain traffic: it is the phone's mobile-data path to this server in general.

**Row 10 — cellular ↔ Wi-Fi mid-session on the relay (v1 domain), phone VPN off:**

| Check | Result | Measurement |
|---|---|---|
| Cellular → Wi-Fi on: phone rejoins the relay over Wi-Fi without user action | pass | rejoin seen on the PC side ~28 s after the cellular connect, after Wi-Fi came up; exact switch-over time not captured (scrolled off screen) |
| Test over home Wi-Fi (phone → home ISP direct → relay; PC via OpenVPN) | pass | 64 KiB 3.2 s (~40 KiB/s), **256 KiB 6.7 s (~77 KiB/s)** |
| Wi-Fi off → cellular: socket aborted at once, network event resets backoff, reconnect | pass | **back to pc-ready 1.9 s after the loss** |

**Row 11 — background / screen locked on the relay (v1, cellular, phone VPN off):** pass. Locked for **7 min 49 s**; on resume the heartbeat probe found the link **still alive** (reply in 1.1 s), so no reconnect was needed, and the PC side saw no `peer-left`. In Mode A (Wi-Fi, direct to PC) the link had died after ~3.5 min. The reason for the difference is not determined (one run each; OkHttp answers the relay's WebSocket pings natively even while JS is paused, and the radio and NAT behaviour differ). Phase 2/6 should still assume the link can die in the background and keep the fast resume check.

The home Wi-Fi path (no VPN on the phone or ISP side of the phone) is **~15–25× faster** than mobile data to the same relay. This confirms the bulk slowness is specific to the mobile operator's path to this server.

**Bottleneck:** the phone's mobile-data path to the server. The PC → same relay → PC path (two legs through OpenVPN) moved 256 KiB in ~4 s; the phone path is roughly 50–100× slower for bulk data, while small pings work. Cause not determined (operator throttling of international / TLS traffic is possible; not worked around, per the spike rules).

**Findings (design):**
- **Head-of-line blocking:** heartbeats share the socket with bulk frames. The first app version dropped a busy-but-alive link (`heartbeat timeout`) during the 256 KiB upload. Phase 1/5 protocol: chunk large payloads (e.g. ≤ 16–64 KiB frames) so control frames interleave, and judge liveness by *any* received bytes, not only heartbeat replies. The spike app now keeps the link while a bulk transfer is in flight.
- **Slow links are a normal case:** the product must work on ~3 KiB/s mobile paths: compress/trim agent output, show progress for large transfers, never block interactive messages behind them.
- **Typed room codes fail:** one mistyped character (case) put the phone in an empty room (`relay: waiting`), with no error. Supports QR pairing; the relay or app should say "waiting for PC" clearly.

## 3d. Mode B — WireGuard on the user's own server (row 6, 2026-12-04)

FreeRein only detected and used the tunnel. The user installed and configured WireGuard themselves (ADR-011). Topology: server `10.66.66.1` (the OVH VPS, UDP 51820), PC `10.66.66.2`, phone `10.66.66.3`. Peers reach each other through the server (hub-and-spoke), with `AllowedIPs = 10.66.66.0/24` on the clients and `MTU = 1280`.

### Server setup problems (user's own setup, not FreeRein; documented because other self-hosters will hit them)

| Problem | Cause | Fix used |
|---|---|---|
| `apt install wireguard` refused: unmet dependencies | An earlier kernel upgrade on the server was left half-installed (`linux-image-5.15.0-187` unpacked, its `linux-modules` package missing). Pre-existing, unrelated to WireGuard | Read-only checks first (`apt-get -s --fix-broken install`, `modinfo wireguard`: the running kernel 5.15.0-179 has the module in-tree). Installed only `wireguard-tools` with `apt-get download` + `dpkg -i`. The kernel packages were **not** touched |
| Handshake impossible from outside | `ufw` was active with no rule for 51820/udp | `ufw allow 51820/udp` (done by the user) |
| Peer-to-peer traffic through the server | Docker sets the iptables `FORWARD` policy to DROP | `PostUp = iptables -I FORWARD -i wg0 -o wg0 -j ACCEPT`. `ip_forward` was already 1 |
| `qrencode < file` "Permission denied" | The shell opens the redirect before `sudo` applies | `sudo cat file \| qrencode -t ansiutf8` |
| Pasting a long quoted heredoc into the terminal corrupted the command | Quote handling in the terminal paste | Write the script to a file with a quoted heredoc, then run the file |

### PC and detection

| Check | Result | Notes |
|---|---|---|
| PC client | official WireGuard for Windows | Wintun adapter `pc` with `10.66.66.2/24`. WireSock Secure Connect is also installed, but its virtual adapters stayed disconnected and it was **not tested** as the client |
| `pc-listener --interfaces` | pass | `10.66.66.2 WireGuard` on adapter `pc (WireGuard Tunnel)`. Not confused with the WireSock adapters (they were disconnected) |
| Detection finding | label is a hint only | The signed-out Tailscale adapter (only `169.254.x.x`, no `100.x`) was still labelled `Tailscale`. The product should treat "Tailscale-named adapter without a `100.64.0.0/10` address" as installed but not connected |
| PC → server `ping 10.66.66.1` | pass | 4/4, 195–198 ms |
| PC's WireGuard UDP path | via the OpenVPN full tunnel | The server sees the PC's endpoint as the OpenVPN exit IP, not the home IP. WireGuard inside OpenVPN works (0% loss over 40 pings, flat 196 ms) |
| New adapter's network profile | **Public** (`IPv4Connectivity: LocalNetwork`) | As predicted for a new adapter |
| Listener `--bind 10.66.66.2 --no-mdns` | pass | `/info` returned `detectedVia: wireguard` |
| Server → PC `curl http://10.66.66.2:47321/info` | **pass** | `remoteAddress 10.66.66.1`. Server → PC ICMP also passed (the reason was not investigated) |

### Windows Firewall on the tunnel adapter

The existing rule `FreeRein spike 47321 (LAN only)` (`-RemoteAddress LocalSubnet`, profile Any) **already admitted the tunnel**. Windows counts `10.66.66.0/24` as a local subnet once an adapter has an address in it, so the rule, despite its name, admits any subnet of any adapter: VPN, WSL and Hyper-V subnets as well as the LAN.

- **Baseline test (pass, run later the same day):** with the `LocalSubnet` rule *disabled* and no other allow rule, `curl http://10.66.66.2:47321/info` from the server (`10.66.66.1`) **timed out (exit 28)**: a Public-profile WireGuard adapter silently blocks inbound TCP, exactly like the LAN case in 3b.
- **Narrow rule test (pass):** a new rule `-Protocol TCP -LocalPort 47321 -RemoteAddress 10.66.66.0/24` (profile Any, created by the user in an elevated PowerShell) made the same `curl` succeed (`remoteAddress 10.66.66.1`). This confirms the Option A shape for WireGuard endpoints. Both test rules were removed at cleanup (see below).
- **Product implication (Phase 2/3 hint):** Option A must state what `LocalSubnet` covers, and should name the exact remote range or the interface (for example `-RemoteAddress 10.66.66.0/24` for a WireGuard endpoint) rather than rely on `LocalSubnet`. Show the user the resulting scope before they approve it.

### Phone (Redmi 9T) → PC through the tunnel, direct, no relay

| Check | Result | Measurement |
|---|---|---|
| Tunnel handshake from the phone | pass | fresh handshake on the server within 31 s of activating the tunnel |
| Connect to `ws://10.66.66.2:47321` on **mobile data**, other VPN off, Wi-Fi off | pass | transport open 0.9–3.5 s; app showed `pc-ready via wireguard`; PC logged `accepted 10.66.66.3 … detectedVia wireguard` |
| Test (20 pings + 64 / 256 KiB) on mobile data | **fail** | `timeout ping:238` (a ping got no reply for 5 s). The first connection was dropped by the app's `heartbeat timeout` after 76.8 s, then reconnected in 2.4 s. No ping or bulk figures were captured on mobile data |
| Test on **home Wi-Fi** (tunnel on) | **pass** | 20 pings min 383 / median 414 / p95 1118 / max 1534 ms; 64 KiB echo intact 9.2 s (~14 KiB/s); 256 KiB echo intact 12.5 s (~41 KiB/s); `all steps passed` |
| Cellular → Wi-Fi switch with the tunnel up | pass (one observation) | the TCP session stayed alive (link probes 406 ms and 1561 ms), no reconnect needed: WireGuard roams |

### Why the mobile-data test failed: path loss, measured without the app

| Path (ICMP over the tunnel) | Sent / received | Loss | RTT |
|---|---|---|---|
| PC → phone (via OpenVPN, server, mobile) | 25 / 22 | 12% | 400–676 ms, average 437 ms |
| Server → phone (mobile leg only) | 40 / 28 | **30%** | 198–555 ms, average 250 ms |
| Server → PC (control) | 40 / 40 | **0%** | 195–207 ms, average 197 ms |

The loss is on the phone's mobile-data leg to this server, not in the PC's double tunnel or in the WireGuard setup. It matches the Relay results (3–6 KiB/s on mobile data, ~77 KiB/s on home Wi-Fi to the same server). Cause not determined (this operator, this server, one location, UDP and TCP alike); **not worked around** (spike rules). Treat the figure as "roughly 10–30% on this path", not as a property of WireGuard.

### Findings for the design

- **Mode B with a self-hosted WireGuard hub works end to end** (detection, binding, firewall behaviour with a rule, phone on Wi-Fi), and removes the third-party control plane that blocked Tailscale. It depends on the user having a reachable server, so it is not a replacement for Mode C.
- **Lossy links break fixed timeouts.** A single 5 s ping timeout and a heartbeat timeout dropped a link that was still mostly alive. Phase 1/5: adaptive timeouts, liveness judged by any received bytes (already noted for head-of-line blocking), and distinguish "slow or lossy" from "dead" in the UI.
- **Hub-and-spoke WireGuard hairpins traffic.** The phone and PC were on the same home LAN during the Wi-Fi run, yet traffic went phone → server → PC (~410 ms). Endpoint selection should prefer a Mode A (LAN) endpoint when it is reachable.
- **The tunnel survives network changes** (Wi-Fi ↔ cellular) without an app-level reconnect, unlike the Relay/direct sockets.
- **A stale older listener** (`--bind lan`, started earlier) was still running during the test. Not harmful here; the product's listener must detect an existing instance on its port.
- **Not tested:** IPv6 over the tunnel, WireSock as the PC client, the PC with OpenVPN off, a phone VPN other than WireGuard, MTU values other than 1280.

### Cleanup after the spike (2026-12-04): everything we added was removed

Each step was run by the user after a read-only inventory, with a check after each block. Only objects named `freerein*` were touched.

| Where | Removed | Verified by |
|---|---|---|
| Server, Docker | Compose project `freerein-spike` (container, volume `freerein-spike_relay-data`, network) and the image `freerein/spike-relay:local`. No `docker system prune` was used | `docker ps -a` shows only `waitlesser` and `sqlserver`; no freerein volumes |
| Server, Nginx | site `freerein-relay` (it also held the `$freerein_connection_upgrade` map), then the Let's Encrypt certificate `relay.hamfilmi.ir` | `nginx -t` ok before the reload; `certbot certificates` lists only the other two certificates |
| Server, WireGuard / firewall | `wg-quick down wg0` (its `PostDown` removed the iptables rule), `ufw` 51820/udp (v4 + v6), `/etc/wireguard`, packages `wireguard-tools`, `qrencode`, `libqrencode4` | no `wg0` device, no FORWARD rule, no ufw rule |
| Server, files | `~/freerein-spike`, the two transfer archives, `wg-setup.sh`, the `.deb` files in `/tmp` | `ls` shows no freerein files |
| PC | both firewall rules, the `pc` tunnel (adapter and service), both listeners, `pc.conf` | read-only check: no rules, no adapter, no `10.66.66.x`, no listener, no `.conf` |

Not done by us (user, outside the machines): the DNS record for `relay.hamfilmi.ir`, any OVH panel firewall rules for UDP 51820 or TCP 8080/8443, and the WireGuard tunnel profile on the phone.

**Unrelated server issues seen during cleanup (not caused by FreeRein, not changed):**
- `erp`, `n8n` and `plus` answer **502**: nothing listens on `127.0.0.1:5001`. Nginx has logged refused connections to it since at least **2026-11-20** (the oldest retained log), so it predates the spike.
- An older kernel upgrade is half-installed (`linux-image-5.15.0-187` unpacked, its modules package missing). It needs a planned fix.
- Internet scanners probe the server's bare IP for `.env` and cloud credential files; these hit the `erp` server block and got 502, not files.

## 3e. Row 13 — crypto interoperability (2026-12-04, no device, no server)

Project `spike/crypto-check` (not part of the spike solution file). `gen-vectors.mjs` generates cases with `@noble/curves` and `@noble/ciphers`, the same libraries the app runs on Hermes. It cross-checks every case against Node's OpenSSL, then `Program.cs` verifies them in .NET.

| Check | Result |
|---|---|
| Generator: noble output equals OpenSSL (Node) | pass for all 100 X25519 and 48 ChaCha20-Poly1305 cases (sizes 0 to 64 KiB, with and without AAD) |
| .NET 10 + NSec 26.4.0 (libsodium) reproduces all 100 X25519 shared secrets | pass |
| .NET BCL `ChaCha20Poly1305` reproduces all 48 ciphertext+tag outputs, decrypts them, and rejects all 48 tampered tags | pass (200 of 200 checks) |
| RFC 7748 §5.2, §6.1 and RFC 8439 §2.8.2 in .NET (the same vectors the phone passes) | pass |
| Negative control: one X25519 value and one ciphertext corrupted in a copy of the vectors | verifier reports 3 failures and exits 1, so the check can fail |

Evidence chain: phone (Hermes) passes the RFC vectors → the same library equals OpenSSL and .NET on random inputs. This is **not** a direct device-vs-.NET comparison, which would need the app rebuilt to print hex. It also does **not** cover Noise itself (Phase 1).

Findings:
- **.NET 10 has no built-in X25519** (no X25519/Curve25519 type in the BCL), so the PC side needs a library. NSec restored from NuGet (26.4.0) and interoperates. This confirms the ADR-003 candidate table.
- **BCL `ChaCha20Poly1305.IsSupported` was true on this Windows 11 PC.** It is platform-dependent (on Linux it needs OpenSSL), so the Companion should check it at start-up and fall back to NSec.

**Update (Phase 1A, 2026-12-04):** the native module `react-native-quick-crypto` was then run on the phone against the same 148 vectors and reproduced all of them, so X25519 and ChaCha20-Poly1305 on the device and in .NET now agree on the same known answers. See [native-crypto-gate-results.md](native-crypto-gate-results.md).

## 4. Open items (not tested)

- **Row 3, IPv6 on the same Wi-Fi:** not tested. The phone had only a link-local `fe80::` address on the home Wi-Fi (no global IPv6), so only a link-local test with a scope id was possible. Skipped by the user's decision.
- **Row 4, guest Wi-Fi / client isolation:** not tested (needs a guest network). Skipped by the user's decision. The expected failure mode (silent timeout, like the Public-profile case) is therefore still unverified.
- **Rows 5, 5b, 5c, Tailscale:** blocked by the ISP (the control plane is unreachable). Not worked around.
- **Variant 1 / PC with OpenVPN off:** not tested (the PC reached the Relay only through OpenVPN).
- **WireSock as a PC WireGuard client, IPv6 over a tunnel, other MTUs:** not tested.
- **Direct device-vs-.NET crypto comparison and everything about Noise:** Phase 1.

## 5. Conclusions of the spike

**What is proven on a real phone** (Xiaomi Redmi 9T, Android 12):
1. **Mode A (LAN)** works: mDNS discovery under 1 s, 2 ms median round trip, 256 KiB echo in 295 ms, reconnect after loss in about 5 s. It needs a Windows Firewall allow rule when the network profile is Public.
2. **Mode B (private network)** works when a reachable private network exists: a self-hosted WireGuard hub passed on Wi-Fi, and connected on mobile data. Tailscale could not be tested because the ISP blocks its control plane.
3. **Mode C (Relay)** works in all three variants (domain + Let's Encrypt, IP + pinned self-signed, IP + plain `ws`), including SPKI pinning on Android. It connects from mobile data, but bulk data there was 3–6 KiB/s.
4. **Reconnect** works across Wi-Fi/cellular changes, background and resume, and Relay restarts.
5. **Crypto:** native code is required on the phone for transport encryption, and the PC side needs NSec for X25519.

**What changes the design** (written into the ADRs, see [connectivity-decisions.md](../architecture/connectivity-decisions.md)):

| Finding | Where it lands |
|---|---|
| Pure-JS AEAD is 0.4 MiB/s on the phone; the handshake is acceptable (about 0.3 s) | ADR-003: native crypto module for transport encryption |
| 3–6 KiB/s and 12–30% loss are normal on mobile paths; heartbeats shared the socket with a 256 KiB frame and a healthy link was dropped | ADR-012 amendment: smaller chunks, liveness by any bytes, adaptive timeouts; ADR-013 |
| Windows Firewall silently blocks inbound on Public adapters (LAN and tunnel); no usable prompt | ADR-011 amendment, roadmap Phase 2 firewall hint (Option A scope caveat for `LocalSubnet`) |
| Mesh VPN vendors can be unreachable (control plane blocked); a self-hosted WireGuard hub works | roadmap Phase 3 hints; Mode C stays first-class |
| LAN endpoints are useless when Wi-Fi is down; a hub-and-spoke VPN hairpins LAN traffic through the server | ADR-013: endpoint selection |
| TCP to a listening-but-firewalled port hangs the full connect timeout; "Companion not running" and "unreachable" cannot be told apart by TCP | ADR-004 findings: 3–5 s connect timeout; ADR-006 findings: mDNS presence as the signal |
| Typed room codes fail silently; the Relay must send close `1001` on shutdown; shared servers need a fixed project name, prebuilt images, a memory limit | ADR-007 findings; Phase 4 deployment docs |
| Android only moves with network events if the callback tracks non-VPN networks; the app freezes JS timers in the background | roadmap Phase 2/6 notes (already recorded in 3b) |

**What is not proven** is listed in section 4. Nothing here shows the Noise layer, pairing, or the Relay's authorization working, because the spike deliberately had none.

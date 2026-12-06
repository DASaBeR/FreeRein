# FreeRein connectivity spike (Phase 0.5)

Throwaway code that proves the phone can reach the PC in every connection mode before the real stack is built.
See [roadmap Phase 0.5](../docs/implementation/connectivity-roadmap.md) and record results in
[connectivity-spike-results.md](../docs/implementation/connectivity-spike-results.md).

> **Spike only.** No pairing, no encryption beyond TLS, no device authentication. Do not leave the listener
> or relay running on public networks after testing.

| Project | Purpose |
|---------|---------|
| `pc-listener/` | PC side. WebSocket echo server on port 47321, mDNS `_freerein._tcp`, optional outbound Relay client |
| `relay/` | Minimal relay (room code joins one `pc` + one `mobile`), Dockerfile, Compose, Caddyfile |
| `probe/` | Stand-in for the phone: connects, pings, sends a 256 KiB frame, prints PASS/FAIL |
| `mobile/` | Android test app (React Native 0.88): direct/relay connect, ping + 256 KiB test, auto-reconnect, mDNS discovery, cert pin, crypto check |
| `crypto-check/` | Row 13: `node gen-vectors.mjs` writes cases from the phone's JS crypto library; `dotnet run -- vectors.json` verifies them with NSec and the .NET BCL |

## Android app

Build a standalone release APK (JS bundled, works away from the PC) and install it over USB:
```powershell
cd mobile
.\build-android.ps1 -Install
```
The script sets `JAVA_HOME` (JDK 17) and `ANDROID_HOME` for its own process only.
Use a **real phone** for connectivity tests: the emulator sits behind its own virtual NAT, so it cannot test Wi-Fi, mDNS or Tailscale.

On the phone:
- **Direct (LAN / VPN):** enter `ws://<pc-ip>:47321` (LAN IP, Tailscale `100.x`, or tap a result of *Discover (mDNS)*) → **Connect** → **Test**.
- **Relay:** select *Relay*, enter `wss://relay.yourdomain.com` (or `wss://<ip>:8443` + pin, or `ws://<ip>:8080`) and the room → **Connect** → **Test**.
- **Crypto check:** runs RFC 7748 / RFC 8439 vectors and speed on the phone.
- Network changes and app resume trigger an immediate heartbeat check. Watch the log for `recovered … s after loss`.

Build everything: `dotnet build` in this folder.

## Rule for Mode B (private networks)

FreeRein only **detects and uses** a private network the user already has (Tailscale, WireGuard, ...).
It reads the interface list (`--interfaces`) and labels addresses. It never installs, configures, starts or queries
VPN software, never creates interfaces, and never changes routes, DNS or firewall rules.

## Mode A — same LAN

```powershell
dotnet run --project pc-listener -- --interfaces          # see your addresses and labels
dotnet run --project pc-listener -- --bind lan            # listen on LAN addresses, advertise mDNS
```
Allow **Private networks** if Windows Firewall prompts. From another device on the same Wi-Fi:
```powershell
dotnet run --project probe -- ws://<pc-lan-ip>:47321/ws
```

## Mode B — Tailscale (primary) / WireGuard (secondary)

1. Install and sign in to Tailscale **yourself** on the PC and the phone (same tailnet). FreeRein does not do this.
2. On the PC:
   ```powershell
   dotnet run --project pc-listener -- --bind tailscale     # or: --bind wireguard, or --bind <tunnel ip>
   ```
   Use `--bind any` to also accept on VPN interfaces that come up *after* the listener starts.
3. From the phone (or a laptop on the tailnet): `ws://100.x.y.z:47321/ws`, or the MagicDNS name.

## Mode C — Relay

On a Linux server with Docker (from the `spike/relay` folder):

| Variant | Server | Client URL |
|---------|--------|------------|
| 1. Domain + Let's Encrypt | `RELAY_DOMAIN=relay.example.com docker compose --profile domain up -d --build` | `wss://relay.example.com` |
| 2. IP + pinned self-signed | `docker compose --profile ip run --rm relay-ip gen-cert --ip <public-ip> --out /data/relay.pfx` (prints the pin), then `docker compose --profile ip up -d --build` | `wss://<ip>:8443` + pin |
| 3. IP, plain ws | `docker compose --profile ip up -d --build` | `ws://<ip>:8080` |

Open TCP 80/443 (variant 1) or 8080/8443 (variants 2/3) in the server firewall.

Connect the PC (relay only, no LAN listener):
```powershell
dotnet run --project pc-listener -- --no-lan --relay wss://relay.example.com --room myroom
dotnet run --project pc-listener -- --no-lan --relay wss://<ip>:8443 --pin sha256/... --room myroom
```
Test as the "mobile":
```powershell
dotnet run --project probe -- wss://relay.example.com --relay --room myroom
```

## Local automated check (no network needed)

Runs direct IPv4/IPv6, relay ws, relay wss with pin, wrong-pin rejection, and PC reconnect after relay restart, all on loopback.
Results from 2026-12-04 are in the results doc.

# Self-Hosted Relay: Deployment Guide

**Status:** Implemented (Phase 4; one-command install added in 10A, 2026-12-17). Sections 5 onward are the original Phase 4 design notes; where they differ from [deploy/relay/](../../deploy/relay/), the files there win.

**Existing:** none (empty repository).

## 1. What the Relay is and is not

The Relay is a small ASP.NET Core (.NET 10) service. It forwards **end-to-end-encrypted** frames between devices that you have authorized.

| It does | It does not |
|---------|-------------|
| Accept authenticated WebSocket connections from enrolled devices | Decrypt messages (it has no keys to do so) |
| Route frames only between paired devices (server-side pair grants) | Run AI agents, shells, or commands |
| Enforce rate limits, connection quotas, frame size limits | Store prompts, outputs, files, or transcripts |
| Keep a small SQLite registry of public keys, grants, revocations | Forward arbitrary TCP/UDP or act as an HTTP proxy or VPN |
| Expose health and metrics (on localhost by default) | Generate or store device private keys |

One Relay instance serves many users, PCs, and phones. Isolation is enforced per pair grant and per tenant, inside one shared process. There is no container per pair.

## 2. Architecture

```mermaid
flowchart LR
    subgraph Host["Your server"]
        C[Caddy / nginx<br/>TLS :443] --> RL[freerein-relay :8080]
        RL --- DB[(SQLite /data/relay.db)]
        RL -. 127.0.0.1:9090 .- ADM[/healthz, /metrics/]
    end
    PC[PC Companion] -- wss --> C
    M[Mobile] -- wss --> C
```

- **Router:** an in-memory map `deviceId → connection` (at most 2 per device). Each frame is checked:
  1. the source is authenticated;
  2. the destination is online;
  3. a grant `{src, dst}` exists.

  Then the frame is enqueued on the destination's bounded queue.
- **Registry:** SQLite holds tenants, devices (public keys), hashed invites, grants, and revocations.
- **No message persistence.** Frames to an offline device are dropped with `PEER_OFFLINE`. Endpoints handle resume.

## 3. Requirements

- A Linux host (VPS, home server, NAS) with Docker Engine 24+ and the Docker Compose plugin.
- A DNS name pointing to the host (for automatic TLS). A self-signed certificate with pinning is possible but not recommended.
- 1 vCPU and 512 MB RAM are expected to be enough for small deployments. **This is an estimate, not a measured capacity.** See the load test results in the roadmap once they are produced.

## 4. Quick start

**Implemented 2026-12-17 (remote access plan 10A).** One command on the server:

```bash
curl -fsSL https://github.com/DASaBeR/FreeRein/releases/latest/download/install.sh | sudo sh
```

It installs Docker if missing (after asking), pins the Relay image by digest from the release's `relay-image.txt`, configures HTTPS in **domain mode** (Let's Encrypt; ports 80+443) or **IP mode** (self-signed P-256 certificate whose SPKI pin travels in the enrollment link; any port), waits for health, and runs the Relay CLI `setup` command. `setup` creates the `default` tenant if needed and prints a single-use, 30-minute `freerein+server://` enrollment link with a terminal QR. Full options, the domain/IP comparison and day-to-day commands (`--new-code`, `--update`, `--uninstall`) are in [deploy/relay/README.md](../../deploy/relay/README.md).

Rotate the code at any time with `sudo sh /opt/freerein-relay/install.sh --new-code`; unused codes expire on their own. The IP-mode certificate is kept across re-runs so enrolled devices keep a valid pin; it is regenerated only when the IP changes.

## 5. Planned files

### `deploy/relay/Dockerfile`

```dockerfile
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish src/FreeRein.Relay -c Release -o /app --no-self-contained

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled
WORKDIR /app
COPY --from=build /app .
USER app                         # non-root (chiseled images ship a non-root user)
EXPOSE 8080
ENTRYPOINT ["dotnet", "FreeRein.Relay.dll"]
```

The chiseled image has no shell, which is why `HEALTHCHECK` uses the binary's own `healthcheck` sub-command instead of `curl`.

### `deploy/relay/docker-compose.yml`

```yaml
services:
  relay:
    build: { context: ../.., dockerfile: deploy/relay/Dockerfile }
    image: freerein/relay:local
    restart: unless-stopped
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    env_file: .env
    volumes:
      - relay-data:/data
    expose: ["8080"]                 # not published; only Caddy reaches it
    healthcheck:
      test: ["CMD", "dotnet", "FreeRein.Relay.dll", "healthcheck"]
      interval: 30s
      timeout: 5s
    deploy:
      resources:
        limits: { cpus: "1.0", memory: 512M }
    stop_grace_period: 30s

  caddy:
    image: caddy:2
    restart: unless-stopped
    ports: ["80:80", "443:443"]
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy-data:/data
    environment:
      - RELAY_DOMAIN=${RELAY_DOMAIN}

volumes:
  relay-data:
  caddy-data:
```

No Docker socket is mounted. No management port is published.

### `deploy/relay/Caddyfile`

```
{$RELAY_DOMAIN} {
    reverse_proxy relay:8080
}
```

Caddy handles WebSocket upgrades and automatic Let's Encrypt certificates.

## 6. Configuration (environment variables)

| Variable | Default | Description |
|----------|---------|-------------|
| `FREEREIN_RELAY__PUBLICURL` | (required) | Public `wss://` URL. It is bound into the device auth signature, so a mismatch rejects auth. |
| `FREEREIN_RELAY__LISTEN` | `http://0.0.0.0:8080` | Internal listener (behind the reverse proxy) |
| `FREEREIN_RELAY__DATADIR` | `/data` | SQLite location |
| `FREEREIN_RELAY__ADMIN__BIND` | `127.0.0.1:9090` | Health and metrics listener. Never public by default. |
| `FREEREIN_RELAY__LIMITS__MAXFRAMEBYTES` | `262144` | Max frame size |
| `FREEREIN_RELAY__LIMITS__MAXCONNECTIONSPERDEVICE` | `2` | |
| `FREEREIN_RELAY__LIMITS__MAXTOTALCONNECTIONS` | `2000` | Global cap |
| `FREEREIN_RELAY__LIMITS__FRAMESPERSECOND` | `200` | Per device |
| `FREEREIN_RELAY__LIMITS__BYTESPERSECOND` | `4194304` | Per device |
| `FREEREIN_RELAY__LIMITS__AUTHTIMEOUTSECONDS` | `10` | Time to complete auth |
| `FREEREIN_RELAY__LIMITS__HANDSHAKESPERIPPERMINUTE` | `30` | Pre-auth rate limit |
| `FREEREIN_RELAY__TENANCY__ALLOWCROSSTENANTPAIRS` | `false` | Keep `false` unless you know you need it |
| `FREEREIN_RELAY__FORWARDEDHEADERS__KNOWNPROXIES` | (empty) | Proxy IPs whose `X-Forwarded-For` header is trusted, for per-IP limits |
| `Logging__LogLevel__Default` | `Information` | Structured JSON logs to stdout |

## 7. Admin CLI (planned)

Run it inside the container with `docker compose exec relay freerein-relay <command>`.

| Command | Purpose |
|---------|---------|
| `tenant create --name <n>` / `tenant list` | Manage tenants (for example, one per person or team) |
| `invite create --tenant <n> --ttl 24h [--uses 1]` | Create a one-time enrollment invite (stored hashed) |
| `device list [--tenant <n>]` | List registered devices (IDs, fingerprints, last seen) |
| `device revoke <deviceId>` | Remove a device and its grants, and drop its connections |
| `grant list` / `grant revoke <a> <b>` | Inspect or remove pair grants |
| `healthcheck [--url U] [--print-body]` | Exit 0 if healthy (used by Docker); `--print-body` prints the response body (e.g. `/metrics`) |

The admin interface is CLI-only, through `docker exec`. There is no web admin UI in v1.

## 8. Operations

- **Health:** `GET /healthz` on the admin bind. It reports: process up, database writable, accepting connections.
- **Metrics:** `GET /metrics` on the admin bind, in Prometheus text format. It includes active connections, frames and bytes routed, auth failures, rate-limit hits, routing denials, and queue drops. Metrics never include device IDs (to avoid high cardinality) or content.
- **Logs:** structured JSON. Logs may contain connection lifecycle events, auth outcomes, device-ID prefixes, and error codes. They **never** contain payloads, invites, signatures, or keys.
- **Graceful shutdown:** on `SIGTERM` the Relay:
  1. stops accepting connections;
  2. sends `going-away` to clients (which then reconnect with backoff);
  3. drains for up to 25 s;
  4. exits.

## 9. Firewall

| Port | Direction | Purpose |
|------|-----------|---------|
| 443/tcp | inbound | WSS (via Caddy) |
| 80/tcp | inbound | ACME HTTP-01 challenge (only if using Let's Encrypt HTTP validation) |
| 8080, 9090 | **none** | Internal only. Do not publish. |

## 10. Reverse proxy compatibility

You can use nginx, Traefik, or an existing proxy instead of Caddy. Requirements:

- WebSocket upgrade enabled.
- Read timeout ≥ 60 s.
- Body or frame limits ≥ `MAXFRAMEBYTES`.
- `X-Forwarded-For` set, and the proxy listed in `KNOWNPROXIES`.

Example nginx location:

```nginx
location / {
    proxy_pass http://relay:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 120s;
}
```

## 11. Upgrade and backup

- **Upgrade:** `git pull && docker compose build && docker compose up -d`. Clients reconnect automatically. Read the release notes for protocol major-version changes.
- **Backup:** back up the `relay-data` volume, which holds only public keys, grants, and hashed invites. It contains no secrets of the end-to-end channel and no conversation content.
- **Restore:** restore the volume and start the service. If the registry is lost, devices must re-enroll, but existing device-to-device pairs and their keys remain valid.

## 12. Privacy notice for Relay operators

Even with end-to-end encryption, the Relay can observe device IDs, IP addresses, connection times, and frame sizes and timing. If you run a Relay for others, they should know this. See the [threat model §6](../security/connectivity-threat-model.md#6-metadata-visible-to-the-relay).

## 13. Open questions

1. ~~Should a prebuilt image be published (a registry is a third-party service), or is build-from-source the only official path?~~ **Decided 2026-12-06: publish prebuilt images by digest (e.g., GHCR) and keep the Dockerfile for build-from-source.**
2. ~~Should there be a one-line install script for non-Docker hosts (a systemd unit)?~~ **Decided 2026-12-06: defer for v1 (Docker Compose only).**

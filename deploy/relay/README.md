# FreeRein Self-Hosted Relay Deployment

> **Status (Phase 4A):** Skeleton, SQLite registry, admin CLI, `/healthz`, `/metrics`, graceful `1001 Going Away` shutdown, and Docker/Compose/Caddy packaging are implemented. Full Relay authentication, invites, pair grants, and rendezvous land in **Phase 4B**.

## Important shared-server rules

1. **Never build the .NET SDK image on a low-RAM VPS** (e.g., 1.5 GiB RAM without swap risks OOM-killing other services). Pull a prebuilt image pinned by digest (`image@sha256:...`), or build locally on your PC and transfer with `docker save` / `docker load`, then start with `docker compose up -d --no-build`.
2. **Verify images by digest (`sha256`), not short image IDs** (containerd vs classic Docker Desktop display different IDs for the same image).
3. **Docker-published ports bypass `ufw`:** Docker writes its own iptables rules for `ports:`. Only ports `80` and `443` (Caddy) are published; `8080` and `9090` stay internal/loopback-only.
4. **Fixed project name:** `docker-compose.yml` sets `name: freerein-relay` so Compose operations never affect other projects on the same host.

## Quick start

```bash
cp .env.example .env
# Edit .env: set RELAY_DOMAIN, FREEREIN_RELAY__PUBLICURL, and pin FREEREIN_RELAY_IMAGE by digest
docker compose up -d --no-build

# Create a tenant and a one-time enrollment invite
docker compose exec relay dotnet FreeRein.Relay.dll tenant create --name home
docker compose exec relay dotnet FreeRein.Relay.dll invite create --tenant home --ttl 24h
```

## Admin CLI commands

```bash
docker compose exec relay dotnet FreeRein.Relay.dll tenant create --name <name>
docker compose exec relay dotnet FreeRein.Relay.dll tenant list
docker compose exec relay dotnet FreeRein.Relay.dll invite create --tenant <name> --ttl 24h --uses 1
docker compose exec relay dotnet FreeRein.Relay.dll device list [--tenant <name>]
docker compose exec relay dotnet FreeRein.Relay.dll device revoke <deviceId>
docker compose exec relay dotnet FreeRein.Relay.dll grant list
docker compose exec relay dotnet FreeRein.Relay.dll grant revoke <deviceA> <deviceB>
docker compose exec relay dotnet FreeRein.Relay.dll healthcheck
```


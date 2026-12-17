# FreeRein Self-Hosted Relay Deployment

The Relay lets your phone reach the FreeRein Companion on your PC when they are not on the same network. It only forwards end-to-end encrypted data: it never sees your prompts, code or keys.

## One-command install

On a Linux server with a public IP (any VPS), run:

```bash
curl -fsSL https://github.com/DASaBeR/FreeRein/releases/latest/download/install.sh | sudo sh
```

The installer asks two questions (domain or IP, and the port), then:

1. checks for Docker and **asks before installing it**;
2. downloads the release bundle and pins the Relay image **by digest** (it never builds anything on your server);
3. sets up HTTPS, starts the Relay, and checks that it is healthy;
4. prints a one-time **enrollment link** and QR code. In the FreeRein Companion on your PC, open **Devices & Pairing → Connect to Server** and paste it.

After that, pair phones as usual with the Companion's pairing QR. The QR now also carries your server, so a phone on mobile data or another Wi-Fi pairs through it. Phones never need the enrollment link: each QR holds its own single-use code for the phone.

Non-interactive (scripts, cloud-init):

```bash
# With a domain pointing at the server (Let's Encrypt certificate; ports 80 and 443 must be free):
curl -fsSL https://github.com/DASaBeR/FreeRein/releases/latest/download/install.sh | sudo sh -s -- --domain relay.example.com --yes

# With only an IP address, on port 8443 (works next to an existing web server):
curl -fsSL https://github.com/DASaBeR/FreeRein/releases/latest/download/install.sh | sudo sh -s -- --ip 203.0.113.7 --port 8443 --yes
```

| | Domain mode | IP mode |
|---|---|---|
| Needs | A DNS record pointing at the server; ports 80 + 443 free | Nothing but a public IP; any free port |
| Certificate | Let's Encrypt (trusted everywhere) | Self-signed, valid 825 days; the apps trust it through the **SPKI pin** inside the enrollment link |
| Android app and PC Companion | Yes | Yes |
| Browser / iPhone web app (Phase 11) | Yes | **No**: browsers do not accept pinned self-signed certificates |

Day-to-day commands (the installer keeps a copy of itself in `/opt/freerein-relay`):

```bash
sudo sh /opt/freerein-relay/install.sh --new-code   # a fresh one-time enrollment link (old unused ones expire after 30 min)
sudo sh /opt/freerein-relay/install.sh --update     # switch to the newest release's image; data and settings are kept
sudo sh /opt/freerein-relay/install.sh --uninstall  # stop; asks before deleting data
sudo sh /opt/freerein-relay/install.sh --help
```

Re-running the installer is safe: it keeps `.env`, the certificate (so its pin does not change) and the data, and only issues a new code. Only one FreeRein Relay can run per server.

If something fails, the installer says what and how to fix it: busy ports, a domain that does not resolve to the server, a Relay that is not healthy (it shows the last log lines), and so on.

## Important shared-server rules

1. **Never build the .NET SDK image on a low-RAM VPS** (e.g., 1.5 GiB RAM without swap risks OOM-killing other services). Pull a prebuilt image pinned by digest (`image@sha256:...`), or build locally on your PC and transfer with `docker save` / `docker load`, then start with `docker compose up -d --no-build`.
2. **Verify images by digest (`sha256`), not short image IDs** (containerd vs classic Docker Desktop display different IDs for the same image).
3. **Docker-published ports bypass `ufw`:** Docker writes its own iptables rules for `ports:`. Only Caddy's ports are published (80 + 443 in domain mode, one HTTPS port in IP mode); `8080` and `9090` stay internal/loopback-only.
4. **Fixed project name:** `docker-compose.yml` sets `name: freerein-relay` so Compose operations never affect other projects on the same host.

## Manual install (without the installer)

```bash
cp .env.example .env
# Edit .env: pick the COMPOSE_FILE line for your mode, set RELAY_DOMAIN (domain mode) or FREEREIN_HTTPS_PORT and
# certs/cert.pem + certs/key.pem (IP mode), FREEREIN_RELAY__PUBLICURL, and FREEREIN_RELAY_IMAGE from the
# release's relay-image.txt (digest-pinned; there is deliberately no default).
docker compose up -d --no-build --wait

# Create the tenant and a one-time PC enrollment link (+ terminal QR); add --pin sha256/... in IP mode
docker compose exec relay dotnet FreeRein.Relay.dll setup
```

## Admin CLI commands

```bash
docker compose exec relay dotnet FreeRein.Relay.dll setup [--tenant default] [--ttl 30m] [--pin sha256/...] [--no-qr] [--light-terminal]
docker compose exec relay dotnet FreeRein.Relay.dll tenant create --name <name>
docker compose exec relay dotnet FreeRein.Relay.dll tenant list
docker compose exec relay dotnet FreeRein.Relay.dll invite create --tenant <name> --ttl 24h --uses 1
docker compose exec relay dotnet FreeRein.Relay.dll device list [--tenant <name>]
docker compose exec relay dotnet FreeRein.Relay.dll device revoke <deviceId>
docker compose exec relay dotnet FreeRein.Relay.dll grant list
docker compose exec relay dotnet FreeRein.Relay.dll grant revoke <deviceA> <deviceB>
docker compose exec relay dotnet FreeRein.Relay.dll healthcheck
```


#!/bin/sh
# FreeRein Relay one-command installer (remote access plan, section 10A).
#
#   curl -fsSL https://github.com/DASaBeR/FreeRein/releases/latest/download/install.sh | sudo sh
#   curl -fsSL …/install.sh | sudo sh -s -- --domain relay.example.com
#   curl -fsSL …/install.sh | sudo sh -s -- --ip 203.0.113.7 --port 8443
#
# What it does: checks for Docker (asks before installing it), downloads the release's deploy bundle,
# pins the Relay image by digest, sets up TLS (Let's Encrypt for a domain, or a self-signed certificate
# with an SPKI pin for a bare IP), starts the stack and prints a one-time enrollment link for your PC.
# It never builds images on the server. Re-running it is safe: it keeps your settings, certificate and
# data, and only issues a new enrollment code.
set -eu

REPO="${FREEREIN_REPO:-DASaBeR/FreeRein}"
VERSION="latest"
INSTALL_DIR="/opt/freerein-relay"
DOMAIN=""
IP=""
PORT=""
IMAGE=""
TTL="30m"
ACTION="install"
ASSUME_YES=0
UPDATE_IMAGE=0
LIGHT_TERMINAL=0
SOURCE_DIR=""

BUNDLE_FILES="docker-compose.yml docker-compose.domain.yml docker-compose.ip.yml Caddyfile Caddyfile.ip .env.example"

say() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() {
    printf '\nERROR: %s\n' "$1" >&2
    shift
    for hint in "$@"; do printf '  -> %s\n' "$hint" >&2; done
    exit 1
}

usage() {
    cat <<'EOF'
FreeRein Relay installer

Usage: install.sh [options]

Mode (pick one; asked interactively if omitted):
  --domain <name>     Use a DNS name pointing at this server (Let's Encrypt; ports 80 and 443 must be free).
  --ip <address>      Use this server's public IP (self-signed certificate + pin; no domain needed).
  --port <n>          HTTPS port in IP mode (default 443; e.g. 8443 if a web server already uses 443).

Other options:
  --image <ref@sha256:…>  Relay image pinned by digest (default: relay-image.txt from the release).
  --version <tag>         Release to install from (default: latest).
  --dir <path>            Install directory (default: /opt/freerein-relay).
  --ttl <duration>        Enrollment code lifetime, e.g. 30m or 2h (default 30m, max 24h).
  --update                Switch to the image of the chosen release, keeping data and settings.
  --light-terminal        Draw the QR for a terminal with a light background.
  --yes                   Never prompt: accept defaults, install Docker if missing, and with --uninstall
                          also delete the Relay's data.

Actions:
  --new-code          Only issue a new enrollment code for an installed Relay.
  --uninstall         Stop and remove the Relay (asks before deleting its data).
  -h, --help          Show this help.
EOF
}

need_value() {
    [ $# -ge 2 ] && [ -n "$2" ] || die "Option $1 needs a value." "Run with --help to see the options."
}

# Root is needed for $INSTALL_DIR and Docker. Checked before parsing so a sudo re-exec keeps every option.
for arg in "$@"; do
    case "$arg" in -h | --help) usage; exit 0 ;; esac
done
if [ "$(id -u)" -ne 0 ]; then
    if [ -f "$0" ] && command -v sudo >/dev/null 2>&1; then
        say "Re-running with sudo (the installer writes to /opt and manages Docker)."
        exec sudo FREEREIN_REPO="$REPO" sh "$0" "$@"
    fi
    die "Please run the installer as root." "curl -fsSL https://github.com/$REPO/releases/latest/download/install.sh | sudo sh"
fi

while [ $# -gt 0 ]; do
    case "$1" in
        --domain) need_value "$@"; DOMAIN="$2"; shift 2 ;;
        --ip) need_value "$@"; IP="$2"; shift 2 ;;
        --port) need_value "$@"; PORT="$2"; shift 2 ;;
        --image) need_value "$@"; IMAGE="$2"; shift 2 ;;
        --version) need_value "$@"; VERSION="$2"; shift 2 ;;
        --dir) need_value "$@"; INSTALL_DIR="$2"; shift 2 ;;
        --ttl) need_value "$@"; TTL="$2"; shift 2 ;;
        --update) UPDATE_IMAGE=1; shift ;;
        --light-terminal) LIGHT_TERMINAL=1; shift ;;
        --yes | -y) ASSUME_YES=1; shift ;;
        --new-code) ACTION="new-code"; shift ;;
        --uninstall) ACTION="uninstall"; shift ;;
        -h | --help) usage; exit 0 ;;
        *) die "Unknown option: $1" "Run with --help to see the options." ;;
    esac
done

# ---------------------------------------------------------------------------------------------- helpers

have() { command -v "$1" >/dev/null 2>&1; }

can_prompt() { [ "$ASSUME_YES" -eq 0 ] && { : </dev/tty; } 2>/dev/null; }

# ask <question> <default>: prints the answer. Reads from /dev/tty so it works under "curl | sh".
ask() {
    if can_prompt; then
        printf '%s ' "$1" >/dev/tty
        [ -n "$2" ] && printf '[%s] ' "$2" >/dev/tty
        answer=""
        IFS= read -r answer </dev/tty || answer=""
        [ -n "$answer" ] && { printf '%s' "$answer"; return; }
    fi
    printf '%s' "$2"
}

# confirm <question>: yes only on an explicit "y" (or --yes).
confirm() {
    [ "$ASSUME_YES" -eq 1 ] && return 0
    can_prompt || return 1
    printf '%s [y/N] ' "$1" >/dev/tty
    reply=""
    IFS= read -r reply </dev/tty || reply=""
    case "$reply" in y | Y | yes | YES) return 0 ;; *) return 1 ;; esac
}

dc() { (cd "$INSTALL_DIR" && docker compose "$@"); }

env_get() {
    [ -f "$INSTALL_DIR/.env" ] || return 0
    sed -n "s/^$1=//p" "$INSTALL_DIR/.env" | tail -n 1
}

# env_set <key> <value>: replaces the key in .env (or appends it), keeping every other line as the user left it.
env_set() {
    tmp="$INSTALL_DIR/.env.tmp"
    (umask 077 && awk -v k="$1" -v v="$2" '
        index($0, k "=") == 1 { if (!done) print k "=" v; done = 1; next }
        { print }
        END { if (!done) print k "=" v }' "$INSTALL_DIR/.env" >"$tmp")
    mv "$tmp" "$INSTALL_DIR/.env"
}

env_unset() {
    tmp="$INSTALL_DIR/.env.tmp"
    (umask 077 && grep -v "^$1=" "$INSTALL_DIR/.env" >"$tmp" || true)
    mv "$tmp" "$INSTALL_DIR/.env"
}

is_ipv4() {
    printf '%s' "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || return 1
    old_ifs=$IFS
    IFS=.
    # shellcheck disable=SC2086 # deliberate split on dots
    set -- $1
    IFS=$old_ifs
    for octet in "$@"; do [ "$octet" -le 255 ] || return 1; done
}

is_ipv6() { printf '%s' "$1" | grep -Eq '^[0-9A-Fa-f:]+$' && printf '%s' "$1" | grep -q ':'; }

is_domain() {
    printf '%s' "$1" | grep -Eq '^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]$'
}

is_digest_ref() { printf '%s' "$1" | grep -Eq '^[a-z0-9]+([._/:-][a-z0-9]+)*@sha256:[0-9a-f]{64}$'; }

# One address per line, Docker's own bridge interfaces left out.
local_ips() {
    if have ip; then
        ip -o addr show scope global | awk '$2 !~ /^(docker|br-|veth)/ { split($4, a, "/"); print a[1] }'
    elif hostname -I >/dev/null 2>&1; then
        hostname -I | tr ' ' '\n' | grep -v '^$'
    fi
}

port_in_use() {
    if have ss; then
        ss -ltnH 2>/dev/null | awk '{ print $4 }' | grep -Eq "[:.]$1\$"
    elif have netstat; then
        netstat -ltn 2>/dev/null | awk '{ print $4 }' | grep -Eq "[:.]$1\$"
    else
        return 1
    fi
}

stack_running() { [ -f "$INSTALL_DIR/.env" ] && [ -n "$(dc ps -q caddy 2>/dev/null)" ]; }

show_logs_and_die() {
    say ""
    say "Last relay and caddy log lines:"
    dc logs --tail 50 relay caddy 2>&1 || true
    die "$@"
}

# ---------------------------------------------------------------------------------------------- docker

ensure_docker() {
    if have docker && docker compose version >/dev/null 2>&1; then
        docker info >/dev/null 2>&1 || die "Docker is installed but its daemon is not running." \
            "Start it with: systemctl start docker" "Then re-run this installer."
        return
    fi

    say "Docker with the Compose plugin is required and was not found on this server."
    say "The installer can install it with Docker's official script (https://get.docker.com)."
    confirm "Install Docker now?" || die "Docker is required." \
        "Install Docker Engine yourself: https://docs.docker.com/engine/install/" \
        "Or re-run with --yes to let this installer install it."
    have curl || die "curl is needed to install Docker." "Install curl (for example: apt-get install -y curl) and re-run."

    script="$(mktemp)"
    curl -fsSL https://get.docker.com -o "$script" || die "Could not download Docker's install script." "Check this server's internet access."
    sh "$script" || die "Docker's install script failed (see the output above)."
    rm -f "$script"

    docker compose version >/dev/null 2>&1 || die "Docker was installed but 'docker compose' is not available." \
        "Install the Compose plugin: https://docs.docker.com/compose/install/linux/"
}

# ---------------------------------------------------------------------------------------------- files

# Uses the files next to this script when run from a checkout or an unpacked bundle, else downloads the bundle.
fetch_bundle() {
    script_dir=""
    [ -f "$0" ] && script_dir="$(cd "$(dirname "$0")" && pwd)"
    if [ -n "$script_dir" ] && [ -f "$script_dir/docker-compose.yml" ] && [ -f "$script_dir/docker-compose.ip.yml" ]; then
        # The installed copy re-uses its own files, except for --update, which needs the newer release.
        if [ "$UPDATE_IMAGE" -eq 0 ] || [ "$script_dir" != "$(install_dir_resolved)" ]; then
            SOURCE_DIR="$script_dir"
            return
        fi
    fi

    have curl || die "curl is required." "Install curl (for example: apt-get install -y curl) and re-run."
    have tar || die "tar is required." "Install tar and re-run."
    if [ "$VERSION" = "latest" ]; then
        base="https://github.com/$REPO/releases/latest/download"
    else
        base="https://github.com/$REPO/releases/download/$VERSION"
    fi

    SOURCE_DIR="$(mktemp -d)"
    say "Downloading the FreeRein Relay bundle ($VERSION)…"
    curl -fsSL "$base/freerein-relay-deploy.tar.gz" -o "$SOURCE_DIR/bundle.tar.gz" ||
        die "Could not download $base/freerein-relay-deploy.tar.gz" \
            "Check the version (--version) and this server's internet access."
    if curl -fsSL "$base/SHA256SUMS.txt" -o "$SOURCE_DIR/SHA256SUMS.txt" 2>/dev/null; then
        expected="$(awk '$2 ~ /freerein-relay-deploy\.tar\.gz$/ { print $1 }' "$SOURCE_DIR/SHA256SUMS.txt")"
        actual="$(sha256sum "$SOURCE_DIR/bundle.tar.gz" | awk '{ print $1 }')"
        [ -z "$expected" ] || [ "$expected" = "$actual" ] ||
            die "The downloaded bundle does not match SHA256SUMS.txt." "Try again; if it persists, report it."
    fi
    tar -xzf "$SOURCE_DIR/bundle.tar.gz" -C "$SOURCE_DIR"
}

install_dir_resolved() { (cd "$INSTALL_DIR" 2>/dev/null && pwd) || printf '%s' "$INSTALL_DIR"; }

# Only one FreeRein Relay per host: the Compose project name is fixed so it never touches other stacks.
refuse_second_install() {
    existing="$(docker ps -a --filter label=com.docker.compose.project=freerein-relay \
        --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null | head -n 1)"
    [ -z "$existing" ] || [ "$existing" = "$(install_dir_resolved)" ] ||
        die "A FreeRein Relay is already installed in $existing." \
            "Manage that one: sudo sh $existing/install.sh --new-code (or --uninstall)" \
            "Only one FreeRein Relay can run per server."
}

install_files() {
    mkdir -p "$INSTALL_DIR"
    chmod 755 "$INSTALL_DIR"
    if [ "$SOURCE_DIR" != "$(install_dir_resolved)" ]; then
        for f in $BUNDLE_FILES; do
            [ -f "$SOURCE_DIR/$f" ] || die "The bundle is missing $f."
            cp "$SOURCE_DIR/$f" "$INSTALL_DIR/$f"
        done
        [ ! -f "$SOURCE_DIR/relay-image.txt" ] || cp "$SOURCE_DIR/relay-image.txt" "$INSTALL_DIR/relay-image.txt"
    fi
    if [ ! -f "$INSTALL_DIR/.env" ]; then
        (umask 077 && cp "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env")
    fi
    chmod 600 "$INSTALL_DIR/.env"
}

resolve_image() {
    if [ -n "$IMAGE" ]; then
        :
    elif [ "$UPDATE_IMAGE" -eq 0 ] && is_digest_ref "$(env_get FREEREIN_RELAY_IMAGE)" &&
        ! env_get FREEREIN_RELAY_IMAGE | grep -q '@sha256:0\{64\}$'; then
        IMAGE="$(env_get FREEREIN_RELAY_IMAGE)"
    elif [ -f "$SOURCE_DIR/relay-image.txt" ]; then
        IMAGE="$(head -n 1 "$SOURCE_DIR/relay-image.txt" | tr -d '[:space:]')"
    else
        die "No Relay image given." \
            "Pass --image <name>@sha256:<digest>, or run the installer from a release bundle (it contains relay-image.txt)."
    fi

    is_digest_ref "$IMAGE" || die "The Relay image must be pinned by digest (got '$IMAGE')." \
        "Use the form ghcr.io/<owner>/freerein-relay@sha256:<64 hex characters>; tags such as :latest are refused."
    env_set FREEREIN_RELAY_IMAGE "$IMAGE"
}

# ---------------------------------------------------------------------------------------------- mode

choose_mode() {
    if [ -z "$DOMAIN" ] && [ -z "$IP" ]; then
        DOMAIN="$(env_get RELAY_DOMAIN)"
        IP="$(env_get FREEREIN_RELAY_IP)"
        mode="$(env_get FREEREIN_INSTALL_MODE)"
        case "$mode" in
            domain) IP="" ;;
            ip) DOMAIN="" ;;
            *) DOMAIN="" IP="" ;;
        esac
        [ -n "$PORT" ] || PORT="$(env_get FREEREIN_HTTPS_PORT)"
    fi

    if [ -z "$DOMAIN" ] && [ -z "$IP" ]; then
        can_prompt || die "Choose a mode." "Pass --domain <name> (recommended) or --ip <address>."
        say "A domain name gives you a trusted certificate and lets browsers use FreeRein later."
        say "Without one, FreeRein uses this server's IP and a pinned self-signed certificate (apps only)."
        DOMAIN="$(ask "Domain name pointing at this server (leave empty to use the IP):" "")"
        if [ -z "$DOMAIN" ]; then
            suggestion="$(local_ips | head -n 1)"
            IP="$(ask "Public IP address of this server:" "$suggestion")"
            [ -n "$PORT" ] || PORT="$(ask "HTTPS port:" "443")"
        fi
    fi

    [ -z "$DOMAIN" ] || [ -z "$IP" ] || die "Use either --domain or --ip, not both."

    if [ -n "$DOMAIN" ]; then
        is_domain "$DOMAIN" || die "'$DOMAIN' is not a valid domain name."
        [ -z "$PORT" ] || [ "$PORT" = "443" ] || die "Domain mode needs ports 80 and 443 (Let's Encrypt)." \
            "On a server where they are taken, use IP mode with another port: --ip <address> --port 8443"
        MODE=domain
        PUBLIC_URL="wss://$DOMAIN/ws"
    else
        is_ipv4 "$IP" || is_ipv6 "$IP" || die "'$IP' is not a valid IP address."
        [ -n "$PORT" ] || PORT=443
        printf '%s' "$PORT" | grep -Eq '^[0-9]{1,5}$' && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] ||
            die "'$PORT' is not a valid port."
        MODE=ip
        host="$IP"
        is_ipv6 "$IP" && host="[$IP]"
        if [ "$PORT" = "443" ]; then PUBLIC_URL="wss://$host/ws"; else PUBLIC_URL="wss://$host:$PORT/ws"; fi
    fi
}

check_ports() {
    stack_running && return 0
    if [ "$MODE" = "domain" ]; then ports="80 443"; else ports="$PORT"; fi
    for p in $ports; do
        if port_in_use "$p"; then
            if [ "$MODE" = "domain" ]; then
                die "Port $p is already in use on this server (another web server?)." \
                    "Free ports 80 and 443, or use IP mode on another port: --ip <address> --port 8443"
            fi
            other=8443
            [ "$p" != "8443" ] || other=9443
            die "Port $p is already in use on this server." "Pick a free port with --port, for example --port $other"
        fi
    done
}

check_dns() {
    have getent || return 0
    resolved="$(getent ahosts "$DOMAIN" 2>/dev/null | awk '{ print $1 }' | sort -u | tr '\n' ' ')"
    if [ -z "$resolved" ]; then
        warn "$DOMAIN does not resolve yet. Create a DNS A/AAAA record pointing at this server; Let's Encrypt needs it."
        return 0
    fi
    mine=" $(local_ips | tr '\n' ' ') "
    for addr in $resolved; do
        case "$mine" in *" $addr "*) return 0 ;; esac
    done
    warn "$DOMAIN resolves to $resolved but this server's addresses are$mine"
    warn "That is fine behind NAT or a cloud firewall; otherwise fix the DNS record or Let's Encrypt will fail."
}

configure_mode() {
    env_set FREEREIN_INSTALL_MODE "$MODE"
    env_set COMPOSE_PATH_SEPARATOR ":"
    env_set FREEREIN_RELAY__PUBLICURL "$PUBLIC_URL"
    if [ "$MODE" = "domain" ]; then
        env_set COMPOSE_FILE "docker-compose.yml:docker-compose.domain.yml"
        env_set RELAY_DOMAIN "$DOMAIN"
        env_unset FREEREIN_RELAY_IP
        env_unset FREEREIN_HTTPS_PORT
        PIN=""
    else
        env_set COMPOSE_FILE "docker-compose.yml:docker-compose.ip.yml"
        env_set FREEREIN_RELAY_IP "$IP"
        env_set FREEREIN_HTTPS_PORT "$PORT"
        env_unset RELAY_DOMAIN
        ensure_certificate
    fi
}

# Self-signed P-256 leaf for IP mode. Kept across re-runs so the pin in already-enrolled devices stays valid;
# regenerated only when the IP changes.
ensure_certificate() {
    have openssl || die "openssl is required for IP mode." "Install it (for example: apt-get install -y openssl) and re-run."
    certs="$INSTALL_DIR/certs"
    mkdir -p "$certs"
    chmod 755 "$certs"

    if [ -f "$certs/cert.pem" ] && [ -f "$certs/key.pem" ] &&
        openssl x509 -in "$certs/cert.pem" -noout -ext subjectAltName 2>/dev/null | grep -qi "IP Address:$IP\$"; then
        say "Keeping the existing certificate for $IP (its pin stays the same)."
    else
        [ -f "$certs/cert.pem" ] && warn "The IP changed: generating a new certificate. Devices enrolled before need the new link."
        (umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
            -subj "/CN=FreeRein Relay" -addext "subjectAltName=IP:$IP" \
            -keyout "$certs/key.pem" -out "$certs/cert.pem" >/dev/null 2>&1) ||
            die "openssl could not create the certificate." "OpenSSL 1.1.1 or newer is required (openssl version)."
        chmod 644 "$certs/cert.pem"
        chmod 600 "$certs/key.pem"
    fi

    # Same pin the apps compute: SHA-256 over the DER SubjectPublicKeyInfo of the leaf, base64, "sha256/" prefix.
    PIN="sha256/$(openssl x509 -in "$certs/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der |
        openssl dgst -sha256 -binary | openssl base64 -A)"
    PIN_CURL="sha256//${PIN#sha256/}"
}

# ---------------------------------------------------------------------------------------------- run

start_stack() {
    say "Pulling images and starting the Relay (this can take a minute)…"
    dc pull --quiet || show_logs_and_die "Could not pull the images." \
        "Check that the image exists: $IMAGE" "Check this server's internet access and Docker Hub / GHCR reachability."
    dc up -d --no-build --remove-orphans --wait --wait-timeout 180 ||
        show_logs_and_die "The Relay did not become healthy within 3 minutes." \
            "Read the log lines above." "Free disk space and memory (the Relay needs about 150 MB of RAM)."
}

verify_tls() {
    have curl || return 0
    if [ "$MODE" = "ip" ]; then
        code="$(curl -sk --max-time 10 --pinnedpubkey "$PIN_CURL" -o /dev/null -w '%{http_code}' "https://127.0.0.1:$PORT/ws" 2>/dev/null || true)"
        if [ -z "$code" ] || [ "$code" = "000" ]; then
            show_logs_and_die "Caddy is not serving the pinned certificate on port $PORT." "Read the log lines above."
        fi
        say "TLS check passed: port $PORT serves the pinned certificate."
        return 0
    fi

    i=0
    while [ "$i" -lt 12 ]; do
        code="$(curl -s --max-time 10 --resolve "$DOMAIN:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$DOMAIN/ws" 2>/dev/null || true)"
        if [ -n "$code" ] && [ "$code" != "000" ]; then
            say "TLS check passed: $DOMAIN has a trusted certificate."
            return 0
        fi
        i=$((i + 1))
        sleep 5
    done
    warn "No trusted certificate for $DOMAIN yet. Let's Encrypt may still be working, or ports 80/443 are not reachable."
    warn "Check: cd $INSTALL_DIR && docker compose logs caddy"
}

issue_code() {
    set -- setup --ttl "$TTL"
    [ -n "${PIN:-}" ] && set -- "$@" --pin "$PIN"
    [ "$LIGHT_TERMINAL" -eq 1 ] && set -- "$@" --light-terminal
    say ""
    dc exec -T relay dotnet FreeRein.Relay.dll "$@" || die "Could not create an enrollment code (see the message above)."
    say ""
    say "New code later:   sudo sh $INSTALL_DIR/install.sh --new-code"
    say "Uninstall:        sudo sh $INSTALL_DIR/install.sh --uninstall"
}

current_pin() {
    PIN=""
    if [ "$(env_get FREEREIN_INSTALL_MODE)" = "ip" ] && [ -f "$INSTALL_DIR/certs/cert.pem" ]; then
        PIN="sha256/$(openssl x509 -in "$INSTALL_DIR/certs/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der |
            openssl dgst -sha256 -binary | openssl base64 -A)"
    fi
}

uninstall() {
    [ -f "$INSTALL_DIR/.env" ] || die "No FreeRein Relay found in $INSTALL_DIR."
    say "Stopping the FreeRein Relay…"
    dc down --remove-orphans || true
    if confirm "Also delete the Relay's data (enrolled devices, pair grants, certificates) and $INSTALL_DIR?"; then
        dc down --volumes --remove-orphans || true
        rm -rf "$INSTALL_DIR"
        say "Removed the Relay, its data and $INSTALL_DIR."
    else
        say "Stopped. Data and settings are kept in $INSTALL_DIR and the Docker volumes; re-run the installer to start again."
    fi
}

# Keeps a copy of the installer in the install dir for --new-code, --update and --uninstall.
copy_self() {
    target="$(install_dir_resolved)/install.sh"
    if [ -f "$SOURCE_DIR/install.sh" ]; then
        src="$SOURCE_DIR/install.sh"
    elif [ -f "$0" ]; then
        src="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
    else
        return 0
    fi
    [ "$src" = "$target" ] || cp "$src" "$target"
    chmod 644 "$target"
}

case "$ACTION" in
    uninstall)
        have docker || die "Docker is not installed; nothing to uninstall."
        uninstall
        ;;
    new-code)
        have docker || die "Docker is not installed." "Run the installer without --new-code first."
        [ -f "$INSTALL_DIR/.env" ] || die "No FreeRein Relay found in $INSTALL_DIR." "Run the installer without --new-code first."
        stack_running || die "The Relay is not running." "Start it with: cd $INSTALL_DIR && docker compose up -d"
        current_pin
        issue_code
        ;;
    install)
        # Validate everything before writing anything to disk.
        [ -z "$IMAGE" ] || is_digest_ref "$IMAGE" || die "The Relay image must be pinned by digest (got '$IMAGE')." \
            "Use the form ghcr.io/<owner>/freerein-relay@sha256:<64 hex characters>; tags such as :latest are refused."
        choose_mode
        ensure_docker
        refuse_second_install
        [ "$MODE" = "domain" ] && check_dns
        check_ports
        fetch_bundle
        install_files
        copy_self
        resolve_image
        configure_mode
        start_stack
        verify_tls
        issue_code
        ;;
esac

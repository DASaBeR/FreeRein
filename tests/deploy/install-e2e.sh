#!/bin/sh
# End-to-end test of deploy/relay/install.sh (remote access plan 10A). Runs as root on a throwaway Linux host
# with Docker (a CI runner or a docker:dind container), never on a real server: it installs and uninstalls
# /opt/freerein-relay and frees port 8443.
#
#   sh tests/deploy/install-e2e.sh <deploy/relay dir> <image@sha256:…> <server IP>
# check() evals its condition, so conditions are single-quoted on purpose and the L1..L3 links are read there.
# shellcheck disable=SC2016,SC2034
set -eu

SRC="$1"
IMAGE="$2"
IP="$3"
PORT=8443
DIR=/opt/freerein-relay
FAILS=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAILS=$((FAILS + 1)); }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }

link_of() { grep '^freerein+server://' "$1" | tail -n 1; }
invite_of() { printf '%s' "$1" | sed -n 's/.*&invite=\([^&]*\).*/\1/p'; }
pin_of() { printf '%s' "$1" | sed -n 's/.*&pin=\([^&]*\).*/\1/p'; }
served_pin() {
    openssl x509 -in "$DIR/certs/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der |
        openssl dgst -sha256 -binary | openssl base64 -A
}
expect_error() { # <name> <expected text> <installer args…>
    name="$1"; text="$2"; shift 2
    if sh "$SRC/install.sh" "$@" >/tmp/e2e-err.txt 2>&1; then
        fail "$name (installer succeeded)"
    elif grep -q "$text" /tmp/e2e-err.txt; then
        pass "$name"
    else
        fail "$name (no '$text' in output)"; cat /tmp/e2e-err.txt
    fi
}

sh "$SRC/install.sh" --uninstall --yes >/dev/null 2>&1 || true

echo "== 1. fresh IP-mode install"
sh "$SRC/install.sh" --ip "$IP" --port "$PORT" --image "$IMAGE" --yes >/tmp/e2e-1.txt 2>&1 || { cat /tmp/e2e-1.txt; exit 1; }
L1="$(link_of /tmp/e2e-1.txt)"
check "prints an enrollment link" '[ -n "$L1" ]'
check "link carries the wss URL with the custom port" 'printf "%s" "$L1" | grep -q "url=wss%3A%2F%2F$IP%3A$PORT%2Fws"'
check "link pin equals the served certificate's SPKI pin" '[ "$(pin_of "$L1")" = "sha256%2F$(served_pin | sed "s|/|%2F|g; s|+|%2B|g; s|=|%3D|g")" ]'
check "prints a terminal QR" 'grep -q "█" /tmp/e2e-1.txt'
check ".env is 600" '[ "$(stat -c %a $DIR/.env)" = "600" ]'
check "TLS key is 600" '[ "$(stat -c %a $DIR/certs/key.pem)" = "600" ]'
check "installer kept a copy of itself" '[ -f $DIR/install.sh ]'
check "WebSocket upgrade through Caddy with the pin (HTTP 101)" \
    '[ "$(curl -sk --http1.1 --max-time 5 --pinnedpubkey "sha256//$(served_pin)" -o /dev/null -w "%{http_code}" \
        -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" \
        -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" "https://$IP:$PORT/ws")" = "101" ]'
check "a wrong pin is refused" \
    '! curl -sk --max-time 5 --pinnedpubkey "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" -o /dev/null "https://$IP:$PORT/ws"'
check "relay health is ok" '(cd $DIR && docker compose exec -T relay dotnet FreeRein.Relay.dll healthcheck) | grep -q ok'

echo "== 2. re-run from the installed copy with no options"
sh "$DIR/install.sh" --yes >/tmp/e2e-2.txt 2>&1 || { cat /tmp/e2e-2.txt; exit 1; }
L2="$(link_of /tmp/e2e-2.txt)"
check "re-run keeps the certificate" 'grep -q "Keeping the existing certificate" /tmp/e2e-2.txt'
check "re-run keeps the same pin" '[ "$(pin_of "$L2")" = "$(pin_of "$L1")" ]'
check "re-run issues a new code" '[ -n "$(invite_of "$L2")" ] && [ "$(invite_of "$L2")" != "$(invite_of "$L1")" ]'
check "re-run reuses the tenant" 'grep -q "already exists" /tmp/e2e-2.txt'

echo "== 3. --new-code"
sh "$DIR/install.sh" --new-code >/tmp/e2e-3.txt 2>&1 || { cat /tmp/e2e-3.txt; exit 1; }
L3="$(link_of /tmp/e2e-3.txt)"
check "--new-code issues another code with the same pin" \
    '[ "$(invite_of "$L3")" != "$(invite_of "$L2")" ] && [ "$(pin_of "$L3")" = "$(pin_of "$L1")" ]'
check "exactly one tenant" '[ "$(cd $DIR && docker compose exec -T relay dotnet FreeRein.Relay.dll tenant list | wc -l)" = "1" ]'
check "secrets never reach container logs" \
    '! (cd $DIR && docker compose logs relay caddy 2>&1) | grep -q -e "$(invite_of "$L1")" -e "$(invite_of "$L3")"'

echo "== 4. failure paths"
expect_error "second install dir is refused" "already installed in" --dir /opt/other --ip "$IP" --port 9443 --image "$IMAGE" --yes
expect_error "tag-only image is refused" "pinned by digest" --dir "$DIR" --ip "$IP" --port "$PORT" --image "${IMAGE%@*}:latest" --yes
expect_error "unknown option" "Unknown option" --frobnicate

echo "== 5. uninstall"
sh "$DIR/install.sh" --uninstall --yes >/tmp/e2e-5.txt 2>&1 || { cat /tmp/e2e-5.txt; exit 1; }
check "install dir removed" '[ ! -d $DIR ]'
check "no containers left" '[ -z "$(docker ps -aq --filter label=com.docker.compose.project=freerein-relay)" ]'
check "data volume removed" '! docker volume ls -q | grep -q "^freerein-relay_relay-data$"'

echo "== 6. invalid options with nothing installed"
expect_error "no mode without a terminal" "Choose a mode" --dir /opt/none --image "$IMAGE" --yes
expect_error "domain mode on another port" "needs ports 80 and 443" --dir /opt/none --domain relay.example.com --port 8443 --image "$IMAGE" --yes
expect_error "invalid IP" "not a valid IP" --dir /opt/none --ip 300.1.1.1 --image "$IMAGE" --yes
expect_error "invalid port" "not a valid port" --dir /opt/none --ip "$IP" --port 70000 --image "$IMAGE" --yes
expect_error "invalid domain" "not a valid domain" --dir /opt/none --domain "bad_domain" --image "$IMAGE" --yes
check "failed runs wrote nothing to disk" '[ ! -e /opt/none ]'

echo "== 7. port already in use"
docker run -d --rm --name freerein-e2e-port-holder -p "$PORT:80" caddy:2 >/dev/null
sleep 2
expect_error "busy port is reported" "already in use" --ip "$IP" --port "$PORT" --image "$IMAGE" --yes
docker rm -f freerein-e2e-port-holder >/dev/null 2>&1 || true
sh "$SRC/install.sh" --uninstall --yes >/dev/null 2>&1 || true

echo
if [ "$FAILS" -eq 0 ]; then echo "install-e2e: all checks passed"; else echo "install-e2e: $FAILS check(s) failed"; exit 1; fi

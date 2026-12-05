#!/usr/bin/env bash
# End-to-end check of going back to a stock Caddy image after the guarded
# transport (T-1011), with real containers on a private --internal network
# (no published ports):
#
#   A. switch path:   caddyui-caddy (guarded transport on, autosave uses it)
#                     -> "Use the guarded transport" off + sync
#                     -> stock caddy starts with --resume and serves
#                     -> back to caddyui-caddy, switch on, guarded again
#   B. emergency path: caddyui-caddy (guarded on) -> stock caddy refuses to
#                     start (the problem) -> autosave.json moved aside ->
#                     stock caddy starts from {} -> CaddyUI sync -> serves
#
# Usage: [GUARDED_IMAGE=caddyui-caddy:t0976] [STOCK_IMAGE=caddy:2.11.9-alpine] \
#        scripts/guarded-downgrade-e2e.sh   (from the repo root; needs docker + go)
set -euo pipefail

GUARDED_IMAGE="${GUARDED_IMAGE:-caddyui-caddy:t0976}"
STOCK_IMAGE="${STOCK_IMAGE:-caddy:2.11.9-alpine}"
P="gde2e-$$"
NET="$P-net"
LIMITS=(--memory 1g --memory-swap 1g --cpus 2)
work="$(mktemp -d)"
cleanup() {
  docker rm -f "$P-caddy" "$P-backend" >/dev/null 2>&1 || true
  docker volume rm -f "$P-config-a" "$P-config-b" "$P-data" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

CGO_ENABLED=0 go test -c -tags downgrade_e2e -o "$work/e2e.test" ./internal/server/
docker network create --internal "$NET" >/dev/null
docker volume create "$P-data" >/dev/null

# Backend: a stock Caddy answering "backend-ok" on :8080.
docker run -d --name "$P-backend" --network "$NET" --network-alias backend "${LIMITS[@]}" "$STOCK_IMAGE" \
  caddy respond --listen :8080 --body backend-ok >/dev/null

start_caddy() { # image volume
  docker rm -f "$P-caddy" >/dev/null 2>&1 || true
  docker run -d --name "$P-caddy" --network "$NET" --network-alias caddy "${LIMITS[@]}" \
    -e CADDY_ADMIN=0.0.0.0:2019 -v "$2:/config" -v "$P-data:/data" --entrypoint /bin/sh "$1" -c '
      mkdir -p /config/caddy
      [ -f /config/caddy/autosave.json ] || echo "{}" > /config/caddy/autosave.json
      exec caddy run --config /config/caddy/autosave.json --resume --adapter json' >/dev/null
}
running() { # true when the caddy container is up after a few seconds
  sleep 4
  [ "$(docker inspect -f '{{.State.Running}}' "$P-caddy")" = true ]
}
phase() { # phase volume dbfile
  echo "--- phase $1 ($(docker inspect -f '{{.Config.Image}}' "$P-caddy"))"
  docker run --rm --network "$NET" "${LIMITS[@]}" -v "$work:/work" -v "$2:/cfg" \
    -e E2E_PHASE="$1" -e E2E_ADMIN=http://caddy:2019 -e E2E_SITE=http://caddy:80/ -e E2E_DB="/work/$3" -e E2E_CONFIG=/cfg \
    alpine:3 /work/e2e.test -test.run TestGuardedDowngradeE2E -test.count=1 -test.v 2>&1 | grep -E "^(---|===|\s+guarded_downgrade|ok|FAIL|PASS)" 
}

echo "=== A: switch the guarded transport off, then change images"
docker volume create "$P-config-a" >/dev/null
start_caddy "$GUARDED_IMAGE" "$P-config-a"; running
phase on "$P-config-a" a.db
phase off "$P-config-a" a.db
start_caddy "$STOCK_IMAGE" "$P-config-a"
running || { docker logs "$P-caddy" 2>&1 | tail -5; echo "FAIL: stock Caddy did not start after the switch was turned off" >&2; exit 1; }
echo "stock Caddy started from the cleaned autosave.json"
phase serve "$P-config-a" a.db
start_caddy "$GUARDED_IMAGE" "$P-config-a"; running
phase reon "$P-config-a" a.db

echo "=== B: too late: stock image started on a guarded autosave.json"
docker volume create "$P-config-b" >/dev/null
start_caddy "$GUARDED_IMAGE" "$P-config-b"; running
phase on "$P-config-b" b.db
start_caddy "$STOCK_IMAGE" "$P-config-b"
if running; then echo "FAIL: stock Caddy started from a guarded autosave.json (problem not reproduced)" >&2; exit 1; fi
docker logs "$P-caddy" 2>&1 | grep -o "unknown module: http.reverse_proxy.transport.caddyui_guarded" | head -1
docker run --rm --network none "${LIMITS[@]}" -v "$P-config-b:/config" alpine:3 \
  mv /config/caddy/autosave.json /config/caddy/autosave.json.guarded
start_caddy "$STOCK_IMAGE" "$P-config-b"
running || { docker logs "$P-caddy" 2>&1 | tail -5; echo "FAIL: stock Caddy did not start after autosave.json was moved aside" >&2; exit 1; }
echo "stock Caddy started from an empty config"
phase resync "$P-config-b" b.db
echo "PASS: guarded downgrade e2e"

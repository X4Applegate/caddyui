#!/usr/bin/env bash
# End-to-end check of the per-route CrowdSec options (issue #183).
#
# On a throwaway docker network:
#   - a CrowdSec LAPI (CROWDSEC_IMAGE) with the AppSec component on :7422,
#     the virtual-patching rules and the OWASP Core Rule Set in band;
#   - an upstream that answers 200 to every path;
#   - the Caddy image under test (IMAGE).
# CaddyUI's own sync (TestCrowdSecAppSecE2EDriver, compiled into a test
# binary that runs on the same network) then pushes one route per
# combination of "Exclude this route from CrowdSec IP blocking" and "Enable
# AppSec inspection" into that Caddy, and requests are sent from a client
# address with a CrowdSec ban and from a clean one. Every expected status
# must match; the script exits non-zero otherwise.
#
# The test network is --internal and nothing is published on the host:
# Caddy, the upstream, the clients and the driver have no way out (Caddy
# would otherwise try ACME for the test names). Only the LAPI is also on
# docker's default bridge, to download its hub items.
#
# Every container runs with a memory and CPU cap (MEM, default 1g; CPUS,
# default 1). KEEP=1 leaves everything running for a look afterwards. Needs
# docker and go. Usage, from the repo root:
#   [IMAGE=applegater/caddyui-caddy:stable] scripts/crowdsec-appsec-e2e.sh
set -euo pipefail

IMAGE="${IMAGE:-applegater/caddyui-caddy:stable}"
CROWDSEC_IMAGE="${CROWDSEC_IMAGE:-crowdsecurity/crowdsec:v1.8.1}"
NET_PREFIX="${NET_PREFIX:-10.183.77}"
MEM="${MEM:-1g}"
CPUS="${CPUS:-1}"
command -v docker >/dev/null || { echo "SKIP: docker not available" >&2; exit 77; }
command -v go >/dev/null || { echo "SKIP: go not available" >&2; exit 77; }

tag="caddyui-e2e183-$$"
net="$tag-net"
lapi="$tag-lapi"
up="$tag-upstream"
cad="$tag-caddy"
banned="$tag-banned"
clean="$tag-clean"
LAPI_IP="$NET_PREFIX.10"
UP_IP="$NET_PREFIX.20"
CADDY_IP="$NET_PREFIX.30"
BANNED_IP="$NET_PREFIX.66"
CLEAN_IP="$NET_PREFIX.77"

work="$(mktemp -d)"
cleanup() {
  if [ "${KEEP:-}" = 1 ]; then
    echo "KEEP=1: left running: $lapi $up $cad $banned $clean on $net ($work)"
    return
  fi
  docker rm -f "$lapi" "$up" "$cad" "$banned" "$clean" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

key="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
caps=(--memory "$MEM" --memory-swap "$MEM" --cpus "$CPUS")

cat > "$work/appsec.yaml" <<'EOF'
listen_addr: 0.0.0.0:7422
appsec_configs:
  - crowdsecurity/appsec-default
  - caddyui/crs-inband
name: caddyui-e2e
source: appsec
labels:
  type: appsec
EOF
# The Core Rule Set in band, so a CRS match blocks the request. The hub's
# crowdsecurity/crs-inband also loads rules this test does not install.
cat > "$work/crs-inband.yaml" <<'EOF'
name: caddyui/crs-inband
default_remediation: ban
inband_rules:
  - crowdsecurity/crs
EOF
cat > "$work/Caddyfile" <<EOF
{
	admin 0.0.0.0:2019 {
		origins $CADDY_IP:2019
	}
}
EOF
chmod 0644 "$work/appsec.yaml" "$work/crs-inband.yaml" "$work/Caddyfile"

docker network create --internal --subnet "$NET_PREFIX.0/24" "$net" >/dev/null
docker run -d --name "$lapi" --network bridge "${caps[@]}" \
  --tmpfs /var/lib/crowdsec/data \
  -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true -e DISABLE_ONLINE_API=true \
  -e "BOUNCER_KEY_caddyui=$key" \
  -e COLLECTIONS="crowdsecurity/appsec-virtual-patching crowdsecurity/appsec-generic-rules crowdsecurity/appsec-crs" \
  -e APPSEC_RULES="crowdsecurity/experimental-no-user-agent" \
  -v "$work/crs-inband.yaml:/etc/crowdsec/appsec-configs/caddyui-crs-inband.yaml:ro" \
  -v "$work/appsec.yaml:/etc/crowdsec/acquis.d/appsec.yaml:ro" "$CROWDSEC_IMAGE" >/dev/null
docker network connect --ip "$LAPI_IP" "$net" "$lapi"
docker run -d --name "$up" --network "$net" --ip "$UP_IP" "${caps[@]}" "$IMAGE" \
  caddy respond --listen :8080 --body "upstream ok" >/dev/null
docker run -d --name "$cad" --network "$net" --ip "$CADDY_IP" "${caps[@]}" \
  -v "$work/Caddyfile:/etc/caddy/Caddyfile:ro" "$IMAGE" >/dev/null
for c in "$banned:$BANNED_IP" "$clean:$CLEAN_IP"; do
  docker run -d --name "${c%%:*}" --network "$net" --ip "${c#*:}" "${caps[@]}" --entrypoint sleep "$IMAGE" 3600 >/dev/null
done

echo "waiting for the LAPI and the AppSec component"
ok=""
for _ in $(seq 1 90); do
  [ "$(docker inspect -f '{{.State.Running}}' "$lapi")" = true ] || break
  code="$(docker exec "$clean" curl -s -o /dev/null -w '%{http_code}' "http://$LAPI_IP:7422/" || true)"
  if docker exec "$lapi" cscli lapi status >/dev/null 2>&1 && [ "$code" != "000" ]; then ok=1; break; fi
  sleep 2
done
[ -n "$ok" ] || { docker logs "$lapi" 2>&1 | tail -30; echo "LAPI/AppSec did not come up" >&2; exit 1; }
for _ in $(seq 1 30); do
  docker exec "$clean" curl -sf "http://$CADDY_IP:2019/config/" >/dev/null && break
  sleep 1
done
docker exec "$cad" caddy list-modules | grep -x http.handlers.appsec

echo "syncing the routes with CaddyUI"
CGO_ENABLED=0 go test -c -o "$work/driver.test" ./internal/server
docker run --rm --network "$net" "${caps[@]}" -v "$work:/w" --entrypoint /w/driver.test \
  -e CADDYUI_E2E_CADDY_ADMIN="http://$CADDY_IP:2019" \
  -e CADDYUI_E2E_LAPI="http://$LAPI_IP:8080/" \
  -e CADDYUI_E2E_APPSEC="http://$LAPI_IP:7422/" \
  -e CADDYUI_E2E_BOUNCER_KEY="$key" \
  -e CADDYUI_E2E_UPSTREAM_HOST="$UP_IP" -e CADDYUI_E2E_UPSTREAM_PORT=8080 \
  -e CADDYUI_E2E_CONFIG_OUT=/w/config.json \
  "$IMAGE" -test.run '^TestCrowdSecAppSecE2EDriver$' -test.count=1 -test.v | grep -E '^(--- |PASS|FAIL)'
if [ -n "${CONFIG_OUT:-}" ]; then cp "$work/config.json" "$CONFIG_OUT"; fi

docker exec "$lapi" cscli decisions add --ip "$BANNED_IP" --duration 1h --reason caddyui-e2e >/dev/null
sleep 8 # the bouncer refreshes its decisions every 2s (settings in the driver)

# AppSec's own counters (cscli metrics, "appsec-engine"), read before and
# after the requests below.
appsec_counts() { # prints "processed blocked" summed over the AppSec engines
  docker exec "$lapi" cscli metrics show appsec -o json > "$work/metrics.json"
  awk '/"appsec-engine"/{on=1} /"appsec-rule"/{on=0}
    on && /"processed"/{gsub(/[^0-9]/,""); p+=$0}
    on && /"blocked"/{gsub(/[^0-9]/,""); b+=$0}
    END{print p+0, b+0}' "$work/metrics.json"
}
read -r processed0 blocked0 < <(appsec_counts)

fail=0
check() { # client scheme host path want
  local client="$1" scheme="$2" host="$3" path="$4" want="$5" got
  if [ "$scheme" = https ]; then
    got="$(docker exec "$client" curl -sk -o /dev/null -w '%{http_code}' --resolve "$host:443:$CADDY_IP" "https://$host$path")"
  else
    got="$(docker exec "$client" curl -s -o /dev/null -w '%{http_code}' -H "Host: $host" "http://$CADDY_IP$path")"
  fi
  if [ "$got" = "$want" ]; then
    printf 'ok    %-6s %-5s %-26s %-38s %s\n' "${client##*-}" "$scheme" "$host" "$path" "$got"
  else
    printf 'FAIL  %-6s %-5s %-26s %-38s got %s, want %s\n' "${client##*-}" "$scheme" "$host" "$path" "$got" "$want"
    fail=1
  fi
}
xss='/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E'
# The banned address: refused wherever CrowdSec IP blocking applies.
check "$banned" http protected.e2e.test / 403
check "$banned" https protected.e2e.test / 403
check "$banned" http skipped.e2e.test / 200
check "$banned" https skipped.e2e.test / 200
check "$banned" http appsec.e2e.test / 403
check "$banned" http skip-appsec.e2e.test / 200
check "$banned" http redir-protected.e2e.test / 403
check "$banned" http redir-skipped.e2e.test / 301
check "$banned" http raw-skipped.e2e.test / 200
check "$banned" http raw-appsec.e2e.test / 403
# A clean address: AppSec blocks attacks only where a route opted in.
check "$clean" http protected.e2e.test / 200
check "$clean" http protected.e2e.test /.env 200
check "$clean" http protected.e2e.test "$xss" 200
check "$clean" http skipped.e2e.test /.env 200
check "$clean" http appsec.e2e.test / 200
check "$clean" http appsec.e2e.test /.env 403
check "$clean" https appsec.e2e.test /.env 403
check "$clean" http appsec.e2e.test "$xss" 403
check "$clean" http skip-appsec.e2e.test /.env 403
check "$clean" http skip-appsec.e2e.test "$xss" 403
check "$clean" http redir-skipped.e2e.test /.env 301
check "$clean" http redir-appsec.e2e.test / 301
check "$clean" http redir-appsec.e2e.test /.env 403
check "$clean" http raw-skipped.e2e.test /.env 200
check "$clean" http raw-appsec.e2e.test / 200
check "$clean" http raw-appsec.e2e.test /.env 403
check "$clean" http raw-appsec.e2e.test "$xss" 403

# Requests that reach an appsec handler: every request to a route that
# opted in, except the banned client's where the crowdsec handler in front
# refused it first. 1 (banned, skip-appsec) + 11 (clean) = 12; 8 of them
# are attacks. Any other count means a route that did not opt in called
# AppSec, or one that did skipped it.
sleep 2
read -r processed1 blocked1 < <(appsec_counts)
processed=$((processed1 - processed0)) blocked=$((blocked1 - blocked0))
echo "AppSec processed $processed requests and blocked $blocked (want 12 and 8)"
if [ "$processed" != 12 ] || [ "$blocked" != 8 ]; then
  docker exec "$lapi" cscli metrics show appsec
  fail=1
fi
if [ "$fail" != 0 ]; then
  docker logs "$cad" 2>&1 | tail -40
  exit 1
fi
echo "PASS: per-route CrowdSec and AppSec behave as configured"

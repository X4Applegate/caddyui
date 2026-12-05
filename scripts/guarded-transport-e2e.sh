#!/usr/bin/env bash
# End-to-end check of the caddyui_guarded transport (T-0976) in a real xcaddy
# build of Dockerfile.caddy's flag set.
#
#   1. Runs Dockerfile.caddy's `xcaddy build` (every --with / --replace, the
#      floors and the local guarded-transport module, in order) inside the
#      pinned caddy builder image, with the same `go: downgraded` refusal.
#   2. Starts that binary with a backend on 127.0.0.1 and two routes whose
#      upstream is the HOSTNAME localhost: one on the stock `http` transport
#      (control, must answer 200 with the backend's body) and one on
#      `caddyui_guarded` (must answer 502, and the refusal must be logged).
#   3. Checks that a guarded transport with HTTP/3 makes the load fail.
#
# With IMAGE=<tag> (an image built from Dockerfile.caddy, e.g. caddyui-caddy:t0976)
# step 1 is skipped and steps 2-3 run that image's own /usr/bin/caddy, so the
# image that would ship is what gets tested.
#
# Every container runs with a memory and CPU cap (MEM, default 3g; CPUS,
# default 2) and publishes no ports. Needs docker.
# Usage: [IMAGE=tag] scripts/guarded-transport-e2e.sh   (from the repo root)
set -euo pipefail

MEM="${MEM:-3g}"
CPUS="${CPUS:-2}"
IMAGE="${IMAGE:-}"
BUILDER="$(sed -n 's/^FROM --platform=\$BUILDPLATFORM \(caddy:[^ ]*-builder\) AS builder$/\1/p' Dockerfile.caddy)"
[ -n "$BUILDER" ] || { echo "cannot read the builder image from Dockerfile.caddy" >&2; exit 2; }
command -v docker >/dev/null || { echo "SKIP: docker not available" >&2; exit 77; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The xcaddy arguments, exactly as Dockerfile.caddy passes them: the lines of
# its build RUN from `xcaddy build` to the `2>&1 | tee` line, comments dropped.
awk '/xcaddy build \\$/{on=1; next} on && /2>&1 \| tee/{exit} on && !/^[[:space:]]*#/' Dockerfile.caddy |
  sed -e 's/[[:space:]]*\\$//' -e 's/^[[:space:]]*//' | grep -v '^$' > "$work/args"
grep -q 'caddymodules/guardedtransport' "$work/args" || { echo "Dockerfile.caddy does not build the guarded transport" >&2; exit 1; }
echo "xcaddy arguments: $(wc -l < "$work/args") lines, builder $BUILDER"

if [ -n "$IMAGE" ]; then
  echo "testing image $IMAGE (no xcaddy build)"
  RUN_IMAGE="$IMAGE"
  CADDY=/usr/bin/caddy
  docker run --rm --memory "$MEM" --memory-swap "$MEM" --cpus "$CPUS" --entrypoint "$CADDY" "$IMAGE" list-modules |
    grep -x http.reverse_proxy.transport.caddyui_guarded
else
  RUN_IMAGE="$BUILDER"
  CADDY=/out/caddy
  docker run --rm --memory "$MEM" --memory-swap "$MEM" --cpus "$CPUS" \
    -v "$PWD/caddymodules/guardedtransport:/src/caddymodules/guardedtransport:ro" \
    -v "$work:/out" -e GOFLAGS=-mod=mod "$BUILDER" sh -euc '
      set -- $(cat /out/args)
      cd /tmp && xcaddy build --output /out/caddy "$@" 2>&1 | tee /out/xcaddy.log
      if grep "go: downgraded" /out/xcaddy.log; then echo "a pin downgraded a module" >&2; exit 1; fi
      /out/caddy list-modules | grep -x http.reverse_proxy.transport.caddyui_guarded
    '
fi

cat > "$work/caddy.json" <<'EOF'
{
  "admin": {"listen": "127.0.0.1:2999"},
  "logging": {"logs": {"default": {"level": "INFO", "encoder": {"format": "json"},
    "writer": {"output": "file", "filename": "/out/caddy.log"}}}},
  "apps": {"http": {"servers": {
    "backend": {"listen": ["127.0.0.1:9000"], "automatic_https": {"disable": true},
      "routes": [{"handle": [{"handler": "static_response", "body": "internal-secret"}]}]},
    "plain": {"listen": [":8081"], "automatic_https": {"disable": true},
      "routes": [{"handle": [{"handler": "reverse_proxy", "transport": {"protocol": "http"},
        "upstreams": [{"dial": "localhost:9000"}]}]}]},
    "guarded": {"listen": [":8082"], "automatic_https": {"disable": true},
      "routes": [{"handle": [{"handler": "reverse_proxy", "transport": {"protocol": "caddyui_guarded"},
        "upstreams": [{"dial": "localhost:9000"}]}]}]}
  }}}
}
EOF
cat > "$work/h3.json" <<'EOF'
{"admin": {"disabled": true}, "apps": {"http": {"servers": {"s": {"listen": [":8083"], "automatic_https": {"disable": true},
  "routes": [{"handle": [{"handler": "reverse_proxy", "transport": {"protocol": "caddyui_guarded", "versions": ["3"], "tls": {}},
    "upstreams": [{"dial": "example.com:443"}]}]}]}}}}}
EOF

chmod 0777 "$work"
docker run --rm --memory "$MEM" --memory-swap "$MEM" --cpus "$CPUS" -e CADDY="$CADDY" \
  -v "$work:/out" --entrypoint sh "$RUN_IMAGE" -euc '
  "$CADDY" start --config /out/caddy.json >/dev/null 2>&1
  sleep 1
  plain=$(wget -q -O - http://127.0.0.1:8081/ 2>&1 || true)
  guarded=$(wget -S -O /dev/null http://127.0.0.1:8082/ 2>&1 | grep -o "HTTP/1.1 [0-9]*" | tail -1 || true)
  "$CADDY" stop --address 127.0.0.1:2999 >/dev/null 2>&1 || true
  echo "plain:   $plain"
  echo "guarded: $guarded"
  [ "$plain" = internal-secret ] || { echo "FAIL: control route did not reach the backend" >&2; exit 1; }
  [ "$guarded" = "HTTP/1.1 502" ] || { echo "FAIL: guarded route did not answer 502" >&2; exit 1; }
  grep "upstream dial refused" /out/caddy.log | grep -q "\"peer_ip\":\"127.0.0.1\"" || grep "upstream dial refused" /out/caddy.log | grep -q "\"peer_ip\":\"::1\"" ||
    { echo "FAIL: the refusal was not logged" >&2; cat /out/caddy.log >&2; exit 1; }
  grep "upstream dial refused" /out/caddy.log | head -1
  if "$CADDY" validate --config /out/h3.json >/out/h3.txt 2>&1; then echo "FAIL: HTTP/3 on the guarded transport validated" >&2; exit 1; fi
  grep -q "HTTP/3" /out/h3.txt || { cat /out/h3.txt >&2; exit 1; }
  echo "h3 refused: $(grep -o "caddyui_guarded: HTTP/3[^\"]*" /out/h3.txt | head -1)"
'
echo "PASS: guarded-transport e2e"

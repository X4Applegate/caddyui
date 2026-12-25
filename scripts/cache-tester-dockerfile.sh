#!/usr/bin/env bash
# Turns Dockerfile.caddy into the Dockerfile of the :cache-tester image, in
# place: the normal image plus caddymodules/cachetester (the experimental HTTP
# cache, docs/cache-tester.md). Run it only in a throwaway checkout or in CI.
#
# Edited in place because the build copies Dockerfile.caddy from the context and
# checks the binary against it, so the file read must be the file built. The
# normal image never contains the cache: Dockerfile.caddy itself has no line
# for it.
set -euo pipefail
cd "$(dirname "$0")/.."
f=Dockerfile.caddy
copy='COPY caddymodules/guardedtransport /src/caddymodules/guardedtransport'
# shellcheck disable=SC1003 # the line ends in a backslash
with='    --with github.com/X4Applegate/caddyui/caddymodules/guardedtransport@v0.0.0=/src/caddymodules/guardedtransport \'
for line in "$copy" "$with"; do
  n="$(grep -cxF -- "$line" "$f" || true)"
  [ "$n" = 1 ] || { echo "$f: expected this line once, found $n: $line" >&2; exit 1; }
done
if grep -q cachetester "$f"; then echo "$f already has cachetester" >&2; exit 1; fi
tmp="$(mktemp)"
while IFS= read -r line || [ -n "$line" ]; do
  printf '%s\n' "$line"
  if [ "$line" = "$copy" ] || [ "$line" = "$with" ]; then printf '%s\n' "${line//guardedtransport/cachetester}"; fi
done < "$f" > "$tmp"
cat "$tmp" > "$f"; rm -f "$tmp"
grep -n cachetester "$f"

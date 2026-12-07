#!/usr/bin/env bash
# Tests for check-pinned-modules.sh's `# pin-watch: accept` directive (T-1196)
# and the two image-sweep fixes that shipped with it.
#
#   ./scripts/test-pinned-module-accept.sh      # exit 0 = all pass
#
# OFFLINE. The accept cases use `--offline-fixture` with the optional 4th
# column (the OSV ids the version query "returned") and PINWATCH_OSV_RECORDS
# (a directory of OSV records by id), so the result never depends on OSV.
# The in-tree case uses a stub `go` (same technique as the linked suite) and
# PINWATCH_SKIP_GITHUB=1; it makes proxy/OSV calls whose answers it ignores.
#
# What has to hold, and why each property has a case:
#
#   - an accepted advisory is NOT counted (advisories=0, exit != 2) but is
#     still SHOWN (`accepted: <id>` in the row, a table row with its reason);
#   - the control: the identical fixture with no directive IS counted, so the
#     passing case is not passing because the fixture produced nothing;
#   - it RE-ARMS on each fact the decision rested on: the affected-range
#     fingerprint, a new upstream tag when fixed=none, and the pin itself;
#   - a fixed=<version> decision does NOT re-arm merely because upstream moved
#     (route53's case: the fix exists and was declined);
#   - it silences exactly ONE id: a second advisory on the same pin still
#     counts;
#   - every way of not matching is an ERROR, never a quiet no-op: unmatched
#     advisory, orphan directive, missing field, malformed id, duplicate, and
#     an OSV record that cannot be read;
#   - it STACKS with the pin's floor/security directive in either order, and
#     assert-floor-versions.sh neither errors on it nor loses the security
#     directive beside it;
#   - the image sweep skips a locally-replaced in-tree module and still errors
#     on an undeclared one.
#
# The MUTATION section at the end re-runs key cases against deliberately
# broken copies of the script and requires each break to be detected. Each
# mutation is asserted to have CHANGED the copy before it is trusted, because
# a sed that matched nothing would make the "detected" result vacuous.
set -uo pipefail

SCRIPT="$(cd "$(dirname "$0")" && pwd)/check-pinned-modules.sh"
ASSERT="$(cd "$(dirname "$0")" && pwd)/assert-floor-versions.sh"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

BUILDER_FROM="$(sed -n 's/^FROM .*\(caddy:[0-9][^ ]*-builder\) AS builder$/\1/p' \
  "$REPO/Dockerfile.caddy" | head -1)"
[ -n "$BUILDER_FROM" ] || { echo "FATAL: could not read the caddy builder tag from Dockerfile.caddy" >&2; exit 1; }
FROM_LINE="FROM $BUILDER_FROM AS builder"

pass=0; fail=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then
    printf 'PASS  %s\n' "$1"; pass=$((pass+1))
  else
    printf 'FAIL  %s\n        expected: %s\n        actual:   %s\n' "$1" "$2" "$3"; fail=$((fail+1))
  fi
}

CHI=github.com/go-chi/chi/v5
REC="$WORK/records"
mkdir -p "$REC"

# Two OSV-shaped records. RANGE_A is the one directives are written against;
# RANGE_B is the same advisory after a fix was recorded.
cat > "$REC/CVE-2099-0001.json" <<'EOF'
{"id":"CVE-2099-0001","affected":[{"package":null,"ranges":[{"type":"GIT","repo":"https://github.com/go-chi/chi","events":[{"introduced":"aaaa"},{"last_affected":"bbbb"}],"database_specific":{"x":1}}],"versions":["v5.5.0"]}]}
EOF
cat > "$REC/CVE-2099-0002.json" <<'EOF'
{"id":"CVE-2099-0002","affected":[{"package":{"name":"github.com/go-chi/chi/v5","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}
EOF
mkdir -p "$WORK/records-moved"
cp "$REC/CVE-2099-0002.json" "$WORK/records-moved/"
cat > "$WORK/records-moved/CVE-2099-0001.json" <<'EOF'
{"id":"CVE-2099-0001","affected":[{"package":null,"ranges":[{"type":"GIT","repo":"https://github.com/go-chi/chi","events":[{"introduced":"aaaa"},{"fixed":"cccc"}]}]}]}
EOF
# Same ranges as RANGE_A but different `versions` and `database_specific`:
# must NOT re-arm (OSV re-derives those on its own schedule).
mkdir -p "$WORK/records-noise"
cp "$REC/CVE-2099-0002.json" "$WORK/records-noise/"
cat > "$WORK/records-noise/CVE-2099-0001.json" <<'EOF'
{"id":"CVE-2099-0001","modified":"2099-01-01","affected":[{"package":null,"ranges":[{"type":"GIT","repo":"https://github.com/go-chi/chi","events":[{"introduced":"aaaa"},{"last_affected":"bbbb"}],"database_specific":{"y":2}}],"versions":["v5.5.0","v5.6.0"]}]}
EOF

fp() { # $1 records dir, $2 id -> the fingerprint the script itself computes
  PINWATCH_OSV_RECORDS="$1" "$SCRIPT" --offline-fixture /dev/null --accept-fingerprint "$2" 2>/dev/null
}
# --accept-fingerprint reads the live record unless a fixture is set; the
# fixture flag must come first for the records dir to be honoured.
RANGE_A="$(fp "$REC" CVE-2099-0001)"
RANGE_B="$(fp "$WORK/records-moved" CVE-2099-0001)"
RANGE_N="$(fp "$WORK/records-noise" CVE-2099-0001)"

mk_dockerfile() { # $1=dest ; directive lines (already indented) on stdin, then the chi pin
  { echo "$FROM_LINE"
    echo 'RUN xcaddy build \'
    cat
    echo "    --with $CHI@v5.5.0 \\"
    echo '    --with github.com/caddy-dns/cloudflare@v0.2.4'
  } > "$1"
}
mk_fixture() { # $1=dest $2=chi-latest $3=chi-osv-ids
  printf '%s\t%s\t%s\t%s\n' "$CHI" "$CHI" "$2" "$3" > "$1"
  printf 'github.com/caddy-dns/cloudflare\tgithub.com/caddy-dns/cloudflare\tv0.2.4\t-\n' >> "$1"
}

SCRIPT_UNDER_TEST="$SCRIPT"
run() { # $1=dockerfile $2=fixture [$3=records dir] -> result.json on stdout
  local out
  out="$(mktemp -d "$WORK/out.XXXXXX")"
  PINWATCH_OSV_RECORDS="${3:-$REC}" "$SCRIPT_UNDER_TEST" --dockerfile "$1" \
    --offline-fixture "$2" --out-dir "$out" --json \
    > "$out/stdout.txt" 2>"$out/stderr.txt"
  printf '%s' "$?" > "$WORK/.rc"
  printf '%s' "$out" > "$WORK/.lastout"
  cat "$out/result.json" 2>/dev/null || echo '{}'
}
rc()      { cat "$WORK/.rc"; }
lastout() { cat "$WORK/.lastout"; }
errs()    { cat "$(lastout)/errors.txt" 2>/dev/null; }
# Errors about the accept mechanism only. A fixture Dockerfile has no runtime
# FROM line, so the base-image parser records an unrelated error on every run;
# "no errors" here means "no accept error", which is the property under test.
aerrs()   { errs | grep -i 'accept' || true; }
cell()    { awk -F'|' -v m="$CHI" 'index($2, m) { gsub(/^ +| +$/, "", $6); print $6; exit }' "$(lastout)/stdout.txt"; }
j()       { jq -r "$1" <<<"$2"; }

ACC_OK="    # pin-watch: accept advisory=CVE-2099-0001 pin=v5.5.0 range=$RANGE_A fixed=none ref=T-1196 reason=middleware not linked"

echo "--- fingerprints ---"
check "fingerprint is 12 hex" "1" "$(printf '%s' "$RANGE_A" | grep -cE '^[0-9a-f]{12}$')"
check "a recorded fix changes the fingerprint" "yes" "$([ "$RANGE_A" != "$RANGE_B" ] && echo yes || echo no)"
check "versions/database_specific churn does NOT change it" "$RANGE_A" "$RANGE_N"

echo "=== 1. control: no directive -> counted as an advisory ==="
mk_dockerfile "$WORK/D1" < /dev/null
mk_fixture "$WORK/F1" v5.5.0 CVE-2099-0001
r="$(run "$WORK/D1" "$WORK/F1")"
check "1 advisories=1" "1" "$(j .advisories "$r")"
check "1 exit 2" "2" "$(rc)"

echo "=== 2. a current accept: not counted, still shown ==="
printf '%s\n' "$ACC_OK" | mk_dockerfile "$WORK/D2"
r="$(run "$WORK/D2" "$WORK/F1")"
check "2 advisories=0" "0" "$(j .advisories "$r")"
check "2 advisories_accepted=1" "1" "$(j .advisories_accepted "$r")"
check "2 exit is not 2" "yes" "$([ "$(rc)" != 2 ] && echo yes || echo no)"
check "2 verdict is not advisory" "yes" "$([ "$(j .verdict "$r")" != advisory ] && echo yes || echo no)"
check "2 row says accepted" "accepted: CVE-2099-0001" "$(cell)"
check "2 accepted table row carries ref+reason" "1" \
  "$(grep -c '^| `github.com/go-chi/chi/v5` | `v5.5.0` | CVE-2099-0001 | accepted | \[T-1196\] middleware not linked |$' "$(lastout)/stdout.txt")"
check "2 no accept errors" "" "$(aerrs)"

echo "=== 3. re-arms when the affected ranges change ==="
r="$(run "$WORK/D2" "$WORK/F1" "$WORK/records-moved")"
check "3 advisories=1" "1" "$(j .advisories "$r")"
check "3 accepts_rearmed=1" "1" "$(j .accepts_rearmed "$r")"
check "3 exit 2" "2" "$(rc)"
check "3 says why" "1" "$(grep -c 'RE-ARMED\*\*: the advisory.s affected ranges changed' "$(lastout)/stdout.txt")"

echo "=== 3b. does NOT re-arm on versions/database_specific churn ==="
r="$(run "$WORK/D2" "$WORK/F1" "$WORK/records-noise")"
check "3b advisories=0" "0" "$(j .advisories "$r")"

echo "=== 4. fixed=none re-arms when upstream tags a newer version ==="
mk_fixture "$WORK/F4" v5.6.0 CVE-2099-0001
r="$(run "$WORK/D2" "$WORK/F4")"
check "4 advisories=1" "1" "$(j .advisories "$r")"
check "4 accepts_rearmed=1" "1" "$(j .accepts_rearmed "$r")"
check "4 says upstream tagged" "1" "$(grep -c 'upstream tagged v5.6.0 after the pin' "$(lastout)/stdout.txt")"

echo "=== 5. fixed=<version> does NOT re-arm merely because upstream moved ==="
printf '%s\n' "    # pin-watch: accept advisory=CVE-2099-0001 pin=v5.5.0 range=$RANGE_A fixed=v5.6.0 ref=T-1196 reason=fix declined" \
  | mk_dockerfile "$WORK/D5"
r="$(run "$WORK/D5" "$WORK/F4")"
check "5 advisories=0" "0" "$(j .advisories "$r")"
check "5 advisories_accepted=1" "1" "$(j .advisories_accepted "$r")"

echo "=== 6. pin moved, directive did not -> error, still counted ==="
printf '%s\n' "    # pin-watch: accept advisory=CVE-2099-0001 pin=v5.4.0 range=$RANGE_A fixed=none ref=T-1196 reason=old" \
  | mk_dockerfile "$WORK/D6"
r="$(run "$WORK/D6" "$WORK/F1")"
check "6 advisories=1" "1" "$(j .advisories "$r")"
check "6 error names both versions" "1" "$(errs | grep -c 'accepts CVE-2099-0001 for `github.com/go-chi/chi/v5@v5.4.0` but the pin below it is now `v5.5.0`')"

echo "=== 7. only the named id is silenced ==="
mk_fixture "$WORK/F7" v5.5.0 CVE-2099-0001,CVE-2099-0002
r="$(run "$WORK/D2" "$WORK/F7")"
check "7 advisories=1 (the other id)" "1" "$(j .advisories "$r")"
check "7 row shows both" "CVE-2099-0002; accepted: CVE-2099-0001" "$(cell)"

echo "=== 8. unmatched advisory (OSV asked, did not report it) -> error ==="
mk_fixture "$WORK/F8" v5.5.0 -
r="$(run "$WORK/D2" "$WORK/F8")"
check "8 verdict error" "error" "$(j .verdict "$r")"
check "8 error says it matches nothing" "1" "$(errs | grep -c 'OSV no longer reports CVE-2099-0001')"
check "8 table marks it UNMATCHED" "1" "$(grep -c 'UNMATCHED' "$(lastout)/stdout.txt")"

echo "=== 9. orphan directive at end of file -> error ==="
{ cat "$WORK/D2"; printf '%s\n' "$ACC_OK"; } > "$WORK/D9"
r="$(run "$WORK/D9" "$WORK/F1")"
check "9 orphan error" "1" "$(errs | grep -c 'accept. directive at line [0-9]* of .* is not followed by any --with/--replace argument')"

echo "=== 10. missing field -> error, still counted ==="
printf '%s\n' "    # pin-watch: accept advisory=CVE-2099-0001 pin=v5.5.0 fixed=none ref=T-1196 reason=no range" \
  | mk_dockerfile "$WORK/D10"
r="$(run "$WORK/D10" "$WORK/F1")"
check "10 advisories=1" "1" "$(j .advisories "$r")"
check "10 names the missing field" "1" "$(errs | grep -c 'is missing range=')"

echo "=== 11. malformed advisory id / fixed / range -> error ==="
printf '%s\n' "    # pin-watch: accept advisory=cve;rm pin=v5.5.0 range=$RANGE_A fixed=none ref=T-1196 reason=x" | mk_dockerfile "$WORK/D11a"
run "$WORK/D11a" "$WORK/F1" >/dev/null
check "11a bad id" "1" "$(errs | grep -c 'which is not an advisory id')"
printf '%s\n' "    # pin-watch: accept advisory=CVE-2099-0001 pin=v5.5.0 range=$RANGE_A fixed=soon ref=T-1196 reason=x" | mk_dockerfile "$WORK/D11b"
run "$WORK/D11b" "$WORK/F1" >/dev/null
check "11b bad fixed" "1" "$(errs | grep -c 'neither `none` nor a Go version')"
printf '%s\n' "    # pin-watch: accept advisory=CVE-2099-0001 pin=v5.5.0 range=xyz fixed=none ref=T-1196 reason=x" | mk_dockerfile "$WORK/D11c"
run "$WORK/D11c" "$WORK/F1" >/dev/null
check "11c bad range" "1" "$(errs | grep -c 'not a 12-hex-digit fingerprint')"

echo "=== 12. duplicate accept for one id -> error ==="
printf '%s\n%s\n' "$ACC_OK" "$ACC_OK" | mk_dockerfile "$WORK/D12"
run "$WORK/D12" "$WORK/F1" >/dev/null
check "12 duplicate error" "1" "$(errs | grep -c 'two `# pin-watch: accept` directives for CVE-2099-0001')"

echo "=== 13. OSV record unavailable -> not honoured, error ==="
r="$(run "$WORK/D2" "$WORK/F1" "$WORK/empty-records")"
check "13 advisories=1" "1" "$(j .advisories "$r")"
check "13 error says unverifiable" "1" "$(errs | grep -c 'could not be verified (OSV record unavailable)')"

echo "=== 14. stacks with a security directive, in either order ==="
SEC="    # pin-watch: security pin=v5.5.0 ref=T-0652 reason=floor"
printf '%s\n%s\n' "$SEC" "$ACC_OK" | mk_dockerfile "$WORK/D14a"
r="$(run "$WORK/D14a" "$WORK/F1")"
check "14a advisories=0" "0" "$(j .advisories "$r")"
check "14a no accept/pairing errors" "" "$(aerrs; errs | grep "in a row" || true)"
check "14a security pin recorded" "1" "$(grep -c "^$CHI	v5.5.0$" "$(lastout)/security-pins.tsv")"
printf '%s\n%s\n' "$ACC_OK" "$SEC" | mk_dockerfile "$WORK/D14b"
r="$(run "$WORK/D14b" "$WORK/F1")"
check "14b advisories=0" "0" "$(j .advisories "$r")"
check "14b no accept/pairing errors" "" "$(aerrs; errs | grep "in a row" || true)"
check "14b security pin recorded" "1" "$(grep -c "^$CHI	v5.5.0$" "$(lastout)/security-pins.tsv")"

echo "=== 15. assert-floor-versions.sh: accept is skipped, security kept ==="
mk_go_stub() { # $1=dir $2=graph
  mkdir -p "$1"
  printf '#!/usr/bin/env bash\nif [ "${1:-}" = version ] && [ "${2:-}" = -m ]; then cat %q; exit 0; fi\nexit 1\n' "$2" > "$1/go"
  chmod +x "$1/go"
}
printf '\tpath\tcaddy\n\tmod\tcaddy\t(devel)\t\n\tdep\t%s\tv5.5.0\th1:x=\n\tdep\tgithub.com/caddy-dns/cloudflare\tv0.2.4\th1:x=\n' "$CHI" > "$WORK/G15"
mk_go_stub "$WORK/stub15" "$WORK/G15"
: > "$WORK/fakebin"
for d in D14a D14b; do
  out="$(PATH="$WORK/stub15:$PATH" bash "$ASSERT" --binary "$WORK/fakebin" --dockerfile "$WORK/$d" \
          --expect "$CHI@v5.5.0" --min-floors 1 --strict 2>&1)"; a_rc=$?
  check "15 $d assert exit 0" "0" "$a_rc"
  check "15 $d one floor checked" "1" "$(printf '%s' "$out" | grep -c '1 floor(s) checked: 0 violation(s)')"
done

echo "=== 16. image sweep skips an in-tree local replace, errors on an undeclared one ==="
cat > "$WORK/D16" <<EOF
$FROM_LINE
RUN xcaddy build \\
    --with github.com/caddy-dns/cloudflare@v0.2.4 \\
    --with github.com/X4Applegate/caddyui/caddymodules/guardedtransport@v0.0.0=/src/caddymodules/guardedtransport
EOF
printf '\tpath\tcaddy\n\tmod\tcaddy\t(devel)\t\n\tdep\tgithub.com/caddy-dns/cloudflare\tv0.2.4\th1:x=\n\tdep\tgithub.com/X4Applegate/caddyui/caddymodules/guardedtransport\tv0.0.0\n\t=>\t/src/caddymodules/guardedtransport\t(devel)\t\n\tdep\tgithub.com/evil/local\tv0.0.0\n\t=>\t./vendor/evil\t(devel)\t\n' > "$WORK/G16"
mk_go_stub "$WORK/stub16" "$WORK/G16"
out16="$WORK/out16"; mkdir -p "$out16"
PATH="$WORK/stub16:$PATH" PINWATCH_SKIP_GITHUB=1 PINWATCH_SELF_MODULE=github.com/X4Applegate/caddyui "$SCRIPT_UNDER_TEST" --dockerfile "$WORK/D16" \
  --binary "$WORK/fakebin" --out-dir "$out16" > "$out16/stdout.txt" 2>&1
check "16 in-tree module not a sweep target" "0" "$(grep -c 'guardedtransport' "$out16/image-targets.tsv")"
check "16 ordinary graph module still a target" "1" "$(grep -c '^github.com/caddy-dns/cloudflare	v0.2.4	module graph$' "$out16/image-targets.tsv")"
check "16 undeclared local replace is an error" "1" "$(grep -c 'replaces `github.com/evil/local` with a local path, but .* declares no such in-tree' "$out16/errors.txt")"
check "16 declared in-tree is not an error" "0" "$(grep -c 'guardedtransport` with a local path' "$out16/errors.txt")"

echo "=== 16b. no in-tree module at all: the graph is still swept ==="
# The awk pitfall: with an EMPTY skip list, `NR==FNR` is true for every line
# of the graph, so a first version of the skip read the whole graph as the
# skip list and produced zero targets -- a silent un-sweep, found only by the
# attribution suite. Pinned here directly.
printf '%s\n' "$FROM_LINE" 'RUN xcaddy build \' '    --with github.com/caddy-dns/cloudflare@v0.2.4' > "$WORK/D16b"
printf '\tpath\tcaddy\n\tmod\tcaddy\t(devel)\t\n\tdep\tgithub.com/caddy-dns/cloudflare\tv0.2.4\th1:x=\n\tdep\tgithub.com/libdns/libdns\tv1.1.0\th1:x=\n' > "$WORK/G16b"
mk_go_stub "$WORK/stub16b" "$WORK/G16b"
out16b="$WORK/out16b"; mkdir -p "$out16b"
PATH="$WORK/stub16b:$PATH" PINWATCH_SKIP_GITHUB=1 "$SCRIPT_UNDER_TEST" --dockerfile "$WORK/D16b" \
  --binary "$WORK/fakebin" --out-dir "$out16b" > "$out16b/stdout.txt" 2>&1
check "16b both graph modules are targets" "2" "$(grep -c '	module graph$' "$out16b/image-targets.tsv")"

# ---------------------------------------------------------------------------
echo "=== MUTATIONS: each break must be detected ==="
# ---------------------------------------------------------------------------
# mutate NAME SED-EXPR -> path of the mutant, or "" if the sed changed nothing.
mutate() {
  local m="$WORK/mut-$1.sh"
  sed "$2" "$SCRIPT" > "$m"; chmod +x "$m"
  if cmp -s "$SCRIPT" "$m"; then echo ""; else echo "$m"; fi
}
detect() { # name mutant expect-key expect-value-on-correct-script dockerfile fixture [records]
  local name="$1" mut="$2" key="$3" good="$4"
  if [ -z "$mut" ]; then
    check "mutation $name applied" "applied" "sed matched nothing"; return
  fi
  SCRIPT_UNDER_TEST="$mut"
  local r; r="$(run "$5" "$6" "${7:-$REC}")"
  SCRIPT_UNDER_TEST="$SCRIPT"
  check "mutation $name detected ($key != $good)" "detected" \
    "$([ "$(j "$key" "$r")" != "$good" ] && echo detected || echo MISSED)"
}

# M1: fingerprint compare removed -> case 3 must stop re-arming.
detect fingerprint \
  "$(mutate fingerprint 's/if \[ "\$a_now" != "\$a_range" \]; then/if false; then/')" \
  .advisories 1 "$WORK/D2" "$WORK/F1" "$WORK/records-moved"
# M2: new-tag re-arm removed -> case 4 must stop re-arming.
detect newtag \
  "$(mutate newtag 's/if \[ "\$a_fixed" = none \] \&\& \[ "\$kind" = tag \]/if false/')" \
  .advisories 1 "$WORK/D2" "$WORK/F4"
# M3: pin= check removed -> case 6 must stop being an error (it is accepted).
detect pincheck \
  "$(mutate pincheck 's/if \[ "\$a_pin" != "\$ver" \]; then/if false; then/')" \
  .advisories 1 "$WORK/D6" "$WORK/F1"
# M4: unmatched check removed -> case 8 must lose its error line.
m4="$(mutate unmatched 's/^  elif awk -F.\\t. -v m="\$am_mod" -v v="\$am_ver" .\$1==m \&\& \$2==v {f=1} END{exit !f}. "\$accepts_asked" \\$/  elif false \\/')"
if [ -z "$m4" ]; then
  check "mutation unmatched applied" "applied" "sed matched nothing"
else
  SCRIPT_UNDER_TEST="$m4"; run "$WORK/D2" "$WORK/F8" >/dev/null; SCRIPT_UNDER_TEST="$SCRIPT"
  check "mutation unmatched detected" "detected" \
    "$([ "$(errs | grep -c 'OSV no longer reports CVE-2099-0001')" = 0 ] && echo detected || echo MISSED)"
fi
# M5: accept no longer stacks (falls through to the floor pending slot) ->
#     case 14a must stop honouring the accept (and error "two in a row").
detect stacking \
  "$(mutate stacking 's/^        accept|accept. .\*|accept\$.\\t.\*)$/        accept-disabled)/')" \
  .advisories 0 "$WORK/D14a" "$WORK/F1"
# M6: record-unavailable path treated as verified -> case 13 must stop counting.
detect unverifiable \
  "$(mutate unverifiable 's/a_why="the OSV record for \$a_id could not be fetched or read, so the acceptance cannot be checked"/a_why=""/')" \
  .advisories 1 "$WORK/D2" "$WORK/F1" "$WORK/empty-records"
# M7: the accepted id is not removed from the count -> case 2 must go red.
detect count \
  "$(mutate count 's/^    adv="\$adv_keep"$/    adv="$adv"/')" \
  .advisories 0 "$WORK/D2" "$WORK/F1"

# M8: the in-tree skip removed -> case 16's target list must regain it.
m8="$(mutate intree 's/(typ=="dep"||typ=="mod") \&\& !(mod in skip)/(typ=="dep"||typ=="mod")/')"
if [ -z "$m8" ]; then
  check "mutation intree applied" "applied" "sed matched nothing"
else
  o8="$WORK/out-m8"; mkdir -p "$o8"
  PATH="$WORK/stub16:$PATH" PINWATCH_SKIP_GITHUB=1 PINWATCH_SELF_MODULE=github.com/X4Applegate/caddyui "$m8" --dockerfile "$WORK/D16" \
    --binary "$WORK/fakebin" --out-dir "$o8" > "$o8/stdout.txt" 2>&1
  check "mutation intree detected" "detected" \
    "$([ "$(grep -c 'guardedtransport' "$o8/image-targets.tsv")" != 0 ] && echo detected || echo MISSED)"
fi

# M9: the empty-skip-list pitfall reintroduced -> case 16b must lose targets.
m9="$(mutate nrfnr 's/FILENAME == ARGV\[1\] { skip/NR==FNR { skip/')"
if [ -z "$m9" ]; then
  check "mutation nrfnr applied" "applied" "sed matched nothing"
else
  o9="$WORK/out-m9"; mkdir -p "$o9"
  PATH="$WORK/stub16b:$PATH" PINWATCH_SKIP_GITHUB=1 "$m9" --dockerfile "$WORK/D16b" \
    --binary "$WORK/fakebin" --out-dir "$o9" > "$o9/stdout.txt" 2>&1
  check "mutation nrfnr detected" "detected" \
    "$([ "$(grep -c '	module graph$' "$o9/image-targets.tsv")" != 2 ] && echo detected || echo MISSED)"
fi

echo
echo "accept suite: pass=$pass fail=$fail"
[ "$fail" -eq 0 ]

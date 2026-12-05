#!/usr/bin/env bash
# test-code-scanning-gate.sh — prove scripts/code-scanning-gate.sh refuses a
# release while main has unacknowledged open code-scanning alerts, and that
# both release workflows actually run it before anything is built (T-1098).
#
# Offline: alerts come from crafted JSON via --alerts-file; the API path is
# exercised only for its fail-closed behaviour, with a fake `gh` on PATH.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
gate="$here/code-scanning-gate.sh"
[ -x "$gate" ] || { echo "missing or not executable: $gate" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

pass=0 fail=0
ok()  { pass=$((pass+1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail+1)); printf '  FAIL  %s\n' "$1"; }

alert() { # number rule path line
  printf '{"number":%s,"state":"open","rule":{"id":"%s","security_severity_level":"high"},"most_recent_instance":{"location":{"path":"%s","start_line":%s}},"html_url":"https://example.invalid/%s"}' "$1" "$2" "$3" "$4" "$1"
}
printf '[]' > "$tmp/none.json"
printf '[%s]' "$(alert 7 go/log-injection internal/a.go 10)" > "$tmp/one.json"
printf '[%s,%s]' "$(alert 7 go/log-injection internal/a.go 10)" "$(alert 8 go/path-injection internal/b.go 20)" > "$tmp/two.json"

ack() { printf '# header\n\n%s\n' "$1" > "$tmp/acks.txt"; printf '%s' "$tmp/acks.txt"; }
empty_acks="$(ack '# nothing')"

# expect <want-rc> <label> <grep-pattern-or-empty> -- gate args...
expect() {
  local want="$1" label="$2" pat="$3"; shift 4
  local rc=0 out
  out="$("$gate" --today 2026-12-05 "$@" 2>&1)" || rc=$?
  if [ "$rc" != "$want" ]; then bad "$label (rc=$rc, want $want)"; printf '%s\n' "$out" | sed 's/^/        /'; return; fi
  if [ -n "$pat" ] && ! grep -qE -- "$pat" <<< "$out"; then bad "$label (output lacks /$pat/)"; printf '%s\n' "$out" | sed 's/^/        /'; return; fi
  ok "$label"
}

echo "gate verdicts"
expect 0 "no open alerts passes"                    "0 open alert"           -- --alerts-file "$tmp/none.json" --acks "$empty_acks"
expect 1 "one open alert blocks and is listed"      "#7 go/log-injection.*internal/a.go:10" -- --alerts-file "$tmp/one.json" --acks "$empty_acks"
expect 0 "acked alert passes"                       "acknowledged #7"        -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=2027-01-01 ref=T-1098 reason=fixed enum')"
expect 1 "ack covers one of two: other still blocks" "#8 go/path-injection"  -- --alerts-file "$tmp/two.json" --acks "$(ack '7 rule=go/log-injection expires=2027-01-01 reason=fixed enum')"
expect 1 "expired ack blocks"                       "EXPIRED 2026-12-04"     -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=2026-12-04 reason=old')"
expect 0 "ack expiring today still holds"           ""                       -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=2026-12-05 reason=last day')"
expect 1 "ack with wrong rule does not cover"       "ack names rule"         -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/sql-injection expires=2027-01-01 reason=x')"
expect 2 "ack without reason is malformed"          "malformed"              -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=2027-01-01')"
expect 2 "ack without expiry is malformed"          "malformed"              -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection reason=forever')"
expect 2 "duplicate ack is an error"                "twice"                  -- --alerts-file "$tmp/one.json" --acks "$(ack $'7 rule=go/log-injection expires=2027-01-01 reason=a\n7 rule=go/log-injection expires=2027-01-01 reason=b')"
expect 0 "stale ack warns but passes"               "matches no open alert"  -- --alerts-file "$tmp/none.json" --acks "$(ack '9 rule=go/x expires=2027-01-01 reason=gone')"
printf '{"message":"nope"}' > "$tmp/obj.json"
expect 2 "non-array alert data fails closed"        "not a JSON array"       -- --alerts-file "$tmp/obj.json" --acks "$empty_acks"
expect 2 "missing ack file fails closed"            "missing"                -- --alerts-file "$tmp/none.json" --acks "$tmp/nope.txt"
expect 0 "the repo's own ack file parses"           ""                       -- --alerts-file "$tmp/none.json"

echo "API path"
mkdir -p "$tmp/bin"
printf '#!/bin/sh\necho "HTTP 403: Resource not accessible by integration" >&2\nexit 1\n' > "$tmp/bin/gh"; chmod +x "$tmp/bin/gh"
rc=0; out="$(PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r "$gate" --acks "$empty_acks" 2>&1)" || rc=$?
{ [ "$rc" = 2 ] && grep -q "Failing closed" <<< "$out"; } && ok "API error fails closed (exit 2)" || { bad "API error fails closed (rc=$rc)"; echo "$out"; }
# Paginated output (--jq '.[]' emits one object per line across pages) is re-slurped.
printf '#!/bin/sh\ncase "$*" in *"state=open&ref=refs/heads/main"*) ;; *) echo "bad args: $*" >&2; exit 1;; esac\nprintf "%%s\\n%%s\\n" '"'"'%s'"'"' '"'"'%s'"'"'\n' "$(alert 7 go/log-injection a.go 1)" "$(alert 8 go/path-injection b.go 2)" > "$tmp/bin/gh"
rc=0; out="$(PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r "$gate" --acks "$empty_acks" 2>&1)" || rc=$?
{ [ "$rc" = 1 ] && grep -q "2 open alert" <<< "$out"; } && ok "API alerts across pages counted and block" || { bad "API pagination (rc=$rc)"; echo "$out"; }

echo "workflow wiring"
python3 - "$repo/.github/workflows/release-docker.yml" "$repo/.github/workflows/release-binaries.yml" <<'PY' && ok "both release workflows gate before building" || bad "workflow wiring"
import sys, yaml
dock, bins = (yaml.safe_load(open(p)) for p in sys.argv[1:3])
errs = []
def gate_steps(job):
    return [s for s in job.get("steps", []) if "code-scanning-gate.sh" in (s.get("run") or "")]
def perms_ok(job, name):
    p = job.get("permissions") or {}
    if p.get("security-events") != "read": errs.append(f"{name}: needs permissions security-events: read")
plan = dock["jobs"]["plan"]
g = gate_steps(plan)
if len(g) != 1: errs.append("release-docker plan: expected exactly one code-scanning-gate step")
else:
    ids = [s.get("id") for s in plan["steps"]]
    if plan["steps"].index(g[0]) > ids.index("p"): errs.append("release-docker plan: gate must run before step 'p'")
    if g[0].get("if") not in (None, "github.event_name == 'push' || inputs.push"):
        errs.append(f"release-docker plan: unexpected gate condition {g[0].get('if')!r}")
perms_ok(plan, "release-docker plan")
for name, job in dock["jobs"].items():
    if name == "plan": continue
    needs = job.get("needs"); needs = [needs] if isinstance(needs, str) else (needs or [])
    if "plan" not in needs: errs.append(f"release-docker {name}: does not need plan, so the gate does not cover it")
jobs = bins["jobs"]
gj = [n for n, j in jobs.items() if gate_steps(j)]
if len(gj) != 1: errs.append("release-binaries: expected exactly one job running the gate")
else:
    perms_ok(jobs[gj[0]], f"release-binaries {gj[0]}")
    for name, job in jobs.items():
        if name == gj[0]: continue
        needs = job.get("needs"); needs = [needs] if isinstance(needs, str) else (needs or [])
        if gj[0] not in needs: errs.append(f"release-binaries {name}: does not need {gj[0]}")
for e in errs: print("   ", e)
sys.exit(1 if errs else 0)
PY

echo
echo "code-scanning-gate: $pass passed, $fail failed"
[ "$fail" -eq 0 ]

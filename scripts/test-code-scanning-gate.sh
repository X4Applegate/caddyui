#!/usr/bin/env bash
# test-code-scanning-gate.sh — prove scripts/code-scanning-gate.sh refuses a
# release while main has unacknowledged open code-scanning alerts, refuses to
# judge alerts from an analysis of a different commit than the one being
# released, and that both release workflows actually run it (from main)
# before anything is built (T-1098).
#
# Offline: alerts and analyses come from crafted JSON via --alerts-file and
# --analyses-file; the API path runs against a fake `gh` on PATH.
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

REL=1111111111111111111111111111111111111111   # the commit being released
OLD=2222222222222222222222222222222222222222   # main's previous commit
NEW=3333333333333333333333333333333333333333   # main after the release commit

alert() { # number rule path line
  printf '{"number":%s,"state":"open","rule":{"id":"%s","security_severity_level":"high"},"most_recent_instance":{"location":{"path":"%s","start_line":%s}},"html_url":"https://example.invalid/%s"}' "$1" "$2" "$3" "$4" "$1"
}
analysis() { # sha category created_at [error]
  printf '{"commit_sha":"%s","category":"%s","created_at":"%s","error":"%s","tool":{"name":"CodeQL"}}' "$1" "$2" "$3" "${4:-}"
}
GO=/language:go JS=/language:javascript-typescript
printf '[]' > "$tmp/none.json"
printf '[%s]' "$(alert 7 go/log-injection internal/a.go 10)" > "$tmp/one.json"
printf '[%s,%s]' "$(alert 7 go/log-injection internal/a.go 10)" "$(alert 8 go/path-injection internal/b.go 20)" > "$tmp/two.json"
# fresh: both categories analysed REL (newest first, as the API returns them)
printf '[%s,%s,%s,%s]' "$(analysis $REL $JS 2026-12-05T10:05:00Z)" "$(analysis $REL $GO 2026-12-05T10:04:00Z)" \
  "$(analysis $OLD $JS 2026-12-05T09:05:00Z)" "$(analysis $OLD $GO 2026-12-05T09:04:00Z)" > "$tmp/fresh.json"
# stale: the newest analyses are of the previous commit (the M1 case)
printf '[%s,%s]' "$(analysis $OLD $JS 2026-12-05T09:05:00Z)" "$(analysis $OLD $GO 2026-12-05T09:04:00Z)" > "$tmp/stale.json"
# half: go has analysed REL, javascript-typescript has not yet
printf '[%s,%s,%s]' "$(analysis $REL $GO 2026-12-05T10:04:00Z)" "$(analysis $OLD $JS 2026-12-05T09:05:00Z)" \
  "$(analysis $OLD $GO 2026-12-05T09:04:00Z)" > "$tmp/half.json"
# errored: the REL go analysis failed
printf '[%s,%s]' "$(analysis $REL $JS 2026-12-05T10:05:00Z)" "$(analysis $REL $GO 2026-12-05T10:04:00Z 'autobuild failed')" > "$tmp/errored.json"
# moved: main moved on to NEW after REL was analysed
printf '[%s,%s,%s,%s]' "$(analysis $NEW $JS 2026-12-05T11:05:00Z)" "$(analysis $NEW $GO 2026-12-05T11:04:00Z)" \
  "$(analysis $REL $JS 2026-12-05T10:05:00Z)" "$(analysis $REL $GO 2026-12-05T10:04:00Z)" > "$tmp/moved.json"

# Each call writes its own file: a shared one would be overwritten by a later
# call while an earlier path (e.g. $empty_acks) is still in use.
ack() { local f; f="$(mktemp "$tmp/acks.XXXXXX")"; printf '# header\n\n%s\n' "$1" > "$f"; printf '%s' "$f"; }
empty_acks="$(ack '# nothing')"

# expect <want-rc> <label> <grep-pattern-or-empty> -- gate args...
# Defaults: today 2026-12-05, --sha REL, fresh analyses, no waiting. Later
# arguments override them (the gate takes the last value of each option).
expect() {
  local want="$1" label="$2" pat="$3"; shift 4
  local rc=0 out
  out="$("$gate" --today 2026-12-05 --sha "$REL" --analyses-file "$tmp/fresh.json" --wait 0 --poll 0 "$@" 2>&1)" || rc=$?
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

echo "ack expiry is a real date, at most 90 days ahead (review L2)"
# GNU date itself rejects year 9999 on some systems, so either refusal counts.
expect 2 "expires=9999-12-31 is refused"            "more than 90 days|not a real date" -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=9999-12-31 reason=forever')"
expect 2 "expires=2999-12-31 is refused"            "more than 90 days"      -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=2999-12-31 reason=forever')"
expect 2 "expires=2026-99-99 is refused"            "not a real date"        -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=2026-99-99 reason=x')"
expect 2 "expires=2027-02-30 is refused"            "not a real date"        -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=2027-02-30 reason=x')"
expect 0 "expires exactly 90 days ahead holds"      "until 2027-03-05"       -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=2027-03-05 reason=x')"
expect 2 "expires 91 days ahead is refused"         "latest allowed today: 2027-03-05" -- --alerts-file "$tmp/one.json" --acks "$(ack '7 rule=go/log-injection expires=2027-03-06 reason=x')"
expect 2 "an over-long ack fails even with no alert" "more than 90 days"     -- --alerts-file "$tmp/none.json" --acks "$(ack '9 rule=go/x expires=2030-01-01 reason=gone')"
expect 2 "bad --today is refused"                   "bad --today"            -- --alerts-file "$tmp/none.json" --acks "$empty_acks" --today 2026-13-01

echo "the analysis must be of the commit being released (review M1)"
expect 2 "stale analysis (previous commit) fails closed" "no finished CodeQL analysis of 111111111111.*/language:go /language:javascript-typescript" -- --alerts-file "$tmp/none.json" --acks "$empty_acks" --analyses-file "$tmp/stale.json"
expect 2 "stale analysis names what it did see"     "/language:go: 222222222222"  -- --alerts-file "$tmp/none.json" --acks "$empty_acks" --analyses-file "$tmp/stale.json"
expect 2 "one category not yet analysed fails"      "for: /language:javascript-typescript \\(" -- --alerts-file "$tmp/none.json" --acks "$empty_acks" --analyses-file "$tmp/half.json"
expect 2 "an errored analysis does not count"       "for: /language:go \\("  -- --alerts-file "$tmp/none.json" --acks "$empty_acks" --analyses-file "$tmp/errored.json"
expect 0 "matching analysis for both categories passes" "has a CodeQL analysis" -- --alerts-file "$tmp/none.json" --acks "$empty_acks"
expect 1 "matching analysis still judges the alerts" "#7 go/log-injection"   -- --alerts-file "$tmp/one.json" --acks "$empty_acks"
expect 0 "main moved on: passes with a notice"      "moved past 111111111111" -- --alerts-file "$tmp/none.json" --acks "$empty_acks" --analyses-file "$tmp/moved.json"
expect 0 "--category narrows the requirement"       ""                       -- --alerts-file "$tmp/none.json" --acks "$empty_acks" --analyses-file "$tmp/half.json" --category /language:go
expect 2 "a short --sha is refused"                 "full 40-character"      -- --alerts-file "$tmp/none.json" --acks "$empty_acks" --sha 1111111
rc=0; out="$("$gate" --today 2026-12-05 --analyses-file "$tmp/fresh.json" --alerts-file "$tmp/none.json" --acks "$empty_acks" 2>&1)" || rc=$?
{ [ "$rc" = 2 ] && grep -q "sha must be" <<< "$out"; } && ok "no --sha is refused" || { bad "no --sha (rc=$rc)"; echo "$out"; }

echo "API path (fake gh)"
mkdir -p "$tmp/bin"
cat > "$tmp/bin/gh" <<'SH'
#!/bin/sh
echo "HTTP 403: Resource not accessible by integration" >&2
exit 1
SH
chmod +x "$tmp/bin/gh"
rc=0; out="$(PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r "$gate" --sha "$REL" --acks "$empty_acks" --wait 0 2>&1)" || rc=$?
{ [ "$rc" = 2 ] && grep -q "Failing closed" <<< "$out"; } && ok "API error fails closed (exit 2)" || { bad "API error fails closed (rc=$rc)"; echo "$out"; }

# A fake gh serving analyses (stale for the first $FAKE_STALE_CALLS calls, then
# fresh) and two open alerts. Each call is logged to $FAKE_LOG.
jq -c '.[]' "$tmp/fresh.json" > "$tmp/fresh.ndjson"
jq -c '.[]' "$tmp/stale.json" > "$tmp/stale.ndjson"
printf '%s\n%s\n' "$(alert 7 go/log-injection a.go 1)" "$(alert 8 go/path-injection b.go 2)" > "$tmp/alerts2.ndjson"
cat > "$tmp/bin/gh" <<SH
#!/bin/sh
echo "\$*" >> "\$FAKE_LOG"
case "\$*" in
  *"code-scanning/analyses?ref=refs/heads/main&tool_name=CodeQL&per_page=100&page=1"*)
    n=\$(grep -c 'analyses?.*&page=1 ' "\$FAKE_LOG")
    if [ "\$n" -le "\${FAKE_STALE_CALLS:-0}" ]; then cat "$tmp/stale.ndjson"; else cat "$tmp/fresh.ndjson"; fi ;;
  *"code-scanning/analyses?"*"&page="*) : ;;   # later pages: empty
  *"code-scanning/alerts?state=open&ref=refs/heads/main"*) cat "$tmp/alerts2.ndjson" ;;
  *) echo "fake gh: unexpected args: \$*" >&2; exit 1 ;;
esac
SH
chmod +x "$tmp/bin/gh"

: > "$tmp/log1"
rc=0; out="$(PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r FAKE_LOG="$tmp/log1" "$gate" --sha "$REL" --acks "$empty_acks" --wait 0 2>&1)" || rc=$?
{ [ "$rc" = 1 ] && grep -q "2 open alert" <<< "$out"; } && ok "API alerts across pages counted and block" || { bad "API pagination (rc=$rc)"; echo "$out"; }

: > "$tmp/log2"
rc=0; out="$(PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r FAKE_LOG="$tmp/log2" FAKE_STALE_CALLS=2 "$gate" --sha "$REL" --acks "$empty_acks" --wait 60 --poll 0 2>&1)" || rc=$?
{ [ "$rc" = 1 ] && [ "$(grep -c 'waiting for CodeQL' <<< "$out")" = 2 ] && grep -q "has a CodeQL analysis" <<< "$out"; } \
  && ok "stale analysis: the gate waits, then judges once the release commit is analysed" \
  || { bad "stale then fresh (rc=$rc)"; echo "$out"; }
grep -q 'alerts?state=open' "$tmp/log2" && ! head -n 2 "$tmp/log2" | grep -q 'alerts?' \
  && ok "alerts are read only after the release commit's analysis exists" \
  || { bad "alerts read before the analysis was fresh"; cat "$tmp/log2"; }

: > "$tmp/log3"
start=$SECONDS
rc=0; out="$(PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r FAKE_LOG="$tmp/log3" FAKE_STALE_CALLS=999 "$gate" --sha "$REL" --acks "$empty_acks" --wait 2 --poll 1 2>&1)" || rc=$?
took=$((SECONDS - start))
{ [ "$rc" = 2 ] && grep -q "waited" <<< "$out" && [ "$took" -le 10 ] && ! grep -q 'alerts?' "$tmp/log3"; } \
  && ok "stale analysis: the wait is bounded, then exit 2 without reading alerts (${took}s)" \
  || { bad "bounded wait (rc=$rc, ${took}s)"; echo "$out"; }

echo "workflow wiring"
python3 - "$repo/.github/workflows/release-docker.yml" "$repo/.github/workflows/release-binaries.yml" <<'PY' && ok "both release workflows gate the released commit, with main's script, before building" || bad "workflow wiring"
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
    run = g[0]["run"]
    ids = [s.get("id") for s in plan["steps"]]
    # T-1128: after step p, so it gates steps.p.outputs.ref (the built ref), not HEAD
    if plan["steps"].index(g[0]) < ids.index("p"): errs.append("release-docker plan: gate must run after step 'p'")
    if (g[0].get("env") or {}).get("REF") != "${{ steps.p.outputs.ref }}": errs.append("release-docker plan gate: REF must be steps.p.outputs.ref")
    if g[0].get("if") not in (None, "github.event_name == 'push' || inputs.push"):
        errs.append(f"release-docker plan: unexpected gate condition {g[0].get('if')!r}")
    # L3: main's copy of the script and acks, never the released ref's
    for want in ("git show origin/main:scripts/code-scanning-gate.sh", "git show origin/main:scripts/code-scanning-acks.txt",
                 "--sha \"$sha\"", 'git rev-parse -q --verify "${REF:?'):
        if want not in run: errs.append(f"release-docker plan gate: run lacks {want!r}")
    if "./scripts/code-scanning-gate.sh" in run: errs.append("release-docker plan gate: runs the released ref's copy of the script")
    co = [s for s in plan["steps"] if "actions/checkout" in (s.get("uses") or "")]
    if not co or (co[0].get("with") or {}).get("fetch-depth") != 0: errs.append("release-docker plan: checkout needs fetch-depth: 0 for origin/main")
perms_ok(plan, "release-docker plan")
for name, job in dock["jobs"].items():
    if name == "plan": continue
    needs = job.get("needs"); needs = [needs] if isinstance(needs, str) else (needs or [])
    if "plan" not in needs: errs.append(f"release-docker {name}: does not need plan, so the gate does not cover it")
jobs = bins["jobs"]
gj = [n for n, j in jobs.items() if gate_steps(j)]
if len(gj) != 1: errs.append("release-binaries: expected exactly one job running the gate")
else:
    job = jobs[gj[0]]
    perms_ok(job, f"release-binaries {gj[0]}")
    step = gate_steps(job)[0]
    if "--sha \"$GITHUB_SHA\"" not in step["run"]: errs.append("release-binaries gate: must pass --sha \"$GITHUB_SHA\"")
    if job.get("if"): errs.append("release-binaries gate: a job-level if would skip the build jobs too; gate the step")
    if step.get("if") != "startsWith(github.ref, 'refs/tags/')":
        errs.append(f"release-binaries gate: step must run on every tag, got if={step.get('if')!r}")
    co = [s for s in job["steps"] if "actions/checkout" in (s.get("uses") or "")]
    if not co or (co[0].get("with") or {}).get("ref") != "main": errs.append("release-binaries gate: must check out main (L3)")
    for name, j in jobs.items():
        if name == gj[0]: continue
        needs = j.get("needs"); needs = [needs] if isinstance(needs, str) else (needs or [])
        if gj[0] not in needs: errs.append(f"release-binaries {name}: does not need {gj[0]}")
    pub = [s for j in jobs.values() for s in j.get("steps", []) if "action-gh-release" in (s.get("uses") or "")]
    if not pub or any(s.get("if") != "startsWith(github.ref, 'refs/tags/')" for s in pub):
        errs.append("release-binaries: publishing must stay tag-only, matching the gate's condition")
for e in errs: print("   ", e)
sys.exit(1 if errs else 0)
PY

echo
echo "code-scanning-gate: $pass passed, $fail failed"
[ "$fail" -eq 0 ]

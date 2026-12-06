#!/usr/bin/env bash
# test-release-overview-push-gate.sh — prove nothing in release-docker.yml can
# write to Docker Hub on a build-only run (push=false), and that the Hub
# overviews are published only by a stable release, from the released tag
# (T-1100).
#
# WHAT THIS GUARDS
# ----------------
# The `overview` job ran `dockerhub-description.sh publish` without checking the
# push input, so build-only branch dispatches (runs 47570833177, 47571464475)
# published both Hub overviews from the branch. This asserts, from the workflow
# itself:
#   1. the overview job's `if:` is EXACTLY the expected expression (review
#      round 2, L2: a substring check let `... || true` pass), so it requires
#      push == 'true' and kind == 'stable';
#   2. the overview job depends on `plan` and checks out
#      needs.plan.outputs.ref, not github.ref (review round 2, M1);
#   3. every step, in any job, that receives DOCKERHUB_TOKEN, logs in to
#      Docker Hub or runs `dockerhub-description.sh publish` is gated on
#      push == 'true' at the job or step level, where "gated" means the `if:`
#      is a plain && chain with the gate as one of its terms: an `||` or a
#      `!` anywhere makes the gate unprovable and counts as ungated. (The plan
#      job only reads the token to decide push.)
# It then mutates copies (drops a gate, appends `|| true`, drops the stable
# term, drops the checkout ref) and checks each is caught, so the test cannot
# pass vacuously.
set -euo pipefail
cd "$(dirname "$0")/.."
WF="${1:-.github/workflows/release-docker.yml}"

check() {
python3 - "$1" <<'PY'
import re, sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
GATE = "needs.plan.outputs.push == 'true'"
OVERVIEW_IF = ("always() && needs.plan.outputs.push == 'true' && needs.plan.outputs.kind == 'stable'"
               " && needs.caddyui.result == 'success' && needs.caddy.result != 'failure'")
PLAN_REF = "${{ needs.plan.outputs.ref }}"
errs = []

def norm(expr):
    e = str(expr or "").strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", e, re.S)
    if m:
        e = m.group(1)
    return " ".join(e.split())

def gated(expr):
    """True only if expr is a plain && chain that has GATE as a term."""
    e = norm(expr)
    if not e or "||" in e or "!" in e.replace("!=", ""):
        return False
    return GATE in [t.strip() for t in e.split("&&")]

jobs = wf["jobs"]
ov = jobs.get("overview")
if ov is None:
    errs.append("overview job missing")
else:
    if norm(ov.get("if")) != OVERVIEW_IF:
        errs.append(f"overview job `if:` is {norm(ov.get('if'))!r}, want exactly {OVERVIEW_IF!r}")
    needs = ov.get("needs", [])
    needs = [needs] if isinstance(needs, str) else needs
    if "plan" not in needs:
        errs.append("overview job does not depend on plan")
    cos = [s for s in ov.get("steps", []) if "actions/checkout" in str(s.get("uses", ""))]
    if not cos:
        errs.append("overview job has no checkout")
    for s in cos:
        if str((s.get("with") or {}).get("ref", "")).strip() != PLAN_REF:
            errs.append(f"overview checkout must use ref: {PLAN_REF} (the released tag), not github.ref")
for name, job in jobs.items():
    if name == "plan":
        continue
    job_gated = gated(job.get("if"))
    for i, st in enumerate(job.get("steps", [])):
        env = st.get("env", {}) or {}
        run = str(st.get("run", ""))
        writes = any("DOCKERHUB_TOKEN" in str(v) for v in env.values()) \
            or "dockerhub-description.sh publish" in run \
            or "docker/login-action" in str(st.get("uses", ""))
        if writes and not (job_gated or gated(st.get("if"))):
            errs.append(f"{name} step {i} ({st.get('name','?')}) can reach Docker Hub without {GATE}")
for e in errs:
    print("FAIL:", e)
sys.exit(1 if errs else 0)
PY
}

check "$WF"
echo "ok  real workflow: overview is stable-only from the plan ref; every Docker Hub write is gated on push=true"

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
OV_IF="if: always() \&\& needs.plan.outputs.push == 'true' \&\& needs.plan.outputs.kind == 'stable' \&\& needs.caddyui.result == 'success' \&\& needs.caddy.result != 'failure'"
mutant() { # label sed-expression
  sed "$2" "$WF" > "$tmp/wf.yml"
  if cmp -s "$WF" "$tmp/wf.yml"; then echo "FAIL: mutation '$1' did not apply (workflow changed shape?)"; exit 1; fi
  if check "$tmp/wf.yml" >/dev/null; then echo "FAIL: mutation '$1' was not detected"; exit 1; fi
  echo "ok  mutation detected: $1"
}
mutant "overview push gate removed" \
  "s/needs.plan.outputs.push == 'true' \&\& needs.plan.outputs.kind == 'stable' \&\& needs.caddyui/needs.plan.outputs.kind == 'stable' \&\& needs.caddyui/"
mutant "overview if: ends in || true" "s/^\(    \)$OV_IF\$/& || true/"
mutant "overview stable-only term removed" "s/ \&\& needs.plan.outputs.kind == 'stable'//"
mutant "overview checkout uses github.ref" '/^  overview:/,/^  [a-z]/{/ref: \${{ needs.plan.outputs.ref }}/d;}'
# A Docker Hub write elsewhere whose gate is defeated by `|| true` is caught too.
python3 - "$WF" "$tmp/wf.yml" <<'PY'
import sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
wf["jobs"]["overview"]["if"] = None
for st in wf["jobs"]["overview"]["steps"]:
    if "dockerhub-description.sh publish" in str(st.get("run", "")):
        st["if"] = "needs.plan.outputs.push == 'true' || true"
yaml.safe_dump(wf, open(sys.argv[2], "w"), sort_keys=False)
PY
if check "$tmp/wf.yml" >/dev/null; then echo "FAIL: step gate 'push == true || true' was not detected"; exit 1; fi
echo "ok  mutation detected: step-level gate ending in || true"

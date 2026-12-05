#!/usr/bin/env bash
# test-release-overview-push-gate.sh — prove nothing in release-docker.yml can
# write to Docker Hub on a build-only run (push=false) (T-1100).
#
# WHAT THIS GUARDS
# ----------------
# The `overview` job ran `dockerhub-description.sh publish` without checking the
# push input, so build-only branch dispatches (runs 47570833177, 47571464475)
# published both Hub overviews from the branch. This asserts, from the workflow
# itself:
#   1. the overview job's `if:` requires needs.plan.outputs.push == 'true' and
#      the job depends on `plan`;
#   2. every step, in any job, that receives DOCKERHUB_TOKEN or runs
#      `dockerhub-description.sh publish` is gated on push == 'true', at the job
#      or the step level. (The plan job only reads the token to decide push.)
# It then mutates a copy (drops the gate) and checks the test notices, so the
# test cannot pass vacuously.
set -euo pipefail
cd "$(dirname "$0")/.."
WF="${1:-.github/workflows/release-docker.yml}"

check() {
python3 - "$1" <<'PY'
import sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
GATE = "needs.plan.outputs.push == 'true'"
errs = []
jobs = wf["jobs"]
ov = jobs.get("overview")
if ov is None:
    errs.append("overview job missing")
else:
    if GATE not in str(ov.get("if", "")):
        errs.append(f"overview job `if:` lacks {GATE}")
    needs = ov.get("needs", [])
    needs = [needs] if isinstance(needs, str) else needs
    if "plan" not in needs:
        errs.append("overview job does not depend on plan")
for name, job in jobs.items():
    if name == "plan":
        continue
    job_gated = GATE in str(job.get("if", ""))
    for i, st in enumerate(job.get("steps", [])):
        env = st.get("env", {}) or {}
        run = str(st.get("run", ""))
        writes = any("DOCKERHUB_TOKEN" in str(v) for v in env.values()) \
            or "dockerhub-description.sh publish" in run \
            or "docker/login-action" in str(st.get("uses", ""))
        if writes and not (job_gated or GATE in str(st.get("if", ""))):
            errs.append(f"{name} step {i} ({st.get('name','?')}) can reach Docker Hub without {GATE}")
for e in errs:
    print("FAIL:", e)
sys.exit(1 if errs else 0)
PY
}

check "$WF"
echo "ok  real workflow: every Docker Hub write is gated on push=true"

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
sed "s/if: always() \&\& needs.plan.outputs.push == 'true' \&\& needs.caddyui.result/if: always() \&\& needs.caddyui.result/" "$WF" > "$tmp/wf.yml"
if cmp -s "$WF" "$tmp/wf.yml"; then echo "FAIL: mutation did not apply (overview if: changed shape?)"; exit 1; fi
if check "$tmp/wf.yml" >/dev/null; then echo "FAIL: ungated overview job was not detected"; exit 1; fi
echo "ok  mutation: removing the overview push gate is detected"

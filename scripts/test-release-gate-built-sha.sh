#!/usr/bin/env bash
# test-release-gate-built-sha.sh — prove the code-scanning gate in
# release-docker.yml checks the commit that is actually BUILT (T-1128).
#
# The plan job's checkout uses the unqualified ref `inputs.version ||
# github.ref`, and actions/checkout prefers a branch over a same-named tag. So
# a gate that read `HEAD` could check a branch vX.Y.Z's commit while the build
# jobs check out refs/tags/vX.Y.Z. This asserts, from the workflow itself:
#   1. the gate step sits in the plan job AFTER step `p`;
#   2. it gets REF from exactly ${{ steps.p.outputs.ref }};
#   3. it resolves the sha from "$REF^{commit}" and never from HEAD;
#   4. every build job that checks out code uses needs.plan.outputs.ref.
# Then it mutates copies (gate before p, HEAD sha, REF dropped) and checks each
# is caught, and finally runs the gate's sha line in a scratch repo with a
# branch and a tag both named v9.9.9 to show it picks the tag's commit.
set -euo pipefail
cd "$(dirname "$0")/.."
WF="${1:-.github/workflows/release-docker.yml}"
GATE_NAME="Refuse to release while main has open code-scanning alerts"

check() {
python3 - "$1" "$GATE_NAME" <<'PY'
import sys, yaml
wf = yaml.safe_load(open(sys.argv[1])); name = sys.argv[2]
steps = wf["jobs"]["plan"]["steps"]; errs = []
idx = {s.get("id") or s.get("name"): i for i, s in enumerate(steps)}
gi = next((i for i, s in enumerate(steps) if s.get("name") == name), None)
if gi is None: errs.append("gate step missing from plan job")
elif "p" not in idx: errs.append("step p missing")
else:
    g = steps[gi]
    if gi < idx["p"]: errs.append("gate runs before step p")
    if (g.get("env") or {}).get("REF") != "${{ steps.p.outputs.ref }}":
        errs.append("gate env REF is not steps.p.outputs.ref")
    run = g.get("run", "")
    if "HEAD" in run: errs.append("gate resolves its sha from HEAD")
    if '"${REF:?' not in run or "^{commit}" not in run:
        errs.append("gate does not resolve the sha from $REF^{commit}")
for jn, j in wf["jobs"].items():
    if jn == "plan": continue
    for s in j.get("steps", []):
        if "actions/checkout" in str(s.get("uses", "")):
            if (s.get("with") or {}).get("ref") != "${{ needs.plan.outputs.ref }}":
                errs.append(f"job {jn} checks out something other than needs.plan.outputs.ref")
for e in errs: print("  -", e)
sys.exit(1 if errs else 0)
PY
}

echo "== real workflow"; check "$WF" || { echo "FAIL: $WF"; exit 1; }
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mutate() { python3 -c "import sys;s=open(sys.argv[1]).read();n=s.replace(sys.argv[2],sys.argv[3],1);assert n!=s;open(sys.argv[4],'w').write(n)" "$WF" "$1" "$2" "$tmp/m.yml"
  if check "$tmp/m.yml" >/dev/null; then echo "FAIL: mutation not caught: $3"; exit 1; fi; echo "ok: caught $3"; }
mutate 'sha="$(git rev-parse -q --verify "${REF:?plan step produced no ref}^{commit}")"' 'sha="$(git rev-parse HEAD^{commit})"' "HEAD sha"
mutate 'REF: ${{ steps.p.outputs.ref }}' 'REF: ${{ inputs.version }}' "REF from raw input"
python3 - "$WF" "$GATE_NAME" "$tmp/m.yml" <<'PY'
import sys, yaml
wf = yaml.safe_load(open(sys.argv[1])); st = wf["jobs"]["plan"]["steps"]
g = next(s for s in st if s.get("name") == sys.argv[2]); st.remove(g); st.insert(0, g)
yaml.safe_dump(wf, open(sys.argv[3], "w"))
PY
if check "$tmp/m.yml" >/dev/null; then echo "FAIL: mutation not caught: gate before p"; exit 1; fi; echo "ok: caught gate before p"

# Behaviour: branch and tag both named v9.9.9 on different commits.
line="$(python3 - "$WF" "$GATE_NAME" <<'PY'
import sys, yaml
st = yaml.safe_load(open(sys.argv[1]))["jobs"]["plan"]["steps"]
run = next(s for s in st if s.get("name") == sys.argv[2])["run"]
out=[]; it=iter(run.splitlines())
for l in it:
    if l.startswith('sha='):
        out.append(l)
        while out[-1].endswith("\\"): out.append(next(it))
        break
print("\n".join(out))
PY
)"
r="$tmp/repo"; git init -q "$r"; cd "$r"
git -c user.name=t -c user.email=t@t commit -q --allow-empty -m tag-commit; tagsha="$(git rev-parse HEAD)"; git tag v9.9.9
git -c user.name=t -c user.email=t@t commit -q --allow-empty -m branch-commit; git branch v9.9.9
git checkout -q v9.9.9 2>/dev/null || git checkout -q refs/heads/v9.9.9
got="$(REF=refs/tags/v9.9.9 bash -c "set -euo pipefail; $line"$'\necho "$sha"')"
[ "$got" = "$tagsha" ] || { echo "FAIL: gate resolved $got, tag is $tagsha"; exit 1; }
echo "ok: with HEAD on branch v9.9.9, gate resolves the tag's commit"
if REF=refs/tags/nope bash -c "set -euo pipefail; $line" >/dev/null 2>&1; then echo "FAIL: unresolvable REF passed"; exit 1; fi
echo "ok: unresolvable REF fails closed"
echo PASS

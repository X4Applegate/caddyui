#!/usr/bin/env bash
# Staleness and advisory watch for Dockerfile.caddy's pinned xcaddy plugins.
#
# BOTH PINNING FLAGS ARE WATCHED: `--with` and `--replace` (T-0710). For its
# whole life this script parsed `--with` only, so when T-0645 added two
# `--replace` pins -- `github.com/smallstep/certificates` and
# `go.step.sm/crypto`, the pair that keeps `go-jose/go-jose/v3` out of the
# binary -- neither was ever seen. No staleness comparison, no OSV query, no
# GitHub advisory query, and a report that listed every `--with` pin and read
# as clean. For `--replace old=new@version` the module watched is the
# RIGHT-hand side, because that is the code compiled in.
#
# T-0617 pinned every `--with` argument in Dockerfile.caddy. That removed the
# silent-drift risk, but it also removed the only route by which a plugin
# security fix reached this image at all: a pin never moves on its own. This
# script is the other half of that trade — it does not change anything, it
# reports what a human should decide about.
#
# The evidence that the gap is real rather than theoretical: caddy-l4 was
# ALREADY STALE on the day it was pinned (v0.1.3 tagged 2026-11-09, the pin
# went in 2026-11-12 at v0.1.2) and it took a review subagent to notice.
#
# Dependabot cannot do this. Its `docker` ecosystem sees only `FROM` lines and
# its `gomod` ecosystem only `go.mod`; neither parses xcaddy `--with` arguments
# out of a `RUN` line. The repo's existing dependabot docker block moves
# `caddy:2.11.x`, not the plugins.
#
# Usage:
#   check-pinned-modules.sh [--dockerfile PATH] [--out-dir DIR] [--json]
#                           [--gomod PATH|auto]
#                           [--offline-fixture FILE]
#                           [--binary PATH|image:REF] [--also module@version]...
#   check-pinned-modules.sh --accept-fingerprint ID   # range= for an accept directive
#
#   --binary  the built caddy binary (or `image:<ref>` to extract one from a
#             container image) whose module graph is swept for advisories, in
#             addition to the `--with` pins. See trap 5: the `--with` list is
#             not the image. Without it the graph sweep is reported as NOT RUN,
#             which reaches `attention` -- an unswept graph is not a clean one.
#             It ALSO fills the `linked` column (below); without it that column
#             reads *not measured* on every row.
#
# THE `linked` COLUMN: WRITTEN PIN vs SHIPPED ARTEFACT (T-0752).
# This script's table reads the Dockerfile TEXT, so for its whole life it was
# accurate about INTENT and silent about OUTCOME: it printed
# `crowdsec/pkg/apiclient v1.7.8` while the shipped binary carried
# `crowdsec v1.8.1`. xcaddy resolves ONE module graph across every plugin, so
# another plugin's own floor can lift a pin above its written version, and
# nothing in a text-derived table can see that.
#
# With `--binary`, each row also states what the artefact contains:
#
#   | module | pinned | linked           | upstream | advisories |
#   | crowdsec/pkg/apiclient | v1.7.8 | v1.8.1 (raised) | v1.8.2 | — |
#
# FOUR renderings, deliberately distinct, because the failure mode here is a
# reader misreading an absence as a finding or vice versa:
#
#   `v1.8.1` (raised)   measured; above the pin (another module's floor won)
#   `v1.7.8`            measured; exactly the pin
#   **not linked**      measured; the pin names nothing in the binary
#   *not measured*      no readable binary -- this run cannot say
#
# `assert-floor-versions.sh` is the enforcing half of the same fact and runs
# in the Dockerfile builder stage: it FAILS THE BUILD when a declared security
# floor is linked BELOW its pin. This column is the reporting half, and it
# deliberately does not move the verdict -- a raised pin is normal xcaddy
# behaviour, not a defect.
#   --also    sweep this `module@version` too, for a one-off check or a test
#             fixture. Not a place to maintain a list of engines; use --binary.
#   --gomod   ALSO sweep CaddyUI's OWN Go module set (T-0676). A path to a
#             go.mod, or `auto` to use the one beside this script. This is a
#             THIRD program, distinct from both inputs above: `--with` pins
#             and `--binary` describe the xcaddy-built *Caddy* binary, while
#             go.mod builds the *caddyui server* (`Dockerfile` -> `go build`).
#             Nothing asked the repo-scoped endpoint for it, so a CVE-less
#             advisory against a caddyui dependency was invisible — which is
#             not hypothetical: go-jose/v4 sat at 4.1.6 with five live
#             CVE-less advisories while Dependabot raised nothing.
#             Prefers `go list -m all` (the transitive graph, which go.mod's
#             own require block cannot express) and falls back to parsing
#             go.mod when the toolchain is unavailable.
#
# Environment:
#   GITHUB_OUTPUT   When set, verdict/counts are appended for CI consumption.
#   GITHUB_STEP_SUMMARY  When set, the Markdown report is appended.
#
# Requires: curl, jq. `git` is used only for the untagged pins (below) and its
# absence degrades those two rows to "unknown" rather than failing the run.
#
# Exit status:
#   0  ok        every pin is current (or deliberately floored, below), no
#                advisory matches a pinned version
#   1  attention at least one pin is behind, or an untagged pin has moved
#   2  advisory  an advisory matches a PINNED version (the urgent case)
#   3  the check could not run (treat as unknown, not as a pass)
#
# Intentional floors: a pin that is behind upstream ON PURPOSE is declared in
# the Dockerfile, immediately above the pin it describes:
#
#   # pin-watch: floor against=v1.8.2 ref=T-0636 reason=<why, in prose>
#   --with github.com/crowdsecurity/crowdsec/pkg/apiclient@v1.7.8 \
#
# Such a pin is reported under "Intentional floors" with its reason and is NOT
# counted as behind, so a settled decision stops holding the verdict at
# `attention` forever. `against=` is the upstream version the decision was
# taken against and is REQUIRED, as is `reason=`: the acknowledgement expires
# the moment upstream moves past `against`, and an advisory on the pinned
# version outranks it regardless. This is an acknowledgement, not an
# exclusion — there is no way to say "ignore this module", because the
# distinction that matters is between "we looked and chose this" and "we have
# not looked", and only the first is allowed to be quiet. See T-0651.
#
# Accepted advisories: an advisory OSV matches on a pinned version that was
# read and judged not to apply is declared the same way, and may sit beside
# that pin's floor/security directive (T-1196):
#
#   # pin-watch: accept advisory=CVE-2026-122132 pin=v5.5.0 range=01a5ba6b0c5c fixed=none ref=T-1196 reason=<why>
#   --with github.com/go-chi/chi/v5@v5.5.0 \
#
# It takes exactly that advisory off exactly that pin's count (so it cannot by
# itself produce exit 2 or the weekly issue), shows it as `accepted`, and
# re-arms on its own when the pin, the advisory's affected ranges, or (with
# fixed=none) upstream's newest tag moves. Full semantics above accept_parse.
#
# Advisory beats behind: exit 2 is returned even if some pins are merely stale,
# because the two call for different urgency and the caller should see the
# worse one. A caller that ignores exit codes still gets the verdict in the
# report and in GITHUB_OUTPUT.
#
# ---------------------------------------------------------------------------
# Six traps this script exists to handle correctly
# ---------------------------------------------------------------------------
#
# 1. A `--with` ARGUMENT IS NOT ALWAYS A MODULE PATH. xcaddy takes a *package*
#    path; the Go module proxy only answers for *module* paths. Three of the
#    fifteen arguments are packages inside a larger module:
#
#      github.com/crowdsecurity/crowdsec/pkg/apiclient -> .../crowdsec
#      golang.org/x/net/http2                          -> golang.org/x/net
#      github.com/hslatman/caddy-crowdsec-bouncer/http -> .../caddy-crowdsec-bouncer
#
#    Asking proxy.golang.org for those three returns 404. A script that treats
#    404 as "no data available" therefore SILENTLY SKIPS THE THREE MOST
#    SECURITY-CRITICAL PINS — the two CVE floors and the CrowdSec bouncer. So
#    404 is not tolerated: the path is walked up one element at a time until
#    the proxy answers, and a path that never resolves is a hard error that
#    shows in the report. Being unable to check a pin must never look like a
#    clean pin.
#
#    The version `@v` in the --with argument belongs to the MODULE, not the
#    package, so the resolved module path is also the correct thing to send to
#    OSV. `/v2`, `/v5` style major-version suffixes are module paths in their
#    own right and must not be stripped; the walk-up stops as soon as the
#    proxy answers, which handles them without special-casing.
#
# 2. TWO PINS ARE NOT TAGS, so `@latest` comparison is meaningless for them.
#      - caddy-dns/digitalocean has never been tagged upstream; its pin is the
#        pseudo-version of master@04bde286.
#      - caddy-crowdsec-bouncer/http is pinned to a raw commit SHA, the commit
#        that supports CrowdSec 1.7 (its newest tag at pin time needed 1.6).
#    For these the comparison is against upstream's default-branch HEAD via
#    `git ls-remote` — a commit, not a version. For the bouncer the script also
#    reports when a TAG exists that satisfies the Dockerfile's own standing
#    note ("Go back to a tag once one exists"), by reading the candidate tag's
#    go.mod and checking which CrowdSec it builds against. That condition is
#    the actual reason for the commit pin, so checking it mechanically is worth
#    more than noting that a newer tag exists.
#
# 3. OSV MUST BE QUERIED WITH THE VERSION. The obvious call —
#    `{"package":{...}}` with no version — returns every advisory the module
#    has EVER had, including ones fixed years before the pinned release. On
#    golang.org/x/net that is 18 advisories against a pin that is affected by
#    none of them, which trains a reader to ignore the report. Sending
#    `version` makes OSV do its own affected-range matching, so a hit means
#    "this pinned version is affected" and an empty result means it is not.
#    Verified in both directions before this script was written: x/net 0.40.0
#    returns 18, x/net 0.62.0 (the actual pin) returns 0.
#
#    OSV accepts the version with or without the `v` prefix, and accepts a
#    pseudo-version, so no normalisation is needed. Sent as ONE /v1/querybatch
#    rather than fifteen /v1/query calls: fewer round trips, and every pin is
#    then matched against the same snapshot of the database.
#
# 4. THE PACKAGE+VERSION QUERY CANNOT SEE A WHOLE CLASS OF ADVISORY, so on its
#    own it is a detector that reports clean where it is structurally blind.
#    Trap 3 above is still true and still necessary — it is about NOISE. This
#    is the opposite failure, and it is the worse one.
#
#    OSV ingests CVEs that never got a curated Go advisory through the
#    `cve-osv-conversion` pipeline. Those records carry NO `package` field at
#    all: the affected range is a `GIT` range keyed on the repo URL, with the
#    semver equivalent buried in `database_specific.extracted_events`. OSV's
#    package-scoped query index has nothing to match on, so such a record is
#    invisible to a package+version query and reachable only by its ID.
#
#    Measured on the chi pin this image actually shipped (T-0634):
#
#      {"package":"github.com/go-chi/chi/v5","version":"v5.4.0"}  -> {}
#      {"package":"github.com/go-chi/chi/v5"} (no version)        -> {}
#      {"commit":"7f9b7448f51d..."} (v5.4.0's upstream commit)     -> 2 CVEs
#
#    CVE-2026-118681 (auth bypass, fixed 5.5.0) and CVE-2026-122132 (open
#    redirect, 5.2.2 through 5.5.0) BOTH affected the pinned version, and the
#    package query returned clean for both. T-0626 published a table saying
#    "advisory on pin? none" for chi on the strength of that query.
#
#    So the pinned version is ALSO resolved to its upstream commit and queried
#    by `{"commit": ...}`, which matches GIT ranges directly, and the two
#    result sets are unioned. The commit comes from the module proxy's
#    `.info` endpoint (`Origin.Hash`) and is available for a plain tag, a
#    pseudo-version and a bare SHA alike, so every pin gets both questions.
#
#    The commit query does NOT re-introduce trap 3's noise: it is matched
#    against GIT ranges containing that specific commit, not against the
#    module's history. Verified on golang.org/x/net, which has 18 historical
#    advisories and returns 0 for its pinned commit.
#
#    Both questions go in the SAME querybatch. Verified that /v1/querybatch
#    accepts commit and package queries mixed in one request and returns
#    results 1:1 in query order, so the existing count-reconciliation below
#    still holds.
#
#    A pin for which NEITHER question could be asked must not render like a
#    pin that was asked and came back clean — see `adv_cell` near the end.
#
# 5. THE `--with` LIST IS NOT THE IMAGE. Traps 1-4 are each about asking the
#    right QUESTION about a pin. This one is about the SET being asked, and it
#    is the older bug: for its whole life this script took its input from
#    `--with` arguments and nothing else, so two parts of the image were swept
#    by nothing at all (T-0669, from T-0660):
#
#      - `caddyserver/caddy` ITSELF, the `FROM caddy:<ver>-builder` /
#        `FROM caddy:<ver>-alpine` base. It is the core of the image and was
#        never a `--with` argument, so it was never checked. Measured at the
#        2.11.7 the image shipped: FIVE live advisories, all CVE-less, all
#        invisible to OSV (a package+version query at that version returns 0,
#        and every one of the five is a 404 on OSV by GHSA id). Five unpatched
#        findings in the single most important component, behind a report that
#        said every pin was current -- true, and irrelevant.
#
#      - THE TRANSITIVE GRAPH behind a thin module pin.
#        `corazawaf/coraza-caddy` is the `--with` pin and has 0 advisories;
#        `corazawaf/coraza`, the WAF ENGINE it exists to wrap, has 14, three of
#        them CVE-less. The pin was clean and the code doing the work was not.
#
#    So the sweep's input is now THE BUILT BINARY'S MODULE GRAPH, read with
#    `go version -m`, plus the Dockerfile's base-image tag. The graph is
#    preferred over extending a list by hand for one reason: a hand-maintained
#    extra list is exactly the thing that drifted here. Adding
#    `corazawaf/coraza` to a list would have closed this case and nothing
#    else, and the next engine behind the next thin wrapper would repeat it.
#    The graph is 235 modules and is by construction what shipped.
#
#    AN UNAVAILABLE GRAPH IS UNSWEPT, NOT CLEAN. The graph needs a built image,
#    which a given run may not have; the base-image tag is parsed from the
#    Dockerfile and is always available. So the two inputs degrade differently
#    and are reported differently -- a run with no graph says so rather than
#    printing an all-clear that silently covers one module.
#
#    AND THE COUNT MUST NOT INFLATE. Of Caddy's 23 advisories, 8 are CVE-less;
#    of those 8, THREE are bounded strictly below the shipped version
#    (`< 2.11.5`, `<= 2.11.2`, `< 2.11.3`) and do not apply. Reporting 8 where
#    5 apply is as wrong as reporting 0 (T-0645, T-0660): a reader who checks
#    one row and finds it already fixed stops believing the other seven. The
#    range filter the GitHub cross-check already uses does this job, and is
#    shared rather than reimplemented so the two reports cannot disagree.
#
# 6. A PIN CAN BE PRESENT AND HAVE NO EFFECT. Traps 1-5 assume that a pin in
#    the file is a pin in the build. One case breaks that assumption, and only
#    this script can see it (T-0710).
#
#    xcaddy v0.4.7 (environment.go:226-230) skips `go get` for any `--with`
#    whose package path is prefixed by a replaced module path + "/":
#
#      for repl := range replaced {
#          if strings.HasPrefix(p.PackagePath, repl+"/") { continue nextPlugin }
#      }
#
#    `continue nextPlugin` emits NO ERROR AND NO LOG LINE, so the requested
#    version is never applied while the `--with` line sits in Dockerfile.caddy
#    looking enforced. Upstream's intent is lexical submodules
#    (caddyserver/xcaddy#221); the cost is that a skipped pin is
#    indistinguishable from a working one, including to the build's own
#    `go: downgraded` guard.
#
#    Reading the Dockerfile cannot reveal this, because the skip happens
#    inside xcaddy. Comparing the two flag sets can, and after parsing both
#    this script already holds them -- so the check is a string comparison
#    over data it has anyway, and it turns a silent skip into a reported
#    finding. Latent at the time of writing: none of the 16 `--with` paths is
#    under either replaced module. Asserted mechanically because the next
#    `--with` is the one that would trip it.
set -uo pipefail

PROXY="${GOPROXY_BASE:-https://proxy.golang.org}"
OSV="${OSV_BASE:-https://api.osv.dev}"
# ---------------------------------------------------------------------------
# DESIGN RULE, earned three times in this script: WHEN ONE OUTPUT CARRIES TWO
# MEANINGS, SAY WHICH ONE YOU MEAN -- do not change the behaviour, add the
# distinction.
#   1. `behind` conflated "we have not looked" with "we looked and chose this"
#      -> fixed by the `# pin-watch: floor` acknowledgement, which reports an
#         intentional floor separately and re-arms if upstream passes the
#         version the decision was taken against.
#   2. a leftover untagged-pin allowlist entry was routed to $errors, which
#      means "these numbers cannot be trusted" -> fixed by $notices, rendering
#      a Housekeeping section at attention/rc=1 instead of error/rc=3.
#   3. the report did not say WHICH TREE it read. This script reads
#      $DOCKERFILE by plain path, so a local run in a shared clone can grade
#      an uncommitted pin set while reading identically to a CI run. The fix
#      is disclosure, NOT reading HEAD: the weekly job must grade the
#      checked-out ref (pristine after actions/checkout) and a deliberate
#      pre-commit run is legitimate. So state the path, THE REVISION, and
#      whether it is dirty -- all three. "clean vs HEAD" without the SHA was
#      the half-fix (T-0656): it distinguishes a dirty run from a clean one
#      in the moment, and says nothing to the person reading the stored
#      artefact 80 days later, for whom two reports against different commits
#      are still the same sentence. The revision is the part that makes the
#      artefact answer "what were we pinned to on date X" by itself.
# Before adding any new verdict, counter or row, ask what it reports when its
# own input is missing, and whether a reader can tell the two cases apart.
# ---------------------------------------------------------------------------
DOCKERFILE="Dockerfile.caddy"
OUT_DIR=""
EMIT_JSON=0
FIXTURE=""
# The built binary whose module graph is the sweep's real input (trap 5). May
# be a path to a caddy binary, or `image:<ref>` to extract one from a built
# container image. Empty means no graph is available for this run, which is
# reported as not-run rather than treated as an empty graph.
BINARY=""
# Extra advisory-sweep targets supplied directly as `module@version`, for the
# acceptance fixture (trap 5's disproof) and for a one-off check. This is NOT
# a maintained list of engines-behind-wrappers: that is what the graph is for.
EXTRA_TARGETS=""
# CaddyUI's own go.mod (T-0676). Empty means not requested, which is reported
# as not-run rather than as an empty module set — the same discipline the
# graph sweep uses, and for the same reason: "nobody asked" and "asked and
# found nothing" must never render alike.
GOMOD=""

# A precondition failure must not be able to read as a clean report.
#
# This used to be a bare `exit 3`, which left $GITHUB_OUTPUT empty. The
# workflow then read an EMPTY verdict, its case statement fell through to the
# default arm, and the run logged "every pin is current and no advisory
# matches" — the exact inversion this script's header forbids, triggered by
# something as ordinary as a Dockerfile reformat that breaks the parser. So
# the verdict is emitted here too, before exiting.
# The $GITHUB_OUTPUT heredoc delimiter is randomised per run. A fixed
# `PINREPORT_EOF` is forgeable in principle: any untrusted text that reaches
# column 0 of the report ends the heredoc early, and everything after it is
# parsed as further job outputs — letting a hostile proxy or OSV response
# write `verdict=ok` over a real finding. Today no such path exists, because
# every line carrying upstream text is prefixed with `| ` or `- ` and the
# scalars are sanitised; but that is an incidental property of the current
# printf templates, not a designed one, and the next person to add an
# unprefixed line to the report would silently re-open it. A delimiter the
# attacker cannot know makes the breakout structurally impossible regardless.
PINREPORT_DELIM="PINREPORT_EOF_$(od -An -tx1 -N16 /dev/urandom 2>/dev/null | tr -d ' \n' \
  || printf '%s%s' "$$" "$(date +%s%N 2>/dev/null || date +%s)")"

# Defined above `die()`, and that placement is load-bearing. `die` emits
# `input=$(clean_scalar "$DOCKERFILE")` into $GITHUB_OUTPUT, and `die` is
# reachable from argument parsing and the `curl`/`jq` preflight -- all of
# which run before the parser section further down. A function defined after
# its caller is `command not found` the moment that path is taken, which here
# would mean the one output stream a failed run has is emitted damaged, on
# exactly the runs that matter. The reasoning for the sanitiser lives with
# the parsers below; only the definition is hoisted.
clean_scalar() {
  printf '%s' "$1" | tr -d '\000-\037\177' | cut -c1-120
}

die() {
  echo "check-pinned-modules: $*" >&2
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
      echo "verdict=error"
      echo "behind=0"
      echo "advisories=0"
      echo "moved=0"
      # Not 0: nothing was established about any pin, and a 0 here would read
      # as "no pin had an unknown advisory status" — the same false clean the
      # verdict above is guarding against.
      echo "advisory_unknown=unknown"
      echo "advisory_partial=unknown"
      echo "floors_acknowledged=unknown"
      echo "floors_expired=unknown"
      echo "advisories_accepted=unknown"
      echo "accepts_rearmed=unknown"
      echo "github_only=unknown"
      # Not 0 for the same reason as advisory_unknown above: nothing about the
      # image was established either, and a 0 here would read as "the base
      # image and the module graph were swept and were clean".
      echo "image_findings=unknown"
      echo "image_unswept=unknown"
      echo "image_out_of_scope=unknown"
      echo "image_graph=unknown"
      echo "image_base=unknown"
      # `unknown`, not 0, for the same reason as the counters above: a 0 here
      # would read as "every pin was compared against the binary and matched",
      # which is the not-measured/clean confusion the column exists to stop.
      echo "linked_measured=unknown"
      echo "linked_raised=unknown"
      echo "linked_lowered=unknown"
      echo "linked_absent=unknown"
      # Not 0, for the third time and the same reason: nothing was established
      # about caddyui's own module set either, and a 0 would read as "go.mod
      # was swept and was clean".
      echo "gomod=unknown"
      echo "gomod_findings=unknown"
      echo "gomod_unswept=unknown"
      # The input path is known even here -- it is either the default or the
      # `--dockerfile` value, and `die` can fire before that file has been
      # read at all. Its REVISION is not established on this path, so it is
      # `unknown` rather than empty: empty is what a successful run emits for
      # "checked, and there is no revision", and a failed run must not be
      # able to render as that (T-0656).
      echo "input=$(clean_scalar "$DOCKERFILE")"
      echo "input_rev=unknown"
      echo "input_state=unknown"
      echo "report<<$PINREPORT_DELIM"
      echo "### Pinned xcaddy plugin watch"
      echo
      echo "**The check could not run:** $*"
      echo
      echo "No pin was checked. An unchecked pin is not a clean pin."
      echo "$PINREPORT_DELIM"
    } >> "$GITHUB_OUTPUT"
  fi
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '### Pinned xcaddy plugin watch\n\n**The check could not run:** %s\n' "$*" \
      >> "$GITHUB_STEP_SUMMARY"
  fi
  exit 3
}

# `need_value` exists because the obvious form hangs. With `--out-dir` as the
# final argument, `${2:-}` is empty and `shift 2` FAILS (only one positional
# remains), so `$#` never decreases and the loop spins forever — in CI that is
# the job burning its entire timeout with no output, which reads as a network
# hang rather than a typo. Verified: `--out-dir` with no value looped until
# killed. So a missing value is rejected explicitly and every branch shifts a
# fixed, safe amount.
# The affected-range fingerprint of one OSV record, read from a file. Prints
# nothing (and returns 1) for a body that is not an OSV record with an
# `affected` array -- the caller treats that as "cannot verify".
accept_fingerprint_of() {
  jq -e 'type == "object" and (.affected | type) == "array"' "$1" >/dev/null 2>&1 || return 1
  jq -S -c '[.affected[]? | {package: (.package // null),
              ranges: [(.ranges // [])[] | {type, repo: (.repo // null), events}],
              imports: (.ecosystem_specific.imports // null)}]' "$1" 2>/dev/null \
    | sha256sum | cut -c1-12
}

# Fetch one OSV record into $2. Offline (--offline-fixture) runs read
# $PINWATCH_OSV_RECORDS/<id>.json instead and never touch the network; with
# no such file the record is simply unavailable, which is the fail-closed path.
accept_fetch_record() { # $1 id, $2 out file
  printf '%s' "$1" | grep -qE '^[A-Z][A-Z0-9]*-[A-Za-z0-9-]+$' || return 1
  if [ -n "$FIXTURE" ]; then
    [ -n "${PINWATCH_OSV_RECORDS:-}" ] && [ -f "${PINWATCH_OSV_RECORDS}/$1.json" ] || return 1
    cp "${PINWATCH_OSV_RECORDS}/$1.json" "$2"
  else
    curl -fsS --max-time 25 --retry 2 --retry-delay 2 "$OSV/v1/vulns/$1" -o "$2" 2>/dev/null
  fi
}

need_value() {
  [ -n "${2+set}" ] || die "option $1 requires a value"
  [ -n "$2" ] || die "option $1 requires a non-empty value"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dockerfile) need_value "$1" "${2+$2}"; DOCKERFILE="$2"; shift; shift ;;
    --out-dir)    need_value "$1" "${2+$2}"; OUT_DIR="$2";    shift; shift ;;
    --offline-fixture) need_value "$1" "${2+$2}"; FIXTURE="$2"; shift; shift ;;
    --binary)     need_value "$1" "${2+$2}"; BINARY="$2";  shift; shift ;;
    --also)       need_value "$1" "${2+$2}"; EXTRA_TARGETS="${EXTRA_TARGETS:+$EXTRA_TARGETS }$2"; shift; shift ;;
    --gomod)      need_value "$1" "${2+$2}"; GOMOD="$2";   shift; shift ;;
    --json)       EMIT_JSON=1;         shift ;;
    # Print the `range=` fingerprint a `# pin-watch: accept` directive needs
    # for an advisory id, from OSV's live record, and exit (T-1196).
    --accept-fingerprint)
      need_value "$1" "${2+$2}"
      af_tmp="$(mktemp)" || die "cannot create a temp file"
      accept_fetch_record "$2" "$af_tmp" || { rm -f "$af_tmp"; die "could not fetch the OSV record for $2"; }
      accept_fingerprint_of "$af_tmp" || { rm -f "$af_tmp"; die "the OSV record for $2 has no affected array"; }
      rm -f "$af_tmp"; exit 0 ;;
    # Ends at the separator before the "three traps" essay, which is
    # commentary for a maintainer rather than usage. A fixed upper bound was
    # already one edit away from either truncating the exit-status list or
    # printing half an essay, so the range is anchored on that separator and
    # checked below.
    -h|--help)    sed -n '2,/^# ----/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v jq   >/dev/null 2>&1 || die "jq is required"
[ -f "$DOCKERFILE" ] || die "no such file: $DOCKERFILE"

if [ -n "$OUT_DIR" ]; then
  mkdir -p "$OUT_DIR" || die "cannot create $OUT_DIR"
else
  OUT_DIR="$(mktemp -d)" || die "cannot create a temp dir"
fi

# ---------------------------------------------------------------------------
# Parse the pins out of the Dockerfile.
#
# Deliberately strict: `--with <arg>@<version>`, one per line, and the version
# is required. An unpinned --with is not something to skip quietly — T-0617's
# whole point was that there are none left, so one reappearing is a finding in
# its own right and is reported as `unpinned`.
#
# COMMENT LINES ARE EXCLUDED FIRST. This Dockerfile's header explains the pin
# policy in prose, and that prose contains the string "--with" several times
# ("EVERY --with below carries a version", "An unpinned --with re-resolves…").
# Grepping the whole file harvests `--with lines`, `--with below` and
# `--with re-resolves` as if they were modules — which then reports three
# non-existent unpinned plugins and buries the real findings. So only
# non-comment lines are considered, and the argument must look like a Go
# package path (a dotted host followed by at least one path element) before it
# counts as a pin at all.
#
# BOTH SPELLINGS ARE ACCEPTED. xcaddy takes `--with X` and `--with=X`, and an
# earlier version of this matched only the space form: a legal `--with=` pin
# was dropped from pins.tsv AND from unpinned.txt, so the plugin vanished from
# the watch entirely while the report still said every pin was current. A pin
# that silently stops being watched is the same false clean this script exists
# to prevent, so the equals form is normalised to the space form up front and
# the parsed count is reconciled against the raw occurrence count below.
#
# A REPLACEMENT IS STRIPPED BEFORE SPLITTING. xcaddy also takes
# `--with module@version=/local/path`. `${arg##*@}` would have taken the text
# after the LAST @, yielding the version `v0.2.4=../local/fork`: OSV cannot
# parse that, and an unparseable version makes OSV abandon range-matching and
# return the module's entire advisory history (see the pseudo-version note
# further down), so a local fork would have produced a spurious ADVISORY and
# an alert issue. The replacement is recorded as a note instead, because
# building a pinned image against a local path is itself worth a human's
# attention.
# ---------------------------------------------------------------------------
# Every value taken from an HTTP response or from `git` crosses into a TSV
# row, an awk field and finally a Markdown table cell. A tab or newline in
# such a value therefore forges COLUMNS and ROWS, and that is not a cosmetic
# problem -- it was a demonstrated false clean:
#
#   A proxy returning {"Version":"v9.9.9<newline>PINREPORT_EOF<newline>verdict=ok"}
#   split the row so that `kind` landed on a later line. The first row then
#   had too few fields, `kind` read empty, matched no `case` branch, so
#   `behind` was never incremented -- and the script exited 0 with verdict=ok
#   for a pin it had not actually compared. A watcher that reports "every pin
#   is current" because it was deceived is worse than one that fails loudly.
#
#   The same newline also places text at column 0 of the GITHUB_OUTPUT
#   heredoc, which forges arbitrary step outputs, since the delimiter alone on
#   a line ends the block.
#
# So untrusted scalars are sanitised the moment they are read, before they can
# reach a row: control characters are stripped and the value is length-capped.
# Sanitising at the row-write site instead would be one refactor away from a
# new unsanitised path, which is how this class of bug comes back.
#
# `clean_scalar` itself is defined ABOVE `die()`, near the top of the file --
# see the note there. This block stays here because it is where the reasoning
# belongs, next to the parsers that are its main consumers.

# A floor's REASON is prose and is the entire point of the mechanism: a reason
# cut off mid-sentence ("OSV is clean at v1.") is worse than useless, because
# it reads as a complete thought that says something false. So it gets the same
# control-character stripping — which is what defends the TSV rows and the
# GITHUB_OUTPUT heredoc — with a cap wide enough for a sentence of reasoning.
#
# A pipe would forge a Markdown table column, so it is escaped rather than
# stripped: the text is written by whoever edits the Dockerfile, i.e. it is as
# trusted as the pins themselves, and silently deleting a character from a
# human's stated reason is its own small lie.
clean_reason() {
  printf '%s' "$1" | tr -d '\000-\037\177' | sed 's/|/\\|/g' | cut -c1-400
}

# The error log is created here, before any parser can need it. A parser
# writing to an undefined path would be a `set -u` crash on the directive
# path only, which is the shape of failure this file exists to avoid.
errors="$OUT_DIR/errors.txt"
: > "$errors"
# Housekeeping worth a human's attention but which does NOT invalidate the
# comparisons, kept separate from $errors on purpose: routing these to $errors
# would force verdict=error/rc=3 ("these numbers cannot be trusted") and bury
# genuine staleness findings behind a could-not-run warning, even though a
# leftover entry invalidates nothing.
notices="$OUT_DIR/notices.txt"
: > "$notices"

pins_file="$OUT_DIR/pins.tsv"
: > "$pins_file"
unpinned_file="$OUT_DIR/unpinned.txt"
# IN-TREE MODULES (T-1102). A `--with <this repo's module>/sub@v0.0.0=/local/path`
# argument (caddymodules/guardedtransport) is code built from THIS repository at
# the same commit, not a published plugin. Watching it like one cried wolf twice
# every week: OSV matched CaddyUI's own repository advisories against the
# placeholder v0.0.0 (they are about the CaddyUI app, which is not in this
# binary), and `linked` read **not linked** because the binary records it as
# `dep <mod> v0.0.0` / `=> /src/... (devel)`, a versionless local replacement.
# Its own dependencies are still watched: they are in the image graph sweep and
# in the repo's go.mod sweep. So it is listed in its own section, with a
# measured linked/not-linked answer, and kept out of the upstream/OSV table.
# Narrow on purpose: the module must be under this repo's module path, the
# replacement must be a local path, and the version must be exactly v0.0.0.
# Anything else (a local fork of a third-party plugin) keeps the loud
# local-replacement caveat below.
intree_file="$OUT_DIR/intree.txt"
: > "$intree_file"
SELF_MODULE="${PINWATCH_SELF_MODULE-}"
if [ -z "$SELF_MODULE" ] && [ -f "$(dirname "$DOCKERFILE")/go.mod" ]; then
  SELF_MODULE="$(awk '$1=="module"{print $2; exit}' "$(dirname "$DOCKERFILE")/go.mod")"
fi
: > "$unpinned_file"
replaced_file="$OUT_DIR/replaced.txt"
: > "$replaced_file"
# The module paths named on the LEFT of a `--replace`, one per line. Distinct
# from replaced_file (which records `--with` LOCAL replacements): this is the
# set xcaddy builds its `replaced` map from, and the prefix check after the
# parser needs it. See that check for why the left-hand side is the right
# thing to record here, even though the right-hand side is what gets watched.
replmods_file="$OUT_DIR/replaced-modules.txt"
: > "$replmods_file"

# THE PIN REGION IS THE `xcaddy build` INVOCATION, NOT THE WHOLE FILE (T-0710).
#
# Both the parser and the token counter below read this variable rather than
# the raw Dockerfile, because the counter matches a FLAG TOKEN and a flag name
# is an ordinary English-ish word that also appears in prose.
#
# Measured on the T-0645 tree, which is what made this necessary. That file
# ends its build with a guard whose message mentions the flag:
#
#     echo 'go-jose/v3 is linked again: the --replace pins above no longer
#            remove it' >&2; exit 1; \
#
# That line is NOT a comment, so the comment filter does not drop it, and the
# quote-stripping that exists to make `--with="mod@ver"` visible turns its
# quotes into spaces — leaving a bare `--replace ` token followed by prose.
# The counter saw 19 tokens, the parser correctly rejected the prose as not a
# module path and produced 18 pins, and the run died `error` on a file whose
# pins were all fine.
#
# That is the right failure to have (loud, not silent), but it is a FALSE
# alarm, and a weekly false alarm on the one job meant to be read is how a
# real finding gets skimmed past. The `--with` spelling never hit it only by
# luck: no message in this Dockerfile happened to contain the word `--with`.
#
# So the region is narrowed to xcaddy's ARGUMENT LIST: from the line carrying
# `xcaddy build` up to the first shell operator that ends it -- a redirection
# or a pipe (`2>&1`, `|`) or a command separator (`&&`, `||`, `;`). Tokens
# after that point are arguments to some other command, not to xcaddy, so a
# flag name appearing there is by construction not a pin.
#
# "Up to the first line without a trailing backslash" is NOT the right rule
# and was tried first: this Dockerfile's whole RUN -- build, downgrade guard,
# `go version -m`, and the two go-jose assertions -- is a SINGLE continuation,
# so that rule included the guard prose and still counted 19. The continuation
# is a line-joining device; the argument list is the thing with a meaning.
#
# Narrowing the region is safe for the thing the counter protects against.
# The counter exists so an unreadable SPELLING of a real pin is loud rather
# than unwatched; a real pin is by definition inside the invocation, so it is
# still counted. What is excluded is text that could never have been a pin.
#
# Falls back to the whole file if no `xcaddy build` line is found, so a
# reformat that moves the invocation degrades to the old behaviour (a
# possible false alarm) rather than to zero pins (a silent unwatch).
#
# A COMMENT LINE DOES NOT END THE CONTINUATION. Docker strips comment lines
# out of a RUN before the shell sees it, so a `# pin-watch:` directive sits
# between two pins without a trailing backslash and is still inside the
# invocation. Terminating on it cut the region after the first two pins and
# reported the crowdsec floor as acknowledging a pin that was not there --
# the same "an unchecked pin is not a clean pin" failure in a new place.
# Comments are therefore skipped for the END TEST but kept in the region, and
# dropped afterwards by the same comment filter as before.
xcaddy_args="$(awk '
  # The scan starts AFTER `xcaddy build` on its own line, not at the start of
  # it: that line legitimately begins with shell (`RUN set -o pipefail && ...`)
  # and searching the whole line for an operator matched that `&&` and ended
  # the region before a single pin was read.
  !inblock {
    where = match($0, /xcaddy[ \t]+build/)
    if (!where) next
    inblock = 1
    rest = substr($0, where + RLENGTH)
    if (endop(rest)) exit
    next
  }
  # A comment line interrupts the argument list without ending it (Docker
  # strips comments before the shell sees the RUN), so `# pin-watch:`
  # directives between pins must not terminate the region.
  /^[[:space:]]*#/ { print; next }
  # The argument list ends at the first shell operator. Everything printed
  # before it is xcaddy argv; everything after belongs to another command.
  { if (endop($0)) exit; print }
  # A line with no operator and no trailing backslash ends the RUN outright.
  !/\\[[:space:]]*$/ { exit }
  function endop(line,   m) {
    m = match(line, /2>&1|[|;]|&&/)
    if (!m) return 0
    line = substr(line, 1, m - 1)
    if (line ~ /[^[:space:]]/) print line
    return 1
  }
' "$DOCKERFILE" | grep -v '^[[:space:]]*#' | sed 's/["'"'"']/ /g')"
if [ -z "$xcaddy_args" ]; then
  xcaddy_args="$(grep -v '^[[:space:]]*#' "$DOCKERFILE" | sed 's/["'"'"']/ /g')"
fi

# `--replace` IS A PIN AND MUST BE WATCHED (T-0710).
#
# For its whole life this loop parsed `--with` only. T-0645 added two
# `--replace` pins to Dockerfile.caddy — `smallstep/certificates` and
# `go.step.sm/crypto` — and neither was ever seen by this script: no staleness
# comparison, no OSV query, no GitHub advisory query. Measured on that tree:
# the table listed every `--with` pin and neither `--replace` pin.
#
# That is the same silent-unwatch shape as the quoted-flag defect above, and
# it is worse here for three reasons:
#
#   - Those two lines are what keep `go-jose/go-jose/v3` OUT of the binary.
#     They materially determine what ships, so they are exactly the kind of
#     pin T-0617 wanted to be a deliberate, reviewed edit.
#   - The event this image is WAITING for is `smallstep/certificates` tagging
#     its v3 removal, at which point both lines get deleted. An unwatched pin
#     is silent on the one transition that retires it.
#   - One of the two is an untagged PSEUDO-VERSION, the case least able to
#     tolerate being unwatched, because `@latest` says nothing about it and
#     only the HEAD comparison below can.
#
# Dependabot and Trivy cannot see an xcaddy argument at all, so nothing else
# was looking either.
#
# THE SYNTAX DIFFERS AND THE RIGHT-HAND SIDE IS WHAT SHIPS:
#
#   --with    package@version                  -> check `package@version`
#   --replace old=new@version                  -> check `new@version`
#
# The module whose advisories matter is the REPLACEMENT, not the module being
# replaced: `old` is the import path that disappears, `new@version` is the
# code that actually gets compiled in. So the left-hand side is dropped and
# the right-hand side goes through the identical pin path below. For the
# common self-replacement (`X=X@v`) the two names coincide, but that is a
# coincidence of this Dockerfile, not something to rely on.
#
# ONE EXTRACTION, NOT TWO. The normalisation below is the quote/tab/`=`
# handling that T-0657 arrived at after three silent-unwatch bugs; duplicating
# it for a second flag would mean the next fix lands on one copy. So the two
# flags are normalised into the SAME `--with `-separated shape, and everything
# after that point — package-path validation, pin/unpinned split, the untagged
# HEAD comparison, OSV, GitHub — is literally the same code.
#
# `--replace` ALSO CARRIES A `=` IN ITS ARGUMENT, which collides with the
# `module@version=replacement` local-replacement form `--with` supports. They
# are told apart by which flag the argument came from, recorded in `flag`
# below, rather than by guessing from the text — guessing is how a legal
# spelling becomes an unwatched pin.
while IFS= read -r raw; do
  # A TAB between the flag and its argument is legal in a Dockerfile RUN line
  # and the extraction below splits on spaces, so tabs are normalised first.
  raw="${raw//$'\t'/ }"
  # Which flag produced this argument. `--replace` is checked FIRST because
  # the two are distinguished by the longer, more specific spelling; a line
  # carries one or the other, since the extraction below emits one match per
  # occurrence.
  flag=with
  case "$raw" in
    *--replace*) flag=replace ;;
  esac
  # Normalise `--replace=X` to `--replace X`, then rewrite the flag itself to
  # `--with ` so the single extraction below handles both. Rewriting the flag
  # (rather than adding a second `${raw#*--replace }` branch) is what keeps
  # this to one code path: every quote, tab and double-space case that
  # `--with` already survives is thereby survived by `--replace` too, and a
  # future fix to that normalisation cannot land on only one of them.
  raw="${raw/--replace=/--replace }"
  while case "$raw" in *'--replace  '*) true ;; *) false ;; esac; do
    raw="${raw/--replace  /--replace }"
  done
  raw="${raw/--replace /--with }"
  # Normalise `--with=X` to `--with X` so one extraction handles both, then
  # collapse a run of separators so `--with=  X` and `--with   X` reduce to
  # the same single-space form the extraction below expects.
  raw="${raw/--with=/--with }"
  while case "$raw" in *'--with  '*) true ;; *) false ;; esac; do
    raw="${raw/--with  /--with }"
  done
  arg="${raw#*--with }"
  arg="${arg%% *}"
  arg="${arg%\\}"
  # QUOTES ARE STRIPPED, because the shell strips them before xcaddy sees
  # argv and therefore `--with="mod@ver"` is a perfectly valid, building pin:
  #
  #   $ bash -c 'set -- --with="github.com/go-chi/chi/v5@v5.4.0"; echo "$1"'
  #   --with=github.com/go-chi/chi/v5@v5.4.0
  #
  # Left in place, the leading quote made `arg` fail the package-path test
  # below, so the pin was dropped from pins.tsv AND from unpinned.txt — the
  # plugin vanished from the watch while the report still said every pin was
  # current. Worse, it also evaded the reconciliation that exists to catch
  # exactly that: the quote is not in `raw_with_count`'s character class, so
  # BOTH counters lost the same argument and agreed. Quoting the CrowdSec CVE
  # floor in the real Dockerfile reproduced it end to end — a one-character
  # PR diff that reads as adding quotes to a string, with no error, no
  # warning, and the floor still shipping in the binary.
  #
  # Stripping quotes off `arg` alone did NOT close this. It fixed
  # `--with="mod@ver"` but left the two spellings where the quote covers the
  # FLAG, and `"--with" "mod@ver"` is the worst of them: the token counter
  # requires a separator immediately after `--with`, and there the next byte
  # is a quote, so the counter sees zero too. Both sides lose the token
  # together, they agree, and the reconciliation stays silent — the same
  # silent-unwatch shape, reproduced on the real Dockerfile (15 → 14 pins,
  # empty errors.txt, verdict=advisory rather than error). That is why the
  # normalisation happens once, at the line level, for both consumers.
  # Nothing to strip here any more: see the line-level normalisation at the
  # bottom of this loop, which removes quotes for the parser and the token
  # counter in the same place so the two cannot disagree about a pin.
  [ -n "$arg" ] || continue
  # BOTH flags put a `=` in the argument, and they mean OPPOSITE things:
  #
  #   --with    module@version=replacement   the LEFT side is what is checked;
  #                                          the right side is a local override
  #                                          and is reported as a caveat.
  #   --replace old=new@version              the RIGHT side is what is checked;
  #                                          the left side is the path being
  #                                          removed and ships nothing.
  #
  # Deciding by `flag` rather than by inspecting the text is deliberate: the
  # two forms are not reliably distinguishable by shape (`a=b@v` is legal for
  # both), and a parser that guesses would pick the wrong side on one of them
  # and then check a module that is not in the binary while reporting `ok`.
  replacement=""
  if [ "$flag" = replace ]; then
    # Record the LEFT side before discarding it: it is the module path xcaddy
    # puts in its `replaced` map, and the prefix check below is about that map
    # rather than about what gets compiled in.
    case "$arg" in
      *=*) printf '%s\n' "${arg%%=*}" >> "$replmods_file" ;;
    esac
    # Take the right-hand side. No `=` at all means the line is malformed for
    # this flag (`--replace foo` replaces nothing), and dropping it silently
    # would be the unwatch this whole block exists to prevent — so it falls
    # through to the package-path test below, which rejects it, and the token
    # reconciliation further down then reports it as an unparsed pin.
    case "$arg" in
      *=*) arg="${arg#*=}" ;;
    esac
  else
    # `module@version=replacement` — keep the replacement out of the version.
    case "$arg" in
      *=*) replacement="${arg#*=}"; arg="${arg%%=*}" ;;
    esac
  fi
  # Must look like <host-with-a-dot>/<path>; prose words never do.
  printf '%s' "$arg" | grep -qE '^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/[^ ]+$' || continue
  if [ -n "$replacement" ] && [ -n "$SELF_MODULE" ]; then
    case "$replacement" in
      /*|./*|../*)
        case "${arg%@*}" in
          "$SELF_MODULE"/*)
            if [ "${arg##*@}" = "v0.0.0" ]; then
              printf '%s\t%s\n' "${arg%@*}" "$replacement" >> "$intree_file"
              continue
            fi ;;
        esac ;;
    esac
  fi
  [ -n "$replacement" ] && printf '%s\t%s\n' "$arg" "$replacement" >> "$replaced_file"
  case "$arg" in
    *@*) printf '%s\t%s\n' "${arg%@*}" "${arg##*@}" >> "$pins_file" ;;
    *)   printf '%s\n' "$arg" >> "$unpinned_file" ;;
  esac
# `[=[:space:]]+` rather than a single separator character: `--with=  arg`
# and `--with<TAB>arg` are both legal and both build, and matching only one
# separator left them unparsed. They now fail loudly thanks to the token
# counter above rather than vanishing silently, but failing a legitimate
# reformat is still a weekly false alarm, so they are parsed properly.
# Quotes are turned into spaces BEFORE extraction, for the parser and for the
# token counter alike. Doing it here rather than per-argument is what makes
# the quoted-flag spellings (`"--with" "mod@ver"`, `"--with=mod@ver"`) visible
# to both counters instead of invisible to both; see the note above.
# `--replace` is extracted by the SAME expression, as an alternation, so the
# two flags cannot drift apart in what they accept (T-0710). A separate pass
# for the second flag would be a second place to forget a spelling.
# Both sides read `xcaddy_args`, NOT the raw file -- see its definition above
# for why prose outside the build invocation must not reach either one.
done < <(printf '%s\n' "$xcaddy_args" \
  | grep -oE -- '--(with|replace)[=[:space:]]+[^ \\]+' || true)

pin_count="$(wc -l < "$pins_file" | tr -d ' ')"
unpinned_count="$(wc -l < "$unpinned_file" | tr -d ' ')"
# Zero pins AND zero unpinned arguments means the parser found nothing at all,
# which is a format change rather than a finding. Zero pins with unpinned
# arguments present is a real, reportable finding, so it must not die here:
# dying would replace "these --with arguments lost their version" with
# "did its format change?", hiding the exact regression T-0617 was about.
if [ "$pin_count" -eq 0 ] && [ "$unpinned_count" -eq 0 ]; then
  die "parsed no --with pins out of $DOCKERFILE (did its format change?)"
fi

# Reconcile what was parsed against what is actually in the file. The check
# above only catches a parse yielding ZERO pins; this catches a parse that
# drops SOME, which is the more dangerous shape because the report still looks
# complete. Any future --with spelling this parser does not understand becomes
# a loud `error` verdict here rather than a quietly unwatched plugin.
# Counted as TOKENS, not as well-formed arguments. The obvious form — reusing
# the same strict package-path pattern the parser uses — cannot do this job,
# because any argument the parser cannot read is also invisible to the
# counter, so both sides lose it together and the comparison passes. That is
# not a theoretical weakness: it is how a quoted `--with` removed a pin from
# the watch silently (see the quote-stripping note above), and the same held
# for a tab separator and for two spaces. Counting every `--with` occurrence
# instead means an argument this parser does not understand is a loud `error`
# rather than an unwatched plugin, which is the whole point of the check.
# Same quote normalisation as the parser above, and for the same reason: if
# only one of the two sides understood a spelling, the comparison would pass
# while the pin went unwatched.
# Counts `--replace` too, and in the SAME expression as `--with` (T-0710).
# This is the half of the `--replace` support that makes it stay working: the
# card asked for a case that stops a `--replace` line silently falling out of
# the count, and a reconciliation the parser cannot evade is stronger than any
# single test, because it fires on spellings nobody has thought of yet. A
# `--replace` the parser cannot read is now a loud `error` verdict rather than
# an unwatched pin — which is exactly what did NOT happen for the two T-0645
# pins, and why they went unseen from the day they were added.
raw_with_count="$(printf '%s\n' "$xcaddy_args" \
  | grep -oE -- '(^|[[:space:]])--(with|replace)([=[:space:]]|$)' | wc -l | tr -d ' ')"
intree_count="$(wc -l < "$intree_file" | tr -d ' ')"
parsed_count=$(( pin_count + unpinned_count + intree_count ))
if [ "$raw_with_count" != "$parsed_count" ]; then
  die "parsed $parsed_count pin(s) but $DOCKERFILE contains $raw_with_count --with/--replace argument(s); an unparsed pin would be silently unwatched"
fi

# ---------------------------------------------------------------------------
# A `--with` SHADOWED BY A `--replace` IS SILENTLY NOT FETCHED (T-0710).
#
# xcaddy v0.4.7, environment.go:226-230, decides whether to `go get` a plugin:
#
#     for repl := range replaced {
#         if strings.HasPrefix(p.PackagePath, repl+"/") {
#             continue nextPlugin
#         }
#     }
#     err = env.execGoGet(ctx, p.PackagePath, p.Version, ...)
#
# `continue nextPlugin` skips the fetch with NO ERROR AND NO LOG LINE, so the
# requested version is never applied while the `--with` line sits in the
# Dockerfile looking enforced. The upstream intent is lexical submodules
# (caddyserver/xcaddy#221); the cost is that a skipped pin is indistinguishable
# from a working one.
#
# That is this card's own failure shape -- "a pin that reads as present has no
# effect" -- and the watcher is the only thing that could ever notice, because
# the skip happens inside xcaddy rather than in the file. Reading the
# Dockerfile cannot reveal it; only comparing the two flag sets can, and after
# the parsing above this script already holds both.
#
# Checked at the time of writing against the T-0645 pins: none of the 16
# `--with` paths is prefixed by `github.com/smallstep/certificates/` or
# `go.step.sm/crypto/`, so this is latent rather than live. It is asserted
# mechanically anyway, because the next `--with` is the one that would trip it.
#
# An exact match is NOT a finding: xcaddy compares against `repl+"/"`, so
# `--replace X` plus `--with X@v` does not take the skip branch. Only a
# genuine submodule path does, which is what `case` below tests.
#
# This is an $errors finding, not a notice: a pin whose version is not applied
# makes every version comparison and advisory answer for it describe code that
# is not in the binary, which is precisely "these numbers cannot be trusted".
if [ -s "$replmods_file" ]; then
  while IFS= read -r shadow_mod; do
    [ -n "$shadow_mod" ] || continue
    while IFS=$'\t' read -r shadow_pin shadow_ver; do
      [ -n "$shadow_pin" ] || continue
      case "$shadow_pin" in
        "$shadow_mod"/*)
          echo "\`$shadow_pin@$shadow_ver\` is a \`--with\` pin whose package path is under the replaced module \`$shadow_mod\`; xcaddy SKIPS \`go get\` for it (environment.go, \`strings.HasPrefix(p.PackagePath, repl+\"/\")\`) with no error and no log line, so this pin is NOT applied to the build and the version compared above is not what ships" >> "$errors" ;;
      esac
    done < "$pins_file"
    # An unpinned `--with` under a replaced module is the same skip, and it is
    # reported through the same route: the argument is in the file, xcaddy
    # ignores it, and nothing else would say so.
    if [ -s "$unpinned_file" ]; then
      while IFS= read -r shadow_unp; do
        [ -n "$shadow_unp" ] || continue
        case "$shadow_unp" in
          "$shadow_mod"/*)
            echo "\`$shadow_unp\` is a \`--with\` argument under the replaced module \`$shadow_mod\`; xcaddy SKIPS \`go get\` for it with no error and no log line, so it contributes nothing to the build" >> "$errors" ;;
        esac
      done < "$unpinned_file"
    fi
  done < "$replmods_file"
fi

# ---------------------------------------------------------------------------
# Intentional floors — recording that a pin is deliberately behind upstream.
#
# T-0651. Before this, `behind` carried two different meanings: "nobody has
# looked at this" and "we looked and chose this". The crowdsec floor is the
# second kind — T-0636 settled that `crowdsec/pkg/apiclient` STAYS at v1.7.8,
# because a floor states a MINIMUM and v1.7.8 is the exact version fixing all
# four crowdsec advisories, while raising it would break the build for any
# future bouncer needing 1.7.x and fix nothing (OSV is clean at both). With no
# way to say that, the row reported `behind` on every weekly run forever, and a
# permanent finding on the one job whose output is meant to be read is how the
# GIT-range advisory in T-0634 gets skimmed past. A signal that is always on
# carries no information.
#
# THIS IS AN ACKNOWLEDGEMENT, NOT AN EXCLUSION, and the difference is the whole
# point. An "ignore these modules" list would also silence the case where
# nobody has looked, and would keep silencing it after the reasoning expired.
# So a declaration is required to carry:
#
#   # pin-watch: floor pin=<version> against=<version> reason=<text> [ref=<id>]
#
#   pin=      the PINNED version this decision was taken for. Required, and
#             checked against the pin the directive sits above. Without it the
#             directive is paired positionally and therefore matches whatever
#             version the line happens to carry: re-pin the module and the new
#             version SILENTLY INHERITS the old decision's silence, which is a
#             floor outliving its reasoning in the most direct way possible.
#             With it, a re-pin that does not update the directive is a loud
#             error naming both versions.
#   against=  the upstream version the decision was taken against. The
#             acknowledgement covers upstream up to and including this
#             version and RE-ARMS the moment upstream goes past it (see
#             `floor_state` at the classification below). An acknowledgement
#             that silently outlives its reasoning is worse than the noise it
#             replaces — that is T-0646's failure mode in a different place.
#   reason=   why, in prose, in the report. REQUIRED: an acknowledgement
#             whose reason is "" is indistinguishable from an exclusion, so a
#             declaration missing it is an error rather than a quiet floor.
#   ref=      optional task/PR id for the decision's audit trail.
#
# An advisory on the pinned version also re-arms it, and that is enforced at
# the classification rather than here: `advisories` is counted before the
# floor is consulted, so exit 2 still beats an acknowledged floor.
#
# PARSED IN A SEPARATE PASS, over the RAW file. The pin parser above pipes the
# Dockerfile through `grep -v '^#' | grep -oE -- '--with…'`, which discards
# both the comments and the line association, so a directive is invisible to
# it by construction — it cannot be bolted onto that loop. This pass reads the
# file in order and attaches a pending directive to the NEXT `--with` line,
# which is also the only arrangement a human reads correctly: the declaration
# sits immediately above the pin it describes.
#
# A DIRECTIVE THAT MATCHES NO PIN IS AN ERROR, not a no-op. A floor whose pin
# was renamed, re-pinned or deleted is a stale claim about a line that no
# longer exists, and silently dropping it is how the untagged_repo() list in
# T-0625 was able to rot into a lie. Same for a malformed one: a typo in a
# directive must not read as "no floor declared", because that failure is
# invisible — the row simply goes back to `behind` and looks like ordinary
# drift.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Accepted advisories -- `# pin-watch: accept` (T-1196).
#
# WHY. A floor cannot silence an advisory, by design: an advisory on the
# pinned version outranks it. That left no way at all to record "we read this
# advisory against this exact pin and it does not apply", so two triaged rows
# -- chi v5.5.0 / CVE-2026-122132 (RedirectSlashes in chi/v5/middleware, which
# is not linked; chi has no fixed tag) and service/route53 v1.59.4 /
# CVE-2026-89090 (a GIT range over the whole aws-sdk-go-v2 monorepo whose only
# vulnerable package, aws/protocol/eventstream, is not in the binary) --
# reopened the weekly "Caddy image refresh needs a look" issue every Monday
# with nothing changed (#212, #272). A signal that is always on carries no
# information, which is T-0651's argument for floors, one level up.
#
# SYNTAX. A comment line immediately above the pin, like a floor. It STACKS:
# it may sit above or below the pin's `floor`/`security` directive, and a pin
# may carry several, one per advisory.
#
#   # pin-watch: accept advisory=<id> pin=<version> range=<fp> fixed=<none|version> ref=<id> reason=<text>
#
#   advisory=  the advisory id EXACTLY as the advisories column prints it
#              (OSV's primary id, e.g. CVE-2026-122132). One per directive.
#   pin=       the pinned version the decision was taken for. Must equal the
#              pin below it, or the directive is an error (as for floors).
#   range=     a fingerprint of the advisory's affected ranges at decision
#              time: the first 12 hex chars of sha256 over
#                jq -S -c '[.affected[]? | {package: (.package // null),
#                  ranges: [(.ranges // [])[] | {type, repo: (.repo // null),
#                  events}], imports: (.ecosystem_specific.imports // null)}]'
#              (`imports` = the Go affected packages/symbols: an accept rests
#              on "that package is not linked", so a change there re-arms it)
#              applied to https://api.osv.dev/v1/vulns/<id>. `versions` and
#              `database_specific` are deliberately left out: OSV re-derives
#              them on its own schedule, and a fingerprint that moved with them
#              would re-arm weekly for nothing. Print the current value with
#                check-pinned-modules.sh --accept-fingerprint <id>
#   fixed=     `none` if no fixed version existed when the decision was taken,
#              or the version that fixes it and was deliberately declined.
#   ref=       the task/issue id holding the evidence. REQUIRED here (it is
#              optional on floors): an accepted advisory is a security
#              decision, and its audit trail is the point.
#   reason=    prose, to the end of the line. REQUIRED.
#
# SEMANTICS. A matching, current directive takes that ONE advisory id off that
# ONE pin's row: it is not counted in `advisories`, so by itself it can never
# produce verdict=advisory or the workflow's "needs a human" issue. The row
# still shows it, as `accepted: <id>`, and an "Accepted advisories" table
# repeats every directive with its status and reason. Any OTHER advisory on
# the same pin is untouched.
#
# IT RE-ARMS ON ITS OWN -- the row goes back to ADVISORY with the reason
# stated -- when any fact the decision rested on changes:
#   - the pin moves (`pin=` no longer matches: an error, as for floors);
#   - the advisory's affected ranges change (fingerprint differs): a fix was
#     recorded, the range widened or narrowed, a package was added;
#   - fixed=none and upstream has tagged a version newer than the pin: the new
#     tag may be outside the affected range (i.e. carry the fix) before OSV
#     says so, and either way the "there is no fix" premise needs re-reading;
#   - fixed=<v> and OSV's record changes: covered by the fingerprint, since a
#     different fix is a different range.
#
# AN ACCEPT THAT CANNOT BE CHECKED IS NOT HONOURED. If the OSV record cannot
# be fetched or has no `affected` array, the advisory stays counted and an
# error is recorded: an unverifiable acceptance is an exclusion.
#
# A DIRECTIVE THAT MATCHES NOTHING IS AN ERROR, not a no-op -- same rule as
# floors. An accept whose pin is not in the file, or whose advisory OSV did
# not report for that pin on a run where OSV was asked and answered, is a
# stale claim; delete it.
#
# NOT in assert-floor-versions.sh's count: an accept asserts nothing about the
# built binary, so FLOOR_MIN (floor|security only) is unaffected. That script
# recognises the kind and skips it, so it neither errors nor displaces the
# pin's own floor/security directive.
# ---------------------------------------------------------------------------
accept_parse() { # $1 body after `accept`, $2 line, $3 arg, $4 mod, $5 ver
  local body="$1" line="$2" arg="$3" mod="$4" ver="$5"
  local a_id a_pin a_range a_fixed a_ref a_reason missing=""
  case "$arg" in
    *@*) ;;
    *) echo "the \`# pin-watch: accept\` directive at line $line of $DOCKERFILE sits above an UNPINNED --with/--replace argument; an advisory can only be accepted on a pinned version" >> "$errors"
       return ;;
  esac
  a_id="$(printf '%s' "$body" | grep -oE '(^|[[:space:]])advisory=[^[:space:]]+' | head -1 | cut -d= -f2-)"
  a_pin="$(printf '%s' "$body" | grep -oE '(^|[[:space:]])pin=[^[:space:]]+' | head -1 | cut -d= -f2-)"
  a_range="$(printf '%s' "$body" | grep -oE '(^|[[:space:]])range=[^[:space:]]+' | head -1 | cut -d= -f2-)"
  a_fixed="$(printf '%s' "$body" | grep -oE '(^|[[:space:]])fixed=[^[:space:]]+' | head -1 | cut -d= -f2-)"
  a_ref="$(printf '%s' "$body" | grep -oE '(^|[[:space:]])ref=[^[:space:]]+' | head -1 | cut -d= -f2-)"
  a_reason="$(printf '%s' "$body" | sed -n 's/.*reason=//p')"
  a_reason="${a_reason%\\}"
  a_reason="${a_reason%"${a_reason##*[![:space:]]}"}"
  a_id="$(clean_scalar "$a_id")"; a_pin="$(clean_scalar "$a_pin")"
  a_range="$(clean_scalar "$a_range")"; a_fixed="$(clean_scalar "$a_fixed")"
  a_ref="$(clean_scalar "$a_ref")"; a_reason="$(clean_reason "$a_reason")"
  [ -n "$a_id" ]     || missing="$missing advisory="
  [ -n "$a_pin" ]    || missing="$missing pin="
  [ -n "$a_range" ]  || missing="$missing range="
  [ -n "$a_fixed" ]  || missing="$missing fixed="
  [ -n "$a_ref" ]    || missing="$missing ref="
  [ -n "$a_reason" ] || missing="$missing reason="
  if [ -n "$missing" ]; then
    echo "the \`# pin-watch: accept\` directive for \`$mod\` at line $line of $DOCKERFILE is missing$missing; an acceptance without every field is an exclusion, and this script does not do exclusions" >> "$errors"
    return
  fi
  if ! printf '%s' "$a_id" | grep -qE '^[A-Z][A-Z0-9]*-[A-Za-z0-9-]+$'; then
    echo "the \`# pin-watch: accept\` directive for \`$mod\` at line $line of $DOCKERFILE has advisory=$a_id, which is not an advisory id; it is not honoured" >> "$errors"
    return
  fi
  if ! printf '%s' "$a_range" | grep -qE '^[0-9a-f]{12}$'; then
    echo "the \`# pin-watch: accept\` directive for \`$mod\` at line $line of $DOCKERFILE has range=$a_range, which is not a 12-hex-digit fingerprint (see --accept-fingerprint); it is not honoured" >> "$errors"
    return
  fi
  if [ "$a_fixed" != none ] \
     && ! printf '%s' "$a_fixed" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z._-]+)?$'; then
    echo "the \`# pin-watch: accept\` directive for \`$mod\` at line $line of $DOCKERFILE has fixed=$a_fixed, which is neither \`none\` nor a Go version; it is not honoured" >> "$errors"
    return
  fi
  if [ "$a_pin" != "$ver" ]; then
    echo "the \`# pin-watch: accept\` directive at line $line of $DOCKERFILE accepts $a_id for \`$mod@$a_pin\` but the pin below it is now \`$ver\`; the pin moved and the acceptance did not follow it, so it is not honoured" >> "$errors"
    return
  fi
  if awk -F'\t' -v m="$mod" -v v="$ver" -v i="$a_id" '$1==m && $2==v && $3==i {f=1} END{exit !f}' "$accepts_file"; then
    echo "two \`# pin-watch: accept\` directives for $a_id on \`$mod@$ver\` (second at line $line of $DOCKERFILE); write one" >> "$errors"
    return
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$mod" "$ver" "$a_id" "$a_range" "$a_fixed" "$a_ref" "$line" "$a_reason" >> "$accepts_file"
}

floors_file="$OUT_DIR/floors.tsv"
: > "$floors_file"
# `# pin-watch: security` pins — security MINIMUMS asserted against the built
# binary by assert-floor-versions.sh (T-0667). Recorded here so the report can
# state how many there are, and so an unknown-kind error cannot be the only
# thing standing between a new directive and the weekly run. Not floors: a
# security pin is still subject to the staleness comparison.
security_file="$OUT_DIR/security-pins.tsv"
: > "$security_file"

# `# pin-watch: accept` directives (T-1196). See the block above `accept_parse`
# for the semantics. One row per directive:
#   arg \t pinned \t advisory \t range \t fixed \t ref \t line \t reason
accepts_file="$OUT_DIR/accepts.tsv"
: > "$accepts_file"
accept_pending=()
accept_pending_lines=()

# module \t pinned \t against \t ref \t reason  (reason last: free text)
floor_pending=""
floor_pending_line=0
floor_lineno=0
while IFS= read -r fl_raw; do
  floor_lineno=$(( floor_lineno + 1 ))
  case "$fl_raw" in
    *pin-watch:*)
      # A directive must be a comment whose text STARTS with the marker. This
      # file documents its own syntax in prose ("carries a `# pin-watch:
      # floor`"), and that prose is a comment too, so requiring only "a
      # comment mentioning the string" made the header's explanation parse as
      # a real declaration: its body after `floor` is a backtick, so `pin=`
      # came out empty and the run reported the crowdsec floor as missing
      # pin= while the actual directive below was never read. Same prose-
      # harvesting trap the --with counter avoids by excluding comments;
      # here the directive IS a comment, so anchor on position instead.
      # Requiring the comment's first token to be the marker also means a
      # NON-comment line declares nothing, so a `--with` line or an env value
      # mentioning the string cannot acknowledge itself.
      fl_trim="${fl_raw#"${fl_raw%%[![:space:]]*}"}"
      case "$fl_trim" in '#'*) ;; *) continue ;; esac
      fl_marker="${fl_trim#'#'}"
      fl_marker="${fl_marker#"${fl_marker%%[![:space:]]*}"}"
      case "$fl_marker" in
        pin-watch:*) ;;
        *) continue ;;
      esac
      # `accept` STACKS: it is a statement about one ADVISORY on this pin,
      # not about the pin, so it may sit beside a `floor`/`security`
      # directive (chi and service/route53 both carry a `security` one) and
      # several may describe one pin. Held in its own pending list so the
      # one-floor-or-security-per-pin rule below is untouched.
      fl_akind="${fl_marker#*pin-watch:}"
      fl_akind="${fl_akind#"${fl_akind%%[![:space:]]*}"}"
      case "$fl_akind" in
        accept|accept' '*|accept$'\t'*)
          accept_pending+=("${fl_akind#accept}")
          accept_pending_lines+=("$floor_lineno")
          continue ;;
      esac
      if [ -n "$floor_pending" ]; then
        echo "two \`# pin-watch:\` directives in a row at line $floor_lineno of $DOCKERFILE with no --with/--replace between them; the first declared no pin" >> "$errors"
        floor_pending=""
      fi
      floor_pending="$fl_marker"
      floor_pending_line="$floor_lineno"
      continue ;;
  esac
  # A comment line that is not a directive must not break the pairing: the
  # Dockerfile's pin block is full of explanatory prose, and treating any
  # comment as a separator would make a declaration unreadable the moment
  # someone wrote a note between it and its pin.
  fl_trim="${fl_raw#"${fl_raw%%[![:space:]]*}"}"
  case "$fl_trim" in '#'*) continue ;; esac
  # A directive above a `--replace` line pairs with it too (T-0710). A
  # `--replace` pushes a module FORWARD, past upstream's newest tag; that is
  # the mirror image of a floor holding one back, and it wants the same
  # acknowledgement rather than a permanent `behind`/`moved` finding nobody
  # can silence. Both T-0645 pins are of that shape — one of them is a
  # pseudo-version ahead of every tag — so without this the first thing the
  # new parsing would produce is an un-acknowledgeable weekly finding, and a
  # signal that is always on carries no information (T-0651).
  case "$fl_raw" in
    *--with*|*--replace*) ;;
    *) continue ;;
  esac
  [ -n "$floor_pending" ] || [ "${#accept_pending[@]}" -gt 0 ] || continue

  # Extract the pin on this line with the SAME normalisation the pin parser
  # uses, so a floor cannot be declared against a spelling the watch records
  # differently (`--with=`, a tab, two spaces, quotes, a replacement).
  fl_line="${fl_raw//$'\t'/ }"
  fl_flag=with
  case "$fl_line" in
    *--replace*) fl_flag=replace ;;
  esac
  fl_line="${fl_line/--replace=/--replace }"
  while case "$fl_line" in *'--replace  '*) true ;; *) false ;; esac; do
    fl_line="${fl_line/--replace  /--replace }"
  done
  fl_line="${fl_line/--replace /--with }"
  fl_line="${fl_line/--with=/--with }"
  while case "$fl_line" in *'--with  '*) true ;; *) false ;; esac; do
    fl_line="${fl_line/--with  /--with }"
  done
  fl_arg="${fl_line#*--with }"
  fl_arg="${fl_arg%% *}"
  fl_arg="${fl_arg%\\}"
  fl_arg="${fl_arg%\"}"; fl_arg="${fl_arg#\"}"
  fl_arg="${fl_arg%\'}"; fl_arg="${fl_arg#\'}"
  # Same side-selection as the pin parser, decided by the flag rather than by
  # the text, so a floor names the module the watch recorded and the
  # "floor names a pin that exists" check below cannot be defeated by the two
  # sides disagreeing about which half of `a=b@v` is the module.
  if [ "$fl_flag" = replace ]; then
    case "$fl_arg" in *=*) fl_arg="${fl_arg#*=}" ;; esac
  else
    case "$fl_arg" in *=*) fl_arg="${fl_arg%%=*}" ;; esac
  fi
  fl_mod="${fl_arg%@*}"
  fl_ver="${fl_arg##*@}"
  if [ "${#accept_pending[@]}" -gt 0 ]; then
    for ap_i in "${!accept_pending[@]}"; do
      accept_parse "${accept_pending[$ap_i]}" "${accept_pending_lines[$ap_i]}" "$fl_arg" "$fl_mod" "$fl_ver"
    done
    accept_pending=()
    accept_pending_lines=()
  fi
  [ -n "$floor_pending" ] || continue
  fl_dir="$floor_pending"
  fl_dir_line="$floor_pending_line"
  floor_pending=""
  floor_pending_line=0

  case "$fl_arg" in
    *@*) ;;
    *)
      echo "the \`# pin-watch:\` directive at line $fl_dir_line of $DOCKERFILE sits above an UNPINNED --with/--replace argument; a floor can only acknowledge a pinned version" >> "$errors"
      continue ;;
  esac

  # An unknown kind is an error rather than a skip: a future
  # `# pin-watch: something-else` must not read as "no floor declared" on a
  # box running an older copy of this script.
  #
  # TWO kinds are understood, and they say different things:
  #
  #   floor     this pin is deliberately BEHIND upstream. Reported under
  #             "Intentional floors", not counted as behind, re-arms when
  #             upstream passes `against=`.
  #   security  this pin is a SECURITY MINIMUM, asserted against the BUILT
  #             BINARY by assert-floor-versions.sh (T-0667). It says nothing
  #             about staleness, so this script records it and moves on: a
  #             `security` pin that is behind upstream is still behind, and
  #             must still produce that finding.
  #
  # `security` exists as a separate kind rather than as another `floor`
  # because the two are not the same claim and conflating them would corrupt
  # both reports. Three of this Dockerfile's four security pins (x/net, chi,
  # go-jose) are AT current upstream: marking them `floor` would file them
  # under "Intentional floors" and exempt them from the staleness check they
  # should be subject to, which is the "acknowledgement outliving its
  # reasoning" failure in a new place. Marking them `security` asserts the
  # artefact without touching staleness.
  #
  # A pin is NOT both at once, and the two directives do not stack: a floor
  # and a security minimum are different claims about the SAME pin, so this
  # script errors above ("two `# pin-watch:` directives in a row") if two
  # land on consecutive lines with no `--with`/`--replace` between them --
  # asserting the same linked version twice under two kinds would double-
  # count it in the totals. assert-floor-versions.sh takes the SECOND
  # directive and silently drops the first in that shape; the behaviours
  # disagree, so write one directive per pin rather than relying on either.
  fl_body="${fl_dir#*pin-watch:}"
  fl_body="${fl_body#"${fl_body%%[![:space:]]*}"}"
  case "$fl_body" in
    floor|floor' '*|floor$'\t'*) ;;
    security|security' '*|security$'\t'*)
      # Recorded for the report, then skipped: it is not a floor, and the
      # assertion that consumes it reads the Dockerfile itself.
      printf '%s\t%s\n' "$fl_mod" "$fl_ver" >> "$security_file"
      continue ;;
    *)
      echo "unknown \`# pin-watch:\` directive at line $fl_dir_line of $DOCKERFILE: $(clean_scalar "$fl_body") (only \`floor\` and \`security\` are understood by this version)" >> "$errors"
      continue ;;
  esac
  fl_body="${fl_body#floor}"

  # key=value, in any order. `reason=` is taken to the end of the line because
  # it is prose and the last thing a human writes; the scalars are matched
  # individually so an unparsed one is empty and fails the checks below rather
  # than swallowing the rest of the directive.
  fl_pin="$(printf '%s' "$fl_body" | grep -oE '(^|[[:space:]])pin=[^[:space:]]+' | head -1 | cut -d= -f2-)"
  fl_against="$(printf '%s' "$fl_body" | grep -oE 'against=[^[:space:]]+' | head -1 | cut -d= -f2-)"
  fl_ref="$(printf '%s' "$fl_body" | grep -oE 'ref=[^[:space:]]+' | head -1 | cut -d= -f2-)"
  fl_reason="$(printf '%s' "$fl_body" | sed -n 's/.*reason=//p')"
  # Strip a trailing line-continuation backslash a Dockerfile comment may end
  # with, and the trailing whitespace it leaves.
  fl_reason="${fl_reason%\\}"
  fl_reason="${fl_reason%"${fl_reason##*[![:space:]]}"}"
  fl_pin="$(clean_scalar "$fl_pin")"
  fl_against="$(clean_scalar "$fl_against")"
  fl_ref="$(clean_scalar "$fl_ref")"
  fl_reason="$(clean_reason "$fl_reason")"

  # `pin=` must be present AND must match the pin this directive sits above.
  # Missing is an error, not a fallback to the positional version: a silent
  # fallback is exactly the inheritance this field exists to prevent, and it
  # would make the protection depend on remembering to use the field.
  if [ -z "$fl_pin" ]; then
    echo "the \`# pin-watch: floor\` directive for \`$fl_mod\` at line $fl_dir_line of $DOCKERFILE is missing pin=; without it a re-pin would silently inherit this decision, so the floor is not honoured" >> "$errors"
    continue
  fi
  if [ "$fl_pin" != "$fl_ver" ]; then
    echo "the \`# pin-watch: floor\` directive at line $fl_dir_line of $DOCKERFILE was written for \`$fl_mod@$fl_pin\` but the pin below it is now \`$fl_ver\`; the pin moved and the acknowledgement did not follow it, so the floor is not honoured" >> "$errors"
    continue
  fi

  if [ -z "$fl_against" ] || [ -z "$fl_reason" ]; then
    echo "the \`# pin-watch: floor\` directive for \`$fl_mod\` at line $fl_dir_line of $DOCKERFILE is missing $( [ -z "$fl_against" ] && printf 'against='; [ -z "$fl_against" ] && [ -z "$fl_reason" ] && printf ' and '; [ -z "$fl_reason" ] && printf 'reason=' ); an acknowledgement without both is an exclusion, and this script does not do exclusions" >> "$errors"
    continue
  fi
  if ! printf '%s' "$fl_against" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z._-]+)?$'; then
    echo "the \`# pin-watch: floor\` directive for \`$fl_mod\` at line $fl_dir_line of $DOCKERFILE has against=$fl_against, which is not a Go version; the re-arm comparison cannot be made, so the floor is not honoured" >> "$errors"
    continue
  fi

  printf '%s\t%s\t%s\t%s\t%s\n' "$fl_mod" "$fl_ver" "$fl_against" "$fl_ref" "$fl_reason" >> "$floors_file"
done < "$DOCKERFILE"

if [ -n "$floor_pending" ]; then
  echo "the \`# pin-watch:\` directive at line $floor_pending_line of $DOCKERFILE is not followed by any --with/--replace argument; it acknowledges nothing" >> "$errors"
fi
for ap_l in "${accept_pending_lines[@]+"${accept_pending_lines[@]}"}"; do
  echo "the \`# pin-watch: accept\` directive at line $ap_l of $DOCKERFILE is not followed by any --with/--replace argument; it accepts nothing" >> "$errors"
done

# A floor must name a pin that exists, at the version it was declared for. A
# floor left behind by a re-pin is the dangerous case: the pin moved, the
# acknowledgement did not, and without this check the new version would
# inherit the old decision's silence.
while IFS=$'\t' read -r fc_mod fc_ver _fc_against _fc_ref _fc_reason; do
  [ -n "$fc_mod" ] || continue
  if ! awk -F'\t' -v m="$fc_mod" -v v="$fc_ver" '$1==m && $2==v {found=1} END{exit !found}' "$pins_file"; then
    echo "a \`# pin-watch: floor\` directive acknowledges \`$fc_mod@$fc_ver\`, but no such pin is in $DOCKERFILE; the pin moved or was removed and the acknowledgement did not follow it" >> "$errors"
  fi
done < "$floors_file"

# ---------------------------------------------------------------------------
# Untagged pins. Keyed by the --with argument so the table can say why a row
# is compared by commit rather than by version. Extend this when a pin changes
# shape; an entry that no longer matches any pin is reported, not ignored, so
# the list cannot rot into a lie.
# ---------------------------------------------------------------------------
untagged_repo() {
  case "$1" in
    github.com/caddy-dns/digitalocean)              echo "https://github.com/caddy-dns/digitalocean.git" ;;
    # caddy-crowdsec-bouncer is back on a tag (v0.15.0), so it is compared by
    # version like any other pin. Re-add it only if it ever needs a raw commit
    # again; while it is tagged, an entry here would be reported as stale.
    *) echo "" ;;
  esac
}

# A pinned version is a commit SHA or a pseudo-version, i.e. not a plain tag.
# The pseudo-version arm matches `-0.` followed by go's 14-digit UTC timestamp
# and a `-` before the revision, NOT a bare `-0.`: a legitimate prerelease tag
# such as v1.0.0-0.1 would otherwise be reported as an untagged commit pin and
# compared against git HEAD forever.
is_untagged_pin() {
  case "$1" in
    v0.0.0-*|*-0.[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-*) return 0 ;;  # pseudo-version
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*)
      # A bare hex string of 7+ chars with no dots is a commit SHA.
      case "$1" in *.*) return 1 ;; esac
      [ -z "${1//[0-9a-f]/}" ] && return 0 || return 1 ;;
  esac
  return 1
}

# ---------------------------------------------------------------------------
# Does a GitHub free-text version range plainly EXCLUDE this version?
#
# Returns 0 ("drop the row") only when the range's highest upper bound sorts
# strictly BELOW the version. Everything it cannot confidently place is KEPT,
# because a failure to understand a range must never look like the absence of
# an advisory -- a dropped row is invisible, and this is the one place in this
# script where being wrong produces a false CLEAN.
#
# This was the inline filter inside the GitHub cross-check loop and is now a
# function because the base-image and graph sweeps (trap 5) need exactly the
# same judgement, and the count-inflation guard has to be ONE implementation:
# three of Caddy's eight CVE-less advisories are bounded below the shipped
# version, and a second copy of this logic is a second chance to get that
# wrong in only one of the two reports. It decides nothing but the range
# question; the callers keep their own de-duplication and rendering.
#
# Every subtlety below is load-bearing and each was a demonstrated bug:
#
#   - THE BOUND IS THE HIGHEST ONE IN THE STRING, NOT THE LAST. `tail -1` on
#     textual order drops a row on a trailing low bound: `"<= 1.7.8, <= 1.0.0"`
#     against a 1.7.8 pin, or `"affects <= 9.9.9 and <= 1.0.0"` against 5.4.0.
#     A range listing several bounds is legal free text, and an advisory author
#     -- or anyone controlling the response -- could append a low bound to hide
#     a real finding. Taking the maximum means an extra bound can only ever
#     make the row MORE likely to be kept.
#   - A LOWER BOUND IS NOT A REASON TO IGNORE THE UPPER ONE. This test used
#     to bail out on any range whose text STARTS with `>`, which on a
#     two-sided range throws away the only bound that can settle the
#     question: `>= 2.10.0, < v2.11.2` against 2.11.9 is plainly excluded by
#     its upper bound, and the early return kept it. That is harmless on a
#     pin with few advisories; on `caddyserver/caddy`, which has 23, it
#     turned the correct answer of ZERO live advisories at 2.11.9 into NINE
#     -- the exact count-inflation this sweep carries a guard against
#     (T-0645/T-0660), produced by the guard itself. Reproduced before
#     fixing. A range with no upper bound at all is still kept: there is
#     then nothing to compare it against.
#   - AN EXCLUSIVE BOUND (`<`) EXCLUDES ITS OWN VALUE, an inclusive one
#     (`<=`) does not. Reading `< 2.11.2` as `<= 2.11.2` keeps a row for a
#     version the advisory itself says is fixed, which is the same inflation
#     one release further on. So the operator travels with its bound and the
#     equality case consults it, rather than only the number being compared.
#   - A NON-NUMERIC version (pseudo-version, SHA) cannot be compared: kept.
#   - A BOUND WITH FEWER COMPONENTS than the version names a release SERIES,
#     not a point release. Padding `<= 1.7` to 1.7.0 dropped a row whose pin
#     was v1.7.8 -- an advisory that most likely covers 1.7.x, hidden. Kept.
#   - LEADING ZEROS are stripped per component first: `sort -V` reads
#     "0005.4.0" as NEWER than "5.4.0", so a zero-padded bound that in fact
#     covers the version compared as above it and the row was dropped.
#   - COMPONENT COUNTS are reconciled before comparing: `sort -V` ranks "5.4"
#     below "5.4.0", so a bound of `<= 5.4` dropped a row whose pin was exactly
#     v5.4.0 -- the advisory covers the pin and the filter hid it.
# ---------------------------------------------------------------------------
# Is this advisory's own stated fix already in the shipped version?
#
# A SECOND, INDEPENDENT exclusion beside the range filter, and the two are
# deliberately different in kind: the range filter reads the AFFECTED range
# (free text, conservative, keeps what it cannot place), this one reads the
# advisory's own FIX. `patched_versions` naming a release at or below the
# shipped version means the image already carries the fix, whatever its range
# text happens to say.
#
# This exists because conservatism has a cost on a repo with many advisories.
# Caddy has 23 and its ranges are mostly free text: at 2.11.9 five CVE-bearing
# rows survived the range filter because their ranges are a bare "2.10.2", a
# commit hash, or "v2.4.0 and later" -- unplaceable by any parser -- while
# every one of them states a fix at or below v2.11.3. OSV, which CAN see them
# (they carry CVE ids), reports zero. Rendering five already-fixed rows is the
# count-inflation this sweep carries a guard against (T-0645/T-0660), and a
# reader who checks one and finds it fixed stops believing the rest.
#
# THE FIELD IS `patched_versions`, NOT `first_patched_version` (T-0660). The
# authoritative-looking one is frequently null -- on all five of the Caddy
# 2.11.7 advisories it is null while `patched_versions` carries the real fix --
# and reading the null one filed an available HIGH fix as an unfixable
# residual.
#
# IT CAN ONLY EVER REMOVE A ROW IT HAS POSITIVE EVIDENCE FOR. Empty, null,
# unparseable or non-numeric excludes nothing, so a missing field cannot make
# a row disappear; that direction is the false clean this file is written
# against. Only the LOWEST version in the field is used: a multi-branch fix
# ("2.11.8, 3.0.1") is only evidence for the branch the image is on, and
# taking the lowest means a stated fix can only clear a version at or above it.
patch_already_in_version() { # $1 = patched_versions text, $2 = version
  local p_txt="$1" p_ver="$2" p_lo p_n p_cmp_v p_cmp_lo
  [ -n "$p_txt" ] || return 1
  p_n="${p_ver#v}"
  case "$p_n" in *[!0-9.]*) return 1 ;; esac
  # Lowest stated fix. A fix must have all three components to be comparable:
  # "2.11" names a series and says nothing about which patch release fixed it.
  p_lo="$(printf '%s' "$p_txt" | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' \
          | sed 's/^v//' | sort -V | head -1 || true)"
  [ -n "$p_lo" ] || return 1
  p_cmp_v="$(printf '%s' "$p_n"  | sed 's/\(^\|\.\)0*\([0-9]\)/\1\2/g')"
  p_cmp_lo="$(printf '%s' "$p_lo" | sed 's/\(^\|\.\)0*\([0-9]\)/\1\2/g')"
  # Fixed at or below the shipped version -> the image has the fix.
  [ "$p_cmp_v" = "$p_cmp_lo" ] && return 0
  [ "$(printf '%s\n%s\n' "$p_cmp_v" "$p_cmp_lo" | sort -V | tail -1)" = "$p_cmp_v" ]
}

range_excludes_version() { # $1 = range text, $2 = version; 0 = plainly older
  local r_range="$1" r_ver="$2" r_hi r_op r_n r_hi_dots r_ver_dots r_cmp_v r_cmp_hi r_tok
  [ -n "$r_range" ] || return 1
  r_n="${r_ver#v}"
  case "$r_n" in *[!0-9.]*) return 1 ;; esac

  # Collect every upper bound in the string as "<op> <number>", then take the
  # HIGHEST number. `sort -V` on the number field, so the operator travels
  # with its own bound and `< 2.11.2` is never conflated with `<= 2.11.2`.
  r_tok="$(printf '%s' "$r_range" \
    | grep -oiE '<=?[[:space:]]*v?[0-9]+(\.[0-9]+)*' \
    | sed -E 's/^(<=?)[[:space:]]*v?/\1 /' \
    | sort -t' ' -k2,2V | tail -1 || true)"
  [ -n "$r_tok" ] || return 1
  r_op="${r_tok%% *}"
  r_hi="${r_tok##* }"
  [ -n "$r_hi" ] || return 1

  # A bound with FEWER components than the version names a release SERIES,
  # not a point release: keep rather than guess at the bottom of that series.
  r_hi_dots="$(printf '%s' "$r_hi" | tr -cd '.' | wc -c)"
  r_ver_dots="$(printf '%s' "$r_n" | tr -cd '.' | wc -c)"
  [ "$r_hi_dots" -ge "$r_ver_dots" ] || return 1

  r_cmp_v="$(printf '%s' "$r_n"  | sed 's/\(^\|\.\)0*\([0-9]\)/\1\2/g')"
  r_cmp_hi="$(printf '%s' "$r_hi" | sed 's/\(^\|\.\)0*\([0-9]\)/\1\2/g')"
  while [ "$(printf '%s' "$r_cmp_v" | tr -cd '.' | wc -c)" \
       -lt "$(printf '%s' "$r_cmp_hi" | tr -cd '.' | wc -c)" ]; do
    r_cmp_v="$r_cmp_v.0"
  done

  if [ "$r_cmp_v" = "$r_cmp_hi" ]; then
    # Equal to the bound: `< X` excludes X, `<= X` includes it.
    [ "$r_op" = "<" ]
    return
  fi
  # Strictly above the highest upper bound, under either operator.
  [ "$(printf '%s\n%s\n' "$r_cmp_v" "$r_cmp_hi" | sort -V | tail -1)" = "$r_cmp_v" ]
}

# ---------------------------------------------------------------------------
# Resolve a --with package path to the module path the proxy knows, by walking
# up. See trap 1 in the header: this is what keeps a 404 from silently
# excusing a pin from being checked.
# ---------------------------------------------------------------------------
proxy_get() {
  # $1 = module path, $2 = suffix (e.g. @latest). Lowercased per the proxy's
  # case-encoding rules; all pins here are already lowercase, but a future
  # module with an uppercase element would otherwise 404 confusingly.
  local lower
  lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  curl -fsS --max-time 25 --retry 2 --retry-delay 2 \
    "$PROXY/$lower/$2" 2>/dev/null
}

resolve_module() {
  # Prints "<module-path>\t<latest-json>" or nothing if nothing resolved.
  local path="$1" body
  while [ -n "$path" ] && [ "$path" != "." ]; do
    case "$path" in */*) ;; *) break ;; esac   # a bare host is not a module
    if body="$(proxy_get "$path" '@latest')" && [ -n "$body" ]; then
      printf '%s\t%s\n' "$path" "$body"
      return 0
    fi
    path="${path%/*}"
  done
  return 1
}

# ---------------------------------------------------------------------------
# Pass 1 — resolve module paths and latest versions.
# ---------------------------------------------------------------------------
# arg \t pinned \t module \t latest \t latest_time \t kind \t osv_version \t osv_commit \t note
#
# osv_commit is the upstream commit the pinned version was cut from, used for
# the GIT-range query (trap 4). It is independent of osv_version: a pin can be
# queryable by one and not the other, and the advisory column must only read
# as clean when AT LEAST ONE question was actually asked.
#
# THE ROW IS READ WITH A FIELD-COUNT ASSERTION, NOT BY FIELD POSITION. The
# note below says `note` goes last because `IFS=$'\t' read` collapses a run of
# separators rather than preserving an empty field. Adding osv_commit created a
# SECOND routinely-empty field, and `note` being last stopped protecting
# anything: for a commit pin whose upstream HEAD could not be read,
# osv_commit is empty while note is set, so the note text slid into
# osv_commit, `asked` reached 2, the advisory lookup found nothing, and the
# cell rendered the clean em dash reserved for "both questions asked and
# clean" — a false clean of exactly the kind this script exists to prevent,
# introduced by the change that was meant to remove one. Reproduced before
# fixing.
#
# Position-based reading cannot be made safe by ordering alone once more than
# one field can be empty, so the rows are now split by awk (which counts
# fields correctly) into a NUL-delimited stream with an explicit NF check, and
# a row of the wrong width becomes a malformed row rather than a shifted one.
#
# osv_version is kept separate from `pinned` on purpose: `pinned` is what the
# Dockerfile says and is what a human must read in the report, while
# osv_version is what OSV can actually range-match (see the pseudo-version
# resolution above). An empty osv_version means "no safe value to query", and
# such a row is excluded from the batch rather than queried with a version OSV
# would misinterpret.
#
# FIELD ORDER MATTERS, and the obvious order was wrong. `note` is free text
# and is usually empty; with IFS=$'\t' bash's `read` collapses a run of
# separators rather than preserving an empty field, so with `note` in the
# middle the trailing osv_version shifted into it. Every row then rendered
# "not checked" and a real advisory on x/net v0.40.0 was missed — a silent
# false clean introduced by the very change meant to prevent one. awk counts
# fields correctly, which is why rows.tsv looked right while the report was
# wrong; do not trust a glance at the TSV to prove this path. So `note`, the
# only routinely-empty field, goes LAST.
rows="$OUT_DIR/rows.tsv"
: > "$rows"

# awk emits, per row, the field count and then EACH FIELD individually, every
# item NUL-terminated. The consumers `mapfile -d ''` that stream, so an empty
# field occupies its own slot and nothing shifts.
#
# Note that `IFS=$'\t' read -r -a` does NOT solve this: word splitting
# collapses a run of separators there exactly as it does for scalar `read`, so
# an array read reproduced the same left-shift. Verified both ways before
# settling on a per-field NUL stream, which is the only form that preserves an
# empty field positionally.
row_reader() {
  # NF>0 skips a blank line. A stray trailing newline in rows.tsv would
  # otherwise be read as a 0-field row, trip the malformed branch and push the
  # whole run to verdict=error -- a spurious failure, not a real one. No
  # current writer emits a blank line; this keeps a future one from doing so.
  awk -F'\t' 'NF>0 { printf "%d%c", NF, 0; for (i = 1; i <= NF; i++) printf "%s%c", $i, 0 }' "$1"
}
if [ -n "$FIXTURE" ]; then
  [ -f "$FIXTURE" ] || die "no such fixture: $FIXTURE"
fi

while IFS=$'\t' read -r arg pinned; do
  [ -n "$arg" ] || continue

  if [ -n "$FIXTURE" ]; then
    # Offline mode for tests: the fixture supplies module/latest per arg.
    line="$(grep -P "^\Q$arg\E\t" "$FIXTURE" 2>/dev/null || grep -F "$arg	" "$FIXTURE" 2>/dev/null || true)"
    module="$(printf '%s' "$line" | cut -f2)"
    latest="$(printf '%s' "$line" | cut -f3)"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$arg" "$pinned" "${module:-$arg}" "${latest:-unknown}" "-" "tag" "$pinned" "" "" >> "$rows"
    # Optional 4th fixture column (T-1196): the OSV ids the VERSION query
    # returns for this pin, comma-separated, `-` for "asked and clean". Lets
    # the offline suites exercise advisory handling (accept directives) with
    # no network. Absent column = not asked, exactly as before.
    fx_adv="$(printf '%s' "$line" | awk -F'\t' 'NF>=4 {print $4}')"
    if [ -n "$fx_adv" ]; then
      [ "$fx_adv" = "-" ] && fx_adv=""
      printf 'v\t%s\t%s\t%s\n' "${module:-$arg}" "$pinned" "$fx_adv" >> "$OUT_DIR/osv-fixture-hits.tsv"
    fi
    continue
  fi

  if ! resolved="$(resolve_module "$arg")"; then
    echo "could not resolve any module path for '$arg' on $PROXY" >> "$errors"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$arg" "$pinned" "unresolved" "unknown" "-" "error" "" "" "proxy returned no module for this path or any parent" >> "$rows"
    continue
  fi
  module="$(clean_scalar "$(printf '%s' "$resolved" | cut -f1)")"
  latest_json="$(printf '%s' "$resolved" | cut -f2-)"
  # Sanitised at the point of read: these come straight from an HTTP body.
  latest="$(clean_scalar "$(jq -r '.Version // "unknown"' <<<"$latest_json" 2>/dev/null || echo unknown)")"
  latest_time="$(clean_scalar "$(jq -r '(.Time // "-") | .[0:10]' <<<"$latest_json" 2>/dev/null || echo -)")"
  # clean_scalar keeps a mangled value from breaking the row, but a value that
  # is not a plausible Go version should not be shown as though it were one:
  # after stripping newlines a hostile body becomes concatenated nonsense, and
  # printing that as "upstream" invites someone to act on it. Anything that is
  # not a version is treated as unknown, which feeds the error verdict.
  if ! printf '%s' "$latest" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z._-]+)?$'; then
    [ "$latest" = "unknown" ] || \
      printf "implausible version %s from %s for %s; treating as unknown\n" \
        "$latest" "$PROXY" "$arg" >> "$errors"
    latest="unknown"
  fi

  # The version sent to OSV is not always the version written in the
  # Dockerfile. OSV only range-matches a version it can PARSE as a Go
  # version; given anything else it abandons matching and returns the
  # module's entire advisory history. Measured on golang.org/x/net:
  #
  #   v0.62.0 (the real pin)                 ->  0
  #   v0.40.0 (a known-vulnerable release)   -> 18
  #   a raw 40-char commit SHA               -> 36
  #   the literal string "not-a-version"     -> 36   (identical to the SHA)
  #   the empty string                       -> 58   (everything, ever)
  #
  # So a bare SHA re-creates exactly the noise that querying WITH a version
  # is meant to eliminate, for the one pin that is a bare SHA. It is masked
  # today only because that module has no advisories at all; its first
  # advisory would make the row fire unconditionally, whether or not the
  # pinned commit is affected, and an always-firing urgent alert is an
  # ignored one.
  #
  # The module proxy will convert a commit into the canonical pseudo-version
  # (`@v/<sha>.info` -> v0.14.2-0.20260904125551-bdd7e516ec46), which OSV
  # does parse. If that conversion fails there is no safe version to send, so
  # the row is marked advisory-unknown rather than queried with a value OSV
  # will misread.
  # One `.info` fetch answers both questions, so it is done once here. The
  # endpoint returns the canonical version AND `Origin.Hash`, the upstream
  # commit the version was cut from.
  info_json="$(proxy_get "$module" "@v/${pinned}.info" 2>/dev/null || true)"

  osv_version="$pinned"
  if is_untagged_pin "$pinned" && [ "${pinned#v0.0.0-}" = "$pinned" ] \
     && [ "${pinned#*-0.}" = "$pinned" ]; then
    pv="$(clean_scalar "$(jq -r '.Version // ""' <<<"$info_json" 2>/dev/null || true)")"
    if [ -n "$pv" ]; then
      osv_version="$pv"
    else
      osv_version=""   # no safe value; excluded from the batch below
      echo "could not resolve commit '$pinned' of '$module' to a pseudo-version; the version-scoped advisory query was not possible for this pin" >> "$errors"
    fi
  fi

  # The commit for the GIT-range query (trap 4). Validated as a full 40-char
  # hex SHA before use: it is untrusted HTTP body text on its way into a JSON
  # request body, and a non-SHA value there would at best waste the query and
  # at worst be a value OSV misinterprets the way it misinterprets a
  # non-version. A short or malformed hash is treated as "no commit to ask
  # about", which feeds the unknown rendering rather than a clean dash.
  osv_commit="$(clean_scalar "$(jq -r '.Origin.Hash // ""' <<<"$info_json" 2>/dev/null || true)")"
  if [ -n "$osv_commit" ] \
     && ! printf '%s' "$osv_commit" | grep -qE '^[0-9a-f]{40}$'; then
    echo "implausible commit hash '$osv_commit' from $PROXY for '$arg'; the GIT-range advisory query was not possible for this pin" >> "$errors"
    osv_commit=""
  fi
  if [ -z "$osv_commit" ]; then
    echo "could not resolve '$pinned' of '$module' to an upstream commit; the GIT-range advisory query (which is the only one that sees package-less CVE records) was not possible for this pin" >> "$errors"
  fi

  note=""
  kind="tag"
  repo="$(untagged_repo "$arg")"
  # Key this on the PIN's shape ALONE. This test used to read
  # `is_untagged_pin "$pinned" || [ -n "$repo" ]`, which let the
  # untagged_repo() allowlist decide THAT a pin is a commit when its only job
  # is to say WHERE a commit pin's upstream lives. A module can return to a tag
  # -- the CrowdSec bouncer did, in v0.15.0 -- and with the pin tagged but
  # still listed, that `||` compared a current, tagged pin against upstream git
  # HEAD forever and reported it as "no longer at upstream HEAD".
  #
  # So a leftover entry is surfaced as a housekeeping notice rather than
  # silently forcing commit mode, and the list cannot rot. It is a notice and
  # not an error on purpose: the pin is still resolved and compared correctly,
  # so the run stays authoritative.
  if [ -n "$repo" ] && ! is_untagged_pin "$pinned"; then
    echo "\`$arg\` is in the untagged-pin allowlist but is pinned to \`$pinned\`, which is a tag; drop it from untagged_repo()" >> "$notices"
    repo=""
  fi
  if is_untagged_pin "$pinned"; then
    kind="commit"
    if [ -z "$repo" ]; then
      # clean_scalar even though the value is allowlisted below: this is the
      # one upstream scalar that used to skip it, and on the REJECTION path it
      # is echoed into $errors, so a newline in it injected attacker-chosen
      # lines into the report. That was contained only because the error
      # renderer re-prefixes every line with `- ` and because $errors is
      # tested with `-s` (which forces `error`, i.e. away from a clean
      # verdict) — both incidental properties of today's code, which is
      # precisely the condition this file's header says re-opens the bug
      # class. Sanitised at the point of read, like every other scalar.
      repo="$(clean_scalar "$(jq -r '.Origin.URL // ""' <<<"$latest_json" 2>/dev/null || true)")"
      [ -n "$repo" ] && repo="${repo}.git"
    fi
    head=""
    # This URL can come from UPSTREAM JSON (.Origin.URL), so it is untrusted
    # input on its way to a git invocation. Two concrete attacks, both tested
    # on this host:
    #
    #   - Option injection. A value starting with `-` is parsed as a git
    #     option, not a URL: `git ls-remote --upload-pack=touch /tmp/x origin`
    #     really does run `touch`. Confirmed working, so this is not
    #     hypothetical.
    #   - Transport abuse. `ext::sh -c <cmd>` makes git run a command as its
    #     transport. Current git refuses it ("transport 'ext' not allowed"),
    #     but that is a default rather than a guarantee, and `--` does not
    #     help, because the string is a URL and not an option.
    #
    # So the URL is allowlisted rather than escaped: it must be a plain https
    # URL with an ordinary path. `--` additionally ends option parsing, which
    # alone would stop the first attack but not the second. Credential prompts
    # are disabled so a hostile host cannot hang the job waiting on stdin.
    if [ -n "$repo" ] \
       && printf '%s' "$repo" | grep -qE '^https://[a-zA-Z0-9._-]+(/[A-Za-z0-9._-]+)+$' \
       && command -v git >/dev/null 2>&1; then
      head="$(clean_scalar "$(GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/true \
              git ls-remote -- "$repo" HEAD 2>/dev/null | awk 'NR==1{print $1}')")"
    elif [ -n "$repo" ]; then
      echo "refused a malformed or non-https repo URL for '$arg': $repo" >> "$errors"
    fi
    if [ -z "$head" ]; then
      note="could not read upstream HEAD"
      kind="commit-unknown"
    else
      # The pin may be a bare SHA or a pseudo-version ending in the short SHA.
      short_pin="${pinned##*-}"
      if [ "${head#"$short_pin"}" != "$head" ] || [ "${short_pin#"${head:0:12}"}" != "$short_pin" ]; then
        note="at upstream HEAD ${head:0:12}"
        latest="$pinned"      # equal: nothing to do
      else
        note="upstream HEAD is now ${head:0:12}"
        latest="commit:${head:0:12}"
      fi
    fi
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$arg" "$pinned" "$module" "$latest" "$latest_time" "$kind" "$osv_version" "$osv_commit" "$note" >> "$rows"
done < "$pins_file"

# ---------------------------------------------------------------------------
# Pass 2 — the bouncer's standing question: does a TAG now support the
# CrowdSec major this image needs? The Dockerfile pins a raw commit only
# because no tag did, and says in so many words to return to a tag once one
# exists. Checking that mechanically is the difference between a watcher and
# a reminder.
# ---------------------------------------------------------------------------
tag_now_ok=""
b_pinned_now="$(awk -F'\t' '$1 ~ /caddy-crowdsec-bouncer/ {print $2}' "$pins_file" | head -1)"
if [ -z "$FIXTURE" ] && [ -n "$b_pinned_now" ] && is_untagged_pin "$b_pinned_now"; then
  cs_floor="$(awk -F'\t' '$1 ~ /crowdsecurity\/crowdsec/ {print $2}' "$pins_file" | head -1)"
  cs_major="$(printf '%s' "${cs_floor#v}" | cut -d. -f1-2)"
  b_mod="github.com/hslatman/caddy-crowdsec-bouncer"
  b_latest="$(clean_scalar "$(proxy_get "$b_mod" '@latest' | jq -r '.Version // ""' 2>/dev/null || true)")"
  if [ -n "$b_latest" ]; then
    b_cs="$(clean_scalar "$(proxy_get "$b_mod" "@v/${b_latest}.mod" \
      | awk '/crowdsecurity\/crowdsec /{print $2; exit}' 2>/dev/null || true)")"
    if [ -n "$b_cs" ]; then
      b_major="$(printf '%s' "${b_cs#v}" | cut -d. -f1-2)"
      # Compare as versions: a tag building against >= the floor's minor is a
      # candidate for returning to a tagged pin.
      if [ -n "$cs_major" ] && [ "$(printf '%s\n%s\n' "$cs_major" "$b_major" | sort -V | tail -1)" = "$b_major" ]; then
        tag_now_ok="$b_latest builds against crowdsec $b_cs (pin floor is $cs_floor) — the Dockerfile's \"go back to a tag once one exists\" condition is satisfied"
      fi
    fi
  fi
fi

# ---------------------------------------------------------------------------
# Pass 3 — OSV, one batch, TWO questions per pin.
#
# The package+version question (trap 3) and the commit question (trap 4) are
# both asked, in the same batch, and their results are unioned per pin. Asking
# only the first is the blindness T-0634 is about; asking only the second
# would lose the curated Go advisories that have a proper package range.
#
# The keys are kept disjoint so the mapping back onto rows cannot collide:
# a version query is keyed `v<TAB>module<TAB>version`, a commit query
# `c<TAB>commit<TAB>-`. Two pins sharing a commit (same repo, different
# module paths) is legal and both rows then read the same answer, which is
# correct.
# ---------------------------------------------------------------------------
osv_out="$OUT_DIR/osv.json"
echo '{}' > "$osv_out"
osv_failed=0

if [ -z "$FIXTURE" ]; then
  # $7 (osv_version) and $8 (osv_commit), not $2 (pinned): see the rows.tsv
  # comment. A row with an empty $7 is deliberately left out of the version
  # queries — querying it would return the module's whole advisory history and
  # read as an urgent finding. A row with an empty $8 is left out of the commit
  # queries because there is no commit to ask about. A row left out of BOTH was
  # never asked at all and must not render as clean; that is enforced at
  # `adv_cell`.
  q="$( { awk -F'\t' '$3 != "unresolved" && $3 != "" && $7 != "" {printf "v\t%s\t%s\n", $3, $7}' "$rows"
         awk -F'\t' '$8 != "" {printf "c\t%s\t-\n", $8}' "$rows" ; } \
      | sort -u \
      | jq -R -s -c '{queries: [ split("\n")[] | select(length>0) | split("\t")
          | if .[0] == "c"
            then {commit: .[1]}
            else {package: {name: .[1], ecosystem: "Go"}, version: .[2]}
            end ]}')"
  if ! curl -fsS --max-time 40 --retry 2 --retry-delay 2 \
        -X POST "$OSV/v1/querybatch" \
        -H 'Content-Type: application/json' \
        -d "$q" -o "$osv_out" 2>/dev/null; then
    osv_failed=1
    echo "OSV querybatch failed; advisory status is UNKNOWN for this run" >> "$errors"
  fi
  # Keep the query alongside the response so a surprising result is auditable.
  printf '%s\n' "$q" > "$OUT_DIR/osv-query.json"
fi

# Map the batch results back onto module+version in query order.
osv_hits="$OUT_DIR/osv-hits.tsv"
: > "$osv_hits"
[ -n "$FIXTURE" ] && [ -s "$OUT_DIR/osv-fixture-hits.tsv" ] && cp "$OUT_DIR/osv-fixture-hits.tsv" "$osv_hits"
if [ "$osv_failed" -eq 0 ] && [ -z "$FIXTURE" ]; then
  # The response SHAPE is validated before it is trusted, because `paste` fails
  # silently in the dangerous direction. A 200 whose body lacks `.results` --
  # an API change, an error object, a captive portal or proxy page -- makes
  # `.results[]?` emit nothing; paste then leaves the advisory column empty for
  # every row, osv_failed stays 0, and the run reports no advisories for pins
  # it never checked. Confirmed against a body of `{"unexpected":true}`.
  #
  # OSV returns results 1:1 with queries (an empty `{}` per clean pin), so a
  # count mismatch means the mapping cannot be trusted and the whole batch is
  # discarded rather than partially believed.
  n_q="$(jq -r '.queries | length' "$OUT_DIR/osv-query.json" 2>/dev/null || echo 0)"
  n_r="$(jq -r 'if has("results") and (.results | type) == "array" then (.results | length) else -1 end' \
          "$osv_out" 2>/dev/null || echo -1)"
  if [ "$n_r" = "-1" ]; then
    osv_failed=1
    echo "OSV returned a body with no results array; advisory status is UNKNOWN for this run" >> "$errors"
  elif [ "$n_q" != "$n_r" ]; then
    osv_failed=1
    echo "OSV returned $n_r results for $n_q queries; refusing to map them, advisory status is UNKNOWN" >> "$errors"
  else
    # The key must be reconstructed in the SAME disjoint form the query was
    # built in, or a commit answer could be read as a version answer. `jq`
    # emits the discriminator from the query's own shape rather than from a
    # remembered order, so the two cannot drift apart.
    paste <(jq -r '.queries[] | if has("commit") then "c\t\(.commit)\t-"
                                else "v\t\(.package.name)\t\(.version)" end' \
              "$OUT_DIR/osv-query.json") \
          <(jq -r '.results[] | [ (.vulns // [])[].id ] | join(",")' "$osv_out") \
      > "$osv_hits" 2>/dev/null || { osv_failed=1; : > "$osv_hits"; }
    # One line per query, or the row-to-advisory mapping is off by something.
    got="$(wc -l < "$osv_hits" | tr -d ' ')"
    if [ "$got" != "$n_q" ]; then
      osv_failed=1
      : > "$osv_hits"
      echo "OSV mapping produced $got rows for $n_q queries; advisory status is UNKNOWN" >> "$errors"
    fi
  fi
fi

# ---------------------------------------------------------------------------
# Pass 4 — GitHub's advisory database, as an INDEPENDENT cross-check.
#
# This is a second opinion from a different index, not a replacement for OSV.
# GitHub keys advisories on the REPOSITORY, so it sees records whose Go module
# path is absent or wrong — the same class OSV's package query misses. On the
# chi case it lists GHSA-rqrp-8cg2-5958 with a proper `<=5.4.0` range, which
# OSV's package index does not have at all.
#
# Deliberately advisory-only, never authoritative, for three reasons:
#
#  - The ranges are human-written free text. Real values observed on one repo
#    include `<=5.4.0`, `<= 5.3.2`, `>= 5.2.1`, `>=5.2.2` and `v5.2.1`, with
#    the package named variously `github.com/go-chi/chi/v5`,
#    `https://github.com/go-chi/chi `, `go-chi/chi` and `chi`. Writing a
#    comparator for that is writing a parser for prose, and a wrong parse here
#    would either invent an advisory or excuse one.
#  - Unauthenticated calls are rate-limited to 60/hour per IP, so on a busy
#    runner this will sometimes return nothing for reasons that have nothing
#    to do with the pin.
#  - The GLOBAL `/advisories/{ghsa}` endpoint returns a body with every field
#    null when unauthenticated, which is why the repo-scoped endpoint is used
#    instead. A script that read the global endpoint would conclude "no
#    advisory" from a successful-looking 200.
#
# So a GitHub hit that OSV did not report is surfaced for a human to judge
# and reaches `attention`; it never sets `advisory` on its own, and a GitHub
# failure never downgrades an OSV finding. GH_TOKEN/GITHUB_TOKEN is used when
# present purely for rate limits.
# ---------------------------------------------------------------------------
# A RENAMED REPOSITORY ANSWERS 301, not the advisory list (T-1196). GitHub
# redirects `/repos/<old>/<name>/...` to `/repositories/<id>/...`; without
# following it the body is `{"message":"Moved Permanently"}`, which is
# correctly read as "not a list" and counted unswept -- and so one renamed
# dependency (nlnwa/whatwg-url, in the shipped graph) put `image_unswept=1`,
# verdict=error and the weekly alert on every run. Redirects are followed
# only over https, at most twice; curl sends a custom Authorization header to
# the ORIGINAL host only (no --location-trusted), so a token cannot leave
# api.github.com, and the body is still required to be a JSON array.
GH_REDIRECT_OPTS=(-L --max-redirs 2 --proto-redir "=https")

# Every published advisory of one repository, as a single JSON array, or
# nothing and a non-zero status.
#
# The endpoint returns at most 100 per page (30 when per_page is not given) and
# names the next page only in the Link header. Reading the first page alone was
# a silent false clean: corazawaf/coraza passed 100 advisories in December
# 2026, and some that cover the shipped v3.8.1, two of them rated high, were on
# page two. So a page that cannot be read, a response without headers, or a
# next link that cannot be parsed fails the whole list, and the caller counts
# the module as NOT swept.
# Only the cursor is taken from the response; the URL is always built here.
gh_advisory_list() { # $1 = owner/repo (already pattern-checked), $2... = curl auth options
  local slug="$1" hdr="$OUT_DIR/.gh-list-headers" body all='[]' after="" link next n=0
  shift
  while :; do
    n=$((n+1))
    [ "$n" -le 20 ] || return 1
    : > "$hdr"
    body="$(curl -fsS --max-time 25 -D "$hdr" "${GH_REDIRECT_OPTS[@]}" \
      -H 'Accept: application/vnd.github+json' \
      -H 'X-GitHub-Api-Version: 2022-11-28' \
      "$@" \
      "https://api.github.com/repos/$slug/security-advisories?per_page=100${after:+&after=$after}" 2>/dev/null)" \
      || return 1
    jq -e 'type == "array"' <<<"$body" >/dev/null 2>&1 || return 1
    all="$(printf '%s\n%s\n' "$all" "$body" | jq -cs 'add')" || return 1
    grep -q '^HTTP/' "$hdr" || return 1
    link="$(tr -d '\r' < "$hdr" | grep -i '^link:' | tail -n 1 || true)"
    next="$(printf '%s' "$link" | grep -oE '<[^>]*>; *rel="next"' || true)"
    if [ -z "$next" ]; then
      # No next page, unless the header names one in a form not read above.
      printf '%s' "$link" | grep -qiE 'rel *= *"?next' && return 1
      break
    fi
    after="$(printf '%s' "$next" | sed -nE 's/^<[^>]*[?&]after=([A-Za-z0-9%=_-]+)[&>].*/\1/p')"
    [ -n "$after" ] || return 1
  done
  rm -f "$hdr"
  printf '%s' "$all"
}
gh_extra="$OUT_DIR/gh-extra.tsv"
: > "$gh_extra"
gh_checked=0
gh_unavailable=""
# Which modules the cross-check actually COVERED, and which it could not reach.
#
# Why per-module and not just the `gh_checked` count: a GitHub-only row that
# vanishes between two runs is ambiguous. It means either "the advisory was
# withdrawn or its range moved past the pin" (a real all-clear) or "this
# module's request was rate-limited this time" (nothing learned). Both looked
# identical in the report -- the global caveat said the cross-check had not run
# for *every* module but never said for WHICH, so a reader could not tell a
# cleared row from an unasked one. Observed on two runs minutes apart: five chi
# rows and zero crowdsec rows, then no GitHub-only table at all (T-0664).
#
# Unauthenticated the advisory API allows 60 requests/hour/IP, so on a busy
# runner the skipped set is routinely non-empty and this is the common case,
# not an edge case. Naming both sets costs one line each and makes a missing
# row readable.
gh_covered="$OUT_DIR/gh-covered.tsv"
: > "$gh_covered"
gh_skipped="$OUT_DIR/gh-skipped.tsv"
: > "$gh_skipped"

# The skip switch is a local/test escape hatch and is set by no workflow, but
# it must not be able to produce a report that CLAIMS the cross-check ran. It
# routes through the same `gh_unavailable` path as a rate limit, so the
# all-clear sentence cannot print and the verdict reaches `attention`.
if [ -z "$FIXTURE" ] && [ "${PINWATCH_SKIP_GITHUB:-0}" = "1" ]; then
  gh_unavailable="the GitHub advisory cross-check was disabled via PINWATCH_SKIP_GITHUB, so no second index was consulted"
fi

if [ -z "$FIXTURE" ] && [ "${PINWATCH_SKIP_GITHUB:-0}" != "1" ]; then
  gh_auth=()
  gh_tok="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
  [ -n "$gh_tok" ] && gh_auth=(-H "Authorization: Bearer $gh_tok")

  # Only github.com modules have a repo-scoped endpoint to ask. The owner/repo
  # is taken from the MODULE path (already proxy-verified) and must match a
  # strict pattern before it reaches a URL.
  while IFS=$'\t' read -r g_module g_pinned g_adv; do
    [ -n "$g_module" ] || continue
    case "$g_module" in github.com/*/*) ;; *) continue ;; esac
    g_owner="$(printf '%s' "$g_module" | cut -d/ -f2)"
    g_repo="$(printf '%s' "$g_module" | cut -d/ -f3)"
    # `.` is in the character class, so the pattern alone accepts `../r` and
    # `../..`. Not reachable from a network response today — the module path
    # comes from resolve_module walking the Dockerfile argument, so forging it
    # needs commit access, and curl normalises the traversal server-side while
    # the scheme and host are literal — but a path
    # component that can climb has no business reaching a URL regardless.
    printf '%s' "$g_owner/$g_repo" | grep -qE '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' || continue
    case "$g_owner/$g_repo" in *..*) continue ;; esac

    g_body="$(gh_advisory_list "$g_owner/$g_repo" "${gh_auth[@]+"${gh_auth[@]}"}" || true)"
    # An array is the only shape that means "this is the advisory list". A
    # rate-limit or error object is a JSON object, and treating it as an empty
    # list would read as "no advisories" — the exact inversion this script
    # exists to prevent.
    if [ -z "$g_body" ] || ! jq -e 'type == "array"' <<<"$g_body" >/dev/null 2>&1; then
      [ -z "$gh_unavailable" ] && gh_unavailable="GitHub's advisory API did not return a list for at least one module (rate limit, or no token); the modules it could not reach are named below"
      printf '%s\t%s\n' "$g_module" "$g_pinned" >> "$gh_skipped"
      continue
    fi
    gh_checked=$((gh_checked+1))
    printf '%s\t%s\n' "$g_module" "$g_pinned" >> "$gh_covered"

    # Report only GHSA ids OSV did not already give us for this pin, by GHSA
    # id and by CVE alias — OSV returns CVE ids for the converted records, so
    # comparing GHSA-to-GHSA alone would re-report the chi finding as new.
    # Fields are read with `read -d` on a NUL-delimited record and split on a
    # literal marker rather than by IFS, because `IFS=$'\t' read` COLLAPSES a
    # run of separators instead of preserving an empty field — the same trap
    # documented for `note` in rows.tsv. `cve_id` is routinely null here, so
    # with tab-splitting the severity and range columns shifted left by one
    # and the table printed a version range under "severity". Observed, not
    # theoretical.
    while IFS= read -r -d '' g_rec; do
      # A record with no marker would leave every ${var#*} unchanged, so the
      # GHSA id would echo into the severity and range cells — visible
      # nonsense in a table a human is asked to judge. Skipped rather than
      # rendered; it cannot hide a finding, because a record this malformed
      # carried no usable advisory in the first place.
      case "$g_rec" in **) ;; *) continue ;; esac
      g_ghsa="${g_rec%%*}";  g_rest="${g_rec#*}"
      g_cve="${g_rest%%*}";  g_rest="${g_rest#*}"
      g_sev="${g_rest%%*}";  g_range="${g_rest#*}"
      [ -n "$g_ghsa" ] || continue

      # Already reported by OSV for this pin? Compare on the GHSA id and on
      # the CVE alias: OSV returns CVE ids for the cve-osv-conversion records,
      # so a GHSA-only comparison would re-report the very finding OSV just
      # gave us as though GitHub had found something extra.
      case ",$g_adv," in *",$g_ghsa,"*) continue ;; esac
      if [ -n "$g_cve" ]; then
        case ",$g_adv," in *",$g_cve,"*) continue ;; esac
      fi

      # Drop advisories that are plainly OLDER than the pin. GitHub's range is
      # free text, so this is a conservative TEXTUAL filter, not a comparator;
      # every subtlety is documented on `range_excludes_version` above, which
      # is shared with the base-image and graph sweeps so the count-inflation
      # guard is one implementation rather than two.
      #
      # Without any filter the cross-check reported 12 "GitHub-only" findings
      # for this Dockerfile, mostly advisories fixed long before the pinned
      # release — exactly the history noise trap 3 above exists to keep out of
      # this report, re-entering through the second index.
      range_excludes_version "$g_range" "$g_pinned" && continue

      printf '%s\t%s\t%s\t%s\t%s\n' \
        "$g_module" "$g_pinned" "$(clean_scalar "$g_ghsa")" \
        "$(clean_scalar "${g_sev:-?}")" "$(clean_scalar "${g_range:-?}")" >> "$gh_extra"
    done < <(jq -j --arg mod "$g_module" '
      # Defined at the top of the program: jq `def`s are declarations, not
      # pipeline stages, so one placed mid-pipeline after a `|` is a syntax
      # error — and inside a single-quoted shell argument that surfaces as a
      # BASH parse error pointing at the jq line, which is a confusing way to
      # learn it. See the match discussion below for what they are for.
      def pw_norm: ascii_downcase | gsub("\\s+$"; "") | sub("^https?://"; "") | sub("/+$"; "");
      def pw_is_modpath: test("^[a-z0-9.-]+\\.[a-z]{2,}(:[0-9]+)?/[^ ]+$");
      def pw_demaj: sub("/v[0-9]+$"; "");
      def pw_hasmaj: test("/v[0-9]+$");

      .[]
      | . as $a
      | (.vulnerabilities // [])[]
      # Keep only entries whose package plausibly names this module or its
      # repo; the field is free text (values seen on one repo include the full
      # module path, a bare repo URL with a trailing space, `owner/repo` and
      # just `repo`), so matching is intentionally loose and the result is
      # only ever a pointer for a human.
      #
      # BUT LOOSE ONLY WHERE IT HAS TO BE. The match is split in two by
      # whether `package.name` is itself a full module path, because a full
      # module path is not free text — it is the one spelling that can be
      # compared exactly, and comparing it loosely produced a false ADVISORY
      # on a correctly-patched pin (T-0666):
      #
      #   go-jose/go-jose publishes v3 and v4 side by side. Each of its five
      #   CVE-less advisories carries TWO vulnerability entries — v4 with
      #   `<= v4.1.6` / patched v4.1.7, and v3 with range `all` and no patch.
      #   The old repo-element arm took `.[2]` of github.com/go-jose/go-jose/v4,
      #   i.e. "go-jose", which matches a package named `.../go-jose/v3`, so
      #   the v3 rows attached to the v4 pin. The range filter below cannot
      #   drop them either: `all` carries no upper bound to compare against,
      #   and "keep what you cannot place" is the right default there. Result:
      #   a permanent verdict=advisory naming `go-jose/v4@v4.1.7` — the exact
      #   version that PATCHES all five. The one job whose output is meant to
      #   be read was crying wolf about the pin that had just been fixed,
      #   which is the alert-fatigue failure T-0651 exists to remove.
      #
      # So for a full module path the WHOLE path is compared, major-version
      # suffix included, and two different `/vN` suffixes never match. The
      # three relations that DO still match are kept deliberately, because
      # each is the same code under a different spelling:
      #
      #   - identical paths;
      #   - one side omitting `/vN` where the other carries it, which is legal
      #     only for v0/v1 and is how a pre-v2 module is named — at most one
      #     side may carry a suffix, so v3-vs-v4 is still excluded;
      #   - one path being a PACKAGE INSIDE the other. Three of the pins in
      #     this image are packages within a larger module (see trap 1), so
      #     an advisory naming `crowdsec/pkg/apiclient` against the resolved
      #     module `crowdsec` must keep matching. Dropping that containment
      #     arm was tried first and silently hid that row — a false clean on
      #     one of the two CVE floors, i.e. a worse bug than the one being
      #     fixed.
      #
      # NO APOSTROPHES IN THE COMMENTS BELOW, up to the closing quote. These
      # comments sit INSIDE a single-quoted shell argument, so one apostrophe
      # ends the jq program and bash parses the remainder of the filter as
      # shell. It surfaces as a bash syntax error pointing at a jq line, which
      # reads as a jq problem and is not one. Cost an edit cycle here.
      #
      # The free-text arm below is unchanged and still reached for every
      # other spelling. Its repo-element test is ANCHORED to a path boundary:
      # unanchored, the bare element is a substring test, and `.[2]` of
      # github.com/go-chi/chi/v5 is "chi", which matched an unrelated
      # advisory for github.com/unrelated/archive. That direction of error is
      # noise rather than a false clean, but it pushes verdict=attention and
      # a ::warning:: on records that have nothing to do with the pin, which
      # is exactly how a reader is trained to ignore the report.
      #
      # A trailing space and a `https://` prefix are normalised off both
      # sides first: `https://github.com/go-chi/chi ` is an observed real
      # value, and left alone it fails the module-path test and falls to the
      # loose arm by accident rather than by decision.
      | (.package.name // "" | pw_norm) as $pname
      | ($mod | pw_norm) as $m
      | select(
          if ($pname | pw_is_modpath) then
            ($pname == $m)
            or ((($pname | pw_demaj) == ($m | pw_demaj))
                and ((($pname | pw_hasmaj) | not) or (($m | pw_hasmaj) | not)))
            or ($pname | startswith($m + "/"))
            or ($m | startswith($pname + "/"))
          else
            ($pname | test("(^|[/ ])" + ($m | split("/") | .[2] | gsub("\\."; "\\\\.")) + "($|[/ @])"))
            or ($pname | test($m | gsub("\\."; "\\\\.")))
          end)
      | [ ($a.ghsa_id // ""), ($a.cve_id // ""), ($a.severity // ""),
          (.vulnerable_version_range // "") ]
      | join("\u001f") + "\u0000"' <<<"$g_body" 2>/dev/null)
  done < <(
    # module \t pinned \t the OSV ids already found for this pin, so the
    # de-duplication above compares against what OSV actually said rather
    # than against an empty string (which would re-report every OSV hit as
    # a GitHub-only finding).
    # Same field-count discipline as the report loop below: an empty
    # osv_version or osv_commit must not shift the remaining fields.
    mapfile -d '' -t r_toks < <(row_reader "$rows")
    r_i=0
    while [ "$r_i" -lt "${#r_toks[@]}" ]; do
      # Same field-count discipline as the report loop: an empty osv_version
      # or osv_commit must not shift the remaining fields.
      [ "${r_toks[$r_i]}" = "9" ] || break
      r_f=( "${r_toks[@]:$((r_i+1)):9}" )
      r_i=$(( r_i + 10 ))
      r_pinned="${r_f[1]-}"; r_module="${r_f[2]-}"
      r_osvver="${r_f[6]-}"; r_osvcommit="${r_f[7]-}"
      [ -n "$r_module" ] || continue
      case "$r_module" in unresolved) continue ;; esac
      r_ids=""
      if [ -s "$osv_hits" ]; then
        [ -n "$r_osvver" ] && r_ids="$(awk -F'\t' -v m="$r_module" -v v="$r_osvver" \
          '$1=="v" && $2==m && $3==v {print $4; exit}' "$osv_hits")"
        if [ -n "$r_osvcommit" ]; then
          r_c="$(awk -F'\t' -v c="$r_osvcommit" '$1=="c" && $2==c {print $4; exit}' "$osv_hits")"
          [ -n "$r_c" ] && r_ids="$r_ids,$r_c"
        fi
      fi
      printf '%s\t%s\t%s\n' "$r_module" "$r_pinned" "$r_ids"
    done | sort -u
  )
fi

# ---------------------------------------------------------------------------
# Pass 5 — THE IMAGE, not the `--with` list (trap 5, T-0669).
#
# Two inputs the `--with` extractor structurally cannot see:
#
#   base    `FROM caddy:<ver>-builder` / `-alpine` in the Dockerfile. Parsed
#           here, mapped to `caddyserver/caddy`, and swept on the repo-scoped
#           endpoint — the same endpoint pass 4 already uses, so this is a new
#           INPUT to existing code, not a new mechanism.
#   graph   every module in the built binary (`go version -m`), which is what
#           reaches the engine behind a thin wrapper pin. 235 modules on this
#           image; `corazawaf/coraza` is in it and was in nothing before.
#
# WHY THE REPO ENDPOINT AND NOT OSV. Because OSV cannot answer this question.
# Measured on the five Caddy advisories live at the 2.11.7 the image shipped:
# an OSV package+version query at that exact version returns ZERO, and each of
# the five is a 404 on OSV by GHSA id. They carry no CVE id, and T-0654 settled
# that the CVE id — not a lag — is the mechanism: a CVE-less advisory appears
# on the per-repository endpoint and nowhere else measured. So the sweep is
# GitHub-repo-scoped by necessity, and that is also why its findings reach
# `attention` rather than `advisory`: the ranges are free text, exactly as in
# pass 4, and exit 2 stays reserved for OSV's machine-checked matching
# (T-0634's deliberate divergence, kept here).
#
# ONLY A VERSION-BEARING MODULE IS SWEPT, and the rest are COUNTED, not
# dropped: a module with no comparable version cannot be range-filtered, and
# silently omitting it would make the swept count read as the graph size.
#
# The bound on cost is deliberate. One HTTP call per github.com module over
# 235 modules would exhaust an unauthenticated 60/hour budget many times over
# and take minutes, so the graph sweep is capped and reports its own
# truncation. A cap that hid its own effect would be the false-clean shape
# this whole file is written against, so an unswept remainder reads as
# unswept.
# ---------------------------------------------------------------------------
img_extra="$OUT_DIR/image-extra.tsv"
: > "$img_extra"
img_targets="$OUT_DIR/image-targets.tsv"   # module \t version \t source
: > "$img_targets"
img_swept=0
# "Could have been swept and was not" -- a budget cap, or an endpoint that did
# not answer. A defect, and the thing that alerts.
img_unswept=0
# "This index cannot answer for this module, ever" -- not on github.com, so it
# has no per-repository advisory endpoint, or no comparable semver version.
# A permanent scope limit, reported but never alerted on: 74 of this image's
# 236 graph modules are in this class, so counting them as unswept would make
# that counter permanently non-zero and therefore unreadable.
img_out_of_scope=0
img_graph_state="not-run"
img_graph_total=0
img_graph_seen=0
img_unavailable=""
# --- caddyui's own module set (T-0676) ------------------------------------
# Tracked separately from the image counters on purpose. The image sweep
# answers "what does the published Caddy image contain"; this answers "what
# does the caddyui server link". Folding them into one counter would let a
# clean image hide a vulnerable server, and the report has to be able to say
# which of the two was swept.
gomod_state="not-run"
gomod_total=0
gomod_seen=0
gomod_source=""
gomod_unswept=0
gomod_out_of_scope=0
# Derived from the available GitHub budget, not fixed. A token lifts the
# advisory API from 60 requests/hour/IP to 5000, and this image's graph has
# ~162 sweepable modules: one number cannot serve both. A fixed 60 left >=102
# modules unswept on EVERY authenticated run, which turned `image_unswept`
# into an always-on signal -- the alert fatigue this report had already had
# removed once (T-0651) -- and made "an unswept component is not a clean
# component" vacuous by applying it to two thirds of the graph by design.
#
# Unauthenticated, the cap is real and the remainder is honestly reported as
# unswept. PINWATCH_GRAPH_CAP overrides either way, which is how the tests
# drive the named-targets-only path.
if [ -n "${PINWATCH_GRAPH_CAP:-}" ]; then
  GRAPH_SWEEP_CAP="$PINWATCH_GRAPH_CAP"
elif [ -n "${GH_TOKEN:-${GITHUB_TOKEN:-}}" ]; then
  GRAPH_SWEEP_CAP=400
else
  GRAPH_SWEEP_CAP=40
fi

# --- the base image -------------------------------------------------------
# Both FROM lines are read and reconciled. They are the same version today and
# the Dockerfile's own comments assume so, but a bump that moved only one of
# them would ship a binary built against one Caddy and a runtime image from
# another, and that must be a loud finding rather than a coin toss over which
# line the parser happened to read first.
base_builder="$(clean_scalar "$(sed -n 's/^FROM .*[[:space:]]caddy:\([0-9][^[:space:]]*\)-builder[[:space:]].*$/\1/p' \
  "$DOCKERFILE" | head -1)")"
base_runtime="$(clean_scalar "$(sed -n 's/^FROM[[:space:]]\+caddy:\([0-9][^[:space:]]*\)-alpine[[:space:]]*$/\1/p' \
  "$DOCKERFILE" | head -1)")"
if [ -z "$base_builder" ] && [ -z "$base_runtime" ]; then
  # The core of the image being unswept is the exact gap T-0669 closed, so a
  # parser that can no longer find it is an error, not a silent skip.
  echo "could not parse a \`FROM caddy:<version>-*\` base image out of $DOCKERFILE; the base image is the core of this image and was NOT swept for advisories" >> "$errors"
else
  if [ -n "$base_builder" ] && [ -n "$base_runtime" ] \
     && [ "$base_builder" != "$base_runtime" ]; then
    echo "the builder base is \`caddy:$base_builder\` but the runtime base is \`caddy:$base_runtime\`; the binary and the image it ships in are built on different Caddy versions" >> "$errors"
  fi
  printf '%s\t%s\t%s\n' "github.com/caddyserver/caddy" \
    "${base_builder:-$base_runtime}" "base image" >> "$img_targets"
fi

# --- --also targets -------------------------------------------------------
for t in $EXTRA_TARGETS; do
  case "$t" in
    *@*) printf '%s\t%s\t%s\n' "${t%@*}" "${t##*@}" "--also" >> "$img_targets" ;;
    *) die "--also expects module@version, got: $t" ;;
  esac
done

# --- caddyui's own go.mod / module graph (T-0676) -------------------------
# THE GAP THIS CLOSES. Dependabot's `gomod` ecosystem is configured here and
# does work: 19 Go advisories have been raised against this repo and all were
# fixed, including one against an indirect dependency. But it keys on GitHub's
# GLOBAL advisory index, and that index omits CVE-less advisories. Measured on
# this exact module set: the global `/advisories?ecosystem=go` endpoint returns
# 6 advisories for go-jose/v4 and EVERY ONE carries a CVE id, while the
# repo-scoped endpoint carries six more that carry none, five of which covered
# the 4.1.6 that go.mod pinned. OSV agrees with the global index (zero at
# 4.1.6; all five a 404 by id), and so does govulncheck. So the per-repository
# endpoint is not a nicety here, it is the only index that answers at all.
#
# WHY `go list -m all` AND NOT THE require BLOCK. go.mod's require block is
# the declared set; `go list -m all` is the selected build list including the
# transitive graph, which is where go-jose actually sat (an `// indirect`
# entry reached through go-oidc). Parsing go.mod is the FALLBACK, used only
# when the toolchain is unavailable, and it says which route it took — a
# narrower input must not be reported as the wider one.
if [ -n "$GOMOD" ] && [ -z "$FIXTURE" ]; then
  gomod_path="$GOMOD"
  [ "$GOMOD" = "auto" ] && gomod_path="$(cd "$(dirname "$0")/.." 2>/dev/null && pwd)/go.mod"

  if [ ! -f "$gomod_path" ]; then
    gomod_state="error"
    echo "--gomod '$(clean_scalar "$gomod_path")' does not exist; caddyui's own module set was NOT swept for advisories" >> "$errors"
  else
    gomod_list="$OUT_DIR/gomod-modules.txt"
    : > "$gomod_list"
    # `go list -m all` must run in the module's own directory, and it can fail
    # for ordinary reasons (no network for a missing dependency, a broken
    # replace). A failure falls back to go.mod rather than aborting, but the
    # fallback is NAMED in the report so nobody reads the narrower input as
    # the full graph.
    if command -v go >/dev/null 2>&1 \
       && ( cd "$(dirname "$gomod_path")" && go list -m all 2>/dev/null ) > "$gomod_list.raw" \
       && [ -s "$gomod_list.raw" ]; then
      gomod_source="go list -m all"
      # The PACKAGES the build links, for advisory attribution (T-0889): a
      # package named below a go.mod module only counts when it is linked.
      # A failure leaves no file, and the sweep then keeps the older,
      # conservative match -- a false positive, never a false clean.
      ( cd "$(dirname "$gomod_path")" && go list -deps ./... 2>/dev/null ) \
        > "$OUT_DIR/gomod-packages.txt" || rm -f "$OUT_DIR/gomod-packages.txt"
      # Field 1 is the module path, field 2 the selected version. A `=>`
      # replacement line is excluded from version comparison for the same
      # reason the binary graph excludes it: the version describes upstream,
      # not the code that gets built.
      awk 'NF>=2 && $0 !~ /=>/ { print $1 "\t" $2 }' "$gomod_list.raw" > "$gomod_list"
    else
      gomod_source="go.mod require block (go list unavailable; TRANSITIVE GRAPH NOT INCLUDED)"
      # Both the single-line and the block `require` forms, direct and
      # `// indirect`. The main `module` line is deliberately not a target.
      awk '
        /^require[[:space:]]+\(/ { inblock=1; next }
        inblock && /^\)/         { inblock=0; next }
        inblock && NF>=2 && $1 !~ /^\/\// { print $1 "\t" $2; next }
        /^require[[:space:]]+[^(]/ && NF>=3 { print $2 "\t" $3 }
      ' "$gomod_path" > "$gomod_list"
    fi
    rm -f "$gomod_list.raw"

    if [ ! -s "$gomod_list" ]; then
      gomod_state="error"
      echo "read no modules out of '$(clean_scalar "$gomod_path")'; caddyui's own module set was NOT swept" >> "$errors"
    else
      gomod_state="ok"
      gomod_total="$(wc -l < "$gomod_list" | tr -d ' ')"
      # Same two-part filter as the binary graph, and the same split between
      # "out of scope forever" and "unswept": only a github.com path has a
      # per-repository endpoint, and only a plain semver version can be
      # range-compared.
      awk -F'\t' '$1 ~ /^github\.com\// && $2 ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ \
           { printf "%s\t%s\tgo.mod\n", $1, $2 }' "$gomod_list" >> "$img_targets"
      gomod_out_of_scope=$(awk -F'\t' '
        !($1 ~ /^github\.com\// && $2 ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/) {n++}
        END{print n+0}' "$gomod_list")
    fi
  fi
fi

# --- the built binary's module graph --------------------------------------
# `image:<ref>` extracts the binary from a built image. `docker create` +
# `docker cp` rather than `docker run`: the published image is distroless with
# no shell, so there is nothing to exec, and it has no `--version` flag either
# (passing one boots the server). A missing docker or a failed extraction is
# reported as the graph not having been read.
if [ -n "$BINARY" ] && [ -z "$FIXTURE" ]; then
  bin_path="$BINARY"
  case "$BINARY" in
    image:*)
      img_ref="${BINARY#image:}"
      bin_path=""
      if ! command -v docker >/dev/null 2>&1; then
        img_graph_state="error"
        echo "--binary names a container image but docker is not available; the module graph was NOT swept" >> "$errors"
      else
        bin_cid="$(docker create "$img_ref" 2>/dev/null || true)"
        if [ -n "$bin_cid" ]; then
          if docker cp "$bin_cid:/usr/bin/caddy" "$OUT_DIR/caddy-bin" >/dev/null 2>&1; then
            bin_path="$OUT_DIR/caddy-bin"
          fi
          docker rm -f "$bin_cid" >/dev/null 2>&1 || true
        fi
        if [ -z "$bin_path" ]; then
          img_graph_state="error"
          echo "could not extract /usr/bin/caddy from image '$(clean_scalar "$img_ref")'; the module graph was NOT swept" >> "$errors"
        fi
      fi ;;
  esac

  if [ -n "$bin_path" ]; then
    if [ ! -f "$bin_path" ]; then
      img_graph_state="error"
      echo "--binary '$(clean_scalar "$bin_path")' does not exist; the module graph was NOT swept" >> "$errors"
    elif ! command -v go >/dev/null 2>&1; then
      img_graph_state="error"
      echo "go is not available, so \`go version -m\` could not read the module graph; the graph was NOT swept" >> "$errors"
    else
      # `mod` is the main module, `dep` the dependencies; both ship code.
      # `=>` lines are REPLACEMENTS and are deliberately excluded from the
      # version comparison and counted as unswept instead: the version on a
      # replaced module describes upstream, not the code in the binary, which
      # is the same reason pass 1 reports a `--with` local replacement rather
      # than comparing it.
      graph_raw="$OUT_DIR/module-graph.txt"
      if ! go version -m "$bin_path" > "$graph_raw" 2>/dev/null \
         || ! grep -qE '^[[:space:]]*(dep|mod)[[:space:]]' "$graph_raw"; then
        img_graph_state="error"
        echo "\`go version -m\` read no module graph out of '$(clean_scalar "$bin_path")' (not a Go binary, or stripped of build info); the graph was NOT swept" >> "$errors"
      else
        img_graph_state="ok"
        # The PACKAGES the binary links, for advisory attribution rule 2 on
        # graph rows (T-0951). `go list -deps` needs a module checkout, which
        # an image does not have, and `go version -m` names modules, not
        # packages. The runtime function table (pclntab) is NOT removed by
        # `-s -w` and spells every linked function as `<pkg path>.<name>`, so
        # the package set is read from there. Names are packed back to back,
        # so a newline is put before every `github.com/` first: without it
        # `.../service/sso` glued onto the next name and was lost, which would
        # be a false clean for a package the binary does link. Only github.com
        # packages are kept -- the only ones the sweep below asks about.
        # Empty result -> no file -> rule 2 is skipped for graph rows (the
        # old, conservative behaviour), never "nothing is linked".
        LC_ALL=C grep -aoE 'github\.com/[A-Za-z0-9_.~/-]+' "$bin_path" 2>/dev/null \
          | LC_ALL=C sed 's#\(.\)github\.com/#\1\ngithub.com/#g' \
          | LC_ALL=C grep -E '^github\.com/[^/]+/[^/]+.*/[^./]+\.[A-Za-z_(*]|^github\.com/[^/]+/[^/.]+\.[A-Za-z_(*]' \
          | LC_ALL=C sed -E 's#^(.*/[^./]+)\..*#\1#' \
          | LC_ALL=C sort -u > "$OUT_DIR/binary-packages.txt" 2>/dev/null
        [ -s "$OUT_DIR/binary-packages.txt" ] || rm -f "$OUT_DIR/binary-packages.txt"
        img_graph_total="$(awk '$1=="dep"||$1=="mod"{n++} END{print n+0}' "$graph_raw")"
        # Only github.com modules have a repo-scoped endpoint to ask, and only
        # a plain semver version can be range-compared. Everything else is
        # counted as unswept below rather than quietly skipped.
        #
        # A module REPLACED BY A LOCAL PATH is excluded (T-1196). It is built
        # from this repository's own tree (`dep <mod> v0.0.0` followed by
        # `=> /src/... (devel)`), so `v0.0.0` is a placeholder rather than a
        # version, and asking its repository's endpoint answers for the CaddyUI
        # APP: guardedtransport (T-1035) lives in X4Applegate/caddyui, and
        # every one of that repo's 17 app advisories matched `v0.0.0` and
        # reached `image_findings` -- an issue every week about advisories the
        # report's own "In-tree modules" paragraph says do not describe this
        # binary. Its DEPENDENCIES are separate graph rows and are still swept.
        # Recorded in intree-graph.txt and checked below against the in-tree
        # list, so this cannot quietly widen into "skip anything replaced".
        awk -F'\t' '
            { k=1; if ($1=="") k=2; typ=$k; mod=$(k+1); ver=$(k+2) }
            typ=="=>" && held!="" && mod ~ /^[\/.]/ { print held }
            { held = ((typ=="dep"||typ=="mod") ? mod : "") }' "$graph_raw" \
          | sort -u > "$OUT_DIR/intree-graph.txt"
        # A module replaced by ANOTHER RELEASE is swept at the version that is
        # LINKED, which is the `=>` row, not the requirement on the `dep` row
        # above it. Reading the requirement was wrong in both directions: a
        # `--replace` that lifts a module past an advisory was still reported
        # at the old version (grpc-gateway/v2 v2.34.0 => v2.35.0), and one
        # whose requirement is a pseudo-version was dropped by the semver
        # filter and never swept (smallstep/certificates). A local-path
        # replacement keeps its `dep` row, which the in-tree list above skips.
        graph_linked="$OUT_DIR/module-graph-linked.tsv"
        awk -F'\t' '
            function flush() { if (hm != "") printf "%s\t%s\t%s\n", ht, hm, hv; hm="" }
            { k=1; if ($1=="") k=2; typ=$k; mod=$(k+1); ver=$(k+2) }
            typ=="=>" { if (hm != "" && mod !~ /^[\/.]/ && ver ~ /^v[0-9]/) { hm=mod; hv=ver }; flush(); next }
            { flush() }
            typ=="dep"||typ=="mod" { ht=typ; hm=mod; hv=ver }
            END { flush() }' "$graph_raw" > "$graph_linked"
        # FILENAME, not NR==FNR: with an EMPTY skip list (every binary
        # without an in-tree module) NR==FNR holds for the whole graph, which
        # would read every graph row as a skip entry and sweep nothing.
        awk -F'\t' 'FILENAME == ARGV[1] { skip[$1]=1; next }
             { k=1; if ($1=="") k=2; typ=$k; mod=$(k+1); ver=$(k+2) }
             (typ=="dep"||typ=="mod") && !(mod in skip) && mod ~ /^github\.com\// && ver ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ \
             { printf "%s\t%s\tmodule graph\n", mod, ver }' \
          "$OUT_DIR/intree-graph.txt" "$graph_linked" >> "$img_targets"
        # The OWASP Core Rule Set is embedded through a Go module of another
        # repository (corazawaf/coraza-coreruleset, same version numbers), and
        # its advisories are filed under coreruleset/coreruleset. Asking only
        # the module's own repository read CRS 4.31.0 clean while ten covered
        # it, one of them critical. So the rule set's repository is asked too.
        awk -F'\t' '$2 ~ /^github\.com\/corazawaf\/coraza-coreruleset(\/crs)?\/v4$/ && $3 ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ \
             { printf "github.com/coreruleset/coreruleset\t%s\tmodule graph\n", $3 }' \
          "$graph_linked" >> "$img_targets"
        # A locally-replaced module that is NOT a declared in-tree `--with`
        # is not excused: it is reported as an error rather than skipped.
        while IFS= read -r ig_mod; do
          [ -n "$ig_mod" ] || continue
          if ! awk -F'\t' -v m="$ig_mod" '$1==m {f=1} END{exit !f}' "$intree_file"; then
            echo "the built binary replaces \`$ig_mod\` with a local path, but $DOCKERFILE declares no such in-tree --with; it was NOT swept" >> "$errors"
          fi
        done < "$OUT_DIR/intree-graph.txt"
        # Everything the filter above dropped is OUT OF SCOPE, not unswept:
        # a module not on github.com has no per-repository advisory endpoint,
        # and one without a plain semver version cannot be range-compared.
        # Counted rather than dropped silently, so the report can say how much
        # of the graph this index structurally cannot answer for -- but kept
        # out of `img_unswept`, which must mean "a defect" to stay readable.
        img_out_of_scope=$(( img_out_of_scope + $(awk '
          ($1=="dep"||$1=="mod") && !($2 ~ /^github\.com\// && $3 ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/) {n++}
          END{print n+0}' "$graph_linked") ))
        # A flat module<TAB>version index for the `linked` column (T-0752).
        #
        # Deliberately built from a WIDER filter than the advisory sweep just
        # above: that one keeps only github.com modules at plain semver,
        # because those are the only ones with a per-repository endpoint to
        # ask. The `linked` column asks nothing -- it only states what the
        # artefact contains -- so restricting it the same way would print
        # not-linked for `golang.org/x/net`, a pin that IS linked and is one
        # of the four security floors. Pseudo-versions are kept for the same
        # reason (caddy-dns/digitalocean is pinned to one).
        #
        # Two classes of row are EXCLUDED, both because they would print a
        # string that is not a linked version:
        #
        #   The REQUIREMENT row of a REPLACED module. `go version -m` does
        #   NOT put `=>` on the same row as the module it replaces: it prints
        #   the requirement as its own `dep` row (no hash) and the
        #   replacement on the NEXT row, measured on the published image:
        #
        #     dep  github.com/smallstep/certificates  v0.30.2
        #     =>   github.com/smallstep/certificates  v0.30.3-0.2026...  h1:...
        #
        #   The first row's version is what go.mod ASKED for; the code in the
        #   binary is the second row's. An earlier version of this filter
        #   tested for `=>` in a fourth field of the SAME row, which never
        #   occurs, so it indexed the requirement version: both `--replace`
        #   pins rendered "(**lowered**)" on every run (certificates against
        #   its own v0.30.2 requirement, crypto against the v0.92.0 that
        #   go.mod still asks for after the pin moved to v0.92.1). So the row
        #   is held until the next one is read, and a `=>` row that follows it
        #   SUPPLIES the version. A replacement without a version (a local
        #   path) indexes nothing, because no linked version can be named.
        #
        #   NON-VERSION values. The main module of a locally built binary is
        #   `mod <name> (devel)`, observed on this very image as
        #   `mod caddy (devel)`. A pin walking up to it would render
        #   `linked (devel)`, which reads as a version and is not one. Only
        #   values starting `v` and a digit are admitted.
        #
        # Fields are split on TAB, not whitespace: `go version -m` emits a
        # leading tab and tab separators, and the default FS would make the
        # row's own indentation significant.
        graph_index="$OUT_DIR/module-index.tsv"
        awk -F'\t' '
            function flush() {
              if (held_mod != "" && held_ver ~ /^v[0-9]/)
                printf "%s\t%s\n", held_mod, held_ver
              held_mod = ""; held_ver = ""
            }
            {
              # Re-index past the leading empty field the leading tab creates.
              k=1; if ($1=="") k=2
              typ=$k; mod=$(k+1); ver=$(k+2)
              if (typ == "=>") {
                # The replacement of the row held above: its version is the
                # linked one. Versionless (local path) -> index nothing.
                if (held_mod != "") held_ver = ver
                flush(); next
              }
              flush()
              if ((typ=="dep" || typ=="mod") && mod != "") {
                held_mod = mod; held_ver = ver
              }
            }
            END { flush() }' "$graph_raw" \
          | sort -u > "$graph_index"
      fi
    fi
  fi
elif [ -z "$FIXTURE" ]; then
  img_unavailable="no built binary was supplied (\`--binary\`), so the image's module graph was not swept; only the base image and the \`--with\` pins above were checked"
fi

# --- sweep the collected targets -----------------------------------------
# Sorted and de-duplicated: the graph legitimately contains a module that is
# also a `--with` pin, and a module can appear under two major-version paths.
# A target already covered by the pin table is swept anyway — pass 4 asks the
# same endpoint for it, and the de-duplication at the end of this loop drops
# the repeat by GHSA id rather than by trusting the two passes to agree.
if [ -s "$img_targets" ] && [ -z "$FIXTURE" ] && [ "${PINWATCH_SKIP_GITHUB:-0}" != "1" ]; then
  # Sorted and de-duplicated, then ORDERED BY PRIORITY: the base image and any
  # explicit `--also` target are swept BEFORE the graph bulk.
  #
  # This ordering is load-bearing, not cosmetic. With a plain `sort -u` the
  # targets came out alphabetically, so a 236-module graph spent the whole
  # unauthenticated 60/hour GitHub budget on modules beginning a-c and never
  # reached `caddyserver` -- the base image, the single component this sweep
  # exists to cover, unswept on a run that named it explicitly. Measured
  # before fixing: 27 swept, 137 unswept, and the acceptance fixture reporting
  # 0 of its 5 advisories. The run did not read clean (the remainder is
  # counted and reaches `error`), so this was a priority bug and not a false
  # clean -- but a sweep whose most important target is the one it drops is
  # not much better. Rate limiting is normal here, so what gets dropped must
  # be the least important thing, by construction.
  # go.mod rows sort WITH the named targets (class 0), not with the graph
  # bulk: caddyui's own dependency set is a named request and is small (57
  # modules, 20 unique github.com repos — measured, not estimated), so it is
  # never the thing a budget cap drops. Dropping it is precisely the gap this
  # input exists to close, so letting the cap re-open it would be circular.
  sort -u "$img_targets" \
    | awk -F'\t' '{ print ($3 == "module graph" ? 1 : 0) "\t" $0 }' \
    | sort -s -k1,1n | cut -f2- > "$img_targets.sorted" \
    && mv "$img_targets.sorted" "$img_targets"

  # OWNERSHIP INPUTS FOR THE MATCHER (T-0889). One GitHub repository can hold
  # many Go modules: aws/aws-sdk-go-v2 holds ~400, every `service/*` its own
  # module. The per-repository endpoint returns all of their advisories, and
  # the package-containment arm below read `.../aws-sdk-go-v2/service/rds` as
  # a package INSIDE the root module -- on PR #194 that hung two findings on
  # `aws-sdk-go-v2 v1.48.0`, one with a range (`< v1.108.8`) that is an rds
  # version the root module has never had. Two narrowings, attribution only:
  #   1. a package belongs to the LONGEST swept module containing it, so a
  #      route53 row is judged against the route53 pin, never the root;
  #   2. a package below the pinned module counts only if the build links
  #      it: for go.mod rows per `go list -deps ./...`, for image module-graph
  #      rows per the binary's own function table (T-0951). No list, no
  #      rule 2.
  # Exact module matches are untouched, so the CVE-less per-repository
  # coverage (GHSA-4v5x-9mc8-gr98 on go-sql-driver/mysql) is unchanged.
  # Pinned by scripts/test-pinned-module-attribution.sh.
  i_owners="$(cut -f1 "$img_targets" | sort -u)"
  i_linked=""
  [ -s "$OUT_DIR/gomod-packages.txt" ] && i_linked="$(cat "$OUT_DIR/gomod-packages.txt")"
  i_binlinked=""
  [ -s "$OUT_DIR/binary-packages.txt" ] && i_binlinked="$(cat "$OUT_DIR/binary-packages.txt")"

  i_gh_auth=()
  i_gh_tok="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
  [ -n "$i_gh_tok" ] && i_gh_auth=(-H "Authorization: Bearer $i_gh_tok")

  while IFS=$'\t' read -r i_mod i_ver i_src; do
    [ -n "$i_mod" ] && [ -n "$i_ver" ] || continue
    # The base-image row is swept unconditionally; graph rows are capped.
    # The cap exists to bound the GRAPH, which is 235 modules. The base image
    # and an explicit `--also` target are named requests, not graph bulk, so
    # they are never capped -- capping an `--also` made the acceptance fixture
    # report zero findings for a version with five, which is the shape of
    # false clean this file is written against.
    if [ "$i_src" = "module graph" ] && [ "$img_graph_seen" -ge "$GRAPH_SWEEP_CAP" ]; then
      img_unswept=$((img_unswept+1))
      continue
    fi
    # Not a github.com path with a usable owner/repo: there is no
    # per-repository advisory endpoint for it, which is a permanent scope
    # limit rather than a sweep that failed. See img_out_of_scope.
    case "$i_mod" in
      github.com/*/*) ;;
      *) img_out_of_scope=$((img_out_of_scope+1)); continue ;;
    esac
    i_owner="$(printf '%s' "$i_mod" | cut -d/ -f2)"
    i_repo="$(printf '%s' "$i_mod" | cut -d/ -f3)"
    printf '%s' "$i_owner/$i_repo" | grep -qE '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' \
      || { img_out_of_scope=$((img_out_of_scope+1)); continue; }
    case "$i_owner/$i_repo" in *..*) img_out_of_scope=$((img_out_of_scope+1)); continue ;; esac

    i_body="$(gh_advisory_list "$i_owner/$i_repo" "${i_gh_auth[@]+"${i_gh_auth[@]}"}" || true)"
    # An array is the only shape that means "this is the advisory list". A
    # rate-limit or error object is a JSON object, and reading it as an empty
    # list would say "no advisories" — the inversion this file exists against.
    if [ -z "$i_body" ] || ! jq -e 'type == "array"' <<<"$i_body" >/dev/null 2>&1; then
      img_unswept=$((img_unswept+1))
      # A go.mod module that could not be asked about is counted on its OWN
      # unswept tally too. Without this, an exhausted rate limit would leave
      # `gomod=ok` with zero findings — "asked and clean" — for a module set
      # nothing actually answered for. That is the exact false clean this
      # input was added to remove, so it must not be reintroduced by the
      # failure path.
      [ "$i_src" = "go.mod" ] && gomod_unswept=$((gomod_unswept+1))
      [ -z "$img_unavailable" ] && img_unavailable="GitHub's advisory API did not return a list for at least one module of the image (rate limit, or no token), so the image sweep is incomplete"
      continue
    fi
    img_swept=$((img_swept+1))
    [ "$i_src" = "module graph" ] && img_graph_seen=$((img_graph_seen+1))
    [ "$i_src" = "go.mod" ] && gomod_seen=$((gomod_seen+1))

    i_uselinked=0; i_lkset=""
    if [ "$i_src" = "go.mod" ] && [ -n "$i_linked" ]; then
      i_uselinked=1; i_lkset="$i_linked"
    elif [ "$i_src" = "module graph" ] && [ -n "$i_binlinked" ]; then
      i_uselinked=1; i_lkset="$i_binlinked"
    fi
    while IFS= read -r -d '' i_rec; do
      case "$i_rec" in *$'\037'*) ;; *) continue ;; esac
      i_ghsa="${i_rec%%$'\037'*}";  i_rest="${i_rec#*$'\037'}"
      i_cve="${i_rest%%$'\037'*}";  i_rest="${i_rest#*$'\037'}"
      i_sev="${i_rest%%$'\037'*}";  i_rest="${i_rest#*$'\037'}"
      i_range="${i_rest%%$'\037'*}"; i_patched="${i_rest#*$'\037'}"
      [ -n "$i_ghsa" ] || continue

      # THE COUNT-INFLATION GUARD (item 3, T-0645/T-0660). Three of Caddy's
      # eight CVE-less advisories are bounded strictly below the shipped
      # version and do not apply. Reporting eight where five apply is as wrong
      # as reporting zero: a reader who checks one row, finds it already fixed,
      # and stops believing the rest is the failure this guard prevents. Same
      # shared filter as pass 4, so the two reports cannot disagree.
      range_excludes_version "$i_range" "$i_ver" && continue
      # The advisory's own stated fix is already in this version. Independent
      # of the range text, and the only exclusion that can place a range no
      # parser can read -- which on this repo is five of the rows the range
      # filter conservatively keeps. See `patch_already_in_version`.
      patch_already_in_version "$i_patched" "$i_ver" && continue

      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$i_mod" "$i_ver" "$(clean_scalar "$i_ghsa")" \
        "$(clean_scalar "${i_cve:-—}")" "$(clean_scalar "${i_sev:-?}")" \
        "$(clean_scalar "${i_range:-?}")" "$(clean_scalar "${i_patched:-—}")" >> "$img_extra"
    done < <(jq -j --arg mod "$i_mod" --arg owners "$i_owners" \
                 --arg linked "$i_lkset" --arg uselinked "$i_uselinked" '
      def pw_norm: ascii_downcase | gsub("\\s+$"; "") | sub("^https?://"; "") | sub("/+$"; "");
      def pw_is_modpath: test("^[a-z0-9.-]+\\.[a-z]{2,}(:[0-9]+)?/[^ ]+$");
      def pw_demaj: sub("/v[0-9]+$"; "");
      def pw_hasmaj: test("/v[0-9]+$");
      def pw_lines: split("\n") | map(pw_norm) | map(select(length > 0));

      ($owners | pw_lines) as $own
      | ($linked | pw_lines) as $lk
      | .[]
      | . as $a
      | (.vulnerabilities // [])[]
      # The SAME matching discipline as pass 4, and for the same reason
      # (T-0666): a full module path is the one spelling that can be compared
      # exactly, and comparing it loosely attached go-jose v3 rows to a v4 pin
      # and reported the version that PATCHES all five as vulnerable. Two
      # different /vN suffixes never match. The containment arm is kept so an
      # advisory naming a package inside a module still matches the module.
      #
      # NO APOSTROPHES IN THESE COMMENTS: they sit inside a single-quoted
      # shell argument, so one apostrophe ends the jq program and bash parses
      # the rest as shell, surfacing as a bash error pointing at a jq line.
      | (.package.name // "" | pw_norm) as $pname
      | ($mod | pw_norm) as $m
      | select(
          # That repository holds one product, named "coreruleset" or
          # "OWASP CRS" in its advisories: every row in it counts.
          if ($m == "github.com/coreruleset/coreruleset") then true
          elif ($pname | pw_is_modpath) then
            ($pname == $m)
            or ((($pname | pw_demaj) == ($m | pw_demaj))
                and ((($pname | pw_hasmaj) | not) or (($m | pw_hasmaj) | not)))
            or (($pname | startswith($m + "/"))
                # rule 1 (T-0889): a longer swept module owns this path
                and ([ $own[] | select(length > ($m | length))
                       | select(. as $k | ($pname == $k) or ($pname | startswith($k + "/"))) ]
                     | length == 0)
                # rule 2 (T-0889, T-0951): the package must be linked
                and (($uselinked != "1")
                     or ([ $lk[] | select(. as $q | ($q == $pname) or ($q | startswith($pname + "/"))) ]
                         | length > 0)))
            or ($m | startswith($pname + "/"))
          else
            ($pname | test("(^|[/ ])" + ($m | split("/") | .[2] | gsub("\\."; "\\\\.")) + "($|[/ @])"))
            or ($pname | test($m | gsub("\\."; "\\\\.")))
          end)
      # `patched_versions`, NOT `first_patched_version` (T-0660). The
      # authoritative-looking field is frequently null: on all five Caddy
      # 2.11.7 advisories `first_patched_version` is null while
      # `patched_versions` carries the real fix. Reading the null one filed an
      # available HIGH fix as an unfixable residual.
      | [ ($a.ghsa_id // ""), ($a.cve_id // ""), ($a.severity // ""),
          (.vulnerable_version_range // ""), (.patched_versions // "") ]
      | join("\u001f") + "\u0000"' <<<"$i_body" 2>/dev/null)
  done < "$img_targets"

  # De-duplicate on module+GHSA: a module reached by two paths (a `--with` pin
  # that is also in the graph, or two major-version spellings) must not render
  # as two findings.
  if [ -s "$img_extra" ]; then
    # Keyed on module+version+GHSA, NOT the whole line. A GitHub advisory has
    # one `vulnerabilities` entry per affected package, and a module that
    # publishes many packages produces many entries for one advisory:
    # aws-sdk-go-v2 rendered the same GHSA-3jcv-796g-cpjg four times with four
    # different ranges, which a reader counts as four findings. Every entry is
    # still PUT THROUGH the range filter above -- any one of them covering the
    # shipped version is a genuine hit -- and only the rendering is collapsed,
    # to the first entry that survived. `sort -u` on the full line cannot do
    # this, because the lines differ in the range column.
    sort -u "$img_extra" | awk -F'\t' '!seen[$1 FS $2 FS $3]++' \
      > "$img_extra.dedup" && mv "$img_extra.dedup" "$img_extra"
  fi
elif [ "${PINWATCH_SKIP_GITHUB:-0}" = "1" ] && [ -z "$FIXTURE" ]; then
  img_unavailable="the image advisory sweep was disabled via PINWATCH_SKIP_GITHUB, so neither the base image nor the module graph was checked"
fi

# go.mod findings, counted once and used by both the report and the machine
# output, so the two cannot disagree. Joined on module+version against the
# target rows whose source is `go.mod`.
#
# COUNTED HERE, after the sweep's de-duplication and before the report. Two
# orderings are wrong and both fail as a ZERO, which is the false-clean shape
# this file is written against: counting before the dedup double-counts, and
# re-initialising it later (as a first draft of this change did) resets it to
# 0 while seven findings render in the table -- a paragraph saying "no
# advisory covers a version go.mod selects" directly above the five it found.
# Caught by the acceptance test, which is why that test asserts the paragraph
# and not only the row count.
gomod_hits_out=0
if [ -s "$img_extra" ] && [ -s "$img_targets" ]; then
  gomod_hits_out="$(awk -F'\t' '
    NR==FNR { if ($3=="go.mod") k[$1 FS $2]=1; next }
    ($1 FS $2) in k { n++ }
    END { print n+0 }' "$img_targets" "$img_extra" 2>/dev/null || echo 0)"
fi

# The base image is the core of this image, so "was it swept" must be a fact in
# the output and not something a reader infers from the absence of a row.
img_base_state="not-swept"
if [ -s "$img_targets" ] \
   && awk -F'\t' '$3=="base image"{found=1} END{exit !found}' "$img_targets" \
   && [ "$img_swept" -gt 0 ]; then
  img_base_state="swept"
fi

# ---------------------------------------------------------------------------
# Verdict + report.
# ---------------------------------------------------------------------------
# T-0752: the `linked` column. `raised`/`lowered` are divergences between what
# the Dockerfile asks for and what the artefact contains; `absent` is a pin
# naming code the binary does not link at all.
linked_raised=0; linked_lowered=0; linked_absent=0; linked_measured=0

# Resolve a `--with` PACKAGE path to its MODULE row in the built binary.
#
# This is trap 1 from this file's own header, and the reason the column could
# not simply read the proxy-resolved `module` field already on the row: that
# field comes from proxy.golang.org, this one has to match what the LINKER
# recorded, and the two disagree in exactly the case this column exists for --
#
#   --with github.com/crowdsecurity/crowdsec/pkg/apiclient   (package)
#   dep    github.com/crowdsecurity/crowdsec                 (module)
#
# So the path is walked up one element at a time until a row matches. A `/v5`
# major-version suffix is a module path in its own right and matches at full
# length, so it needs no special case. Same algorithm as
# assert-floor-versions.sh, kept deliberately identical: the build-time
# assertion and the weekly report must not be able to disagree about which
# module a pin refers to.
linked_version_of() {
  lv_probe="$1"
  [ -n "${graph_index:-}" ] && [ -s "${graph_index:-/nonexistent}" ] || { printf ''; return 1; }
  while [ -n "$lv_probe" ]; do
    lv_hit="$(awk -F'\t' -v p="$lv_probe" '$1==p {print $2; exit}' "$graph_index")"
    if [ -n "$lv_hit" ]; then printf '%s' "$lv_hit"; return 0; fi
    case "$lv_probe" in
      */*) lv_probe="${lv_probe%/*}" ;;
      *)   lv_probe="" ;;
    esac
  done
  printf ''
  return 1
}

behind=0; advisories=0; unresolved=0; moved=0; adv_unknown=0; adv_partial=0
floors_ack=0; floors_expired=0
accepts_ok=0; accepts_expired=0
accepts_report="$OUT_DIR/accepts-report.tsv"
: > "$accepts_report"
accepts_matched="$OUT_DIR/accepts-matched.tsv"
: > "$accepts_matched"
accepts_asked="$OUT_DIR/accepts-asked.tsv"
: > "$accepts_asked"
# Set only when the all-clear is actually entitled to mention go.mod.
gomod_clause=""

floors_report="$OUT_DIR/floors-report.tsv"
: > "$floors_report"
report="$OUT_DIR/report.md"
{
  echo "### Pinned xcaddy plugin watch"
  echo
  echo "\`$DOCKERFILE\` — $pin_count pinned \`--with\`/\`--replace\` arguments."
  echo
  echo "| module | pinned | linked | upstream | advisories |"
  echo "| --- | --- | --- | --- | --- |"
} > "$report"

malformed_rows=0
mapfile -d '' -t row_toks < <(row_reader "$rows")
row_i=0
while [ "$row_i" -lt "${#row_toks[@]}" ]; do
  row_nf="${row_toks[$row_i]}"
  # A row that is not exactly nine fields wide was not written by this script
  # as it stands, so it is a format error rather than something to interpret.
  # Counting it as malformed reaches the `error` verdict via the existing
  # guard, instead of letting a shifted field render a clean-looking cell.
  case "$row_nf" in
    9) ;;
    *)
      malformed_rows=$((malformed_rows+1))
      echo "row with ${row_nf:-0} field(s) instead of 9; this pin was NOT compared" >> "$errors"
      # Without a trustworthy width there is no way to find the next row, so
      # stop rather than resynchronise onto a field boundary by guesswork.
      break ;;
  esac
  row_f=( "${row_toks[@]:$((row_i+1)):9}" )
  row_i=$(( row_i + 10 ))
  arg="${row_f[0]-}"; pinned="${row_f[1]-}"; module="${row_f[2]-}"
  latest="${row_f[3]-}"; latest_time="${row_f[4]-}"; kind="${row_f[5]-}"
  osv_version="${row_f[6]-}"; osv_commit="${row_f[7]-}"; note="${row_f[8]-}"
  # Defence in depth behind clean_scalar. If a row is ever short of fields,
  # `kind` reads empty, matches no `case` branch below, and the pin is
  # silently never compared -- which is how a deceived run produced
  # verdict=ok. Count it as a failure rather than letting it pass quietly.
  case "$kind" in
    tag|commit|commit-unknown|error) ;;
    *)
      malformed_rows=$((malformed_rows+1))
      echo "malformed row for '${arg:-?}' (kind='${kind:-}'); this pin was NOT compared" >> "$errors"
      continue ;;
  esac
  # Union the two questions. `asked` counts how many were actually put to
  # OSV for this pin; it is what separates "clean" from "unknown" below, and
  # it is deliberately not inferred from `adv` being empty — empty is exactly
  # what both a clean answer and an unasked question look like.
  adv=""
  asked=0
  if [ -s "$osv_hits" ]; then
    # The advisory list is the LAST field of the table printf, so a newline
    # here would reach column 0 and could end the GITHUB_OUTPUT heredoc.
    # Sanitised even though OSV ids are observed to be [A-Za-z0-9-] only:
    # that is an observation about today's data, not an enforced contract.
    # `asked` must mean "this question reached OSV and OSV answered", not
    # "we had a value we could have asked about". Deriving it from the field
    # being non-empty made the two equivalent only by accident: the version
    # query carries an extra `$3 != "unresolved"` guard the commit query does
    # not, so the batch filters are already asymmetric, and any further drift
    # would let a row that was never in the batch read asked=2 and render the
    # clean em dash reserved for "both questions asked and clean". Presence of
    # the key line in osv_hits is the only evidence that the question was put.
    if [ -n "$osv_version" ] \
       && awk -F'\t' -v m="$module" -v v="$osv_version" \
            '$1=="v" && $2==m && $3==v {found=1} END{exit !found}' "$osv_hits"; then
      asked=$((asked+1))
      adv_v="$(clean_scalar "$(awk -F'\t' -v m="$module" -v v="$osv_version" \
        '$1=="v" && $2==m && $3==v {print $4; exit}' "$osv_hits")")"
      [ -n "$adv_v" ] && adv="$adv_v"
    fi
    if [ -n "$osv_commit" ] \
       && awk -F'\t' -v c="$osv_commit" \
            '$1=="c" && $2==c {found=1} END{exit !found}' "$osv_hits"; then
      asked=$((asked+1))
      adv_c="$(clean_scalar "$(awk -F'\t' -v c="$osv_commit" \
        '$1=="c" && $2==c {print $4; exit}' "$osv_hits")")"
      if [ -n "$adv_c" ]; then
        # De-duplicate: a curated advisory with both a package range and a
        # GIT range legitimately answers both questions, and listing its id
        # twice in one cell makes the row look like two findings.
        adv="$(printf '%s,%s' "$adv" "$adv_c" | tr ',' '\n' \
          | grep -v '^$' | sort -u | paste -sd, -)"
      fi
    fi
  fi
  # -------------------------------------------------------------------------
  # Accepted advisories (T-1196). Each id OSV reported for this pin that a
  # `# pin-watch: accept` directive covers is checked against the facts the
  # decision rested on; a current one is moved from `adv` to `adv_accepted`
  # and so is not counted below. See the block above accept_parse.
  adv_accepted=""
  # BOTH questions must have been answered before an accept may be called
  # unmatched: route53's CVE-2026-89090 comes only from the commit query, so
  # a version-only answer would wrongly tell a human to delete a valid accept.
  [ "$osv_failed" -eq 0 ] && { [ "$asked" -ge 2 ] || { [ -n "$FIXTURE" ] && [ "$asked" -gt 0 ]; }; } \
    && printf '%s\t%s\n' "$arg" "$pinned" >> "$accepts_asked"
  if [ -n "$adv" ] && [ -s "$accepts_file" ] && [ "$osv_failed" -eq 0 ]; then
    adv_keep=""
    for a_id in ${adv//,/ }; do
      a_hit="$(awk -F'\t' -v m="$arg" -v v="$pinned" -v i="$a_id" \
        '$1==m && $2==v && $3==i {print; exit}' "$accepts_file")"
      if [ -z "$a_hit" ]; then
        adv_keep="${adv_keep:+$adv_keep,}$a_id"; continue
      fi
      printf '%s\t%s\t%s\n' "$arg" "$pinned" "$a_id" >> "$accepts_matched"
      a_range="$(printf '%s' "$a_hit" | cut -f4)"
      a_fixed="$(printf '%s' "$a_hit" | cut -f5)"
      a_ref="$(printf '%s' "$a_hit" | cut -f6)"
      a_reason="$(printf '%s' "$a_hit" | cut -f8)"
      a_why=""
      a_rec="$OUT_DIR/osv-record-$a_id.json"
      a_now=""
      if accept_fetch_record "$a_id" "$a_rec" && a_now="$(accept_fingerprint_of "$a_rec")" && [ -n "$a_now" ]; then
        if [ "$a_now" != "$a_range" ]; then
          a_why="the advisory's affected ranges changed (recorded range=$a_range, now $a_now)"
        fi
        if [ "$a_fixed" = none ] && [ "$kind" = tag ] && [ "$latest" != unknown ] && [ "$latest" != "$pinned" ]; then
          case "$latest" in
            *-*) ;;
            *)
              if [ "$(printf '%s\n%s\n' "$pinned" "$latest" | sort -V | tail -1)" = "$latest" ]; then
                a_why="${a_why:+$a_why; }upstream tagged $latest after the pin and the decision recorded no fix (fixed=none), so the new tag may be outside the affected range"
              fi ;;
          esac
        fi
      else
        a_now=""
        a_why="the OSV record for $a_id could not be fetched or read, so the acceptance cannot be checked"
        echo "the \`# pin-watch: accept\` directive for $a_id on \`$arg@$pinned\` could not be verified (OSV record unavailable); the advisory is counted" >> "$errors"
      fi
      if [ -z "$a_why" ]; then
        adv_accepted="${adv_accepted:+$adv_accepted,}$a_id"
        accepts_ok=$((accepts_ok+1))
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$arg" "$pinned" "$a_id" "accepted" "-" \
          "${a_ref:+[$a_ref] }$a_reason" >> "$accepts_report"
      else
        adv_keep="${adv_keep:+$adv_keep,}$a_id"
        accepts_expired=$((accepts_expired+1))
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$arg" "$pinned" "$a_id" "expired" "$a_why" \
          "${a_ref:+[$a_ref] }$a_reason" >> "$accepts_report"
      fi
    done
    adv="$adv_keep"
  fi
  state="ok"
  case "$kind" in
    error)           state="unresolved"; unresolved=$((unresolved+1)) ;;
    commit-unknown)  state="unknown" ;;
    commit)
      case "$latest" in commit:*) state="moved"; moved=$((moved+1)) ;; esac ;;
    tag)
      # An unresolved upstream version is NOT a pass. The staleness compare
      # below is guarded on `!= unknown`, and for a long time that guard was
      # the whole story: a pin whose version could not be established skipped
      # the comparison, scored `ok`, and printed under "Every pin is at
      # upstream's newest release" with exit 0 — the same false clean as a
      # proxy outage, but silent because nothing was recorded. The implausible
      # -version branch upstream records an error, so the remaining route here
      # is a 200 whose body simply has no .Version field. Counted as
      # unresolved so it reaches the `error` verdict.
      if [ "$latest" = "unknown" ]; then
        state="unresolved"; unresolved=$((unresolved+1))
        echo "no upstream version could be established for '$arg'" >> "$errors"
      elif [ "$pinned" != "$latest" ]; then
        # `sort -V` gets v1.9.0 < v1.10.0 right, which a string compare does
        # not, and correctly declines to flag a pin that is AHEAD of @latest.
        # It does get semver prereleases backwards — it ranks v1.0.0-rc1 above
        # v1.0.0, so a stable pin would be reported "behind" its own release
        # candidate. proxy.golang.org's @latest excludes prereleases, so this
        # cannot arise from upstream today; it is guarded anyway because the
        # failure is a weekly false alarm, which is how a report gets ignored.
        case "$latest" in
          *-*) ;;   # a prerelease is never grounds for "behind"
          *)
            newest="$(printf '%s\n%s\n' "$pinned" "$latest" | sort -V | tail -1)"
            [ "$newest" = "$latest" ] && { state="behind"; behind=$((behind+1)); } ;;
        esac
      fi ;;
  esac
  if [ -n "$adv" ]; then
    advisories=$((advisories+1))
    state="ADVISORY"
  fi

  # -------------------------------------------------------------------------
  # An acknowledged floor (T-0651). Consulted only for a row that is otherwise
  # exactly `behind`, and only after the advisory count above has already been
  # taken, so the ordering carries two guarantees:
  #
  #   - exit 2 still beats an acknowledged floor. `advisories` was incremented
  #     before this block can run, and an ADVISORY row is excluded here by the
  #     state test, so an acknowledged pin that turns out to be vulnerable
  #     reports as an advisory with its floor noted — not quietly.
  #   - nothing else is silenced. `unresolved`, `unknown`, `moved` and
  #     `partial` rows pass through untouched: a floor says "this pin is behind
  #     on purpose", which is a claim about staleness and about nothing else.
  #
  # RE-ARMING is the other half, and it is what separates this from an ignore
  # list. The declaration records the upstream version the decision was taken
  # against; once upstream moves PAST that version the decision was taken on
  # facts that no longer hold, so the acknowledgement expires and the row goes
  # back to `behind` with the expiry stated. An acknowledgement that silently
  # outlives its reasoning is worse than the noise it replaces (T-0646).
  floor_reason=""; floor_against=""; floor_ref=""; floor_state=""
  if [ "$state" = "behind" ] && [ -s "$floors_file" ]; then
    floor_hit="$(awk -F'\t' -v m="$arg" -v v="$pinned" \
      '$1==m && $2==v {print; exit}' "$floors_file")"
    if [ -n "$floor_hit" ]; then
      floor_against="$(printf '%s' "$floor_hit" | cut -f3)"
      floor_ref="$(printf '%s' "$floor_hit" | cut -f4)"
      floor_reason="$(printf '%s' "$floor_hit" | cut -f5)"
      # Has upstream gone past the version this was decided against? `sort -V`
      # for the same reason the staleness compare uses it: v1.10.0 is newer
      # than v1.9.0 and a string compare gets that backwards. Equality is NOT
      # expiry — the decision covers `against` itself.
      fl_newest="$(printf '%s\n%s\n' "$floor_against" "$latest" | sort -V | tail -1)"
      if [ "$latest" != "$floor_against" ] && [ "$fl_newest" = "$latest" ]; then
        floor_state="expired"
        floors_expired=$((floors_expired+1))
        # Stays `behind`: the row must look exactly like un-reviewed drift
        # again, because that is what it now is.
      else
        floor_state="ack"
        floors_ack=$((floors_ack+1))
        behind=$((behind-1))
        state="floor"
      fi
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$arg" "$pinned" "$latest" "$floor_against" "$floor_state" \
        "${floor_ref:+[$floor_ref] }$floor_reason" >> "$floors_report"
    fi
  fi

  up="$latest"
  [ "$latest_time" != "-" ] && { [ "$state" = "behind" ] || [ "$state" = "floor" ]; } \
    && up="$latest (tagged $latest_time)"
  # An acknowledged row stays IN the table and says so. Dropping it would make
  # the report describe fewer pins than the Dockerfile has, which is the
  # silent-exclusion shape this change exists to avoid; the reader should see
  # the pin, see that it is behind, and see that the gap is deliberate.
  [ "$state" = "floor" ] && up="$up — intentional floor"
  [ "$floor_state" = "expired" ] \
    && up="$up — floor EXPIRED (decided against $floor_against)"
  [ -n "$note" ] && up="$up — $note"

  # An em dash in the advisory column must mean "OSV was asked and said no",
  # and it must mean nothing else. Three cells, three meanings, and the second
  # and third must not look like the first (T-0634 point 3):
  #
  #   —                 both questions asked, neither matched
  #   partial (…)       one question asked and clean, the other impossible
  #   **not checked**   neither question could be asked, or the batch failed
  #
  # `partial` exists because the two questions see different classes of
  # advisory: a version-only answer cannot see package-less GIT-range CVEs
  # (the chi case), and a commit-only answer can miss a curated range. Either
  # alone is a narrower question than this script claims to ask, so it is not
  # allowed to render as a clean dash.
  if [ "$osv_failed" -eq 1 ] || [ "$asked" -eq 0 ]; then
    adv_cell="**not checked**"
    adv_unknown=$((adv_unknown+1))
  elif [ -n "$adv" ]; then
    adv_cell="$adv"
    [ -n "$adv_accepted" ] && adv_cell="$adv_cell; accepted: ${adv_accepted//,/, }"
  elif [ -n "$adv_accepted" ]; then
    # Never the em dash: the advisory IS there, and was decided on.
    adv_cell="accepted: ${adv_accepted//,/, }"
  elif [ "$asked" -lt 2 ]; then
    if [ -z "$osv_commit" ]; then
      adv_cell="partial (no GIT-range query)"
    else
      adv_cell="partial (no version query)"
    fi
    adv_partial=$((adv_partial+1))
  else
    adv_cell="—"
  fi
  # -------------------------------------------------------------------------
  # The `linked` cell (T-0752). What the ARTEFACT contains, beside what the
  # Dockerfile ASKS FOR. The table was accurate about intent and silent about
  # outcome: it said crowdsec v1.7.8 while the shipped binary carried v1.8.1,
  # a three-minor divergence a reader could only find by building the image.
  #
  # THE DEGRADATION STORY IS THE POINT, and it is why this is not a one-liner.
  # An empty cell on a run without `--binary` would read as "nothing was
  # linked", i.e. the most alarming possible reading of the most common run.
  # Four states, four distinct renderings, none of which can be mistaken for
  # another -- the same discipline the advisory column already applies to
  # "asked and clean" vs "never asked":
  #
  #   v1.8.1 (raised)   measured, and above the pin -- the T-0667 case
  #   v1.7.8            measured, and exactly the pin
  #   **not linked**    measured, and the pin names nothing in the binary
  #   *not measured*    no binary was supplied; this run cannot say
  #
  # `not measured` is italic and `not linked` is bold on purpose: one is an
  # absence of evidence and the other is evidence of an absence, and the
  # weekly reader skims the bold.
  if [ "$img_graph_state" != "ok" ]; then
    linked_cell="*not measured*"
  else
    linked_ver="$(linked_version_of "$arg")"
    if [ -z "$linked_ver" ]; then
      # Not a verdict on the pin's correctness -- a `--with` whose package is
      # compiled in but whose module path the walk cannot reach would land
      # here too -- so it is stated, counted, and left to the reader rather
      # than folded into the exit status. assert-floor-versions.sh DOES fail
      # the build on this for the four security floors, which is where that
      # judgement belongs.
      linked_cell="**not linked**"
      linked_absent=$((linked_absent+1))
    else
      linked_measured=$((linked_measured+1))
      if [ "$linked_ver" = "$pinned" ]; then
        linked_cell="\`$linked_ver\`"
      else
        # `sort -V` for the direction, for the same reason the staleness
        # compare uses it: v1.10.0 is newer than v1.9.0 and a string compare
        # gets that backwards.
        lv_low="$(printf '%s\n%s\n' "$pinned" "$linked_ver" | sort -V | head -1)"
        if [ "$lv_low" = "$linked_ver" ]; then
          # BELOW the pin. The build-time guard already fails on this for a
          # declared floor; seeing it here means either a non-floor pin or a
          # report run against an older artefact than the Dockerfile.
          linked_cell="\`$linked_ver\` (**lowered**)"
          linked_lowered=$((linked_lowered+1))
        else
          linked_cell="\`$linked_ver\` (raised)"
          linked_raised=$((linked_raised+1))
        fi
      fi
    fi
  fi

  printf '| `%s` | `%s` | %s | %s | %s |\n' \
    "$arg" "$pinned" "$linked_cell" "$up" "$adv_cell" >> "$report"
done

# An accept directive that matched nothing is an error, never a no-op
# (T-1196, same rule as floors). Two shapes:
#   - its pin is not in the file at all (renamed, removed);
#   - OSV was asked about that pin, answered, and did not report the advisory
#     (withdrawn, or the range moved off the pin) -- the claim is stale.
# A pin OSV could not be asked about is NOT reported here: that is already an
# error of its own, and "unmatched" would misdescribe it.
while IFS=$'\t' read -r am_mod am_ver am_id _am_range _am_fixed _am_ref am_line _am_reason; do
  [ -n "$am_mod" ] || continue
  if ! awk -F'\t' -v m="$am_mod" -v v="$am_ver" '$1==m && $2==v {f=1} END{exit !f}' "$pins_file"; then
    echo "a \`# pin-watch: accept\` directive (line $am_line) accepts $am_id on \`$am_mod@$am_ver\`, but no such pin is in $DOCKERFILE; the acceptance did not follow the pin" >> "$errors"
  elif awk -F'\t' -v m="$am_mod" -v v="$am_ver" '$1==m && $2==v {f=1} END{exit !f}' "$accepts_asked" \
       && ! awk -F'\t' -v m="$am_mod" -v v="$am_ver" -v i="$am_id" '$1==m && $2==v && $3==i {f=1} END{exit !f}' "$accepts_matched"; then
    echo "a \`# pin-watch: accept\` directive (line $am_line) accepts $am_id on \`$am_mod@$am_ver\`, but OSV no longer reports $am_id for that pin; the acceptance matches nothing, so delete it (or the advisory id is misspelt)" >> "$errors"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$am_mod" "$am_ver" "$am_id" "unmatched" \
      "OSV did not report this advisory for the pin" "${_am_ref:+[$_am_ref] }$_am_reason" >> "$accepts_report"
  fi
done < "$accepts_file"

{
  echo
  if [ "$advisories" -gt 0 ]; then
    echo "**$advisories pinned version(s) match a published advisory.** Treat as the urgent case: OSV matched the *pinned* version's affected range, not merely the module's history."
    echo
  fi
  [ "$behind" -gt 0 ] && { echo "**$behind pin(s) behind upstream's newest tag.**"; echo; }
  # What the `linked` column adds up to (T-0752). Stated as a sentence as well
  # as a column, because the interesting case is one row in sixteen and the
  # weekly reader skims. The no-binary run says so explicitly rather than
  # printing a zero, which would read as "nothing diverged" -- the same
  # not-measured/clean confusion the column itself exists to prevent.
  if [ "$img_graph_state" != "ok" ]; then
    echo "**The \`linked\` column was not measured.** No built binary was supplied (\`--binary PATH|image:REF\`), so this run states what the Dockerfile *asks for* and cannot state what an artefact *contains*. The two are not the same thing: xcaddy resolves a plugin's own dependency graph, so a pin can be lifted past its written version by another plugin's floor."
    echo
  elif [ "$linked_raised" -gt 0 ] || [ "$linked_lowered" -gt 0 ] || [ "$linked_absent" -gt 0 ]; then
    printf '**%s of %s pin(s) do not match the built binary:**' \
      "$(( linked_raised + linked_lowered + linked_absent ))" "$pin_count"
    [ "$linked_raised" -gt 0 ] \
      && printf ' %s raised above the pin by another module'\''s floor (not an error — xcaddy resolves one graph, and the highest floor wins)' "$linked_raised"
    [ "$linked_lowered" -gt 0 ] \
      && printf ' %s **below** the pin, which `assert-floor-versions.sh` fails the build on for a declared security floor' "$linked_lowered"
    [ "$linked_absent" -gt 0 ] \
      && printf ' %s naming a module the binary does not link at all' "$linked_absent"
    echo "."
    echo
  elif [ "$linked_measured" -gt 0 ]; then
    echo "Every pin above is linked into the built binary at exactly its written version ($linked_measured measured)."
    echo
  fi
  if [ "$floors_expired" -gt 0 ]; then
    echo "**$floors_expired intentional floor(s) have EXPIRED and are counted as behind again.** Upstream has moved past the version the decision was recorded against, so the reasoning was taken on facts that no longer hold. Re-take the decision and update \`against=\`, or move the pin."
    echo
  fi
  if [ -s "$floors_report" ]; then
    echo "**Intentional floors.** These pins are behind upstream *on purpose*: a decision was taken, recorded next to the pin as a \`# pin-watch: floor\` directive, and is reproduced here. An acknowledged floor is **not** counted as behind, so it cannot hold the verdict at \`attention\` forever — but it re-arms automatically if upstream moves past the version it was decided against, and an advisory on the pinned version always outranks it:"
    echo
    echo "| module | pinned | upstream | decided against | status | reason |"
    echo "| --- | --- | --- | --- | --- | --- |"
    while IFS=$'\t' read -r f_mod f_pin f_up f_against f_state f_reason; do
      case "$f_state" in
        ack)     f_show="acknowledged" ;;
        expired) f_show="**EXPIRED**" ;;
        *)       f_show="$f_state" ;;
      esac
      printf '| `%s` | `%s` | %s | `%s` | %s | %s |\n' \
        "$f_mod" "$f_pin" "$f_up" "$f_against" "$f_show" "$f_reason"
    done < "$floors_report"
    echo
  fi
  if [ -s "$accepts_report" ]; then
    if [ "$accepts_expired" -gt 0 ]; then
      echo "**$accepts_expired accepted advisory/advisories have RE-ARMED and are counted again.** A fact the acceptance rested on has changed (stated per row below). Re-read the advisory, then update the directive's \`range=\`/\`fixed=\`/\`pin=\`, or move the pin."
      echo
    fi
    echo "**Accepted advisories.** An advisory OSV matches on a pinned version, read and judged not to apply, recorded next to the pin as a \`# pin-watch: accept\` directive (T-1196). An accepted row is **not** counted as an advisory, so it cannot open the weekly issue on its own — but it re-arms if the pin moves, if the advisory's affected ranges change, or (when no fix was recorded) if upstream tags a newer version:"
    echo
    echo "| module | pinned | advisory | status | reason |"
    echo "| --- | --- | --- | --- | --- |"
    while IFS=$'\t' read -r x_mod x_pin x_id x_state x_why x_reason; do
      case "$x_state" in
        accepted)  x_show="accepted" ;;
        expired)   x_show="**RE-ARMED**: $x_why" ;;
        unmatched) x_show="**UNMATCHED**: $x_why" ;;
        *)         x_show="$x_state" ;;
      esac
      printf '| `%s` | `%s` | %s | %s | %s |\n' "$x_mod" "$x_pin" "$x_id" "$x_show" "$x_reason"
    done < "$accepts_report"
    echo
  fi
  [ "$moved"  -gt 0 ] && { echo "**$moved untagged pin(s) no longer at upstream HEAD.** These are compared by commit because upstream has no usable tag."; echo; }
  [ -n "$tag_now_ok" ] && { echo "**A tagged release is now viable for the CrowdSec bouncer:** $tag_now_ok."; echo; }
  if [ -s "$unpinned_file" ]; then
    echo "**An unpinned \`--with\` argument reappeared** — every one should carry a version (T-0617):"
    while IFS= read -r u; do echo "- \`$u\`"; done < "$unpinned_file"
    echo
  fi
  if [ -s "$intree_file" ]; then
    echo "**In-tree modules** (built from this repository at the same commit; not compared against upstream or OSV, since \`v0.0.0\` is a placeholder and this repo's advisories describe the CaddyUI app, not this binary. Their dependencies are covered by the image and go.mod sweeps):"
    while IFS=$'\t' read -r it_mod it_to; do
      if [ "$img_graph_state" != "ok" ]; then
        it_state="*not measured*"
      elif awk -F'\t' -v m="$it_mod" '{k=1; if ($1=="") k=2} held && $k=="=>" {found=1; exit} {held = ($k=="dep" && $(k+1)==m)} END{exit !found}' "$graph_raw"; then
        it_state="linked (local)"
      else
        it_state="**not linked**"
        echo "in-tree module \`$it_mod\` is in $DOCKERFILE but is not in the built binary as a local replacement" >> "$errors"
      fi
      echo "- \`$it_mod\` → \`$it_to\`: $it_state"
    done < "$intree_file"
    echo
  fi
  if [ -s "$replaced_file" ]; then
    echo "**A \`--with\` argument uses a local replacement.** The published module is not what gets built, so the version compared above and the advisory lookup describe upstream, not the code in the image:"
    while IFS=$'\t' read -r rp_arg rp_to; do
      echo "- \`$rp_arg\` → \`$rp_to\`"
    done < "$replaced_file"
    echo
  fi
  if [ -s "$notices" ]; then
    echo "**Housekeeping** (the comparisons above are unaffected):"
    while IFS= read -r n; do echo "- $n"; done < "$notices"
    echo
  fi
  if [ -s "$errors" ]; then
    echo "**The check could not complete for every pin.** An unchecked pin is not a clean pin:"
    while IFS= read -r e; do echo "- $e"; done < "$errors"
    echo
  fi
  if [ -s "$gh_extra" ]; then
    echo "**GitHub's advisory database lists advisories that OSV did not report for these pins.** A second index, keyed on the repository rather than the module path, so it sees records whose Go module path is missing or wrong. The version ranges below are GitHub's own free text and have NOT been compared against the pin mechanically — read them and decide:"
    echo
    echo "| module | pinned | GHSA | severity | GitHub's affected range |"
    echo "| --- | --- | --- | --- | --- |"
    while IFS=$'\t' read -r x_mod x_pin x_ghsa x_sev x_range; do
      printf '| `%s` | `%s` | %s | %s | `%s` |\n' "$x_mod" "$x_pin" "$x_ghsa" "$x_sev" "$x_range"
    done < "$gh_extra"
    echo
  fi
  # Name the two sets. A row's ABSENCE above only means something for a module
  # in the covered list; for a skipped one it means the question was never put.
  if [ -s "$gh_skipped" ]; then
    echo "**The GitHub cross-check did not cover every pin, so a missing row above is not automatically a cleared one.** ${gh_unavailable:-At least one module could not be reached}. For the modules below the second index was NOT consulted on this run — treat them as unanswered, not clean. The OSV result above is unaffected and still stands on its own for every pin:"
    echo
    echo "| module | pinned | GitHub cross-check |"
    echo "| --- | --- | --- |"
    while IFS=$'\t' read -r s_mod s_pin; do
      printf '| `%s` | `%s` | **skipped** — not asked |\n' "$s_mod" "$s_pin"
    done < "$gh_skipped"
    echo
  elif [ -n "$gh_unavailable" ]; then
    echo "**$gh_unavailable.** The OSV result above still stands on its own; only the independent second opinion is missing."
    echo
  fi
  if [ -s "$gh_covered" ]; then
    echo "<details><summary>Modules the GitHub cross-check did cover ($gh_checked)</summary>"
    echo
    echo "For these the second index answered, so the absence of a row above is a real result from it — the advisory list was read and nothing in it outranked the pin."
    echo
    while IFS=$'\t' read -r c_mod c_pin; do
      printf -- '- `%s` `%s`\n' "$c_mod" "$c_pin"
    done < "$gh_covered"
    echo
    echo "</details>"
    echo
  fi
  # -------------------------------------------------------------------------
  # The image itself — base image + module graph (T-0669).
  # -------------------------------------------------------------------------
  echo "#### The image itself — base image and module graph"
  echo
  echo "The \`--with\` list above is not the image. This section sweeps the two parts it cannot see: the \`FROM caddy:<version>\` base, and every module actually linked into the built binary. Both are checked on GitHub's **per-repository** advisory endpoint, because that is the only place a CVE-less advisory appears — at the 2.11.7 this image once shipped, five advisories were live there while an OSV package+version query at the same version returned **zero** and every one of the five was a 404 on OSV by id."
  echo
  printf -- '- **Base image:** '
  if [ -n "$base_builder" ] || [ -n "$base_runtime" ]; then
    printf '`caddy:%s` → `github.com/caddyserver/caddy` — %s\n' \
      "${base_builder:-$base_runtime}" \
      "$([ "$img_base_state" = "swept" ] && echo 'swept' || echo '**NOT swept**')"
  else
    printf '**could not be parsed from `%s`** — NOT swept\n' "$DOCKERFILE"
  fi
  printf -- '- **Module graph:** '
  case "$img_graph_state" in
    ok)      printf '%s modules in the built binary; %s swept' "$img_graph_total" "$img_swept" ;;
    error)   printf '**could not be read** — see the errors below' ;;
    not-run) printf '**not run** (no `--binary` supplied)' ;;
  esac
  [ "$img_unswept" -gt 0 ] && printf ', **%s not swept**' "$img_unswept"
  [ "$img_out_of_scope" -gt 0 ] \
    && printf ', %s outside this index (not on github.com, or no comparable version)' "$img_out_of_scope"
  echo
  echo
  if [ -s "$img_extra" ]; then
    echo "**Advisories whose range covers a version this image actually ships.** Advisories bounded strictly *below* the shipped version are already excluded — of Caddy's eight CVE-less advisories, three are cleared by the shipped version and reporting eight where five apply would be as wrong as reporting zero (T-0645/T-0660). The ranges below are GitHub's own free text and have **not** been compared mechanically beyond that exclusion; \`fixed in\` is \`patched_versions\`, not the frequently-null \`first_patched_version\`:"
    echo
    echo "| component | version in image | source | GHSA | CVE | severity | affected range | fixed in |"
    echo "| --- | --- | --- | --- | --- | --- | --- | --- |"
    while IFS=$'\t' read -r i_mod i_ver i_ghsa i_cve i_sev i_range i_patched; do
      i_src="$(awk -F'\t' -v m="$i_mod" -v v="$i_ver" '$1==m && $2==v {print $3; exit}' "$img_targets")"
      printf '| `%s` | `%s` | %s | %s | %s | %s | `%s` | %s |\n' \
        "$i_mod" "$i_ver" "${i_src:-?}" "$i_ghsa" "$i_cve" "$i_sev" "$i_range" "$i_patched"
    done < "$img_extra"
    echo
  elif [ "$img_swept" -gt 0 ]; then
    echo "No advisory on the per-repository endpoint covers a version this image ships, across the $img_swept component(s) swept above."
    echo
  fi
  if [ "$img_out_of_scope" -gt 0 ]; then
    echo "**$img_out_of_scope component(s) are outside what this index can answer for.** GitHub's advisory database is keyed on a repository, so a module not hosted on github.com (\`cel.dev\`, \`cloud.google.com\`, \`golang.org/x/…\`) has no endpoint to ask, and a module without a plain semver version cannot be range-compared. This is a known and permanent limit of the second index, **not** a sweep that failed — those modules are still covered by the OSV queries on the pins above where they are pinned. Reported separately so that \`not swept\` keeps meaning \"this could have been checked and was not\"."
    echo
  fi
  if [ "$img_unswept" -gt 0 ]; then
    echo "**$img_unswept component(s) of the image COULD have been swept and were NOT.** A module beyond this run's cap of $GRAPH_SWEEP_CAP graph modules, or one whose endpoint did not answer. An unswept component is not a clean component."
    if [ -z "${GH_TOKEN:-${GITHUB_TOKEN:-}}" ]; then
      echo
      echo "This run was **unauthenticated**, so the GitHub advisory API allowed 60 requests/hour and the graph sweep was capped at $GRAPH_SWEEP_CAP modules. Supplying \`GH_TOKEN\`/\`GITHUB_TOKEN\` raises that to 5000/hour, which covers the whole graph; CI already does."
    fi
    echo
  fi
  [ -n "$img_unavailable" ] && { echo "**$img_unavailable.**"; echo; }

  # --- caddyui's own module set (T-0676) ----------------------------------
  # Its own paragraph, not a row in the image table, because it is a
  # different program: the table above describes the published Caddy image,
  # this describes the caddyui server binary.
  if [ "$gomod_state" != "not-run" ] || [ -n "$GOMOD" ]; then
    echo "#### CaddyUI's own Go dependencies (\`go.mod\`)"
    echo
    echo "A third input, and a third program: the \`--with\` pins and the module graph above describe the **Caddy** binary, while \`go.mod\` builds the **caddyui server**. Dependabot's \`gomod\` ecosystem does watch this file and does work — 19 Go advisories have been raised on this repo and all were fixed — but it keys on GitHub's **global** advisory index, and that index omits advisories with no CVE id. Measured on this very module set: the global \`ecosystem=go\` endpoint returns 6 advisories for \`go-jose/v4\` and **every one carries a CVE**, while the per-repository endpoint carries six that carry none — five of which covered the \`4.1.6\` this file pinned. OSV and \`govulncheck\` agree with the global index (zero at 4.1.6; each of the five a 404 by id), so the per-repository endpoint is the only index that answers here at all."
    echo
    printf -- '- **Module set:** '
    case "$gomod_state" in
      ok)      printf '%s modules via `%s`; %s swept' "$gomod_total" "$gomod_source" "$gomod_seen" ;;
      error)   printf '**could not be read** — see the errors below' ;;
      not-run) printf '**not run** (no `--gomod` supplied)' ;;
    esac
    [ "$gomod_unswept" -gt 0 ] && printf ', **%s not swept**' "$gomod_unswept"
    [ "$gomod_out_of_scope" -gt 0 ] \
      && printf ', %s outside this index (not on github.com, or no comparable version)' "$gomod_out_of_scope"
    echo
    echo
    # Findings themselves render in the image table above, which already
    # carries a `source` column -- so a go.mod row is visible there as
    # `go.mod`. Pointing at it beats duplicating the table and risking two
    # renderings that disagree.
    if [ "$gomod_state" = "ok" ] && [ "$gomod_seen" -gt 0 ]; then
      if [ "$gomod_hits_out" -gt 0 ]; then
        echo "**$gomod_hits_out advisory finding(s) against \`go.mod\` modules** — listed in the table above with source \`go.mod\`."
      elif [ "$gomod_unswept" -gt 0 ]; then
        # "Nothing found in what we managed to ask about" is TRUE here and
        # still reads as an all-clear, so it is not said. Measured on a real
        # exhausted-rate-limit run: 11 of 29 modules swept, and the plain
        # sentence below printed "No advisory ... covers a version go.mod
        # selects" while 18 modules had been asked about by nobody -- one of
        # which, on a full run, carried five. The counters were right and the
        # verdict was right; the prose was the last place the false clean
        # could still live.
        echo "**Nothing was found among the $gomod_seen module(s) that were swept — but $gomod_unswept were not swept at all, so this is not an all-clear for \`go.mod\`.** A partial sweep says nothing about the modules it never asked about."
      else
        echo "No advisory on the per-repository endpoint covers a version \`go.mod\` selects, across all $gomod_seen module(s) swept."
      fi
      echo
    fi
    if [ "$gomod_unswept" -gt 0 ]; then
      echo "**$gomod_unswept module(s) of \`go.mod\` COULD have been swept and were NOT** (an endpoint that did not answer, or an exhausted rate limit). An unswept module is not a clean module — this is the same class of gap \`go.mod\` was added to close, so it is reported rather than absorbed."
      echo
    fi
    case "$gomod_source" in
      *"TRANSITIVE GRAPH NOT INCLUDED"*)
        echo "**This run read the \`require\` block, not \`go list -m all\`,** so the transitive graph was not included. That is a narrower input than intended: \`go-jose/v4\` was reached as an \`// indirect\` dependency, exactly the shape a \`require\`-only read is weakest on."
        echo ;;
    esac
  fi
  if [ "$adv_unknown" -gt 0 ]; then
    echo "**Advisory status could not be established for $adv_unknown pin(s).** Neither the version-scoped nor the commit-scoped query could be asked, so those rows say nothing about whether an advisory applies. An unchecked pin is not a clean pin."
    echo
  fi
  if [ "$adv_partial" -gt 0 ]; then
    echo "**$adv_partial pin(s) were checked by only one of the two queries.** A version-only check cannot see CVE records that carry no package field (their affected range is a \`GIT\` range keyed on the repo); a commit-only check can miss a curated package range. Those rows are narrower than a — and are marked \`partial\`."
    echo
  fi
  # The image sweep joins this guard, and that is the point of T-0669: for its
  # whole life this sentence could print while the base image carried five
  # unswept advisories, because it only ever described the `--with` pins. An
  # all-clear that is true of a subset and silent about the rest is the shape
  # this file is written against.
  if [ "$advisories" -eq 0 ] && [ "$behind" -eq 0 ] && [ "$moved" -eq 0 ] \
     && [ "$malformed_rows" -eq 0 ] && [ "$adv_unknown" -eq 0 ] \
     && [ "$adv_partial" -eq 0 ] && [ "$floors_expired" -eq 0 ] \
     && [ ! -s "$errors" ] && [ ! -s "$unpinned_file" ] \
     && [ ! -s "$gh_extra" ] && [ -z "$gh_unavailable" ] \
     && [ ! -s "$replaced_file" ] && [ -z "$tag_now_ok" ] \
     && [ ! -s "$img_extra" ] && [ "$img_unswept" -eq 0 ] \
     && [ "$img_out_of_scope" -eq 0 ] \
     && [ -z "$img_unavailable" ] && [ "$img_graph_state" = "ok" ] \
     && [ "$img_base_state" = "swept" ] \
     && [ "$gomod_unswept" -eq 0 ] && [ "$gomod_state" = "ok" ]; then
    # `gomod_state = ok` is required, not "ok or not requested". A run that
    # never asked about caddyui's own dependencies has no business printing an
    # all-clear, which is the whole finding of T-0676: for its entire life
    # this report could say everything was checked while go.mod carried five
    # live advisories nothing had ever asked about.
    gomod_clause=" CaddyUI's own $gomod_total Go modules were swept on the same endpoint ($gomod_seen checked via \`$gomod_source\`), with no advisory covering a selected version."
    # The all-clear must not claim more than it checked. With an acknowledged
    # floor present, "every pin is at upstream's newest release" is false, and
    # a sentence a reader can catch being wrong is how a report loses its
    # authority; so the acknowledged pins are named in the same breath.
    if [ "$floors_ack" -gt 0 ]; then
      echo "Every pin is at upstream's newest release except $floors_ack acknowledged intentional floor(s) listed above, and for every pin both the version-scoped and the commit-scoped advisory query were asked and came back clean. GitHub's advisory database ($gh_checked module(s) cross-checked) adds nothing OSV did not already report. The image itself was swept too: the \`caddy:${base_builder:-$base_runtime}\` base and all $img_graph_total modules of the built binary ($img_swept component(s) checked on the per-repository endpoint), with no advisory covering a shipped version.$gomod_clause"
    else
      echo "Every pin is at upstream's newest release, and for every pin both the version-scoped and the commit-scoped advisory query were asked and came back clean. GitHub's advisory database ($gh_checked module(s) cross-checked) adds nothing OSV did not already report. The image itself was swept too: the \`caddy:${base_builder:-$base_runtime}\` base and all $img_graph_total modules of the built binary ($img_swept component(s) checked on the per-repository endpoint), with no advisory covering a shipped version.$gomod_clause"
    fi
  fi
  echo
  # Which tree did we actually read? This script reads $DOCKERFILE by plain
  # path, so say so -- a dirty file means the verdict describes uncommitted
  # pins. Disclosure, not relocation: see the design rule in the header.
  #
  # THE REVISION IS PART OF THE DISCLOSURE, NOT A DECORATION (T-0656). A
  # stored report is read long after the run: the weekly workflow keeps it for
  # 90 days, and "pinned v0.1.3" with no revision attached is indistinguishable
  # from the same sentence taken against a committed pin. Two local runs
  # minutes apart once disagreed about one pin for exactly this reason -- the
  # file was briefly dirty -- and the disagreement read like a lost commit.
  # `clean vs HEAD` alone does not fix that: it says the file matches HEAD
  # without saying WHICH HEAD, so two reports against different commits still
  # look identical. The short SHA is what makes "what were we pinned to on
  # date X" answerable from the artefact alone.
  #
  # EVERY GIT CALL IS SCOPED TO THE DOCKERFILE'S OWN DIRECTORY, not to $PWD.
  # `--dockerfile` takes an arbitrary path, and the test suites pass fixtures
  # under $TMPDIR; a bare `git rev-parse` would then report the revision of
  # whatever repo the caller happened to be standing in and attach it to a
  # Dockerfile from somewhere else -- a wrong provenance claim, which is worse
  # than none, since this footer exists to be trusted.
  #
  # UNTRACKED IS DIRTY. `git diff --quiet` compares the index and the work
  # tree against HEAD, and succeeds for a file git has never seen -- so a
  # fixture, or a Dockerfile.caddy that is new in this tree, would be reported
  # `clean vs HEAD` while being absent from that commit entirely. It is
  # checked separately and named for what it is.
  tree_note="$DOCKERFILE"
  # Also emitted as machine fields (see result.json below), because the
  # footer sentence is for a human reading the artefact and a later audit
  # across 90 days of stored reports should not have to parse prose.
  # `input_state` is one of clean|dirty|untracked|no-git, and `input_rev` is
  # empty when no revision could be established -- never a placeholder SHA.
  input_rev=""
  input_state="no-git"
  df_dir="$(cd "$(dirname -- "$DOCKERFILE")" 2>/dev/null && pwd)" || df_dir=""
  if [ -n "$df_dir" ] && git -C "$df_dir" rev-parse --git-dir >/dev/null 2>&1; then
    # A repository with no commit yet has a --git-dir but no HEAD to resolve.
    # That is "revision unknown", not an error: the run is still valid and the
    # report still has to say what it could and could not establish.
    df_rev="$(git -C "$df_dir" rev-parse --short HEAD 2>/dev/null)" || df_rev=""
    input_rev="$df_rev"
    df_at="${df_rev:-revision unknown}"
    if ! git -C "$df_dir" ls-files --error-unmatch -- "$DOCKERFILE" >/dev/null 2>&1; then
      input_state="untracked"
      tree_note="$DOCKERFILE @ $df_at (**UNTRACKED** -- this file is not in that commit at all)"
    elif git -C "$df_dir" diff --quiet HEAD -- "$DOCKERFILE" 2>/dev/null; then
      input_state="clean"
      tree_note="$DOCKERFILE @ $df_at (clean)"
    else
      input_state="dirty"
      tree_note="$DOCKERFILE @ $df_at (**UNCOMMITTED CHANGES** -- these pins are not what $df_at builds)"
    fi
  else
    # Outside a checkout entirely. Say so rather than failing: running the
    # watcher against a Dockerfile in a bare directory is legitimate, and
    # silence here would read as a clean tree.
    tree_note="$DOCKERFILE (revision unknown -- not a git checkout)"
  fi
  echo "<sub>Versions from \`$PROXY\`; advisories from \`$OSV\`, queried twice per pin — by module+pinned version, and by the pinned version's upstream commit so that \`GIT\`-range records with no package field are visible too. Untagged pins compared against upstream \`HEAD\`. Read from \`$tree_note\`.</sub>"
} >> "$report"

# Order matters, and it is not the obvious one.
#
# An advisory against a pinned version is the worst outcome and wins outright.
# But a run that COULD NOT CHECK outranks mere staleness: "3 pins behind" from
# a run whose proxy was unreachable reads like an ordinary drift report, when
# in fact the advisory column of every row is meaningless. Reporting that as
# `attention` would quietly downgrade a broken check to a routine one, so an
# recorded error yields `error` even when real staleness was also found — the
# findings still appear in the report, under a verdict
# that says the run is not authoritative.
# `-s "$errors"` is the backstop and is deliberately broader than the
# counters beside it. Twice now a new failure path wrote a line to $errors and
# forgot to increment a counter, and both times the run reported verdict=ok
# with the error sitting in the report — a hostile proxy response reduced to a
# footnote under an all-clear. Anything that records an error now forces
# `error`, including a path added later that this list does not know about.
# `adv_unknown` joins the error arm, and that is the point of T-0634: a pin
# whose advisory status could not be established must not be able to leave the
# run at `verdict=ok`. Before this, the only question asked was one that
# structurally cannot see package-less GIT-range CVE records, and every — in
# the column was therefore unproven while the verdict read clean.
#
# `adv_partial` is the weaker form of the same problem — one of the two
# questions was asked and clean, the other was impossible — so it reaches
# `attention` rather than `error`: something real was verified, but less than
# this script claims to verify, and `ok` would overstate it.
# An ACKNOWLEDGED floor is deliberately absent from this list: it is the one
# finding this script is now allowed to be quiet about, which is the whole of
# T-0651. An EXPIRED one is listed explicitly even though it is also counted
# in `behind` — the two counters move independently, and a later change to
# either must not be able to make an expired acknowledgement silent. A
# malformed or orphaned directive reaches `error` through `-s "$errors"`
# above, because a floor that cannot be READ must not read as no floor at all.
# THE IMAGE SWEEP (T-0669) joins both of the lower arms, and which arm each
# part lands in is deliberate:
#
#   - A FINDING reaches `attention`, not `advisory`. The ranges are GitHub's
#     free text, so this is the same deliberate divergence T-0634 settled for
#     the pin cross-check: exit 2 stays reserved for OSV's machine-checked
#     matching, and a prose range cannot earn it. A CVE-less advisory on the
#     base image is invisible to OSV by construction, so demanding OSV
#     confirmation before exit 2 would mean this class never reaches it — but
#     inventing exit 2 from a parsed sentence is how a wrong parse excuses or
#     invents a finding. `attention` plus a named table is the honest level.
#   - AN UNSWEPT COMPONENT reaches `error`, exactly as an unaskable OSV
#     question does. A graph that could not be read, a base image that could
#     not be parsed and a capped remainder are all "we did not look", and this
#     file's one rule is that not looking must not read as clean.
#
# `img_graph_state=not-run` is the one case that stays at `attention`: the
# caller did not ask for a graph sweep, which is a narrower run rather than a
# broken one — and the report says so in its own sentence. The workflow passes
# `--binary`, so a CI run that silently stopped doing so still shows up.
if   [ "$advisories" -gt 0 ]; then verdict="advisory"; rc=2
elif [ "$unresolved" -gt 0 ] || [ "$osv_failed" -eq 1 ] \
  || [ "$malformed_rows" -gt 0 ] || [ "$adv_unknown" -gt 0 ] \
  || [ "$img_unswept" -gt 0 ] || [ "$img_graph_state" = "error" ] \
  || [ "$gomod_unswept" -gt 0 ] || [ "$gomod_state" = "error" ] \
  || [ -s "$errors" ]; then verdict="error"; rc=3
elif [ "$behind" -gt 0 ] || [ "$moved" -gt 0 ] || [ -n "$tag_now_ok" ] \
  || [ "$floors_expired" -gt 0 ] \
  || [ "$adv_partial" -gt 0 ] || [ -s "$gh_extra" ] || [ -n "$gh_unavailable" ] \
  || [ -s "$img_extra" ] || [ -n "$img_unavailable" ] \
  || [ "$img_graph_state" = "not-run" ] \
  || [ "$gomod_state" = "not-run" ] \
  || [ -s "$unpinned_file" ] || [ -s "$replaced_file" ] \
  || [ -s "$notices" ]; then verdict="attention"; rc=1
else verdict="ok"; rc=0
fi

cat "$report"
echo "verdict=$verdict"

if [ "$EMIT_JSON" -eq 1 ]; then
  # `null`, not 0, when there was no binary to measure against. A consumer
  # branching on `.linked_raised == 0` must not read "measured and matching"
  # out of a run that measured nothing -- the same not-measured/clean
  # distinction the column itself draws, carried into the machine output.
  if [ "$img_graph_state" = "ok" ]; then
    lj_measured="$linked_measured"; lj_raised="$linked_raised"
    lj_lowered="$linked_lowered";   lj_absent="$linked_absent"
  else
    lj_measured=null; lj_raised=null; lj_lowered=null; lj_absent=null
  fi
  jq -n --arg v "$verdict" --argjson b "$behind" --argjson a "$advisories" \
        --argjson m "$moved" --argjson u "$unresolved" \
        --argjson au "$adv_unknown" --argjson ap "$adv_partial" \
        --argjson fa "$floors_ack" --argjson fe "$floors_expired" \
        --argjson aa "$accepts_ok" --argjson ae "$accepts_expired" \
        --argjson gx "$(wc -l < "$gh_extra" | tr -d ' ')" \
        --argjson gc "$gh_checked" \
        --argjson gs "$(wc -l < "$gh_skipped" | tr -d ' ')" \
        --argjson ix "$(wc -l < "$img_extra" | tr -d ' ')" \
        --argjson iu "$img_unswept" --argjson isw "$img_swept" \
        --argjson ios "$img_out_of_scope" \
        --argjson igt "$img_graph_total" \
        --arg ig "$img_graph_state" --arg ib "$img_base_state" \
        --arg ibv "${base_builder:-${base_runtime:-}}" \
        --arg gm "$gomod_state" --argjson gmt "$gomod_total" \
        --argjson gms "$gomod_seen" --argjson gmu "$gomod_unswept" \
        --argjson gmo "$gomod_out_of_scope" --arg gmsrc "$gomod_source" \
        --arg inp "$DOCKERFILE" --arg irev "$input_rev" --arg ist "$input_state" \
        --argjson lr "$lj_raised" --argjson ll "$lj_lowered" \
        --argjson la "$lj_absent" --argjson lm "$lj_measured" \
        '{verdict:$v, behind:$b, advisories:$a, moved:$m, unresolved:$u,
          advisory_unknown:$au, advisory_partial:$ap,
          floors_acknowledged:$fa, floors_expired:$fe,
          advisories_accepted:$aa, accepts_rearmed:$ae,
          github_only:$gx, github_modules_checked:$gc,
          github_modules_skipped:$gs,
          image_findings:$ix, image_unswept:$iu, image_swept:$isw,
          image_out_of_scope:$ios,
          image_graph:$ig, image_graph_modules:$igt,
          image_base:$ib, image_base_version:$ibv,
          gomod:$gm, gomod_modules:$gmt, gomod_swept:$gms,
          gomod_unswept:$gmu, gomod_out_of_scope:$gmo, gomod_source:$gmsrc,
          input:$inp, input_rev:$irev, input_state:$ist,
          linked_measured:$lm, linked_raised:$lr,
          linked_lowered:$ll, linked_absent:$la}' \
    > "$OUT_DIR/result.json"
  cat "$OUT_DIR/result.json"
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "verdict=$verdict"
    echo "behind=$behind"
    echo "advisories=$advisories"
    echo "moved=$moved"
    echo "advisory_unknown=$adv_unknown"
    echo "advisory_partial=$adv_partial"
    echo "floors_acknowledged=$floors_ack"
    echo "floors_expired=$floors_expired"
    echo "advisories_accepted=$accepts_ok"
    echo "accepts_rearmed=$accepts_expired"
    echo "github_only=$(wc -l < "$gh_extra" | tr -d ' ')"
    echo "github_modules_checked=$gh_checked"
    echo "github_modules_skipped=$(wc -l < "$gh_skipped" | tr -d ' ')"
    echo "image_findings=$(wc -l < "$img_extra" | tr -d ' ')"
    echo "image_unswept=$img_unswept"
    echo "image_out_of_scope=$img_out_of_scope"
    echo "image_swept=$img_swept"
    echo "image_graph=$img_graph_state"
    echo "image_base=$img_base_state"
    # On a run without a readable binary these are `not-measured` rather than
    # 0: a consumer branching on `linked_raised == 0` must not read "measured
    # and matching" out of a run that measured nothing. `image_graph` already
    # carries the same distinction for the sweep.
    if [ "$img_graph_state" = "ok" ]; then
      echo "linked_measured=$linked_measured"
      echo "linked_raised=$linked_raised"
      echo "linked_lowered=$linked_lowered"
      echo "linked_absent=$linked_absent"
    else
      echo "linked_measured=not-measured"
      echo "linked_raised=not-measured"
      echo "linked_lowered=not-measured"
      echo "linked_absent=not-measured"
    fi
    # `gomod_state` alone means "the module LIST was read", which is not the
    # same as "the modules were ASKED about": with the sweep disabled, or with
    # the GitHub budget exhausted before any go.mod row, the list parses fine
    # and nothing is checked. Emitting `ok` there would tell the workflow's
    # `case ... ok) ;;` arm to stay silent about a module set nobody queried --
    # the false clean this whole input exists to remove, re-entering through
    # the machine output after the prose had been fixed. So `ok` is reported
    # only when the list was read AND at least one module was actually swept.
    gomod_out="$gomod_state"
    if [ "$gomod_state" = "ok" ] && [ "$gomod_seen" -eq 0 ]; then
      gomod_out="not-swept"
    fi
    echo "gomod=$gomod_out"
    echo "gomod_findings=$gomod_hits_out"
    echo "gomod_unswept=$gomod_unswept"
    # The input's provenance (T-0656), so a workflow consuming these outputs
    # can record WHICH revision a stored verdict describes without parsing the
    # report prose. `input_rev` is empty, never a placeholder, when no
    # revision could be established -- see `input_state`.
    #
    # The PATH goes through clean_scalar for the reason given above
    # clean_scalar itself: a newline in a value written as `key=value` places
    # the remainder at column 0 of this block, which forges a step output.
    # `--dockerfile` is operator-supplied rather than upstream-controlled, so
    # this is defence in depth rather than a live hole -- but "the current
    # caller happens to be trusted" is exactly the incidental property that
    # note warns against relying on. The revision and state are git's own
    # output and cannot contain a newline.
    echo "input=$(clean_scalar "$DOCKERFILE")"
    echo "input_rev=$input_rev"
    echo "input_state=$input_state"
    echo "report<<$PINREPORT_DELIM"
    cat "$report"
    echo "$PINREPORT_DELIM"
  } >> "$GITHUB_OUTPUT"
fi
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$report" >> "$GITHUB_STEP_SUMMARY"

exit "$rc"

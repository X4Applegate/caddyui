#!/usr/bin/env bash
# code-scanning-gate.sh — refuse a release while main has open code-scanning
# (CodeQL) alerts that are not explicitly acknowledged (T-1098).
#
# WHY
# ---
# The PR "CodeQL" check compares a pull request only against its BASE, so an
# alert that already exists on main never turns a PR red. On 2026-12-05 that
# let 25 open alerts pile up on main unnoticed (24 of them created by the
# v2.69.3 analysis) until #230 fixed them. This gate makes "main is clean" a
# precondition of every release instead of a habit: release-docker.yml's plan
# job and release-binaries.yml's gate job both run it before anything is built
# or published.
#
# WHAT IT CHECKS, IN ORDER
# ------------------------
# 1. THE ANALYSIS IS OF THE COMMIT BEING RELEASED. The open-alert list is only
#    as current as the newest finished CodeQL analysis of main. At tag time
#    that is usually the PREVIOUS commit: the push that made the release
#    commit starts a new CodeQL run, which takes minutes. Reading the alerts
#    straight away judged the wrong commit (review round 2, M1). So the gate
#    first requires, for EVERY --category (default /language:go and
#    /language:javascript-typescript), a finished, error-free CodeQL analysis
#    on --ref whose commit_sha is --sha. It polls every --poll seconds for up
#    to --wait seconds (default 1200, i.e. 20 minutes) and then fails with
#    exit 2. A commit that is never analysed on main (a tag on a branch, or
#    one of several commits pushed at once) therefore cannot be released.
#    If main has already moved past --sha, the alert list in step 2 is main's
#    as of the newer analysis; the gate prints a notice saying so.
# 2. NO UNACKNOWLEDGED OPEN ALERTS on --ref. Each open alert must be listed in
#    the ack file with its rule, a reason and an expiry no more than 90 days
#    ahead; otherwise the release is refused.
#
# RE-PUBLISHING AN OLD TAG (review round 2, L3)
# --------------------------------------------
# The workflows run THIS FILE AND ITS ACK FILE FROM main, not from the ref
# being released: release-docker.yml copies both out of origin/main, and
# release-binaries.yml's gate job checks out main. A tag cut before this gate
# existed has no scripts/code-scanning-gate.sh, so running the copy in the
# tag's checkout would exit 127 when a later main dispatches release-docker
# with version=<old tag>. Step 1 still applies to an old tag: its commit must
# have a CodeQL analysis on main within the newest --max-pages x 100 analyses,
# which holds for a tag cut from main's head while CodeQL ran on main.
#
# USAGE
# -----
#   code-scanning-gate.sh --sha COMMIT [--ref REF] [--category CAT]...
#                         [--wait SECONDS] [--poll SECONDS] [--max-pages N]
#                         [--alerts-file FILE] [--analyses-file FILE]
#                         [--acks FILE] [--today YYYY-MM-DD]
#
#   --sha            REQUIRED. The full commit SHA being released.
#   --ref            branch whose analyses and alerts are checked
#                    (default refs/heads/main)
#   --category       CodeQL category that must have analysed --sha; repeat for
#                    several (default /language:go and
#                    /language:javascript-typescript)
#   --wait / --poll  how long to wait for those analyses, and how often to
#                    look (defaults 1200 and 60 seconds)
#   --max-pages      analyses pages of 100 to search per look (default 5)
#   --alerts-file    read the alert list (the JSON array the code-scanning API
#                    returns) from FILE instead of calling the API. Tests.
#   --analyses-file  read the analyses list from FILE instead of the API. Tests.
#   --acks           acknowledgement file (default: code-scanning-acks.txt
#                    next to this script)
#   --today          override today's date (tests)
#
# Without the *-file options it calls, with GH_TOKEN holding
# `security-events: read`:
#   gh api repos/$GITHUB_REPOSITORY/code-scanning/analyses?ref=REF&tool_name=CodeQL
#   gh api --paginate repos/$GITHUB_REPOSITORY/code-scanning/alerts?state=open&ref=REF
#
# EXIT CODES
#   0  --sha is analysed, and there are no open alerts or every open alert is
#      acknowledged and unexpired
#   1  at least one open alert is not acknowledged (or its ack has expired)
#   2  usage error, malformed ack file, the API could not be read, or no
#      analysis of --sha appeared within --wait. FAILS CLOSED: a gate that
#      cannot see the current alerts must not report clean.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
alerts_file=""
analyses_file=""
acks="$here/code-scanning-acks.txt"
ref="refs/heads/main"
sha=""
categories=()
wait_s=1200
poll_s=60
max_pages=5
today="$(date -u +%F)"

die() { echo "::error::code-scanning-gate: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --alerts-file)   alerts_file="${2:?}"; shift 2 ;;
    --analyses-file) analyses_file="${2:?}"; shift 2 ;;
    --acks)          acks="${2:?}"; shift 2 ;;
    --ref)           ref="${2:?}"; shift 2 ;;
    --sha)           sha="${2:?}"; shift 2 ;;
    --category)      categories+=("${2:?}"); shift 2 ;;
    --wait)          wait_s="${2:?}"; shift 2 ;;
    --poll)          poll_s="${2:?}"; shift 2 ;;
    --max-pages)     max_pages="${2:?}"; shift 2 ;;
    --today)         today="${2:?}"; shift 2 ;;
    *) die "unknown argument '$1'" ;;
  esac
done

[ "${#categories[@]}" -gt 0 ] || categories=("/language:go" "/language:javascript-typescript")
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || die "--sha must be the full 40-character commit SHA being released (got '$sha')"
for n in "$wait_s" "$poll_s" "$max_pages"; do
  [[ "$n" =~ ^[0-9]+$ ]] || die "--wait, --poll and --max-pages take a whole number (got '$n')"
done
[ "$max_pages" -ge 1 ] || die "--max-pages must be at least 1"

# A date is valid only if GNU date reads it back as the same YYYY-MM-DD, which
# refuses 2026-99-99 and 2026-02-30 alike.
real_date() { [[ "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && [ "$(date -u -d "$1" +%F 2>/dev/null)" = "$1" ]; }
real_date "$today" || die "bad --today '$today'"
max_expiry="$(date -u -d "$today +90 days" +%F)"
[ -f "$acks" ] || die "ack file '$acks' is missing"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cats_json="$(printf '%s\n' "${categories[@]}" | jq -R . | jq -s .)"
short="${sha:0:12}"

# ---- parse acks (before any waiting, so a bad file fails at once) -----------
# Format, one per line ('#' comments and blank lines ignored):
#   <alert-number> rule=<rule-id> expires=YYYY-MM-DD [ref=T-xxxx] reason=<prose to end of line>
: > "$tmp/acks.tsv"
lineno=0
while IFS= read -r line || [ -n "$line" ]; do
  lineno=$((lineno+1))
  line="${line%%$'\r'}"
  [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
  re='^[[:space:]]*([0-9]+)[[:space:]]+rule=([^[:space:]]+)[[:space:]]+expires=([0-9]{4}-[0-9]{2}-[0-9]{2})([[:space:]]+ref=[^[:space:]]+)?[[:space:]]+reason=(.*[^[:space:]].*)$'
  if [[ ! "$line" =~ $re ]]; then
    die "$acks:$lineno is malformed (need '<number> rule=<id> expires=YYYY-MM-DD [ref=T-xxxx] reason=<why>'): $line"
  fi
  num="${BASH_REMATCH[1]}" arule="${BASH_REMATCH[2]}" aexp="${BASH_REMATCH[3]}" areason="${BASH_REMATCH[5]}"
  # Review round 2, L2: a real calendar date, and no more than 90 days ahead,
  # so an acknowledgement cannot be made permanent with 9999-12-31.
  real_date "$aexp" || die "$acks:$lineno: expires=$aexp is not a real date"
  if [[ "$aexp" > "$max_expiry" ]]; then
    die "$acks:$lineno: expires=$aexp is more than 90 days ahead (latest allowed today: $max_expiry). Renew an acknowledgement instead of making it long-lived."
  fi
  printf '%s\t%s\t%s\t%s\n' "$num" "$arule" "$aexp" "$areason" >> "$tmp/acks.tsv"
done < "$acks"

dups="$(cut -f1 "$tmp/acks.tsv" | sort | uniq -d)"
[ -z "$dups" ] || die "alert(s) acknowledged twice in $acks: $dups"

# ---- step 1: wait for a CodeQL analysis of --sha in every category ---------
missing_categories() { # analyses.json -> categories with no usable analysis of $sha
  jq -r --arg sha "$sha" --argjson cats "$cats_json" '
    [ .[] | select(.commit_sha == $sha and ((.error // "") == "")) | .category ] as $have
    | $cats - $have | .[]' "$1"
}

fetch_analyses() { # -> $tmp/analyses.json
  if [ -n "$analyses_file" ]; then
    jq -e 'type == "array"' "$analyses_file" >/dev/null 2>&1 \
      || die "'$analyses_file' is not a JSON array of analyses"
    cp "$analyses_file" "$tmp/analyses.json"
    return
  fi
  : "${GITHUB_REPOSITORY:?code-scanning-gate: GITHUB_REPOSITORY is not set}"
  : > "$tmp/analyses.ndjson"
  local page
  for ((page = 1; page <= max_pages; page++)); do
    if ! gh api "repos/$GITHUB_REPOSITORY/code-scanning/analyses?ref=$ref&tool_name=CodeQL&per_page=100&page=$page" \
          --jq '.[]' > "$tmp/page.ndjson" 2> "$tmp/err"; then
      echo "::error::code-scanning-gate: could not read code-scanning analyses for $ref: $(tr '\n' ' ' < "$tmp/err")" >&2
      echo "::error::The job needs 'permissions: security-events: read'. Failing closed: a release is not allowed while the analysis state is unknown." >&2
      exit 2
    fi
    [ -s "$tmp/page.ndjson" ] || break
    cat "$tmp/page.ndjson" >> "$tmp/analyses.ndjson"
    jq -s '.' "$tmp/analyses.ndjson" > "$tmp/analyses.json"
    [ -n "$(missing_categories "$tmp/analyses.json")" ] || return 0
  done
  jq -s '.' "$tmp/analyses.ndjson" > "$tmp/analyses.json"
}

start=$SECONDS
while :; do
  fetch_analyses
  missing="$(missing_categories "$tmp/analyses.json" | paste -sd ' ' -)"
  [ -n "$missing" ] || break
  waited=$((SECONDS - start))
  if [ "$waited" -ge "$wait_s" ]; then
    echo "::error::code-scanning-gate: no finished CodeQL analysis of $short on $ref for: $missing (waited ${waited}s of ${wait_s}s). The open-alert list would describe another commit, so the release is refused. Check the CodeQL workflow run for this commit, or re-run the release once it has finished." >&2
    echo "Newest analysis per category on $ref:" >&2
    jq -r --argjson cats "$cats_json" '$cats[] as $c
      | ([ .[] | select(.category == $c) ] | sort_by(.created_at) | last) as $l
      | "  \($c): \(if $l then "\($l.commit_sha[0:12]) at \($l.created_at)\(if ($l.error // "") != "" then " (error: \($l.error))" else "" end)" else "none" end)"' \
      "$tmp/analyses.json" >&2
    exit 2
  fi
  echo "code-scanning-gate: waiting for CodeQL to analyse $short on $ref (missing: $missing); ${waited}s of ${wait_s}s."
  sleep "$poll_s"
done
echo "code-scanning-gate: $short has a CodeQL analysis on $ref for: ${categories[*]}."
jq -r --arg sha "$sha" --argjson cats "$cats_json" '$cats[] as $c
  | ([ .[] | select(.category == $c and ((.error // "") == "")) ] | sort_by(.created_at) | last) as $l
  | select($l.commit_sha != $sha)
  | "::notice::code-scanning-gate: main has moved past \($sha[0:12]): the newest \($c) analysis is of \($l.commit_sha[0:12]), so the open alerts below are main as of that commit."' \
  "$tmp/analyses.json"

# ---- step 2: fetch the open alerts --------------------------------------------
if [ -z "$alerts_file" ]; then
  : "${GITHUB_REPOSITORY:?code-scanning-gate: GITHUB_REPOSITORY is not set}"
  alerts_file="$tmp/alerts.json"
  # --paginate concatenates pages; flatten them with --jq '.[]' and re-slurp.
  if ! gh api --paginate \
        "repos/$GITHUB_REPOSITORY/code-scanning/alerts?state=open&ref=$ref&per_page=100" \
        --jq '.[]' > "$tmp/alerts.ndjson" 2> "$tmp/err"; then
    echo "::error::code-scanning-gate: could not read code-scanning alerts for $ref: $(tr '\n' ' ' < "$tmp/err")" >&2
    echo "::error::The job needs 'permissions: security-events: read'. Failing closed: a release is not allowed while the alert state is unknown." >&2
    exit 2
  fi
  jq -s '.' "$tmp/alerts.ndjson" > "$alerts_file"
fi

jq -e 'type == "array"' "$alerts_file" >/dev/null 2>&1 \
  || die "'$alerts_file' is not a JSON array of alerts"

# ---- judge -----------------------------------------------------------------------
jq -r '.[] | select((.state // "open") == "open")
       | [ (.number|tostring), (.rule.id // "?"), (.rule.security_severity_level // .rule.severity // "?"),
           (.most_recent_instance.location.path // "?") + ":" + ((.most_recent_instance.location.start_line // 0)|tostring),
           (.html_url // "") ] | @tsv' "$alerts_file" > "$tmp/open.tsv"

total=0 acked=0 blocking=0
: > "$tmp/blocking.txt"
while IFS=$'\t' read -r num rule sev loc url; do
  total=$((total+1))
  ack="$(awk -F'\t' -v n="$num" '$1==n' "$tmp/acks.tsv")"
  if [ -n "$ack" ]; then
    IFS=$'\t' read -r _ arule aexp areason <<< "$ack"
    if [ "$arule" != "$rule" ]; then
      printf '  #%s %s [%s] %s %s\n      ack names rule %s, alert is %s - not acknowledged\n' "$num" "$rule" "$sev" "$loc" "$url" "$arule" "$rule" >> "$tmp/blocking.txt"
      blocking=$((blocking+1)); continue
    fi
    if [[ "$aexp" < "$today" ]]; then
      printf '  #%s %s [%s] %s %s\n      acknowledgement EXPIRED %s\n' "$num" "$rule" "$sev" "$loc" "$url" "$aexp" >> "$tmp/blocking.txt"
      blocking=$((blocking+1)); continue
    fi
    acked=$((acked+1))
    printf '  acknowledged #%s %s %s (until %s): %s\n' "$num" "$rule" "$loc" "$aexp" "$areason"
    continue
  fi
  printf '  #%s %s [%s] %s %s\n' "$num" "$rule" "$sev" "$loc" "$url" >> "$tmp/blocking.txt"
  blocking=$((blocking+1))
done < "$tmp/open.tsv"

# Acks for alerts that are no longer open are stale: say so, do not fail.
while IFS=$'\t' read -r num _ _ _; do
  awk -F'\t' -v n="$num" '$1==n{f=1} END{exit !f}' "$tmp/open.tsv" \
    || echo "::warning::code-scanning-gate: ack for alert #$num in $(basename "$acks") matches no open alert on $ref; remove it."
done < "$tmp/acks.tsv"

echo "code-scanning-gate: $ref has $total open alert(s): $acked acknowledged, $blocking blocking."
if [ "$blocking" -gt 0 ]; then
  echo "::error::Release refused: $blocking open code-scanning alert(s) on $ref. Fix them on main first (the PR CodeQL check only compares against the base, so these never failed a PR), or acknowledge each in scripts/code-scanning-acks.txt with a reason and an expiry."
  cat "$tmp/blocking.txt"
  exit 1
fi
exit 0

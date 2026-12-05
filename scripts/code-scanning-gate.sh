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
# USAGE
# -----
#   code-scanning-gate.sh [--alerts-file FILE] [--acks FILE] [--ref REF] [--today YYYY-MM-DD]
#
#   --alerts-file  read the alert list (the JSON array the code-scanning API
#                  returns) from FILE instead of calling the API. Tests use it.
#   --acks         acknowledgement file (default scripts/code-scanning-acks.txt)
#   --ref          branch whose alerts are checked (default refs/heads/main)
#   --today        override today's date (tests)
#
# Without --alerts-file it calls
#   gh api --paginate repos/$GITHUB_REPOSITORY/code-scanning/alerts?state=open&ref=REF
# which needs GH_TOKEN with `security-events: read`.
#
# EXIT CODES
#   0  no open alerts, or every open alert is acknowledged and unexpired
#   1  at least one open alert is not acknowledged (or its ack has expired)
#   2  usage error, malformed ack file, or the API could not be read.
#      FAILS CLOSED: a gate that cannot see the alerts must not report clean.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
alerts_file=""
acks="$here/code-scanning-acks.txt"
ref="refs/heads/main"
today="$(date -u +%F)"

while [ $# -gt 0 ]; do
  case "$1" in
    --alerts-file) alerts_file="${2:?}"; shift 2 ;;
    --acks)        acks="${2:?}"; shift 2 ;;
    --ref)         ref="${2:?}"; shift 2 ;;
    --today)       today="${2:?}"; shift 2 ;;
    *) echo "::error::code-scanning-gate: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

[[ "$today" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "::error::code-scanning-gate: bad --today '$today'" >&2; exit 2; }
[ -f "$acks" ] || { echo "::error::code-scanning-gate: ack file '$acks' is missing" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# ---- fetch -------------------------------------------------------------------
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
  || { echo "::error::code-scanning-gate: '$alerts_file' is not a JSON array of alerts" >&2; exit 2; }

# ---- parse acks ----------------------------------------------------------------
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
    echo "::error::code-scanning-gate: $acks:$lineno is malformed (need '<number> rule=<id> expires=YYYY-MM-DD [ref=T-xxxx] reason=<why>'): $line" >&2
    exit 2
  fi
  printf '%s\t%s\t%s\t%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[5]}" >> "$tmp/acks.tsv"
done < "$acks"

dups="$(cut -f1 "$tmp/acks.tsv" | sort | uniq -d)"
[ -z "$dups" ] || { echo "::error::code-scanning-gate: alert(s) acknowledged twice in $acks: $dups" >&2; exit 2; }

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

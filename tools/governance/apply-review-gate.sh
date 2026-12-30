#!/usr/bin/env bash
# Apply the independent-review baseline (docs/governance/recommended-ruleset.json)
# to the repository's `main` ruleset, then verify the live settings.
#
# The gate turns on the two review settings SECURITY.md defers until a second
# maintainer holds write access: one approving review per pull request, and
# approval of the most recent push. Applying it to a single-maintainer
# repository would make every merge impossible, so this script refuses to apply
# until at least two direct collaborators can push.
#
# Everything is fail-closed and recoverable: the current ruleset is exported
# to a snapshot file before applying the gate. Apply verifies the committed
# baseline. Restore verifies the settings in the submitted snapshot.
#
# Usage:
#   tools/governance/apply-review-gate.sh [--plan]   # preview only
#   tools/governance/apply-review-gate.sh --apply    # apply and verify
#   tools/governance/apply-review-gate.sh --check    # verify only, no writes
#   tools/governance/apply-review-gate.sh --restore <snapshot.json>
#
# Environment overrides: REPO (default aisecnomad/Nexus-TatarusGate),
# RULESET_ID (default 28669761), EXPECTED (default the committed baseline).
set -euo pipefail

REPO="${REPO:-aisecnomad/Nexus-TatarusGate}"
RULESET_ID="${RULESET_ID:-28669761}"
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "invalid REPO override" >&2; exit 2; }
[[ "$RULESET_ID" =~ ^[0-9]+$ ]] || { echo "invalid RULESET_ID override" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
EXPECTED="${EXPECTED:-$root/docs/governance/recommended-ruleset.json}"

mode="plan"
snapshot=""
case "$#:${1:-}" in
  0:|1:--plan) ;;
  1:--apply) mode="apply" ;;
  1:--check) mode="check" ;;
  2:--restore) mode="restore"; snapshot="$2" ;;
  *) echo "usage: apply-review-gate.sh [--plan | --apply | --check | --restore <snapshot.json>]" >&2; exit 2 ;;
esac
umask 077
target=(--repository "$REPO" --ruleset-id "$RULESET_ID")
preflight() { python3 -I "$here/review_plan.py" "${target[@]}" "$@"; }

command -v gh >/dev/null || { echo "this procedure uses the gh CLI; install and authenticate it first" >&2; exit 2; }

api() { gh api "repos/$REPO/rulesets/$RULESET_ID" "$@"; }

if [[ "$mode" == "plan" ]]; then
  api | preflight --plan "$EXPECTED"
  exit 0
fi

if [[ "$mode" == "restore" ]]; then
  [[ -f "$snapshot" ]] || { echo "snapshot not found: $snapshot" >&2; exit 2; }
  restore_payload="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-restore.XXXXXXXX")"
  trap 'rm -f "$restore_payload"' EXIT
  python3 -I "$here/verify_review_gate.py" --prepare-restore --expected "$EXPECTED" \
    --repository "$REPO" --ruleset-id "$RULESET_ID" "$snapshot" > "$restore_payload"
  api -X PUT --input "$restore_payload" >/dev/null
  api | preflight --compare "$restore_payload" || { echo "restore verification failed" >&2; exit 1; }
  exit 0
fi

if [[ "$mode" == "apply" ]]; then
  gh api "repos/$REPO/collaborators?affiliation=direct&per_page=100" --paginate --slurp \
    | preflight --maintainers

  snapshot="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-backup.XXXXXXXX")"
  patched="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-patched.XXXXXXXX")"
  trap 'rm -f "$patched"' EXIT
  api > "$snapshot"
  echo "exported the current ruleset to $snapshot (keep it; --restore puts it back)"

  # Patch only the two deferred review settings onto the live ruleset so
  # stronger live protections (higher review count, stricter CodeQL, extra
  # status checks) are never overwritten (docs/governance/branch-protection.md).
  preflight --prepare "$EXPECTED" < "$snapshot" > "$patched"
  # Narrow the read/modify/write window. The owner must serialize changes.
  api | preflight --compare "$snapshot"
  api -X PUT --input "$patched" >/dev/null
  echo "applied the two independent-review settings to ruleset $RULESET_ID"
fi

fresh="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-verify.XXXXXXXX")"
trap 'rm -f "$fresh" "${patched:-}"' EXIT
api > "$fresh"
if [[ "$mode" == "apply" ]]; then
  preflight --compare "$patched" < "$fresh"
fi
python3 -I "$here/verify_review_gate.py" --expected "$EXPECTED" "$fresh"
if [[ -f "$root/tools/ci/check_main_ruleset.py" && "$REPO" == "aisecnomad/Nexus-TatarusGate" && "$RULESET_ID" == "28669761" ]]; then
  python3 -I "$root/tools/ci/check_main_ruleset.py" "$fresh"
fi

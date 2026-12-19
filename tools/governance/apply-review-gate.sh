#!/usr/bin/env bash
# Apply the independent-review baseline (docs/governance/recommended-ruleset.json)
# to the repository's `main` ruleset, then verify the live settings.
#
# The gate turns on the two review settings SECURITY.md defers until a second
# maintainer holds write access: one approving review per pull request, and
# approval of the most recent push. Applying it to a single-maintainer
# repository would make every merge impossible, so this script refuses to run
# until at least two direct collaborators can push.
#
# Everything is fail-closed and recoverable: the current ruleset is exported
# to a snapshot file before any change, every write is verified against the
# committed baseline afterwards, and --restore puts the snapshot back.
#
# Usage:
#   tools/governance/apply-review-gate.sh            # apply and verify
#   tools/governance/apply-review-gate.sh --check    # verify only, no writes
#   tools/governance/apply-review-gate.sh --restore <snapshot.json>
#
# Environment overrides: REPO (default aisecnomad/Nexus-TatarusGate),
# RULESET_ID (default 28669761), EXPECTED (default the committed baseline).
set -euo pipefail

REPO="${REPO:-aisecnomad/Nexus-TatarusGate}"
RULESET_ID="${RULESET_ID:-28669761}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
EXPECTED="${EXPECTED:-$root/docs/governance/recommended-ruleset.json}"

mode="apply"
snapshot=""
case "${1:-}" in
  "") ;;
  --check) mode="check" ;;
  --restore) mode="restore"; snapshot="${2:?--restore needs a snapshot file}" ;;
  *) echo "usage: apply-review-gate.sh [--check | --restore <snapshot.json>]" >&2; exit 2 ;;
esac

command -v gh >/dev/null || { echo "this procedure uses the gh CLI; install and authenticate it first" >&2; exit 2; }

api() { gh api "repos/$REPO/rulesets/$RULESET_ID" "$@"; }

if [[ "$mode" == "restore" ]]; then
  [[ -f "$snapshot" ]] || { echo "snapshot not found: $snapshot" >&2; exit 2; }
  restore_payload="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-restore.XXXXXXXX.json")"
  trap 'rm -f "$restore_payload"' EXIT
  python3 -I "$here/verify_review_gate.py" --prepare-restore "$snapshot" > "$restore_payload"
  api -X PUT --input "$restore_payload" >/dev/null
  echo "restored the ruleset from $snapshot; verifying against the snapshot itself"
  api | python3 -I "$here/verify_review_gate.py" --expected "$snapshot" -
  exit 0
fi

if [[ "$mode" == "apply" ]]; then
  push_collaborators="$(
    gh api "repos/$REPO/collaborators?affiliation=direct&per_page=100" \
      --jq '[.[] | select(.permissions.push or .permissions.maintain or .permissions.admin)] | length'
  )"
  if [[ "$push_collaborators" -lt 2 ]]; then
    echo "refusing to apply the independent-review gate:" >&2
    echo "  $REPO has $push_collaborators collaborator(s) who can push." >&2
    echo "  With one maintainer, a required approving review makes every merge" >&2
    echo "  impossible. Add the second maintainer first (see" >&2
    echo "  docs/how-to/add-a-maintainer.md), then re-run this script." >&2
    exit 2
  fi

  umask 077
  snapshot="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-backup.XXXXXXXX.json")"
  patched="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-patched.XXXXXXXX.json")"
  trap 'rm -f "$patched"' EXIT
  api > "$snapshot"
  echo "exported the current ruleset to $snapshot (keep it; --restore puts it back)"

  # Patch only the two deferred review settings onto the live ruleset so
  # stronger live protections (higher review count, stricter CodeQL, extra
  # status checks) are never overwritten (docs/governance/branch-protection.md).
  python3 -I "$here/verify_review_gate.py" --prepare-apply --expected "$EXPECTED" "$snapshot" > "$patched"
  api -X PUT --input "$patched" >/dev/null
  echo "applied the two independent-review settings to ruleset $RULESET_ID"
fi

fresh="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-verify.XXXXXXXX.json")"
trap 'rm -f "$fresh" "${patched:-}"' EXIT
api > "$fresh"
python3 -I "$here/verify_review_gate.py" --expected "$EXPECTED" "$fresh"
if [[ -f "$root/tools/ci/check_main_ruleset.py" && "$REPO" == "aisecnomad/Nexus-TatarusGate" && "$RULESET_ID" == "28669761" ]]; then
  python3 -I "$root/tools/ci/check_main_ruleset.py" "$fresh"
fi

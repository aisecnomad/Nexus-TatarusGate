#!/usr/bin/env bash
# Apply the independent-review baseline (docs/governance/recommended-ruleset.json)
# to the repository's `main` ruleset, then verify the live settings.
#
# The gate turns on the two review settings SECURITY.md defers until a second
# maintainer holds write access: one approving review per pull request, and
# approval of the most recent push. Applying it to a single-maintainer
# repository would make every merge impossible, so this script refuses to run
# until two distinct direct User accounts can push. The owner confirms the
# second account is controlled by an independent maintainer.
#
# Everything is fail-closed and recoverable: the current ruleset is exported
# to a snapshot file before applying the gate. Apply verifies the committed
# baseline. Restore verifies the settings in the submitted snapshot.
#
# Usage:
#   tools/governance/apply-review-gate.sh            # apply and verify
#   tools/governance/apply-review-gate.sh --plan     # preview PUT payload, no writes
#   tools/governance/apply-review-gate.sh --check    # verify only, no writes
#   tools/governance/apply-review-gate.sh --restore <snapshot.json>
#
# Environment overrides: REPO (default aisecnomad/Nexus-TatarusGate),
# RULESET_ID (default 28669761), EXPECTED (default the committed baseline),
# REVIEWER (an optional exact login to check during plan and apply).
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
  --plan) mode="plan" ;;
  --check) mode="check" ;;
  --restore) mode="restore"; snapshot="${2:?--restore needs a snapshot file}" ;;
  *) echo "usage: apply-review-gate.sh [--plan | --check | --restore <snapshot.json>]" >&2; exit 2 ;;
esac

command -v gh >/dev/null || { echo "this procedure uses the gh CLI; install and authenticate it first" >&2; exit 2; }

api() { gh api "repos/$REPO/rulesets/$RULESET_ID" "$@"; }

if [[ "$mode" == "restore" ]]; then
  [[ -f "$snapshot" ]] || { echo "snapshot not found: $snapshot" >&2; exit 2; }
  restore_payload="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-restore.XXXXXXXX")"
  trap 'rm -f "$restore_payload"' EXIT
  python3 -I "$here/verify_review_gate.py" --prepare-restore --expected "$EXPECTED" \
    --repository "$REPO" --ruleset-id "$RULESET_ID" "$snapshot" > "$restore_payload"
  api -X PUT --input "$restore_payload" >/dev/null
  api | python3 -I "$here/verify_review_gate.py" --verify-restore "$restore_payload" -
  exit 0
fi

if [[ "$mode" == "apply" || "$mode" == "plan" ]]; then
  operator="$(gh api user --jq 'select(.type == "User") | .login')"
  [[ -n "$operator" ]] || { echo "use the repository owner's user account" >&2; exit 2; }
  push_accounts="$(
    gh api "repos/$REPO/collaborators?affiliation=direct&per_page=100" --paginate \
      --jq '.[] | [.login, .type, .permissions.push] | @tsv' |
      LC_ALL=C sort -fu
  )"
  shopt -s nocasematch  # GitHub logins are case-insensitive.
  push_count=0
  reviewer_found=false
  while IFS=$'\t' read -r login account_type can_push; do
    [[ -n "$login" && "$account_type" == "User" && "$can_push" == "true" ]] || continue
    push_count=$((push_count + 1))
    if [[ "$login" != "$operator" && ( -z "${REVIEWER:-}" || "$login" == "$REVIEWER" ) ]]; then
      echo "eligible reviewer account: $login" >&2
      reviewer_found=true
    fi
  done <<< "$push_accounts"
  shopt -u nocasematch
  if (( push_count < 2 )) || [[ "$reviewer_found" != true ]]; then
    echo "requires two direct user accounts with write access and a reviewer distinct from $operator" >&2
    echo "check the reviewer login and repository access in docs/how-to/add-a-maintainer.md" >&2
    exit 2
  fi

  prepare_apply=(python3 -I "$here/verify_review_gate.py" --prepare-apply --expected "$EXPECTED")
  if [[ "$mode" == "plan" ]]; then
    api | "${prepare_apply[@]}" -
    exit 0
  fi

  umask 077
  snapshot="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-backup.XXXXXXXX")"
  patched="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-patched.XXXXXXXX")"
  trap 'rm -f "$patched"' EXIT
  api > "$snapshot"
  echo "exported the current ruleset to $snapshot (keep it; --restore puts it back)"

  # Patch only the two deferred review settings onto the live ruleset so
  # stronger live protections (higher review count, stricter CodeQL, extra
  # status checks) are never overwritten (docs/governance/branch-protection.md).
  "${prepare_apply[@]}" "$snapshot" > "$patched"
  api -X PUT --input "$patched" >/dev/null
  echo "applied the two independent-review settings to ruleset $RULESET_ID"
fi

fresh="$(mktemp "${TMPDIR:-/tmp}/tatarusgate-ruleset-verify.XXXXXXXX")"
trap 'rm -f "$fresh" "${patched:-}"' EXIT
api > "$fresh"
python3 -I "$here/verify_review_gate.py" --expected "$EXPECTED" "$fresh"
if [[ -f "$root/tools/ci/check_main_ruleset.py" && "$REPO" == "aisecnomad/Nexus-TatarusGate" && "$RULESET_ID" == "28669761" ]]; then
  python3 -I "$root/tools/ci/check_main_ruleset.py" "$fresh"
fi

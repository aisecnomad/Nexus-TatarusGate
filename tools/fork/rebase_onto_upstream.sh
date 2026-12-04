#!/usr/bin/env bash
# Rebase every TatarusGate patch branch onto a new upstream tag.
#
# Usage: tools/fork/rebase_onto_upstream.sh <new-tag> [old-tag]
#   new-tag: the upstream release to rebase onto (e.g. v1.9.0)
#   old-tag: the upstream release the branches are currently based on
#            (default: read from agentgateway.lock)
#
# The script rebases each gap branch independently, then rebuilds the
# integration branch. If a rebase fails, it aborts and reports the
# conflict so the developer can resolve it manually.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tatarusgate_root="$(cd "$here/../.." && pwd)"

new_tag="${1:?usage: rebase_onto_upstream.sh <new-tag> [old-tag]}"

if [[ -n "${2:-}" ]]; then
  old_tag="$2"
elif [[ -f "$tatarusgate_root/tools/ci/agentgateway.lock" ]]; then
  source "$tatarusgate_root/tools/ci/agentgateway.lock"
  old_tag="${AGENTGATEWAY_VERSION:-v1.8.1}"
else
  old_tag="v1.8.1"
fi

echo "Rebasing from $old_tag onto $new_tag"
git fetch upstream --tags

# Verify both tags exist.
for tag in "$old_tag" "$new_tag"; do
  if ! git rev-parse "$tag^{commit}" >/dev/null 2>&1; then
    echo "error: tag $tag not found" >&2
    exit 1
  fi
done

branches=(
  "tatarusgate/gap1-mutation-digest"
  "tatarusgate/gap2-denial-mapping"
  "tatarusgate/gap3-nonterminal-mcp"
  "tatarusgate/gap4-extproc-ordering"
  "tatarusgate/gap5-peer-credential"
)

failed=()
succeeded=()
original_branch="$(git branch --show-current)"

for branch in "${branches[@]}"; do
  if ! git show-ref --verify --quiet "refs/heads/$branch" 2>/dev/null; then
    echo "skip: $branch does not exist"
    continue
  fi
  echo ""
  echo "--- Rebasing $branch ---"
  git checkout "$branch"
  if git rebase --onto "$new_tag" "$old_tag"; then
    succeeded+=("$branch")
    echo "ok: $branch rebased onto $new_tag"
  else
    git rebase --abort
    failed+=("$branch")
    echo "CONFLICT: $branch could not be rebased automatically"
  fi
done

# Rebuild the integration branch from the successfully rebased branches.
echo ""
echo "--- Rebuilding tatarusgate/all ---"
git checkout -B "tatarusgate/all" "$new_tag"
merge_failed=false
for branch in "${succeeded[@]}"; do
  echo "Merging $branch..."
  if ! git merge --no-edit "$branch"; then
    echo "CONFLICT merging $branch into tatarusgate/all"
    git merge --abort
    merge_failed=true
    break
  fi
done

git checkout "$original_branch" 2>/dev/null || true

echo ""
echo "=== Rebase summary ==="
echo "Target: $new_tag"
if [[ ${#succeeded[@]} -gt 0 ]]; then
  echo "Succeeded: ${succeeded[*]}"
fi
if [[ ${#failed[@]} -gt 0 ]]; then
  echo "FAILED (need manual rebase): ${failed[*]}"
fi
if $merge_failed; then
  echo "Integration branch: CONFLICT (needs manual merge)"
else
  echo "Integration branch: rebuilt"
fi
echo ""
echo "After resolving any conflicts:"
echo "  1. Run the upstream test suite: cargo test"
echo "  2. Tag: git tag tatarusgate-$new_tag tatarusgate/all"
echo "  3. Push: git push origin --tags tatarusgate/all ${branches[*]}"
echo "  4. Update tools/ci/agentgateway.lock in Nexus-TatarusGate"

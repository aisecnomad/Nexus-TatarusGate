#!/usr/bin/env bash
# Create the five patch branches for the TatarusGate thin fork of agentgateway.
# Run this once after cloning the fork.
#
# Usage: tools/fork/create_patch_branches.sh [upstream-tag]
#   upstream-tag defaults to the version in tools/ci/agentgateway.lock
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tatarusgate_root="$(cd "$here/../.." && pwd)"

# Read the pinned version from the lock file.
if [[ -f "$tatarusgate_root/tools/ci/agentgateway.lock" ]]; then
  # shellcheck source=../ci/agentgateway.lock
  source "$tatarusgate_root/tools/ci/agentgateway.lock"
  default_tag="${AGENTGATEWAY_VERSION:-v1.8.1}"
else
  default_tag="v1.8.1"
fi

tag="${1:-$default_tag}"
echo "Creating patch branches from upstream tag: $tag"

# Verify the tag exists.
if ! git rev-parse "upstream/$tag" >/dev/null 2>&1; then
  echo "Tag $tag not found. Fetching upstream..."
  git fetch upstream --tags
fi
if ! git rev-parse "upstream/$tag" >/dev/null 2>&1; then
  # Tags are not prefixed with the remote name.
  if ! git rev-parse "$tag" >/dev/null 2>&1; then
    echo "error: tag $tag does not exist in upstream" >&2
    exit 1
  fi
  base="$tag"
else
  base="upstream/$tag"
fi

branches=(
  "tatarusgate/gap1-mutation-digest"
  "tatarusgate/gap2-denial-mapping"
  "tatarusgate/gap3-nonterminal-mcp"
  "tatarusgate/gap4-extproc-ordering"
  "tatarusgate/gap5-peer-credential"
)

for branch in "${branches[@]}"; do
  if git show-ref --verify --quiet "refs/heads/$branch" 2>/dev/null; then
    echo "skip: $branch already exists"
  else
    git branch "$branch" "$base"
    echo "created: $branch -> $tag"
  fi
done

# Create the integration branch.
integration="tatarusgate/all"
if git show-ref --verify --quiet "refs/heads/$integration" 2>/dev/null; then
  echo "skip: $integration already exists"
else
  git branch "$integration" "$base"
  echo "created: $integration -> $tag"
fi

echo ""
echo "Patch branches created. Next steps:"
echo "  1. Check out each branch and implement its gap"
echo "  2. Merge all into tatarusgate/all"
echo "  3. Run the upstream test suite on tatarusgate/all"
echo "  4. Tag and release"
echo ""
echo "See docs/agentgateway-patches.md for the gap descriptions."

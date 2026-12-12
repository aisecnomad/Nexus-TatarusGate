#!/usr/bin/env bash
# Prepare two independent upstream PRs from the objects in a pinned rehearsal.
# Never push, switch branches, execute a build, or modify the rehearsal index.
set -euo pipefail
if [[ $# != 2 ]]; then
  echo 'usage: bash prepare-hooks.sh PINNED_REHEARSAL NEW_DIRECTORY' >&2
  exit 2
fi
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$here/../read_lock.sh"
read_lock "$here/../agentgateway.lock" AGENTGATEWAY_
read_lock "$here/hooks.lock" HOOK_
base=$AGENTGATEWAY_UPSTREAM_COMMIT
fork=$AGENTGATEWAY_FORK_COMMIT
[[ ! -e $2 && ! -L $2 ]] || { echo 'Output directory must be new' >&2; exit 1; }
dest=$(realpath -m -- "$2")
scratch=$(mktemp -d)
scratch=$(realpath -- "$scratch")
trap 'rm -rf -- "$scratch"' EXIT
export GIT_INDEX_FILE="$scratch/index" GIT_NO_REPLACE_OBJECTS=1
cd -- "$1"
die() { echo "$1" >&2; exit 1; }
sha='^[0-9a-f]{40}$'
[[ $base =~ $sha && $fork =~ $sha && $base != "$fork" ]] || die 'Invalid gateway commits'
git merge-base --is-ancestor "$base" "$fork" || die 'Wrong upstream base'
# The rehearsal may have rewritten merge commits while preserving the pinned tree.
head_tree=$(git rev-parse --verify 'HEAD^{tree}')
fork_tree=$(git rev-parse --verify "$fork^{tree}")
[[ $head_tree == "$fork_tree" ]] || die 'Expected the pinned fork rehearsal'

src=crates/agentgateway/src
diff=(--no-ext-diff --no-textconv --no-renames --binary --full-index --src-prefix=a/ --dst-prefix=b/)
apply=(--cached --whitespace=error-all)
topic() {
  [[ $1 =~ $sha ]] || die 'Invalid hook commit'
  git merge-base --is-ancestor "$base" "$1" && git merge-base --is-ancestor "$1" "$fork" ||
    die 'Hook commit outside the pinned history'
  git diff "${diff[@]}" "$1^" "$1" -- | git apply "${apply[@]}"
}
verify() {
  local tree
  tree=$(git write-tree)
  [[ $tree == "$1" ]] || die "Unexpected $2 tree: $tree"
  git diff --cached --check "$base" --
}
emit() {
  local name=$1 expected=$2
  shift 2
  local actual paths
  actual=$(git diff --cached --no-renames --name-only "$base" -- | LC_ALL=C sort)
  paths=$(printf '%s\n' "$@" | LC_ALL=C sort)
  [[ $actual == "$paths" ]] || die "Unexpected paths in $name"
  verify "$expected" "$name"
  git diff "${diff[@]}" --cached "$base" -- > "$scratch/$name.patch"
  # Check the actual exported bytes on a fresh index.
  git read-tree "$base"
  git apply "${apply[@]}" "$scratch/$name.patch"
  verify "$expected" "$name"
}

git read-tree "$base"
topic "$HOOK_MUTATION"
topic "$HOOK_TRANSLATION"
git apply "${apply[@]}" --include="$src/proxy/httpproxy.rs" "$here/compatibility.patch"
git apply "${apply[@]}" --include="$src/mcp/guardrails/mod.rs" "$here/hook-review.patch"
emit 01-outbound "$HOOK_OUTBOUND_TREE" Cargo.lock crates/agentgateway/Cargo.toml \
  "$src/mcp/guardrails/mod.rs" "$src/proxy/httpproxy.rs"

git read-tree "$base"
topic "$HOOK_ERRORS"
topic "$HOOK_STREAM"
git apply "${apply[@]}" --include="$src/mcp/session.rs" --include="$src/mcp/upstream/stdio.rs" \
  "$here/compatibility.patch"
git apply "${apply[@]}" --include="$src/mcp/handler.rs" --include="$src/proxy/mod.rs" \
  "$here/hook-review.patch"
emit 02-messages "$HOOK_MESSAGES_TREE" "$src/mcp/guardrails/client.rs" "$src/mcp/guardrails/mod.rs" \
  "$src/mcp/handler.rs" "$src/mcp/session.rs" "$src/mcp/upstream/stdio.rs" "$src/proxy/mod.rs"

git read-tree "$base"
git apply "${apply[@]}" "$scratch/01-outbound.patch"
git apply "${apply[@]}" "$scratch/02-messages.patch"
verify "$HOOK_COMBINED_TREE" combined
(cd "$scratch" && sha256sum 01-outbound.patch 02-messages.patch > SHA256SUMS)
mkdir -- "$dest"
mv -- "$scratch"/{01-outbound.patch,02-messages.patch,SHA256SUMS} "$dest/"
printf 'Upstream %s, fork %s, outbound %s, messages %s, combined %s\n' \
  "$base" "$fork" "$HOOK_OUTBOUND_TREE" "$HOOK_MESSAGES_TREE" "$HOOK_COMBINED_TREE"

#!/usr/bin/env bash
# Prepare the source tree in a new directory. All rebasing is local to this checkout.
set -euo pipefail

if [[ $# != 2 || ( $2 != pinned && $2 != latest ) ]]; then
  echo 'usage: bash rehearse.sh NEW_DIRECTORY {pinned|latest}' >&2
  exit 2
fi
# Keep the fetch input out of the environment of unrelated subprocesses.
unset fetch_input
fetch_input=${FORK_FETCH_TOKEN:-${GITHUB_TOKEN:-}}
unset FORK_FETCH_TOKEN GITHUB_TOKEN GH_TOKEN
dest=$1
mode=$2
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$here/../read_lock.sh"
read_lock "$here/../agentgateway.lock" AGENTGATEWAY_

stable_tag='^v[0-9]+\.[0-9]+\.[0-9]+$'
commit='^[0-9a-f]{40}$'
[[ $AGENTGATEWAY_VERSION =~ $stable_tag && $AGENTGATEWAY_UPSTREAM_COMMIT =~ $commit && $AGENTGATEWAY_FORK_COMMIT =~ $commit ]] ||
  { echo 'Invalid upstream release or source commit in agentgateway.lock' >&2; exit 1; }

mkdir -- "$dest"
git init -q -- "$dest"
cd -- "$dest"
git config core.hooksPath /dev/null
git config user.name 'TatarusGate compatibility rehearsal'
git config user.email 'rehearsal@invalid.example'
git config commit.gpgSign false

target_tag=$AGENTGATEWAY_VERSION
if [[ $mode == latest ]]; then
  # Release metadata is data. Store it outside the candidate tree before parsing.
  curl --fail --silent --show-error --proto '=https' --retry 2 --max-time 45 \
    --max-filesize 2097152 --output .git/upstream-release.json \
    https://api.github.com/repos/agentgateway/agentgateway/releases/latest
  target_tag=$(python3 -I -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    release = json.load(stream)
if release["draft"] is not False or release["prerelease"] is not False:
    sys.exit("Expected a published stable upstream release")
print(release["tag_name"])' .git/upstream-release.json)
  [[ $target_tag =~ $stable_tag ]] || { echo 'Expected a stable upstream release tag' >&2; exit 1; }
fi

upstream=https://github.com/agentgateway/agentgateway.git
fork=https://github.com/aisecnomad/agentgateway.git

# Anonymous HTTPS fetch from a GitHub-hosted runner asks for a username when
# checkout has persist-credentials: false. Use an explicit read-only token
# when a workflow sets one, otherwise the job's own GITHUB_TOKEN. The header
# is an environment variable of that one git process: it is not a command
# argument, and it is not written into the candidate checkout.
git_fetch() {
  local token=$fetch_input
  if [[ -n $token ]]; then
    local basic
    # base64 prints a trailing newline. Leave it in the header and GitHub
    # rejects the request, then git asks for a username.
    basic=$(printf 'x-access-token:%s' "$token" | base64 -w0 | tr -d '\n')
    # An empty credential helper stops a system helper from prompting.
    # GIT_CONFIG_* is scoped to this command. -c would put the header in argv.
    GIT_TERMINAL_PROMPT=0 \
      GIT_CONFIG_COUNT=1 \
      GIT_CONFIG_KEY_0='http.https://github.com/.extraheader' \
      GIT_CONFIG_VALUE_0="AUTHORIZATION: basic ${basic}" \
      git -c credential.helper= "$@"
  else
    GIT_TERMINAL_PROMPT=0 git -c credential.helper= "$@"
  fi
}

git_fetch fetch --quiet --no-tags --no-recurse-submodules "$upstream" "refs/tags/$AGENTGATEWAY_VERSION"
base=$(git rev-parse --verify 'FETCH_HEAD^{commit}')
[[ $base == "$AGENTGATEWAY_UPSTREAM_COMMIT" ]] || { echo 'Upstream tag differs from its reviewed commit' >&2; exit 1; }
# aisecnomad/agentgateway is no longer a readable remote. The pinned integration
# commit remains reachable from the public upstream repository, by its full SHA.
if ! git_fetch fetch --quiet --no-tags --no-recurse-submodules "$fork" "$AGENTGATEWAY_FORK_COMMIT"; then
  echo "Pinned integration commit is not readable from ${fork}; fetching it from ${upstream}" >&2
  git_fetch fetch --quiet --no-tags --no-recurse-submodules "$upstream" "$AGENTGATEWAY_FORK_COMMIT"
fi
source_commit=$(git rev-parse --verify 'FETCH_HEAD^{commit}')
[[ $source_commit == "$AGENTGATEWAY_FORK_COMMIT" ]] || { echo 'Unexpected fork commit' >&2; exit 1; }
git merge-base --is-ancestor "$base" "$source_commit" || { echo 'Fork is missing the pinned upstream history' >&2; exit 1; }

target=$base
if [[ $target_tag != "$AGENTGATEWAY_VERSION" ]]; then
  git_fetch fetch --quiet --no-tags --no-recurse-submodules "$upstream" "refs/tags/$target_tag"
  target=$(git rev-parse --verify 'FETCH_HEAD^{commit}')
  git merge-base --is-ancestor "$base" "$target" || { echo 'Upstream release is on a different history' >&2; exit 1; }
fi
unset fetch_input
printf 'Upstream base %s, fork %s, target %s (%s)\n' "$base" "$source_commit" "$target" "$target_tag"
git switch --quiet --detach "$source_commit"
GIT_COMMITTER_DATE=$(git show -s --format=%cI "$source_commit") \
  git -c rerere.enabled=false rebase --quiet --force-rebase --rebase-merges --onto "$target" "$base"
git merge-base --is-ancestor "$target" HEAD
if [[ $target == "$base" ]] && ! git diff --quiet "$source_commit" HEAD --; then
  echo 'Replay on the original base changed the fork tree' >&2
  exit 1
fi
git apply --index --whitespace=error-all "$here/compatibility.patch"
count=$(git diff --cached --no-renames --name-only -z "$target" -- | tr -cd '\0' | wc -c)
if (( count > 20 )); then
  echo "Fork exceeds the 20-file patch budget ($count paths)" >&2
  exit 1
fi
printf 'Candidate tree %s, changed paths %d, Cargo.lock SHA-256 %s\n' \
  "$(git write-tree)" "$count" "$(sha256sum Cargo.lock | cut -d' ' -f1)"

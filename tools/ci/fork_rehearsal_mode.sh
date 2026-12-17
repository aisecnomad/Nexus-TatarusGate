#!/usr/bin/env bash
# Decide whether the upstream fork rehearsal runs.
#
# Prints skip or pinned, and nothing else. pinned fetches the reviewed
# upstream tag. skip means the fork inputs are unchanged against this event's
# base, so that fetch is not repeated.
#
# A pull request or merge queue passes its base checkout as .ci/base.
# A push to main passes github.event.before when that commit is in this clone.
# A tag push has no such base: github.event.before is forty zeros. The tagged
# commit's first parent is the base the push to main already diffed, and the
# inventory checkout's fetch-depth of 2 makes that parent available. An
# unchanged tree skips. A tag whose commit changes the fork inputs still
# prints pinned, so the rehearsal on pull requests and on main is unchanged.
# schedule and workflow_dispatch always print pinned: they re-run the reviewed
# lock on purpose, and this job still has no secrets (TG-AUD-095).
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo 'usage: fork_rehearsal_mode.sh EVENT REF BEFORE' >&2
  exit 2
fi

event=$1
ref=$2
before=$3

paths=(
  .github/workflows/verified-ci.yml
  tools/ci/agentgateway
  tools/ci/agentgateway.lock
  tools/ci/fork_rehearsal_mode.sh
  tools/ci/read_lock.sh
  deny.toml
)

mode=pinned
have_before=0
before_tree=

if [[ -d .ci/base/.git ]]; then
  before_tree=$(git -C .ci/base ls-tree -r HEAD -- "${paths[@]}")
  have_before=1
elif [[ "$event" == push && "$ref" == refs/heads/main && "$before" =~ ^[0-9a-f]{40}$ ]] && git cat-file -e "$before^{commit}" 2>/dev/null; then
  before_tree=$(git ls-tree -r "$before" -- "${paths[@]}")
  have_before=1
elif [[ "$event" == push && "$ref" == refs/tags/* ]] && git rev-parse --verify --quiet 'HEAD^' >/dev/null; then
  # A new tag's before-SHA is not a commit. Compare the tagged commit with
  # its first parent instead of rehearsing unconditionally.
  before_tree=$(git ls-tree -r 'HEAD^' -- "${paths[@]}")
  have_before=1
fi

if [[ "$have_before" -eq 1 ]]; then
  head_tree=$(git ls-tree -r HEAD -- "${paths[@]}")
  if [[ "$before_tree" == "$head_tree" ]]; then
    mode=skip
  fi
fi

printf '%s\n' "$mode"

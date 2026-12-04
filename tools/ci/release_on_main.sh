#!/usr/bin/env bash
# Release condition: a release is a commit that main already contains.
#
#   tools/ci/release_on_main.sh <commit-sha> <true|false> [<main-ref>]
#
# A tag can be pushed on any commit, so where a build came from is not enough.
# The second argument says whether this run is a release (a tag push). The
# third names the commit that stands for main; the default is origin/main,
# which the workflow fetches first.
#
# Exit 0: the commit is on main, or it is not and this run is not a release
#         (a dispatched build is reported, not refused).
# Exit 1: REFUSED, the run is a release and the commit is not on main.
# Exit 2: the check could not run (bad arguments, unknown commit or ref). This
#         is never a pass and never a refusal.
#
# The release workflow's "Release condition" step runs this script, its drill
# runs it on a synthetic commit and requires exit 1, and
# tools/ci/tests/test_release_on_main.py runs it offline against a throwaway
# repository on every Verified CI run.
set -euo pipefail

cannot_run() {
  echo "release condition: cannot run: $*" >&2
  exit 2
}

[ "$#" -ge 2 ] && [ "$#" -le 3 ] || cannot_run "usage: $0 <commit-sha> <true|false> [<main-ref>]"
sha="$1"
is_tag="$2"
main_ref="${3:-origin/main}"

[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || cannot_run "'$sha' is not a 40-hex commit SHA"
case "$is_tag" in
  true | false) ;;
  *) cannot_run "the second argument must be true or false, got '$is_tag'" ;;
esac
git rev-parse --verify --quiet "$main_ref^{commit}" >/dev/null \
  || cannot_run "'$main_ref' is not a commit in this repository"
git rev-parse --verify --quiet "$sha^{commit}" >/dev/null \
  || cannot_run "commit $sha is not in this repository"

status=0
git merge-base --is-ancestor "$sha" "$main_ref" || status=$?
case "$status" in
  0)
    echo "release condition: $sha is on $main_ref"
    exit 0
    ;;
  1) ;;
  *) cannot_run "git merge-base exited $status" ;;
esac

if [ "$is_tag" = "true" ]; then
  echo "::error::release condition: REFUSED: $sha is not on $main_ref; a release is a commit that main contains"
  exit 1
fi
echo "release condition: $sha is not on $main_ref; as a release it would be refused (this run is a dispatch, not a release)"
exit 0

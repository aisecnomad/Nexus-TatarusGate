#!/usr/bin/env bash
# Differential run of this branch's `tatarus-canon` or `tatarus-crypto` against the same crate on another
# checkout. See tools/differential/README.md for what it compares and what a result does and does not show.
#
#   tools/differential/run.sh canon  <other-checkout>
#   tools/differential/run.sh crypto <other-checkout>
#
# The other checkout is only read. Its crate is copied into a temporary directory outside both repositories
# and is compiled and run there, so run this where running that code is acceptable (a container, not a
# workstation with credentials). Environment: KEEP=1 keeps the temporary directory; CARGO_FLAGS adds
# flags to cargo, for example `--offline`.
set -euo pipefail

die() { echo "differential: $*" >&2; exit 2; }

[ "$#" -eq 2 ] || die "usage: $0 canon|crypto <other-checkout>"
kind="$1"
case "$kind" in canon | crypto) ;; *) die "first argument must be canon or crypto" ;; esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo="$(cd "$here/../.." && pwd -P)"
other="$(cd "$2" && pwd -P)" || die "no such directory: $2"
src="$other/crates/tatarus-$kind"
[ -d "$src/src" ] || die "no $src/src: is $other a checkout that has crates/tatarus-$kind?"
[ "$other" != "$repo" ] || die "the other checkout is this one"

# A build script or procedural macro in the other crate runs at build time with this user's rights. The
# other crate is meant to be dependency-free apart from the pins in templates/, so refuse anything else.
[ ! -e "$src/build.rs" ] || die "$src/build.rs exists; refusing to run it"

work="$(mktemp -d)"
if [ "${KEEP:-0}" != "1" ]; then trap 'rm -rf "$work"' EXIT; else echo "differential: keeping $work" >&2; fi

mkdir -p "$work/theirs" "$work/src"
cp -r "$src/src" "$work/theirs/src"
if [ -n "$(find "$work/theirs" -type l -print -quit)" ]; then die "the other crate's src contains a symbolic link"; fi
cp "$here/templates/theirs-$kind.toml" "$work/theirs/Cargo.toml"
sed "s|@REPO@|$repo|g" "$here/templates/$kind.toml" > "$work/Cargo.toml"
cp "$here/$kind/main.rs" "$work/src/main.rs"
# The versions of every dependency are those of this workspace, not whatever is newest.
cp "$repo/Cargo.lock" "$work/Cargo.lock"

echo "differential: $kind, this branch $(git -C "$repo" rev-parse --short HEAD) against $(git -C "$other" rev-parse --short HEAD 2>/dev/null || echo "an unversioned directory")"

cd "$work"
case "$kind" in
  canon)
    # shellcheck disable=SC2086
    cargo run --release ${CARGO_FLAGS:-} -- \
      "$repo/crates/tatarus-canon/tests/fixtures/jcs/input" \
      "$repo/crates/tatarus-canon/tests/fixtures/jsontestsuite/test_parsing"
    ;;
  crypto)
    # shellcheck disable=SC2086
    cargo run --release ${CARGO_FLAGS:-}
    ;;
esac

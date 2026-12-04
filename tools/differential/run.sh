#!/usr/bin/env bash
# Differential run of this branch's `tatarus-canon` or `tatarus-crypto` against the same crate on another
# checkout, or of `tatarus-canon` against another branch's Go package `pkg/jcs`. See
# tools/differential/README.md for what each compares and what a result does and does not show.
#
#   tools/differential/run.sh canon    <other-checkout>   # Rust crate against Rust crate
#   tools/differential/run.sh crypto   <other-checkout>   # Rust crate against Rust crate
#   tools/differential/run.sh canon-go <other-checkout>   # Rust crate against the Go package jcs
#
# The other checkout is only read. Its code is copied into a temporary directory outside both repositories
# and is compiled and run there, so run this where running that code is acceptable (a container, not a
# workstation with credentials). Environment: KEEP=1 keeps the temporary directory; CARGO_FLAGS adds
# flags to cargo, for example `--offline`.
set -euo pipefail

die() { echo "differential: $*" >&2; exit 2; }

[ "$#" -eq 2 ] || die "usage: $0 canon|crypto|canon-go <other-checkout>"
kind="$1"
case "$kind" in canon | crypto | canon-go) ;; *) die "first argument must be canon, crypto or canon-go" ;; esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo="$(cd "$here/../.." && pwd -P)"
other="$(cd "$2" && pwd -P)" || die "no such directory: $2"
[ "$other" != "$repo" ] || die "the other checkout is this one"

fixtures="$repo/crates/tatarus-canon/tests/fixtures"
jcs_inputs="$fixtures/jcs/input"
jts_inputs="$fixtures/jsontestsuite/test_parsing"

work="$(mktemp -d)"
if [ "${KEEP:-0}" != "1" ]; then trap 'rm -rf "$work"' EXIT; else echo "differential: keeping $work" >&2; fi

other_rev="$(git -C "$other" rev-parse --short HEAD 2>/dev/null || echo "an unversioned directory")"
echo "differential: $kind, this branch $(git -C "$repo" rev-parse --short HEAD) against $other_rev"

# Copies $1 (a source directory of the other crate) to $2 and refuses what could run code at build time
# or reach outside the copy.
copy_rust_crate() {
  local src="$1" dest="$2"
  [ -d "$src/src" ] || die "no $src/src: is $other a checkout that has it?"
  [ ! -e "$src/build.rs" ] || die "$src/build.rs exists; refusing to run it"
  mkdir -p "$dest"
  cp -r "$src/src" "$dest/src"
  if [ -n "$(find "$dest" -type l -print -quit)" ]; then die "the other crate's src contains a symbolic link"; fi
}

case "$kind" in
  canon | crypto)
    copy_rust_crate "$other/crates/tatarus-$kind" "$work/theirs"
    # The other crate's own Cargo.toml is replaced, so it cannot add a dependency.
    cp "$here/templates/theirs-$kind.toml" "$work/theirs/Cargo.toml"
    mkdir -p "$work/src"
    sed "s|@REPO@|$repo|g" "$here/templates/$kind.toml" > "$work/Cargo.toml"
    cp "$here/$kind/main.rs" "$work/src/main.rs"
    [ "$kind" != canon ] || cp "$here/canon/inputs.rs" "$work/src/inputs.rs"
    # The versions of every dependency are those of this workspace, not whatever is newest.
    cp "$repo/Cargo.lock" "$work/Cargo.lock"
    cd "$work"
    if [ "$kind" = canon ]; then
      # shellcheck disable=SC2086
      cargo run --release ${CARGO_FLAGS:-} -- "$jcs_inputs" "$jts_inputs"
    else
      # shellcheck disable=SC2086
      cargo run --release ${CARGO_FLAGS:-}
    fi
    ;;
  canon-go)
    # The package moved from pkg/jcs to controller/internal/jcs; either is accepted.
    gosrc="$other/controller/internal/jcs/jcs.go"
    [ -f "$gosrc" ] || gosrc="$other/pkg/jcs/jcs.go"
    [ -f "$gosrc" ] || die "no jcs.go under $other/controller/internal/jcs or $other/pkg/jcs: is $other a checkout of the branch that has it?"
    [ ! -L "$gosrc" ] || die "$gosrc is a symbolic link"
    # Only the standard library is accepted: a third-party import would need a module download, and cgo
    # and go:generate would run code of the other checkout in ways this tool does not control.
    if grep -Eq '^[[:space:]]*(import[[:space:]]+)?([A-Za-z_.]+[[:space:]]+)?"[^"]*\.[^"/]*/' "$gosrc"; then die "$gosrc imports a non-standard-library package"; fi
    if grep -Eq 'import[[:space:]]+"C"|^[[:space:]]*"C"|//go:generate|//go:linkname|//go:embed' "$gosrc"; then die "$gosrc uses cgo, go:generate, go:linkname or go:embed"; fi
    command -v go > /dev/null || die "go is not installed"
    mkdir -p "$work/emit/src" "$work/go/jcs"
    # 1. This branch's results for every shared input, written by a small Rust program.
    sed "s|@REPO@|$repo|g" "$here/templates/emit.toml" > "$work/emit/Cargo.toml"
    cp "$here/canon-emit/main.rs" "$work/emit/src/main.rs"
    cp "$here/canon/inputs.rs" "$work/emit/src/inputs.rs"
    cp "$repo/Cargo.lock" "$work/emit/Cargo.lock"
    # shellcheck disable=SC2086
    (cd "$work/emit" && cargo run --release ${CARGO_FLAGS:-} -- "$jcs_inputs" "$jts_inputs" "$work/emitted.bin")
    # 2. The Go package on the same bytes.
    cp "$gosrc" "$work/go/jcs/jcs.go"
    cp "$here/templates/go-jcs.mod" "$work/go/go.mod"
    cp "$here/go-jcs/main.go" "$work/go/main.go"
    cd "$work/go"
    GOTOOLCHAIN=local GOFLAGS=-mod=mod GOPROXY=off CGO_ENABLED=0 go run . "$work/emitted.bin"
    ;;
esac

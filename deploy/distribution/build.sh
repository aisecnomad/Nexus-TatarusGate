#!/usr/bin/env bash
# Build an unsigned engineering distribution from a clean checkout.
set -euo pipefail

if [[ $# != 1 || $(uname -sm) != "Linux x86_64" ]]; then
    echo "Usage on Linux amd64: deploy/distribution/build.sh NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
out=$(realpath -m -- "$1")
cd "$root"
if [[ -e $out || -L $out || $out == "$root"/* ]]; then
    echo "Choose a new output directory outside the checkout." >&2
    exit 2
fi
check_source() {
    if [[ -n $(git status --porcelain) || $(git rev-parse HEAD) != "$SOURCE_COMMIT" ]]; then
        echo "The distribution requires a clean checkout at the selected commit." >&2
        exit 1
    fi
}
SOURCE_COMMIT=$(git rev-parse HEAD)
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$SOURCE_COMMIT")
export SOURCE_COMMIT SOURCE_DATE_EPOCH
check_source
helm=${HELM:-helm}
"$helm" version --short
mkdir -p -- "$(dirname "$out")"
stage=$(mktemp -d -- "$(dirname "$out")/.tatarus-distribution.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$stage/target"}
target=x86_64-unknown-linux-gnu
services=(tatarus-connector tatarus-extproc-server tatarus-tokend tatarus-wald tatarusctl)
packages=()
for service in "${services[@]}"; do packages+=(-p "$service"); done
cargo fetch --locked
cargo build --release --locked --target "$target" "${packages[@]}" --bins
mkdir -p "$stage/input" "$stage/out/bin"
for service in "${services[@]}"; do
    install -m 0755 "$CARGO_TARGET_DIR/$target/release/$service" "$stage/out/bin/$service"
    ln "$stage/out/bin/$service" "$stage/input/$service"
done
python3 -I deploy/distribution/notices.py --output "$stage/input/THIRD-PARTY-NOTICES.txt" \
    --inventory "$stage/out/cargo-inventory.json" \
    --cyclonedx "$stage/input/cargo.cdx.json"
python3 -I deploy/distribution/build-packages.py --bin-dir "$stage/input" \
    --output-dir "$stage/out" --source-commit "$SOURCE_COMMIT"
bash deploy/distribution/build-image.sh "$stage/input" "$stage/out"
python3 -I deploy/distribution/build-floor.py --verifier "$stage/out/bin/tatarusctl" \
    --output "$stage/out/tatarusgate-0.1.0-pre.1a.1-engineering-floor.tar.gz"
tar --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" --mode=0644 \
    -cf - crates/tatarus-extproc-server/examples/commission_fixture.rs \
    deploy/rehearsal/commission/README.md deploy/rehearsal/commission/read_smoke.py \
    deploy/rehearsal/commission/kind_read.py deploy/rehearsal/commission/qualify_kind.py \
    deploy/rehearsal/commission/qualify_claims.py deploy/rehearsal/commission/claim_revocation.py \
    deploy/rehearsal/commission/claim_captures.py deploy/rehearsal/commission/claim_journal.py \
    deploy/rehearsal/commission/claim_collect.py deploy/rehearsal/commission/claim_write.py \
    deploy/rehearsal/commission/calico.lock.json \
    | gzip -n > "$stage/out/engineering-fixture-source.tar.gz"
chart=deploy/helm/tatarusgate
HELM="$helm" bash deploy/helm/tatarusgate/ci/render-check.sh
"$helm" package "$chart" --destination "$stage/out"
python3 -I deploy/distribution/manifest.py "$stage/out" --binary-source "$SOURCE_COMMIT" \
    --packaging-source "$SOURCE_COMMIT"
(cd "$stage/out" && sha256sum --check --strict SHA256SUMS)
check_source
mv -nT -- "$stage/out" "$out"
if [[ -d "$stage/out" ]]; then
    echo "Another build already created the requested output directory." >&2
    exit 1
fi
printf 'Engineering artifacts are available in %s\n' "$out"

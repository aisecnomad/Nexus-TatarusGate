#!/usr/bin/env bash
# Build an unsigned engineering distribution from a clean checkout. The programs come
# from CANDIDATE_DIRECTORY, a finished build_candidate.py candidate of the same commit.
# Without one, this script builds it.
set -euo pipefail

if [[ $# != [12] || $(uname -sm) != "Linux x86_64" ]]; then
    echo "Usage on Linux amd64: deploy/distribution/build.sh NEW_OUTPUT_DIRECTORY [CANDIDATE_DIRECTORY]" >&2
    exit 2
fi
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
out=$(realpath -m -- "$1")
candidate=${2+$(realpath -e -- "$2")}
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
export CARGO_HOME=${CARGO_HOME:-"$HOME/.cargo"}
cargo fetch --locked
if [[ -z $candidate ]]; then
    # The release path signs programs that this recipe built one by one. One Cargo
    # call for all five would unify their features and give other bytes.
    if ! python3 -I -B tools/traceability/build_candidate.py --commit "$SOURCE_COMMIT" \
        --output "$stage/candidate-build" > /dev/null; then
        # The trap deletes the captures, so show what the compiler said.
        cat "$stage"/candidate-build/captures/*.stderr >&2 2> /dev/null || true
        exit 1
    fi
    rm -rf -- "$stage"/candidate-build/target-*
    candidate="$stage/candidate-build/candidate"
fi
mkdir -p "$stage/input" "$stage/out/bin"
for service in tatarus-connector tatarus-extproc-server tatarus-tokend tatarus-wald tatarusctl; do
    install -m 0755 "$candidate/binaries/$service" "$stage/out/bin/$service"
    ln "$stage/out/bin/$service" "$stage/input/$service"
done
install -m 0644 "$candidate/inventory.json" "$stage/input/inventory.json"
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
    --packaging-source "$SOURCE_COMMIT" \
    --envoy-image "$("$helm" show values "$stage"/out/tatarusgate-*.tgz --jsonpath '{.images.envoy}')"
(cd "$stage/out" && sha256sum --check --strict SHA256SUMS)
check_source
mv -nT -- "$stage/out" "$out"
if [[ -d "$stage/out" ]]; then
    echo "Another build already created the requested output directory." >&2
    exit 1
fi
printf 'Engineering artifacts are available in %s\n' "$out"

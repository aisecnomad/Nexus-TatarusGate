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
python3 -I -B deploy/distribution/stage_candidate.py "$candidate" "$stage" "$SOURCE_COMMIT"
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
    deploy/rehearsal/commission/claim_policy.py deploy/rehearsal/commission/claim_review.py \
    deploy/rehearsal/commission/write_image.py deploy/rehearsal/commission/write_pilot.py \
    deploy/rehearsal/commission/claim_delegation.py deploy/rehearsal/commission/claim_publication.py \
    deploy/rehearsal/commission/claim_installation.py deploy/rehearsal/commission/claim_failover.py \
    deploy/rehearsal/commission/claim_session.py deploy/rehearsal/commission/claim_private.py \
    deploy/rehearsal/commission/claim_captures.py deploy/rehearsal/commission/claim_journal.py \
    deploy/rehearsal/commission/claim_collect.py deploy/rehearsal/commission/claim_write.py \
    deploy/rehearsal/commission/claim_floor.py deploy/rehearsal/commission/calico.lock.json \
    | gzip -n > "$stage/out/engineering-fixture-source.tar.gz"
chart=deploy/helm/tatarusgate
HELM="$helm" bash deploy/helm/tatarusgate/ci/render-check.sh
"$helm" package "$chart" --destination "$stage/out"
envoy_index=$("$helm" show values "$stage"/out/tatarusgate-*.tgz --jsonpath '{.images.envoy}')
if [[ ! $envoy_index =~ ^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$ ]]; then
    echo "The packaged chart must name the Envoy image by digest." >&2
    exit 1
fi
opa_index=$("$helm" show values "$stage"/out/tatarusgate-*.tgz --jsonpath '{.images.opa}')
if [[ ! $opa_index =~ ^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$ ]]; then
    echo "The packaged chart must name the OPA image by digest." >&2
    exit 1
fi
docker buildx imagetools inspect --raw "$envoy_index" > "$stage/envoy-index.json"
docker buildx imagetools inspect --raw "$opa_index" > "$stage/opa-index.json"
manifest_options=()
if [[ -n ${TATARUS_OPA_IMAGE:-} ]]; then
    manifest_options+=(--security-sidecars-opa-image "$TATARUS_OPA_IMAGE")
fi
python3 -I deploy/distribution/manifest.py "$stage/out" --binary-source "$SOURCE_COMMIT" \
    --packaging-source "$SOURCE_COMMIT" \
    --envoy-image "$envoy_index" --envoy-index "$stage/envoy-index.json" \
    --opa-image "$opa_index" --opa-index "$stage/opa-index.json" "${manifest_options[@]}"
(cd "$stage/out" && sha256sum --check --strict SHA256SUMS)
check_source
mv -nT -- "$stage/out" "$out"
if [[ -d "$stage/out" ]]; then
    echo "Another build already created the requested output directory." >&2
    exit 1
fi
printf 'Engineering artifacts are available in %s\n' "$out"

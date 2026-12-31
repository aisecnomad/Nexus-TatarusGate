#!/usr/bin/env bash
# Build the shell-free distroless Linux/amd64 service image using Docker Engine 25+ with Buildx.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "usage: SOURCE_COMMIT=<full git SHA> SOURCE_DATE_EPOCH=<unix seconds> $0 BIN_DIR OUTPUT_DIR" >&2
    exit 2
fi
: "${SOURCE_COMMIT:?set the source Git commit}" "${SOURCE_DATE_EPOCH:?set its Unix timestamp}"
[[ $SOURCE_COMMIT =~ ^[0-9a-f]{40}$ && $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]] || {
    echo "invalid source commit or timestamp" >&2
    exit 2
}
recipe=$(realpath -- "$(dirname "$0")")
repo=$(realpath -- "$recipe/../..")
bin=$(realpath -- "$1")
mkdir -p -- "$2"
out=$(realpath -- "$2")
version=0.1.0-pre.1a.1
base_image="gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd"
tag="ghcr.io/aisecnomad/tatarusgate:$version"
stem="tatarusgate-$version-linux-amd64.oci"
for suffix in tar digest; do
    target="$out/$stem.$suffix"
    if [[ -e "$target" || -L "$target" ]]; then
        echo "output already exists: $target" >&2
        exit 1
    fi
done
stage=$(mktemp -d "$out/.build-image.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
context="$stage/context"
rootfs="$context/rootfs"
install -d -m 0755 -- "$rootfs/usr/local/bin" "$rootfs/usr/share/doc/tatarusgate" \
    "$rootfs/usr/share/tatarusgate/policy"
programs=(tatarus-connector tatarus-extproc-server tatarus-tokend tatarus-wald tatarusctl)
for program in "${programs[@]}"; do
    install -m 0555 -- "$bin/$program" "$rootfs/usr/local/bin/$program"
done
# The release path signs the programs of a candidate build. Put no others in the
# image: each staged copy has to match that build's inventory.
jq -er --arg commit "$SOURCE_COMMIT" '
    if .commit == $commit and (.sha256 | type) == "object"
        and (.sha256 | keys) == ($ARGS.positional | sort)
        and (.sha256 | all(type == "string" and test("^[0-9a-f]{64}$")))
    then .sha256 | to_entries[] | "\(.value)  \(.key)"
    else error("the candidate inventory does not list the five programs of this commit") end' \
    "$bin/inventory.json" --args "${programs[@]}" > "$stage/programs.sha256"
if ! (cd "$rootfs/usr/local/bin" && sha256sum --check --strict --quiet "$stage/programs.sha256"); then
    echo "a program differs from the candidate inventory" >&2
    exit 1
fi
# Only inspect dynamically linked programs after validating their bytes.
for program in "${programs[@]}"; do
    deps=$(ldd "$rootfs/usr/local/bin/$program" 2>&1) || case "$deps" in
        *"not a dynamic executable"*|*"statically linked"*) ;;
        *) echo "$deps" >&2; exit 1 ;;
    esac
    case "$deps" in *"not found"*) echo "$deps" >&2; exit 1 ;; esac
done
install -m 0444 -- "$bin/THIRD-PARTY-NOTICES.txt" "$repo/LICENSE" "$rootfs/usr/share/doc/tatarusgate/"
install -m 0444 -- "$bin/cargo.cdx.json" "$rootfs/usr/share/tatarusgate/cargo.cdx.json"
install -m 0444 -- "$repo/crates/tatarus-policy/floor/release-1a.cedar" "$rootfs/usr/share/tatarusgate/policy/"
install -m 0444 -- "$recipe/Dockerfile" "$context/"
find "$context" -exec touch -d "@$SOURCE_DATE_EPOCH" -- {} +

if ! docker image inspect "$base_image" >/dev/null 2>&1; then
    docker pull --platform linux/amd64 "$base_image"
fi

docker buildx build --platform linux/amd64 --network none --provenance=false --no-cache --load \
    --build-arg "SOURCE_COMMIT=$SOURCE_COMMIT" --build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
    --build-arg "VERSION=$version" --iidfile "$stage/image-id" \
    --metadata-file "$stage/image-metadata.json" "$context"
build_id=$(cat "$stage/image-id")
[[ $build_id =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "invalid Buildx image digest" >&2
    exit 1
}
image_id=$build_id
# Buildx 0.30 with --provenance=false writes the config digest to --iidfile.
# The loaded image is addressed by the manifest digest in the metadata file.
if ! docker image inspect "$image_id" >/dev/null 2>&1; then
    image_id=$(jq -er '."containerimage.digest" | select(type == "string")' "$stage/image-metadata.json")
fi
[[ $image_id =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "image build did not produce an inspectable digest" >&2
    exit 1
}

docker image inspect "$image_id" | jq -e --arg base "$base_image" '
    length == 1 and .[0].Os == "linux" and .[0].Architecture == "amd64"
    and .[0].Config.User == "65532:65532"
    and .[0].Config.Labels["org.opencontainers.image.base.name"] == $base' >/dev/null

# Confirm the runtime image is genuinely shell-free distroless, while every
# compiled binary executes cleanly inside the locked-down container.
if docker run --rm --pull never --platform linux/amd64 --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --entrypoint /bin/sh "$image_id" -c true >/dev/null 2>&1; then
    echo "distroless service image unexpectedly contains /bin/sh" >&2
    exit 1
fi
for program in "${programs[@]}"; do
    docker run --rm --pull never --platform linux/amd64 --network none --user 65532:65532 \
        --read-only --cap-drop ALL --security-opt no-new-privileges \
        --entrypoint "/usr/local/bin/$program" "$image_id" --help >/dev/null
done
docker run --rm --pull never --platform linux/amd64 --network none --user 65532:65532 \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --entrypoint /usr/local/bin/tatarusctl "$image_id" stage-runtime --help >/dev/null
docker run --rm --pull never --platform linux/amd64 --network none --user 65532:65532 \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --entrypoint /usr/local/bin/tatarusctl "$image_id" check-socket --help >/dev/null

# Addressing the tested image by immutable ID leaves local release tags untouched.
docker image save --output "$stage/docker.tar" "$image_id"

# Verify that the payload layer inside the saved image matches every staged file byte-for-byte.
python3 -I - "$rootfs" "$stage/docker.tar" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
import tarfile

rootfs = Path(sys.argv[1])
expected = {}
for path in sorted(rootfs.rglob("*")):
    if path.is_file():
        rel = path.relative_to(rootfs).as_posix()
        expected[rel] = hashlib.sha256(path.read_bytes()).hexdigest()

with tarfile.open(sys.argv[2], "r") as outer:
    manifest = json.load(outer.extractfile("manifest.json"))
    if len(manifest) != 1 or not manifest[0]["Layers"]:
        raise SystemExit("unexpected Docker archive manifest")
    payload_layer = manifest[0]["Layers"][-1]
    actual = {}
    with tarfile.open(fileobj=outer.extractfile(payload_layer), mode="r:*") as layer:
        import posixpath
        for member in layer.getmembers():
            raw_name = member.name
            if raw_name.startswith("/") or ".." in raw_name.split("/"):
                raise SystemExit(f"unsafe path in image payload layer: {raw_name!r}")
            name = posixpath.normpath(raw_name)
            if any(part.startswith(".wh.") for part in name.split("/")):
                raise SystemExit(f"unexpected whiteout in image payload layer: {raw_name!r}")
            if member.isdir():
                continue
            if not member.isfile():
                raise SystemExit(f"non-regular member in image payload layer: {raw_name!r}")
            if name in actual:
                raise SystemExit(f"duplicate member in image payload layer: {name!r}")
            actual[name] = hashlib.sha256(layer.extractfile(member).read()).hexdigest()

if actual != expected:
    raise SystemExit(f"image payload layer mismatch: expected {sorted(expected)}, got {sorted(actual)}")
PY

python3 -I "$recipe/oci-archive.py" "$stage/docker.tar" "$stage/$stem.tar" \
    "$tag" "$image_id" "$build_id" > "$stage/$stem.digest"

# Publish immutable files without overwriting another invocation. The sidecar
# appears last, once the complete archive is visible to consumers.
ln -T -- "$stage/$stem.tar" "$out/$stem.tar"
if ! ln -T -- "$stage/$stem.digest" "$out/$stem.digest"; then
    if [[ "$stage/$stem.tar" -ef "$out/$stem.tar" ]]; then unlink -- "$out/$stem.tar"; fi
    exit 1
fi
printf '%s@%s\n' "${tag%:*}" "$(cat "$out/$stem.digest")"

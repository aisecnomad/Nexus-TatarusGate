#!/usr/bin/env bash
# Build on Linux/amd64 using Docker Engine 25+ with Buildx, GNU coreutils,
# Bash and Python 3.12. The first build needs access to the pinned base.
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
recipe=$(realpath "$(dirname "$0")")
repo=$(realpath "$recipe/../..")
bin=$(realpath "$1")
mkdir -p -- "$2"
out=$(realpath "$2")
version=0.1.0-pre.1a.1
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
install -m 0444 -- "$bin/THIRD-PARTY-NOTICES.txt" "$repo/LICENSE" "$rootfs/usr/share/doc/tatarusgate/"
install -m 0444 -- "$repo/crates/tatarus-policy/floor/release-1a.cedar" "$rootfs/usr/share/tatarusgate/policy/"
install -m 0444 -- "$recipe/Dockerfile" "$context/"
find "$context" -exec touch -d "@$SOURCE_DATE_EPOCH" -- {} +

docker buildx build --platform linux/amd64 --network none --provenance=false --no-cache --load \
    --build-arg "SOURCE_COMMIT=$SOURCE_COMMIT" --build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
    --build-arg "VERSION=$version" --iidfile "$stage/image-id" "$context"
image_id=$(cat "$stage/image-id")

# Match each installed byte stream against the staged release input.
(
    cd "$rootfs"
    sha256sum -- usr/local/bin/* usr/share/doc/tatarusgate/* usr/share/tatarusgate/policy/* | sed 's|  |  /|'
) > "$stage/files.sha256"
docker run --rm -i --pull never --platform linux/amd64 --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --entrypoint /bin/sh "$image_id" -ec '
    test "$(id -u):$(id -g)" = "65532:65532"
    for utility in install cp mkdir chmod; do command -v "$utility" >/dev/null; done
    sha256sum --strict --check -
    for program do
        path="/usr/local/bin/$program"
        deps=$(ldd "$path" 2>&1) || case "$deps" in
            *"not a dynamic executable"*|*"statically linked"*) ;;
            *) echo "$deps" >&2; exit 1 ;;
        esac
        case "$deps" in *"not found"*) echo "$deps" >&2; exit 1 ;; esac
        "$path" --help >/dev/null
    done
' sh "${programs[@]}" < "$stage/files.sha256"

# Addressing the tested image by immutable ID leaves local release tags untouched.
docker image save --output "$stage/docker.tar" "$image_id"
python3 -I "$recipe/oci-archive.py" "$stage/docker.tar" "$stage/$stem.tar" \
    "$tag" "$image_id" > "$stage/$stem.digest"

# Publish immutable files without overwriting another invocation. The sidecar
# appears last, once the complete archive is visible to consumers.
ln -T -- "$stage/$stem.tar" "$out/$stem.tar"
if ! ln -T -- "$stage/$stem.digest" "$out/$stem.digest"; then
    if [[ "$stage/$stem.tar" -ef "$out/$stem.tar" ]]; then unlink -- "$out/$stem.tar"; fi
    exit 1
fi
printf '%s@%s\n' "${tag%:*}" "$(cat "$out/$stem.digest")"

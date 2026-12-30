"""Publish the verified content of a Docker export as a named OCI image layout."""

import hashlib
import io
import json
import re
import sys
import tarfile


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def document(archive, name):
    with archive.extractfile(name) as stream:
        return json.load(stream)


def verify_blob(archive, descriptor):
    digest = descriptor["digest"]
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "invalid OCI digest")
    member = archive.getmember("blobs/sha256/" + digest[7:])
    require(member.isfile() and member.size == descriptor["size"], f"invalid {member.name}")
    with archive.extractfile(member) as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    require(actual == digest[7:], f"OCI blob checksum mismatch for {member.name}")
    return member


def add_file(archive, name, size, stream):
    # TarInfo defaults to uid/gid 0 and the Unix epoch.
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o644
    archive.addfile(info, stream)


def add_document(archive, name, value):
    data = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    add_file(archive, name, len(data), io.BytesIO(data))


def write_layout(source, destination, tag, image_id, build_id=None):
    with tarfile.open(source, "r:") as exported:
        seen_names = set()
        for member in exported.getmembers():
            require(
                not member.name.startswith("/") and ".." not in member.name.split("/"),
                f"unsafe path in exported archive: {member.name}",
            )
            require(member.name not in seen_names, f"duplicate member in exported archive: {member.name}")
            seen_names.add(member.name)
            require(
                member.isfile() or member.isdir(),
                f"non-regular member in exported archive: {member.name}",
            )
        layout = document(exported, "oci-layout")
        require(layout == {"imageLayoutVersion": "1.0.0"}, "expected OCI layout 1.0.0")
        index = document(exported, "index.json")
        require(index["schemaVersion"] == 2 and len(index["manifests"]) == 1, "expected one image")
        descriptor = index["manifests"][0]
        require(descriptor["mediaType"] in (
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ), "expected an OCI or Docker image manifest")
        manifest_blob = verify_blob(exported, descriptor)
        manifest = document(exported, manifest_blob.name)
        require(manifest["schemaVersion"] == 2
                and manifest.get("mediaType", descriptor["mediaType"]) == descriptor["mediaType"],
                "image manifest schema or media type mismatch")
        require(image_id in (descriptor["digest"], manifest["config"]["digest"]),
                "exported image differs from tested image")
        # The Buildx fallback looks up a manifest by metadata. The original
        # --iidfile must still identify the config of that exact manifest.
        if build_id is not None and build_id != image_id:
            require(image_id == descriptor["digest"] and build_id == manifest["config"]["digest"],
                    "exported manifest differs from the Buildx config")
        config_blob = verify_blob(exported, manifest["config"])
        config = document(exported, config_blob.name)
        require((config["os"], config["architecture"]) == ("linux", "amd64"), "wrong platform")
        require(manifest["layers"], "missing image layers")
        if "rootfs" in config:
            rootfs = config["rootfs"]
            require(
                isinstance(rootfs, dict)
                and isinstance(rootfs.get("diff_ids"), list)
                and len(rootfs["diff_ids"]) == len(manifest["layers"]),
                "OCI config rootfs.diff_ids count disagrees with manifest layers",
            )
        layers = [verify_blob(exported, layer) for layer in manifest["layers"]]
        descriptor["annotations"] = {
            "io.containerd.image.name": tag,
            "org.opencontainers.image.ref.name": tag.rsplit(":", 1)[1],
        }
        # Legacy Docker Engine can import the same content through manifest.json.
        docker_manifest = [{"Config": config_blob.name, "RepoTags": [tag],
                            "Layers": [member.name for member in layers]}]
        with tarfile.open(destination, "x:", format=tarfile.USTAR_FORMAT) as archive:
            add_document(archive, "oci-layout", layout)
            add_document(archive, "index.json", index)
            add_document(archive, "manifest.json", docker_manifest)
            blobs = {member.name: member for member in [manifest_blob, config_blob, *layers]}
            for name, member in sorted(blobs.items()):
                with exported.extractfile(member) as stream:
                    add_file(archive, name, member.size, stream)
    return descriptor["digest"]


if __name__ == "__main__":
    print(write_layout(*sys.argv[1:]))

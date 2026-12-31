"""Bind the engineering downloads and Helm image setting to the build that produced them."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile

VERSION = "0.1.0-pre.1a.1"
SERVICES = ("tatarus-connector", "tatarus-extproc-server", "tatarus-tokend", "tatarus-wald", "tatarusctl")
BUNDLE = f"nexus-tatarusgate-{VERSION}-linux-amd64"
IMAGE = f"tatarusgate-{VERSION}-linux-amd64.oci"


def platform_manifest(label, reference, path):
    """Verify the packaged chart's index and pin the one manifest that runs on linux/amd64."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}", reference):
        raise ValueError(f"name the {label} image by digest")
    repo, digest = reference.split("@sha256:")
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError(f"{label} image index exceeds 1 MiB")
    # Accept a newline added by the CLI only if the exact index bytes match the pin.
    if hashlib.sha256(raw).hexdigest() != digest and raw.endswith(b"\n"):
        raw = raw[:-1]
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"{label} image index does not match the packaged chart")

    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError(f"duplicate key in the {label} image index")
        return obj

    index = json.loads(raw, object_pairs_hook=unique)
    if (not isinstance(index, dict) or index.get("schemaVersion") != 2
            or index.get("mediaType") not in ("application/vnd.oci.image.index.v1+json",
                                              "application/vnd.docker.distribution.manifest.list.v2+json")
            or not isinstance(index.get("manifests"), list)):
        raise ValueError(f"expected an {label} image index")
    children = []
    for item in index["manifests"]:
        if not isinstance(item, dict) or not isinstance(item.get("platform", {}), dict):
            raise ValueError(f"invalid {label} platform descriptor")
        platform = item.get("platform", {})
        if (platform.get("os"), platform.get("architecture")) == ("linux", "amd64"):
            children.append(item)
    if len(children) != 1:
        raise ValueError(f"expected exactly one linux/amd64 {label} manifest")
    child = children[0]
    if (child.get("mediaType") not in ("application/vnd.oci.image.manifest.v1+json",
                                       "application/vnd.docker.distribution.manifest.v2+json")
            or not isinstance(child.get("digest"), str)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", child["digest"])):
        raise ValueError(f"invalid linux/amd64 {label} manifest")
    return f"{repo}@{child['digest']}"


def envoy_manifest(reference, path):
    """Verify the packaged chart's Envoy index and pin its linux/amd64 manifest."""
    return platform_manifest("Envoy", reference, path)


def containers(services, envoy, *, opa=None):
    """The containers of deploy/helm/tatarusgate that a qualified deployment runs, with their images.

    A cluster is qualified against this list, by workload. It leaves out the approval verifier and the
    scheduled reconciliation, which such a deployment keeps off. tools/helm/test_chart.py compares it
    with the rendered chart, so a build whose chart has any other container fails.
    """
    result = {
        "gateway": {"stage-gateway": services, "gateway": envoy},
        "processor": {"stage-inputs": services, "processor": services},
        "connector": {"stage-inputs": services, "stage-backend": services, "connector": services, "backend": services},
        "tokend": {"stage-inputs": services, "tokend": services},
        "revocation": {"stage-inputs": services, "revocation": services},
        **{f"wal-{replica}": {"stage-inputs": services, "wal": services} for replica in range(3)},
    }
    if opa is not None:
        result["processor"].update({"stage-opa": services, "stage-ledger": services,
                                    "opa": opa, "ledger": services})
    return result


def adapter_containers(services, opa):
    """Additional processor Pod containers added when securityAdaptersConfig is armed (QL-4, QL-8)."""
    return {
        "stage-opa": services,
        "stage-receipt-ledger": services,
        "opa": opa,
        "receipt-ledger": services,
    }


def artifact(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular release file at {path}")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"bytes": path.stat().st_size, "sha256": digest}


def document(archive, name):
    with archive.extractfile(name) as stream:
        return json.load(stream)


def blob(archive, digest):
    """Read one blob of an OCI layout and check it against the digest that names it."""
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError("invalid OCI digest")
    data = archive.extractfile("blobs/sha256/" + digest[7:]).read()
    if hashlib.sha256(data).hexdigest() != digest[7:]:
        raise ValueError("OCI blob digest mismatch")
    return data


def programs(archive, layers):
    """Hash each program inside the image, so that the record describes the image and not its inputs."""
    found = {}
    for layer in layers:
        seen_in_layer = set()
        with tarfile.open(fileobj=io.BytesIO(blob(archive, layer["digest"])), mode="r:*") as files:
            for member in files:
                raw_name = member.name
                if raw_name.startswith("/") or ".." in raw_name.split("/"):
                    raise ValueError("unsafe path in OCI image layer")
                import posixpath
                name = posixpath.normpath(raw_name)
                if name in (".", ""):
                    continue
                if name == "usr/local/bin" and member.isdir():
                    continue
                if name in (".wh.usr", "usr/.wh.local", "usr/local/.wh.bin",
                            ".wh..wh..opq", "usr/.wh..wh..opq", "usr/local/.wh..wh..opq"):
                    found.clear()
                    continue
                if name.startswith("usr/local/bin/"):
                    program = name.removeprefix("usr/local/bin/")
                    if program == ".wh..wh..opq":
                        found.clear()
                        continue
                    if program.startswith(".wh.") and "/" not in program:
                        found.pop(program.removeprefix(".wh."), None)
                        continue
                    if "/" in program or not member.isfile():
                        raise ValueError("the image holds a program that is not a regular file")
                    if program in seen_in_layer:
                        raise ValueError(f"duplicate program entry in OCI image layer: {program}")
                    seen_in_layer.add(program)
                    found[program] = hashlib.file_digest(
                        files.extractfile(member), "sha256").hexdigest()
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--binary-source", required=True)
    parser.add_argument("--packaging-source", required=True)
    parser.add_argument("--envoy-image", required=True, help="images.envoy of the packaged chart")
    parser.add_argument("--envoy-index", type=Path, required=True, help="raw bytes of that image index")
    parser.add_argument("--opa-image", required=True, help="images.opa of the packaged chart")
    parser.add_argument("--opa-index", type=Path, required=True, help="raw bytes of that OPA image index")
    parser.add_argument(
        "--security-sidecars-opa-image",
        help="independently verified digest-pinned image for the opt-in security sidecars",
    )
    args = parser.parse_args()
    if args.security_sidecars_opa_image is not None and (
        not re.fullmatch(r"[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}", args.security_sidecars_opa_image)
        or args.security_sidecars_opa_image.endswith("0" * 64)
    ):
        parser.error("OPA requires an independently verified non-placeholder image digest")
    for revision in (args.binary_source, args.packaging_source):
        if not re.fullmatch("[a-f0-9]{40}", revision):
            parser.error("source revisions must be full Git commit IDs")
    try:
        envoy = envoy_manifest(args.envoy_image, args.envoy_index)
        opa = platform_manifest("OPA", args.opa_image, args.opa_index)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    root = args.directory.resolve()
    tar = f"{BUNDLE}.tar.gz"
    names = [tar, "nexus-tatarusgate_0.1.0~pre.1a.1_amd64.deb", f"tatarusgate-{VERSION}.tgz",
             f"{IMAGE}.tar", f"{IMAGE}.digest", f"tatarusgate-{VERSION}-engineering-floor.tar.gz",
             "cargo-inventory.json", *(f"bin/{s}" for s in SERVICES)]
    for supplement in ("engineering-claims.json", "build-receipt.json", "native-package-smoke.json",
                       "helm-verification.json", "floor-verification.json", "service-read.json", "engineering-fixture-source.tar.gz"):
        if (root / supplement).exists():
            names.append(supplement)
    files = {name: artifact(root / name) for name in names}
    with tarfile.open(root / tar, "r:gz") as archive:
        build = document(archive, f"{BUNDLE}/build-info.json")
    if (build["source_commit"] != args.binary_source or build["version"] != VERSION
            or build["sha256"] != {s: files[f"bin/{s}"]["sha256"] for s in SERVICES}):
        raise ValueError("the native archive and standalone binary metadata disagree")
    inventory = json.loads((root / "cargo-inventory.json").read_text())
    if inventory["notices_sha256"] != build["asset_sha256"]["THIRD-PARTY-NOTICES.txt"]:
        raise ValueError("Cargo inventory and packaged notices disagree")
    digest = (root / f"{IMAGE}.digest").read_text().strip()
    with tarfile.open(root / f"{IMAGE}.tar", "r:") as archive:
        manifests = document(archive, "index.json")["manifests"]
        if (not re.fullmatch(r"sha256:[a-f0-9]{64}", digest) or len(manifests) != 1
                or manifests[0]["digest"] != digest):
            raise ValueError("OCI descriptor and digest sidecar disagree")
        image_manifest = json.loads(blob(archive, digest))
        config_digest = image_manifest["config"]["digest"]
        config = json.loads(blob(archive, config_digest))
        labels = config["config"]["Labels"]
        if (labels["org.opencontainers.image.revision"] != args.binary_source
                or labels["org.opencontainers.image.version"] != VERSION
                or (config["os"], config["architecture"]) != ("linux", "amd64")):
            raise ValueError("image and native build metadata disagree")
        if programs(archive, image_manifest["layers"]) != build["sha256"]:
            raise ValueError("the image does not hold exactly the programs of this build")
    image = f"ghcr.io/aisecnomad/tatarusgate@{digest}"
    image_values = f"images:\n  services: {image}\n  envoy: {envoy}\n  opa: {opa}\n"
    if args.security_sidecars_opa_image is not None:
        image_values += f"securitySidecars:\n  enabled: true\n  opaImage: {args.security_sidecars_opa_image}\n"
    (root / "image-values.yaml").write_text(image_values)
    files["image-values.yaml"] = artifact(root / "image-values.yaml")
    manifest = {
        "version": VERSION, "scope": "engineering", "release_authorized": False,
        "platform": "linux/amd64", "target": build["target"], "debian_depends": build["debian_depends"],
        "binary_source_commit": args.binary_source, "packaging_source_commit": args.packaging_source,
        "oci_image": image, "image_config_digest": config_digest, "programs": build["sha256"],
        "envoy_index": args.envoy_image, "opa_index": args.opa_image, "opa_image": opa,
        "containers": containers(image, envoy, opa=args.security_sidecars_opa_image),
        "security_adapter_containers": adapter_containers(image, opa),
        "base_image": labels.get("org.opencontainers.image.base.name", ""),
        "floor_sha256": build["asset_sha256"]["share/tatarusgate/policy/release-1a.cedar"],
        "files": files,
    }
    (root / "distribution.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    files["distribution.json"] = artifact(root / "distribution.json")
    (root / "SHA256SUMS").write_text("".join(f"{files[n]['sha256']}  {n}\n" for n in sorted(files)))


if __name__ == "__main__":
    main()

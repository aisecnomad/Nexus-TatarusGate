"""Assemble an OCI image and Docker-compatible archive for local engineering use.

Only a pinned Debian runtime, reviewed service executables, license texts and
public metadata enter the image. The builder never executes a project binary.
"""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory

import evaluation_bundle as bundle
from reference_rig import require
from release_gate import sha256_file

VERSION = "0.1.0-1a.1"
TAG = f"tatarusgate:{VERSION}"
FILENAME = f"tatarusgate-{VERSION}-linux-amd64.oci.tar"
BASE = "docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
FLOOR = bundle.ROOT / "crates/tatarus-policy/floor/release-1a.cedar"
MEDIA = "application/vnd.oci.image."
# Pin the bytes too, so a different architecture or a library update fails
# before packaging. Recheck ELF dependencies and licensing on base changes.
RUNTIME = {
    "lib64/ld-linux-x86-64.so.2": "8642358c60bdf4579911381070c69cc7b1a447809b73d483ce799c4421609d21",
    "lib/x86_64-linux-gnu/libgcc_s.so.1": "30c61ab012a4241bed033725a09b61f5fdd3bb7df95ee852d0b096520524c7af",
    "lib/x86_64-linux-gnu/libc.so.6": "cc7377e8816cefadbb4ee083f5387f67a4a883d90bc273160842a6ac075af662",
    "lib/x86_64-linux-gnu/libm.so.6": "6d567d53e895273ca14a1f9dc164fc6c8d39aed2f60aa46a733c2784228915f3",
    "usr/share/doc/libc6/copyright": "f5788886720a2605a946e81d571e6c8162b09f58d2e2ceb8d36e5768fccd850d",
    "usr/share/doc/libgcc-s1/copyright": "20390f8a6f3b1e4d7cb45dd8652dabb259bbef688cbad839bcdb0b9ba7252f79",
    "usr/share/common-licenses/LGPL-2.1": "20e50fe7aae3e56378ebf0417d9de904f55a0e61e4df315333e632a4d3555d95",
    "usr/share/common-licenses/GPL-3": "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986",
    "usr/share/common-licenses/GPL-2": "edaef632cbb643e4e7a221717a6c441a4c1a7c918e6e4d56debc3d8739b233f6",
}


def runtime():
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKER_")}
    data = subprocess.check_output([
        "docker", "--host=unix:///var/run/docker.sock", "run", "--rm", "--network=none",
        "--platform=linux/amd64", "--read-only", "--user=65532:65532", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--pids-limit=16", "--entrypoint=/usr/bin/tar",
        BASE, "-chf", "-", *RUNTIME,
    ], env=env, timeout=300)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        result = {}
        for member in archive:
            require(member.name in RUNTIME and member.name not in result and member.isfile()
                    and 0 < member.size <= 8 << 20, "unexpected runtime member")
            body = archive.extractfile(member).read()
            require(hashlib.sha256(body).hexdigest() == RUNTIME[member.name], "runtime mismatch")
            result[member.name] = body
    require(result.keys() == RUNTIME.keys(), "missing runtime member")
    return result


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def add(archive, name, body, mode=0o644):
    if isinstance(body, Path):
        with body.open("rb") as file:
            archive.addfile(bundle.header(name, body.stat().st_size, mode), file)
    else:
        archive.addfile(bundle.header(name, len(body), mode), io.BytesIO(body))


def layer(prefix, destination):
    with tarfile.open(destination, "x:", format=tarfile.USTAR_FORMAT) as archive:
        for name, body in sorted(runtime().items()):
            add(archive, name, body, 0o755 if name.startswith("lib") else 0o644)
        for name in bundle.SERVICES:
            add(archive, f"usr/local/bin/{name}", prefix / "bin" / name, 0o755)
        for name in ("LICENSE", bundle.MANIFEST):
            add(archive, f"usr/share/tatarusgate/{name}", prefix / name)
        add(archive, "usr/share/tatarusgate/release-1a.cedar", FLOOR)
        tmp = bundle.header("tmp", 0, 0o1777)
        tmp.type = tarfile.DIRTYPE
        archive.addfile(tmp)


def descriptor(kind, data):
    if isinstance(data, Path):
        size, digest = data.stat().st_size, sha256_file(data)
    else:
        size, digest = len(data), hashlib.sha256(data).hexdigest()
    return {"mediaType": MEDIA + kind, "size": size, "digest": "sha256:" + digest}


def blob(desc):
    return "blobs/sha256/" + desc["digest"].removeprefix("sha256:")


def assemble(prefix, revision, output):
    """Build from a private snapshot already verified against the evaluation archive."""
    require((prefix / bundle.MANIFEST).read_bytes() == bundle.manifest(prefix, revision),
            "image inputs differ from verified binaries")
    require((prefix / "LICENSE").read_bytes() == (bundle.ROOT / "LICENSE").read_bytes(),
            "image license mismatch")
    with TemporaryDirectory(dir=output.parent) as tmp:
        raw, packed = Path(tmp) / "layer", Path(tmp) / "layer.gz"
        layer(prefix, raw)
        with raw.open("rb") as inp, packed.open("xb") as out:
            with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=6) as gz:
                while chunk := inp.read(1 << 20):
                    gz.write(chunk)
        layer_desc = descriptor("layer.v1.tar+gzip", packed)
        labels = {
            "org.opencontainers.image.source": "https://github.com/aisecnomad/Nexus-TatarusGate",
            "org.opencontainers.image.revision": revision,
            "org.opencontainers.image.version": VERSION,
            "io.tatarusgate.release-authorized": "false",
            "io.tatarusgate.runtime-source": BASE,
            "io.tatarusgate.floor-sha256": sha256_file(FLOOR),
        }
        config = encode({
            "architecture": "amd64", "os": "linux",
            "config": {"User": "65532:65532", "WorkingDir": "/", "Labels": labels,
                       "Env": ["PATH=/usr/local/bin"], "Entrypoint": ["/usr/local/bin/tatarusctl"],
                       "Cmd": ["--help"]},
            "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha256_file(raw)]},
            "history": [{"created_by": "TatarusGate engineering distribution"}],
        })
        cfg = descriptor("config.v1+json", config)
        manifest = encode({"schemaVersion": 2, "mediaType": MEDIA + "manifest.v1+json",
                           "config": cfg, "layers": [layer_desc]})
        entry = descriptor("manifest.v1+json", manifest)
        entry["platform"] = {"os": "linux", "architecture": "amd64"}
        entry["annotations"] = {"org.opencontainers.image.ref.name": VERSION,
                                "io.containerd.image.name": "docker.io/library/" + TAG}
        index = encode({"schemaVersion": 2, "mediaType": MEDIA + "index.v1+json", "manifests": [entry]})
        # Older Docker daemons read manifest.json. Both views use identical blobs.
        legacy = encode([{"Config": blob(cfg), "RepoTags": [TAG], "Layers": [blob(layer_desc)]}])
        with tarfile.open(output, "x:", format=tarfile.USTAR_FORMAT) as archive:
            add(archive, "oci-layout", encode({"imageLayoutVersion": "1.0.0"}))
            add(archive, "index.json", index)
            add(archive, "manifest.json", legacy)
            add(archive, blob(entry), manifest)
            add(archive, blob(cfg), config)
            add(archive, blob(layer_desc), packed)
        return {"tag": TAG, "manifest": entry["digest"], "config": cfg["digest"], "runtime": BASE}

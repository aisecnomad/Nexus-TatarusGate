"""Package verified unsigned Linux amd64 engineering candidates without publishing.

Produces deterministic binary and Debian archives, fixed container build contexts,
and optional OCI images. A package is never release or deployment qualification.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zlib
from urllib.parse import quote
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_candidate as builder  # noqa: E402
import cyclonedx_validate  # noqa: E402

candidate = builder.candidate
distribution = builder.sbom.distribution
ROOT = HERE.parents[1]
SCHEMA = "tatarusgate/engineering-distribution/v1"
SHA = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"[0-9][0-9A-Za-z.+~-]{0,79}(?<!-)")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()



def json_value(data: bytes):
    def invalid(value):
        raise ValueError("non-finite JSON number")
    return json.loads(data, object_pairs_hook=distribution.acceptance.unique, parse_constant=invalid)


def json_object(data: bytes) -> dict:
    value = json_value(data)
    if not isinstance(value, dict):
        raise ValueError("expected JSON object")
    return value



def members(archive: tarfile.TarFile, limit: int = 4096) -> list[tarfile.TarInfo]:
    entries = []
    for entry in archive:
        if len(entries) >= limit or len(entry.name) > 4096:
            raise ValueError("archive member budget exceeded")
        entries.append(entry)
    return entries


def regular_tree(root: Path) -> None:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("expected a real directory")
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("symlinks and special files are forbidden")


def validate_build(record: dict, inventory: dict) -> None:
    pins = builder.gate.read_lock(builder.rebuild.HERE / "release.lock")
    if (not isinstance(record, dict) or not isinstance(inventory, dict)
            or set(record) != {"schema", "status", "target", "build", "source_date_epoch", "rustc", "cargo",
                        "unsigned_sbom_sha256"}
            or set(inventory) != {"schema", "repository", "repository_id", "owner_id", "commit", "sha256"}
            or record.get("schema") != builder.SCHEMA or record.get("status") != "unsigned-unqualified"
            or record.get("target") != builder.TARGET or record.get("build") != inventory
            or inventory.get("schema") != builder.ENGINEERING
            or inventory.get("repository") != pins["RELEASE_SOURCE_REPOSITORY"]
            or inventory.get("repository_id") != pins["RELEASE_SOURCE_REPOSITORY_ID"]
            or inventory.get("owner_id") != pins["RELEASE_SOURCE_OWNER_ID"]
            or not re.fullmatch(r"[0-9a-f]{40}", str(inventory.get("commit")))
            or not isinstance(record.get("source_date_epoch"), str)
            or not re.fullmatch(r"[0-9]{1,10}", record["source_date_epoch"])
            or not isinstance(record.get("rustc"), str) or not record["rustc"].startswith("rustc ")
            or not isinstance(record.get("cargo"), str) or not record["cargo"].startswith("cargo ")):
        raise ValueError("expected a canonical unsigned engineering candidate")
    for hashes in (inventory.get("sha256"), record.get("unsigned_sbom_sha256")):
        if (not isinstance(hashes, dict) or set(hashes) != set(candidate.BINARIES)
                or not all(isinstance(value, str) and SHA.fullmatch(value) for value in hashes.values())):
            raise ValueError("candidate must identify exactly five binaries and SBOMs")


def container_template(base: str) -> str:
    """The checked-in recipe names the digest-pinned runtime. Refuse a drifted template."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}", base):
        raise ValueError("container template base must be pinned by lowercase sha256 digest")
    template = (ROOT / "packaging/container/Dockerfile.in").read_text(encoding="utf-8")
    lines = template.splitlines()
    pinned_from = "FROM " + base
    pinned_label = f'org.opencontainers.image.base.name="{base}"'
    from_lines = [line for line in lines if line.startswith("FROM ")]
    if from_lines != [pinned_from] or not any(line.strip() == pinned_label for line in lines):
        raise ValueError("container template base differs from the pinned runtime")
    if "@BASE@" in template:
        raise ValueError("container template retains unexpanded @BASE@ placeholder")
    return template


def runtime_policy() -> dict:
    runtime = distribution.load_object(ROOT / "packaging/container/runtime.lock.json")
    if (set(runtime) != {"architecture", "image", "os", "uid", "gid"}
            or runtime["architecture"] != "amd64" or runtime["os"] != "linux"
            or runtime["uid"] != 65532 or runtime["gid"] != 65532
            or not re.fullmatch(r"gcr.io/distroless/cc-debian13:nonroot@sha256:[0-9a-f]{64}", runtime["image"])):
        raise ValueError("invalid pinned runtime policy")
    return runtime


def snapshot_candidate(source: Path, dest: Path) -> dict:
    regular_tree(source)
    if {p.name for p in source.iterdir()} != {"binaries", "attachments", "build.json", "inventory.json"}:
        raise ValueError("unexpected candidate entries")
    dest.mkdir()
    for name, limit in (("build.json", 1 << 20), ("inventory.json", 1 << 20)):
        builder.rebuild.snapshot(source / name, dest / name, limit)
    record = distribution.load_object(dest / "build.json")
    inventory = distribution.load_object(dest / "inventory.json")
    validate_build(record, inventory)
    for folder, expected in (("binaries", set(candidate.BINARIES)),
                             ("attachments", {name + ".cdx.json" for name in candidate.BINARIES})):
        if {p.name for p in (source / folder).iterdir()} != expected:
            raise ValueError("unexpected candidate subjects")
        (dest / folder).mkdir()
    for name in candidate.BINARIES:
        binary = dest / "binaries" / name
        bom = dest / "attachments" / (name + ".cdx.json")
        builder.rebuild.snapshot(source / "binaries" / name, binary, 1 << 30)
        builder.rebuild.snapshot(source / "attachments" / bom.name, bom, 32 << 20)
        digest = inventory["sha256"][name]
        if (builder.gate.sha256_file(binary) != digest
                or builder.gate.sha256_file(bom) != record["unsigned_sbom_sha256"][name]):
            raise ValueError("candidate hash mismatch")
        with binary.open("rb") as stream:
            header = stream.read(20)
        if (len(header) != 20 or header[:6] != b"\x7fELF\x02\x01"
                or header[7] not in (0, 3) or header[16:18] not in (b"\x02\x00", b"\x03\x00")
                or header[18:20] != b"\x3e\x00"):
            raise ValueError("expected an ELF64 Linux amd64 executable")
        distribution.check_sbom(bom, name, digest)
        binary.chmod(0o555)
    return record


def parent_directories(files: dict[str, tuple[bytes, int]]) -> set[str]:
    return {str(parent) for name in files for parent in Path(name).parents if str(parent) != "."}


def tar_bytes(files: dict[str, tuple[bytes, int]], epoch: int, *, parents: bool = False) -> bytes:
    """Stable owners, modes, ordering and timestamps; never archive ambient files."""
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        directories = parent_directories(files) if parents else set()
        if directories & files.keys():
            raise ValueError("archive file and directory collide")
        for name in sorted(set(files) | directories):
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError("unsafe archive path")
            info = tarfile.TarInfo(name)
            info.uid = info.gid = 0
            info.mtime = epoch
            if name in directories:
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(info)
            else:
                content, mode = files[name]
                info.size, info.mode = len(content), mode
                archive.addfile(info, io.BytesIO(content))
    return result.getvalue()


def compressed(data: bytes) -> bytes:
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", filename="", mtime=0, compresslevel=6) as stream:
        stream.write(data)
    return buffer.getvalue()


def debian_control(version: str, files: dict[str, tuple[bytes, int]]) -> bytes:
    # Match dpkg-gencontrol's filesystem-independent estimate: round each
    # regular file up to KiB and allow one KiB per directory, including root.
    installed_size = sum((len(data) + 1023) // 1024 for data, _ in files.values())
    installed_size += len(parent_directories(files)) + 1
    return ("Package: tatarusgate\nVersion: " + version + "\nArchitecture: amd64\n"
               "Installed-Size: " + str(installed_size) + "\n"
               "Maintainer: Nexus TatarusGate contributors\n"
               "Section: admin\nPriority: optional\nDepends: libc6 (>= 2.41-12+deb13u6), libgcc-s1\n"
               "Homepage: https://github.com/aisecnomad/Nexus-TatarusGate\n"
               "Description: Unsigned Pre-Release 1a engineering services\n"
               " Contains service binaries and their source-bound inventories.\n"
               " Does not install credentials, activate services, or qualify a release.\n").encode("ascii")


def deb_bytes(files: dict[str, tuple[bytes, int]], version: str, epoch: int) -> bytes:
    members = {"debian-binary": b"2.0\n",
               "control.tar.gz": compressed(tar_bytes({"control": (debian_control(version, files), 0o644)}, epoch)),
               "data.tar.gz": compressed(tar_bytes(files, epoch, parents=True))}
    result = bytearray(b"!<arch>\n")
    for name, content in members.items():
        header = f"{name + '/':<16}{epoch:<12}{0:<6}{0:<6}{'100644':<8}{len(content):<10}`\n"
        result.extend(header.encode("ascii"))
        result.extend(content)
        if len(content) % 2:
            result.extend(b"\n")
    return bytes(result)


def docker(args: argparse.Namespace, *command: str, output: Path | None = None) -> bytes:
    host = args.docker_host or "unix:///var/run/docker.sock"
    if not host.startswith("unix://") or any(ch.isspace() for ch in host):
        raise ValueError("--docker-host must be a local unix:// socket path")
    invocation = ["docker", "--host", host, *command]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKER_")}
    try:
        if output is not None:
            with output.open("xb") as stream:
                subprocess.run(invocation, stdout=stream, stderr=subprocess.PIPE, env=env, check=True, timeout=900)
            return b""
        return subprocess.run(invocation, capture_output=True, env=env, check=True, timeout=900).stdout
    except subprocess.SubprocessError as error:
        # Do not echo daemon output: it may contain authenticated registry URLs.
        raise ValueError("Docker operation failed: " + " ".join(command[:2])) from error



def docker_archive(saved: Path, target: Path, epoch: int) -> None:
    """Retain Docker-load compatibility with normalized, minimal archive members."""
    with tarfile.open(saved, "r") as archive:
        entries = members(archive)
        table = {member.name: member for member in entries}
        if len(table) != len(entries):
            raise ValueError("duplicate Docker archive member")

        def read(name: str) -> bytes:
            member = table.get(name)
            if member is None or not member.isfile() or member.size > 2 << 30:
                raise ValueError("invalid Docker archive member")
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("invalid Docker archive stream")
            return stream.read()

        manifests = json_value(read("manifest.json"))
        if not isinstance(manifests, list) or len(manifests) != 1:
            raise ValueError("expected one Docker image")
        manifest = {key: manifests[0][key] for key in ("Config", "Layers", "RepoTags")}
        names = {manifest["Config"], *manifest["Layers"]}
        files = {name: (read(name), 0o644) for name in names}
        files["manifest.json"] = (candidate.encode(manifest)[:-1], 0o644)
        # Docker expects a list, while candidate.encode handles an object.
        files["manifest.json"] = (b"[" + files["manifest.json"][0] + b"]\n", 0o644)
    target.write_bytes(compressed(tar_bytes(files, epoch)))


def docker_layer(data: bytes, expected: str, limit: int = 2 << 30) -> bytes:
    """Docker saves either raw tar or gzip layers. A diff ID always names the uncompressed tar."""
    if data.startswith(b"\x1f\x8b"):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                data = stream.read(limit + 1)
        except (OSError, EOFError, zlib.error) as error:
            raise ValueError("invalid compressed Docker layer") from error
    if not 0 < len(data) <= limit:
        raise ValueError("Docker layer exceeds limit or is empty")
    if "sha256:" + sha(data) != expected:
        raise ValueError("image layer hash mismatch")
    return data


def docker_to_oci(saved: Path, target: Path, epoch: int, *, tested_id: str | None = None) -> str:
    """Convert Docker's archive to content-addressed OCI without extracting files."""
    blobs: dict[str, tuple[bytes, int]] = {}
    with tarfile.open(saved, "r") as archive:
        entries = members(archive)
        table = {member.name: member for member in entries}
        if len(table) != len(entries):
            raise ValueError("duplicate Docker archive member")

        def read(name: str) -> bytes:
            member = table.get(name)
            if not member or not member.isfile() or member.size > 2 << 30:
                raise ValueError("invalid Docker archive member")
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("missing Docker archive stream")
            return stream.read()

        def blob(data: bytes, media: str) -> dict:
            digest = sha(data)
            blobs["blobs/sha256/" + digest] = (data, 0o644)
            return {"mediaType": media, "digest": "sha256:" + digest, "size": len(data)}

        manifests = json_value(read("manifest.json"))
        if not isinstance(manifests, list) or len(manifests) != 1:
            raise ValueError("expected one Docker image")
        saved_config = read(manifests[0]["Config"])
        config = json_object(saved_config)
        layers = []
        if config.get("architecture") != "amd64" or config.get("os") != "linux":
            raise ValueError("unexpected image platform")
        if not isinstance(config.get("rootfs"), dict):
            raise ValueError("invalid image root filesystem metadata")
        diff_ids = config["rootfs"].get("diff_ids")
        if not isinstance(diff_ids, list) or len(diff_ids) != len(manifests[0]["Layers"]):
            raise ValueError("image layer count differs")
        config_digest = "sha256:" + sha(saved_config)
        # With the containerd image store the inspected ID can name the original
        # manifest rather than the config. Verify that graph before re-encoding it.
        source_layers = None
        if tested_id is not None and tested_id != config_digest:
            if not isinstance(tested_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", tested_id):
                raise ValueError("invalid tested image ID")
            index = json_object(read("index.json"))
            descriptors = index.get("manifests")
            if (index.get("schemaVersion") != 2 or not isinstance(descriptors, list)
                    or len(descriptors) != 1 or not isinstance(descriptors[0], dict)):
                raise ValueError("expected one saved image manifest")
            ref = descriptors[0]
            media = ref.get("mediaType")
            raw = read("blobs/sha256/" + tested_id[7:])
            source = json_object(raw)
            if (media not in ("application/vnd.oci.image.manifest.v1+json",
                              "application/vnd.docker.distribution.manifest.v2+json")
                    or ref.get("digest") != tested_id or ref.get("size") != len(raw)
                    or "sha256:" + sha(raw) != tested_id or source.get("schemaVersion") != 2
                    or source.get("mediaType", media) != media or not isinstance(source.get("config"), dict)
                    or source["config"].get("digest") != config_digest
                    or source["config"].get("size") != len(saved_config)):
                raise ValueError("saved Docker manifest differs from tested image")
            source_layers = source.get("layers")
            if not isinstance(source_layers, list) or len(source_layers) != len(diff_ids):
                raise ValueError("saved Docker layer count differs")
        for i, (path, expected) in enumerate(zip(manifests[0]["Layers"], diff_ids, strict=True)):
            data = read(path)
            if source_layers is not None:
                ref = source_layers[i]
                if (not isinstance(ref, dict) or ref.get("size") != len(data)
                        or ref.get("digest") != "sha256:" + sha(data)):
                    raise ValueError("Docker layer differs from tested manifest")
            layer = docker_layer(data, expected)
            layers.append(blob(compressed(layer), "application/vnd.oci.image.layer.v1.tar+gzip"))
        manifest = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": blob(saved_config, "application/vnd.oci.image.config.v1+json"),
                    "layers": layers}
        descriptor = blob(candidate.encode(manifest), manifest["mediaType"])
        descriptor["platform"] = {"architecture": "amd64", "os": "linux"}
        index = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                 "manifests": [descriptor]}
        blobs["oci-layout"] = (candidate.encode({"imageLayoutVersion": "1.0.0"}), 0o644)
        blobs["index.json"] = (candidate.encode(index), 0o644)
    target.write_bytes(tar_bytes(blobs, epoch))
    return descriptor["digest"]



def packages_from_status(data: bytes) -> bytes:
    """Read distroless's Debian package records without running a package manager."""
    packages = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in members(archive, 256):
            if member.isdir():
                continue
            if not member.isfile() or member.size > 1 << 20:
                raise ValueError("invalid base package metadata")
            if member.name.endswith(".md5sums"):
                continue
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("missing base package metadata")
            fields = {}
            for line in stream.read().decode("utf-8").splitlines():
                if line and not line[0].isspace() and ": " in line:
                    key, value = line.split(": ", 1)
                    if key in fields:
                        raise ValueError("duplicate base package field")
                    fields[key] = value
            name, version, arch = (fields[key] for key in ("Package", "Version", "Architecture"))
            if (not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name)
                    or not re.fullmatch(r"[0-9A-Za-z.+:~_-]+", version)
                    or arch not in ("amd64", "all") or name in packages):
                raise ValueError("invalid base package identity")
            packages[name] = (version, arch)
    if not {"libc6", "libgcc-s1"} <= packages.keys():
        raise ValueError("base inventory lacks required runtime libraries")
    return "".join(name + "\t" + version + "\t" + arch + "\n"
                   for name, (version, arch) in sorted(packages.items())).encode("utf-8")


def base_packages(args: argparse.Namespace, base: str) -> bytes:
    identifier = docker(args, "create", "--platform=linux/amd64", "--network=none", "--entrypoint=/not-executed", base).decode().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", identifier):
        raise ValueError("unexpected inventory container identifier")
    try:
        data = docker(args, "cp", identifier + ":/var/lib/dpkg/status.d", "-")
        return packages_from_status(data)
    finally:
        docker(args, "rm", identifier)


def image_sbom(binary_bom: Path, name: str, digest: str, base: str, packages: bytes) -> dict:
    inventory = distribution.load_object(binary_bom)
    app_comp = dict(inventory["metadata"]["component"])
    app_ref = app_comp.get("bom-ref") or f"app:{app_comp['name']}@{app_comp.get('version', '0.1.0')}"
    app_comp["bom-ref"] = app_ref
    components = [app_comp]
    dep_refs = [app_ref]
    for comp in inventory["components"]:
        copy_comp = dict(comp)
        if "bom-ref" not in copy_comp:
            copy_comp["bom-ref"] = copy_comp.get("purl") or f"lib:{copy_comp['name']}@{copy_comp.get('version', '0')}"
        components.append(copy_comp)
    for line in packages.decode("utf-8").splitlines():
        package, version, arch = line.split("\t")
        purl = "pkg:deb/debian/" + quote(package, safe="") + "@" + quote(version, safe="") + "?arch=" + arch
        components.append({"bom-ref": purl, "type": "library", "name": package, "version": version,
                           "properties": [{"name": "tatarusgate:debian-architecture", "value": arch}],
                           "purl": purl})
        dep_refs.append(purl)
    manifest_hex = digest.removeprefix("sha256:")
    container_ref = f"container:{name}@{manifest_hex[:12]}"
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"bom-ref": container_ref, "type": "container", "name": name,
                          "version": app_comp.get("version", "0.1.0"),
                          "hashes": [{"alg": "SHA-256", "content": manifest_hex}],
                          "properties": [{"name": "tatarusgate:base-image", "value": base}]}},
            "components": components,
            "dependencies": [{"ref": container_ref, "dependsOn": dep_refs}, *inventory.get("dependencies", [])]}


def check_image_inventory(bom: dict, service_bom: dict, base: str) -> None:
    """Bind the embedded application and its dependency graph to the reviewed inventory."""
    props = bom["metadata"]["component"]["properties"]
    if [entry["value"] for entry in props if entry["name"] == "tatarusgate:base-image"] != [base]:
        raise ValueError("container base image differs from the pinned runtime")
    service = [service_bom["metadata"]["component"], *service_bom["components"]]
    if (bom["components"][:len(service)] != service
            or any(not c.get("purl", "").startswith("pkg:deb/debian/") for c in bom["components"][len(service):])
            or bom["dependencies"][1:] != service_bom.get("dependencies")):
        raise ValueError("container inventory differs from the reviewed service inventory")


def package(args: argparse.Namespace) -> dict:
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        raise ValueError("output must not exist")
    output = output.resolve()
    if output == ROOT or ROOT in output.parents:
        raise ValueError("output must be outside the source checkout")
    if args.candidate.resolve() in output.parents:
        raise ValueError("output must be outside the candidate")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".distribution-", dir=output.parent) as tmp:
        stage = Path(tmp)
        source = stage / "candidate"
        record = snapshot_candidate(args.candidate, source)
        inventory = record["build"]
        epoch, commit = int(record["source_date_epoch"]), inventory["commit"]
        version = args.version or "0.1.0~pre1a.g" + commit[:12]
        if not VERSION.fullmatch(version):
            raise ValueError("invalid package version")
        runtime = runtime_policy()
        base = runtime["image"]
        result = stage / "distribution"
        result.mkdir(mode=0o700)
        metadata = {"build.json": (source / "build.json").read_bytes(),
                    "inventory.json": (source / "inventory.json").read_bytes(),
                    "runtime.lock.json": candidate.encode(runtime), "LICENSE": (ROOT / "LICENSE").read_bytes()}
        for name in candidate.BINARIES:
            metadata[name + ".cdx.json"] = (source / "attachments" / (name + ".cdx.json")).read_bytes()
        payload = {"bin/" + name: ((source / "binaries" / name).read_bytes(), 0o555)
                   for name in candidate.BINARIES}
        payload.update({"share/tatarusgate/" + name: (data, 0o444) for name, data in metadata.items()})
        (result / f"tatarusgate-{version}-linux-amd64.tar.gz").write_bytes(compressed(tar_bytes(payload, epoch)))
        deb_payload = {"usr/" + name: entry for name, entry in payload.items()}
        (result / f"tatarusgate_{version}_amd64.deb").write_bytes(deb_bytes(deb_payload, version, epoch))
        contexts = result / "docker-contexts"
        contexts.mkdir()
        template = container_template(base)
        images = {}
        if args.images:
            docker(args, "pull", "--platform", "linux/amd64", base)
            base_layers = json.loads(docker(args, "image", "inspect", base))[0]["RootFS"]["Layers"]
            if not isinstance(base_layers, list) or not base_layers:
                raise ValueError("pinned runtime has no image layers")
            packages = base_packages(args, base)
            (result / "images").mkdir()
        for name in candidate.BINARIES:
            context = contexts / name
            context.mkdir()
            shutil.copyfile(source / "binaries" / name, context / "binary")
            (context / "metadata").mkdir()
            for entry in ("build.json", "inventory.json", "runtime.lock.json", "LICENSE", name + ".cdx.json"):
                (context / "metadata" / entry).write_bytes(metadata[entry])
            dockerfile = template
            for key, value in {"SERVICE": name, "COMMIT": commit, "VERSION": version}.items():
                dockerfile = dockerfile.replace("@" + key + "@", value)
            (context / "Dockerfile").write_text(dockerfile)
            if not args.images:
                continue
            for path in (context, *context.rglob("*")):
                os.utime(path, (epoch, epoch), follow_symlinks=False)
            tag = "tatarusgate-engineering/" + name + ":" + commit[:12]
            docker(args, "buildx", "build", "--load", "--platform", "linux/amd64", "--provenance=false",
                   "--sbom=false", "--network=none", "--build-arg", "SOURCE_DATE_EPOCH=" + str(epoch),
                   "--tag", tag, str(context))
            inspection = json.loads(docker(args, "image", "inspect", tag))[0]
            if (inspection["Config"]["User"] != "65532:65532"
                    or inspection["Config"]["Entrypoint"] != ["/usr/local/bin/" + name]
                    or inspection["Config"]["Labels"]["org.opencontainers.image.revision"] != commit):
                raise ValueError("runtime image configuration mismatch")
            docker(args, "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
                   "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=256m", tag, "--help")
            saved = stage / (name + ".docker.tar")
            docker(args, "save", tag, output=saved)
            archive = result / "images" / (name + ".oci.tar")
            digest = docker_to_oci(saved, archive, epoch, tested_id=inspection["Id"])
            docker_path = result / "images" / (name + ".docker.tar.gz")
            docker_archive(saved, docker_path, epoch)
            saved.unlink()
            image_payload = {"usr/local/bin/" + name: ((context / "binary").read_bytes(), 0o555)}
            image_payload.update({"usr/share/tatarusgate/" + entry: (metadata[entry], 0o444)
                                  for entry in ("build.json", "inventory.json", "runtime.lock.json", "LICENSE", name + ".cdx.json")})
            info = inspect_oci(archive, name, commit, image_payload)
            if info["manifest_digest"] != digest:
                raise ValueError("OCI manifest differs after export")
            if info["diff_ids"][:len(base_layers)] != base_layers or len(info["diff_ids"]) <= len(base_layers):
                raise ValueError("OCI image layers differ from the pinned runtime")
            images[name] = {"manifest_digest": digest, "image_config_digest": info["image_config_digest"],
                            "smoke": "help-exited-zero-nonroot-readonly-network-none"}
            verify_docker(docker_path, images[name], name, commit, epoch)
            bom = image_sbom(source / "attachments" / (name + ".cdx.json"), name, digest, base, packages)
            (result / "images" / (name + ".cdx.json")).write_bytes(candidate.encode(bom))
        hashes = {str(path.relative_to(result)): builder.gate.sha256_file(path)
                  for path in sorted(result.rglob("*")) if path.is_file()}
        manifest = {"schema": SCHEMA, "status": "unsigned-unqualified", "commit": commit,
                    "target": builder.TARGET, "version": version, "source_date_epoch": epoch,
                    "build": record, "runtime": runtime, "images": images, "sha256": hashes}
        (result / "distribution.json").write_bytes(candidate.encode(manifest))
        (result / "SHA256SUMS").write_text("".join(digest + "  " + name + "\n" for name, digest in sorted(hashes.items()))
                                          + builder.gate.sha256_file(result / "distribution.json") + "  distribution.json\n")
        verify(result)
        result.rename(output)
    return manifest



def check_tar(stream, expected: dict[str, tuple[bytes, int]], epoch: int, *, parents: bool = False) -> None:
    with tarfile.open(fileobj=stream, mode="r:*") as archive:
        directories = parent_directories(expected) if parents else set()
        names = set(expected) | directories
        entries = members(archive, len(names))
        if len(entries) != len(names) or {entry.name for entry in entries} != names:
            raise ValueError("package archive subjects differ")
        for entry in entries:
            if entry.name in directories:
                if (not entry.isdir() or entry.mode != 0o755 or entry.uid or entry.gid
                        or entry.mtime != epoch or entry.size):
                    raise ValueError("package archive directory metadata differs")
                continue
            data, mode = expected[entry.name]
            if (not entry.isfile() or entry.mode != mode or entry.uid != 0 or entry.gid != 0
                    or entry.mtime != epoch or entry.size != len(data)):
                raise ValueError("package archive metadata differs")
            stream = archive.extractfile(entry)
            if stream is None or hashlib.file_digest(stream, "sha256").hexdigest() != sha(data):
                raise ValueError("package archive payload differs from candidate")


def check_deb(path: Path, payload: dict[str, tuple[bytes, int]], version: str, epoch: int) -> None:
    with path.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise ValueError("invalid Debian archive")
        members = {}
        for expected_name in ("debian-binary", "control.tar.gz", "data.tar.gz"):
            header = stream.read(60)
            if len(header) != 60:
                raise ValueError("truncated Debian archive")
            size = int(header[48:58])
            expected_header = f"{expected_name + '/':<16}{epoch:<12}{0:<6}{0:<6}{'100644':<8}{size:<10}`\n".encode()
            if header != expected_header or size <= 0 or size > 2 << 30:
                raise ValueError("unexpected Debian archive member")
            members[expected_name] = stream.read(size)
            if len(members[expected_name]) != size or size % 2 and stream.read(1) != b"\n":
                raise ValueError("truncated Debian archive member")
        if stream.read(1) or members["debian-binary"] != b"2.0\n":
            raise ValueError("unexpected Debian archive content")
    files = {"usr/" + name: value for name, value in payload.items()}
    check_tar(io.BytesIO(members["control.tar.gz"]), {"control": (debian_control(version, files), 0o644)}, epoch)
    check_tar(io.BytesIO(members["data.tar.gz"]), files, epoch, parents=True)


RUNTIME_LIBRARIES = ("libc.so.6", "libgcc_s.so.1")
RUNTIME_PATHS = {f"{prefix}/x86_64-linux-gnu/{lib}" for prefix in ("lib", "usr/lib") for lib in RUNTIME_LIBRARIES}


ALLOWED_OCI_CONFIG_KEYS = frozenset({
    "User", "Entrypoint", "Cmd", "Env", "WorkingDir", "Labels", "ArgsEscaped",
})
ALLOWED_OCI_PATH_DIRS = frozenset({
    "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin",
})


def _validate_oci_runtime_config(cfg: dict, service: str, commit: str) -> None:
    if not isinstance(cfg, dict) or not isinstance(cfg.get("Labels"), dict):
        raise ValueError("unexpected OCI runtime configuration")
    if not set(cfg) <= ALLOWED_OCI_CONFIG_KEYS:
        raise ValueError("unexpected OCI runtime configuration")
    if cfg.get("ArgsEscaped") is not None and type(cfg.get("ArgsEscaped")) is not bool:
        raise ValueError("unexpected OCI runtime configuration")
    if (cfg.get("User") != "65532:65532"
            or cfg.get("Entrypoint") != ["/usr/local/bin/" + service]
            or cfg.get("Cmd") not in (None, [])
            or cfg.get("WorkingDir") not in (None, "", "/")
            or cfg["Labels"].get("org.opencontainers.image.revision") != commit
            or cfg["Labels"].get("org.opencontainers.image.base.name") != runtime_policy()["image"]):
        raise ValueError("unexpected OCI runtime configuration")
    env = cfg.get("Env")
    if env is not None:
        if not isinstance(env, list):
            raise ValueError("unexpected OCI runtime configuration")
        seen_keys: set[str] = set()
        for entry in env:
            if not isinstance(entry, str) or "=" not in entry:
                raise ValueError("unexpected OCI runtime configuration")
            key, _, val = entry.partition("=")
            if key in seen_keys:
                raise ValueError("unexpected OCI runtime configuration")
            seen_keys.add(key)
            if key == "PATH":
                parts = val.split(":")
                if not parts or any(part not in ALLOWED_OCI_PATH_DIRS for part in parts):
                    raise ValueError("unexpected OCI runtime configuration")
            elif key == "SSL_CERT_FILE":
                if val != "/etc/ssl/certs/ca-certificates.crt":
                    raise ValueError("unexpected OCI runtime configuration")
            elif key == "LANG":
                if val not in ("C.UTF-8", "C", "POSIX"):
                    raise ValueError("unexpected OCI runtime configuration")
            elif key == "HOME":
                if val not in ("/home/nonroot", "/nonexistent", "/"):
                    raise ValueError("unexpected OCI runtime configuration")
            else:
                raise ValueError("unexpected OCI runtime configuration")


def check_image_layer(data: bytes, expected: dict[str, tuple[bytes, int]], seen: set[str],
                      positions: dict[str, int] | None = None, layer: int = 0, app: str | None = None,
                      entries_out: list[tuple[str, bool]] | None = None) -> None:
    """Track the packaged paths through the OCI filesystem overlay."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        for entry in members(archive, 65536):
            if entry.isdev() or entry.isfifo():
                raise ValueError("unsafe OCI layer device or FIFO entry")
            path = str(Path(entry.name))
            if Path(path).is_absolute() or ".." in Path(path).parts:
                raise ValueError("unsafe OCI layer path")
            if path == "etc/ld.so.preload":
                raise ValueError("forbidden dynamic-linker preload file in OCI image")
            if entries_out is not None:
                entries_out.append((path, entry.isdir()))
            parent, name = str(Path(path).parent), Path(path).name
            if name.startswith(".wh."):
                opaque = name == ".wh..wh..opq"
                removed = parent if opaque else str(Path(parent) / name[4:])
                tracked = seen | (positions or {}).keys()
                for item in tracked:
                    if removed == "." or (not opaque and item == removed) or item.startswith(removed + "/"):
                        seen.discard(item)
                        if positions is not None:
                            positions.pop(item, None)
            if positions is not None:
                if not entry.isdir() or not entry.mode & 1:
                    for item in list(positions):
                        if item.startswith(path + "/"):
                            del positions[item]
                if path in RUNTIME_PATHS or path == app:
                    positions.pop(path, None)
                    if entry.isfile() and entry.size > 0:
                        if path in RUNTIME_PATHS:
                            with archive.extractfile(entry) as stream:
                                header = stream.read(20)
                            if (header[:6] != b"\x7fELF\x02\x01" or header[16:20] != b"\x03\x00\x3e\x00"):
                                raise ValueError("expected an amd64 runtime library")
                        positions[path] = layer
            for target in expected:
                if (path == "." or target.startswith(path + "/")) and (not entry.isdir() or not entry.mode & 1):
                    raise ValueError("OCI package parent is not traversable")
            if path in expected:
                content, mode = expected[path]
                seen.discard(path)
                if (entry.isfile() and entry.size == len(content) and entry.mode == mode
                        and entry.uid == 0 and entry.gid == 0):
                    stream = archive.extractfile(entry)
                    if stream is not None and hashlib.file_digest(stream, "sha256").hexdigest() == sha(content):
                        seen.add(path)


def verify_docker(path: Path, expected: dict, service: str, commit: str, epoch: int) -> None:
    with tarfile.open(path, "r:gz") as archive:
        entries = members(archive)
        table = {entry.name: entry for entry in entries}
        if len(table) != len(entries) or any(not entry.isfile() or entry.mode != 0o644
                                              or entry.uid or entry.gid or entry.mtime != epoch
                                              or entry.size > 2 << 30 or Path(entry.name).is_absolute()
                                              or ".." in Path(entry.name).parts for entry in entries):
            raise ValueError("invalid Docker import archive metadata")

        def read(name: str) -> bytes:
            entry = table.get(name)
            if entry is None:
                raise ValueError("missing Docker import archive member")
            stream = archive.extractfile(entry)
            if stream is None:
                raise ValueError("missing Docker import archive stream")
            return stream.read()

        manifests = json_value(read("manifest.json"))
        if not isinstance(manifests, list) or len(manifests) != 1:
            raise ValueError("expected one Docker import image")
        manifest = manifests[0]
        if (set(manifest) != {"Config", "Layers", "RepoTags"}
                or manifest["RepoTags"] != ["tatarusgate-engineering/" + service + ":" + commit[:12]]
                or set(table) != {"manifest.json", manifest["Config"], *manifest["Layers"]}):
            raise ValueError("Docker import subjects differ")
        config_bytes = read(manifest["Config"])
        if "sha256:" + sha(config_bytes) != expected["image_config_digest"]:
            raise ValueError("Docker and OCI configurations differ")
        config = json_object(config_bytes)
        if not isinstance(config.get("rootfs"), dict):
            raise ValueError("invalid image root filesystem metadata")
        diff_ids = config["rootfs"].get("diff_ids")
        if not isinstance(diff_ids, list) or len(diff_ids) != len(manifest["Layers"]):
            raise ValueError("Docker import layer count differs")
        for name, digest in zip(manifest["Layers"], diff_ids, strict=True):
            docker_layer(read(name), digest)


def verify_oci(path: Path, expected: dict, service: str, commit: str,
               payload: dict[str, tuple[bytes, int]] | None = None) -> None:
    """Check the complete OCI descriptor graph without trusting archive paths."""
    info = inspect_oci(path, service, commit, payload)
    if any(info[key] != expected[key] for key in ("manifest_digest", "image_config_digest")):
        raise ValueError("OCI descriptor differs from approved inventory")


def inspect_oci(path: Path, service: str, commit: str,
                payload: dict[str, tuple[bytes, int]] | None = None) -> dict:
    """Return validated manifest bytes for signing, using the same checks as packaging."""
    with tarfile.open(path, "r:") as archive:
        entries = members(archive)
        table = {entry.name: entry for entry in entries}
        if len(table) != len(entries):
            raise ValueError("duplicate OCI archive member")
        if any(Path(name).is_absolute() or ".." in Path(name).parts for name in table):
            raise ValueError("unsafe path in OCI archive")
        if any(not entry.isfile() or entry.sparse is not None or not 0 < entry.size <= 2 << 30
               for entry in table.values()):
            raise ValueError("invalid OCI archive member")
        visited = {"index.json", "oci-layout"}

        def read(name: str, limit: int = 1 << 20) -> bytes:
            entry = table.get(name)
            if entry is None or entry.size > limit:
                raise ValueError("missing or oversized OCI member")
            stream = archive.extractfile(entry)
            if stream is None:
                raise ValueError("invalid OCI member stream")
            return stream.read()

        def blob(descriptor: dict, media: str) -> bytes:
            if not isinstance(descriptor, dict):
                raise ValueError("invalid OCI descriptor")
            digest = descriptor.get("digest", "")
            if (descriptor.get("mediaType") != media or not isinstance(digest, str)
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
                    or type(descriptor.get("size")) is not int or "urls" in descriptor or "data" in descriptor):
                raise ValueError("invalid OCI descriptor")
            name = "blobs/sha256/" + digest[7:]
            data = read(name, 2 << 30 if media.endswith("+gzip") else 1 << 20)
            if len(data) != descriptor["size"] or "sha256:" + sha(data) != digest:
                raise ValueError("OCI descriptor hash mismatch")
            visited.add(name)
            return data

        if json_object(read("oci-layout")) != {"imageLayoutVersion": "1.0.0"}:
            raise ValueError("unexpected OCI layout")
        index = json_object(read("index.json"))
        if (index.get("schemaVersion") != 2 or not isinstance(index.get("manifests"), list)
                or len(index["manifests"]) != 1 or not isinstance(index["manifests"][0], dict)
                or index.get("mediaType") != "application/vnd.oci.image.index.v1+json"
                or index["manifests"][0].get("platform") != {"architecture": "amd64", "os": "linux"}):
            raise ValueError("unexpected OCI index")
        manifest_bytes = blob(index["manifests"][0], "application/vnd.oci.image.manifest.v1+json")
        manifest = json_object(manifest_bytes)
        if (manifest.get("schemaVersion") != 2 or not isinstance(manifest.get("layers"), list)
                or manifest.get("mediaType") != "application/vnd.oci.image.manifest.v1+json"
                or not 1 <= len(manifest["layers"]) <= 128):
            raise ValueError("unexpected OCI manifest")
        config = json_object(blob(manifest.get("config"), "application/vnd.oci.image.config.v1+json"))
        if config.get("architecture") != "amd64" or config.get("os") != "linux":
            raise ValueError("unexpected OCI runtime configuration")
        _validate_oci_runtime_config(config.get("config"), service, commit)
        if not isinstance(config.get("rootfs"), dict):
            raise ValueError("invalid image root filesystem metadata")
        diff_ids = config["rootfs"].get("diff_ids")
        if not isinstance(diff_ids, list) or len(diff_ids) != len(manifest["layers"]):
            raise ValueError("OCI layer count differs")
        seen = set()
        positions = {}
        layer_entries: list[list[tuple[str, bool]]] = []
        for number, (descriptor, expected_diff) in enumerate(zip(manifest["layers"], diff_ids, strict=True)):
            layer = blob(descriptor, "application/vnd.oci.image.layer.v1.tar+gzip")
            digest, length = hashlib.sha256(), 0
            with gzip.GzipFile(fileobj=io.BytesIO(layer)) as stream:
                while chunk := stream.read(1 << 20):
                    digest.update(chunk)
                    length += len(chunk)
                    if length > 2 << 30:
                        raise ValueError("OCI layer exceeds limit")
            if "sha256:" + digest.hexdigest() != expected_diff:
                raise ValueError("OCI uncompressed layer differs")
            entries_here: list[tuple[str, bool]] = []
            check_image_layer(
                layer, payload or {}, seen, positions, number, "usr/local/bin/" + service, entries_here
            )
            layer_entries.append(entries_here)
        app_layer = positions.get("usr/local/bin/" + service, -1)
        present = {Path(path).name for path, number in positions.items()
                   if path in RUNTIME_PATHS and number < app_layer}
        if present != set(RUNTIME_LIBRARIES):
            raise ValueError("OCI image lacks the required runtime libraries below the service layer")
        if payload is not None:
            if seen != set(payload):
                raise ValueError("OCI image lacks candidate files")
            allowed_dirs = parent_directories(payload) | {"."}
            for number in range(app_layer, len(layer_entries)):
                for entry_path, is_dir in layer_entries[number]:
                    if is_dir:
                        if entry_path not in allowed_dirs:
                            raise ValueError(f"unexpected directory in OCI application layer: {entry_path}")
                    elif entry_path not in payload:
                        raise ValueError(f"unexpected file in OCI application layer: {entry_path}")
        if set(table) != visited:
            raise ValueError("unexpected OCI members")
        return {"manifest_digest": index["manifests"][0]["digest"],
                "image_config_digest": manifest["config"]["digest"], "manifest_bytes": manifest_bytes,
                "diff_ids": diff_ids}


def _snapshot_tree(source: Path, dest: Path) -> None:
    """Copy a validated regular directory tree into a private staging directory without following symlinks."""
    dest.mkdir(mode=0o700, exist_ok=True)
    for item in sorted(source.iterdir()):
        target = dest / item.name
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("distribution cannot contain symlinks")
        if stat.S_ISDIR(info.st_mode):
            _snapshot_tree(item, target)
        elif stat.S_ISREG(info.st_mode):
            builder.rebuild.snapshot(item, target, 2 << 30)
        else:
            raise ValueError("distribution must contain only regular files and directories")


def verify(root: Path) -> dict:
    regular_tree(root)
    with TemporaryDirectory() as stage_dir:
        staged = Path(stage_dir) / "distribution"
        _snapshot_tree(root, staged)
        return _verify_snapshot(staged)


def _verify_snapshot(root: Path) -> dict:
    record = distribution.load_object(root / "distribution.json")
    if (set(record) != {"schema", "status", "commit", "target", "version", "source_date_epoch",
                       "build", "runtime", "images", "sha256"}
            or record.get("schema") != SCHEMA or record.get("status") != "unsigned-unqualified"):
        raise ValueError("invalid engineering distribution")
    build = record["build"]
    inventory = build["build"]
    validate_build(build, inventory)
    version, epoch = record["version"], record["source_date_epoch"]
    if (not isinstance(version, str) or not VERSION.fullmatch(version)
            or type(epoch) is not int or epoch != int(build["source_date_epoch"])
            or record["commit"] != inventory["commit"] or record["target"] != builder.TARGET
            or record["runtime"] != runtime_policy()):
        raise ValueError("distribution source or runtime policy differs")
    images = record["images"]
    if not isinstance(images, dict) or images and set(images) != set(candidate.BINARIES):
        raise ValueError("unexpected image subjects")
    hashes = record["sha256"]
    archive_name = f"tatarusgate-{version}-linux-amd64.tar.gz"
    deb_name = f"tatarusgate_{version}_amd64.deb"
    expected_files = {archive_name, deb_name}
    common = {"build.json": candidate.encode(build), "inventory.json": candidate.encode(inventory),
              "runtime.lock.json": candidate.encode(record["runtime"]), "LICENSE": (ROOT / "LICENSE").read_bytes()}
    for name in candidate.BINARIES:
        prefix = "docker-contexts/" + name + "/"
        expected_files.update({prefix + "Dockerfile", prefix + "binary"})
        expected_files.update(prefix + "metadata/" + item for item in (*common, name + ".cdx.json"))
        if images:
            expected_files.update("images/" + name + suffix for suffix in (".oci.tar", ".docker.tar.gz", ".cdx.json"))
    files = {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}
    if (not isinstance(hashes, dict) or set(hashes) != expected_files
            or files != expected_files | {"distribution.json", "SHA256SUMS"}):
        raise ValueError("distribution file set differs")
    for name, expected in hashes.items():
        if (not isinstance(expected, str) or not SHA.fullmatch(expected)
                or builder.gate.sha256_file(root / name) != expected):
            raise ValueError("distribution hash mismatch")
    expected_sums = "".join(digest + "  " + name + "\n" for name, digest in sorted(hashes.items()))
    expected_sums += builder.gate.sha256_file(root / "distribution.json") + "  distribution.json\n"
    if (root / "SHA256SUMS").read_text() != expected_sums:
        raise ValueError("checksum index differs")
    payload = {"share/tatarusgate/" + name: (data, 0o444) for name, data in common.items()}
    for name in candidate.BINARIES:
        context = root / "docker-contexts" / name
        executable = (context / "binary").read_bytes()
        if sha(executable) != inventory["sha256"][name]:
            raise ValueError("packaged binary differs from candidate")
        bom_path = context / "metadata" / (name + ".cdx.json")
        bom_bytes = bom_path.read_bytes()
        if sha(bom_bytes) != build["unsigned_sbom_sha256"][name]:
            raise ValueError("packaged SBOM differs from candidate")
        distribution.check_sbom(bom_path, name, inventory["sha256"][name])
        for entry, expected in common.items():
            if (context / "metadata" / entry).read_bytes() != expected:
                raise ValueError("packaged metadata differs from candidate")
        dockerfile = container_template(record["runtime"]["image"])
        for key, value in {"SERVICE": name, "COMMIT": record["commit"], "VERSION": version}.items():
            dockerfile = dockerfile.replace("@" + key + "@", value)
        if (context / "Dockerfile").read_text() != dockerfile:
            raise ValueError("packaged runtime recipe differs")
        payload["bin/" + name] = (executable, 0o555)
        payload["share/tatarusgate/" + name + ".cdx.json"] = (bom_bytes, 0o444)
        if not images:
            continue
        expected = images[name]
        if (set(expected) != {"manifest_digest", "image_config_digest", "smoke"}
                or expected["smoke"] != "help-exited-zero-nonroot-readonly-network-none"
                or not all(isinstance(expected[key], str) and re.fullmatch(r"sha256:[0-9a-f]{64}", expected[key])
                           for key in ("manifest_digest", "image_config_digest"))):
            raise ValueError("invalid image record")
        image_payload = {"usr/local/bin/" + name: (executable, 0o555)}
        image_payload.update({"usr/share/tatarusgate/" + item: (data, 0o444) for item, data in common.items()})
        image_payload["usr/share/tatarusgate/" + name + ".cdx.json"] = (bom_bytes, 0o444)
        verify_oci(root / "images" / (name + ".oci.tar"), expected, name, record["commit"], image_payload)
        verify_docker(root / "images" / (name + ".docker.tar.gz"), expected, name, record["commit"], epoch)
        bom = distribution.load_object(root / "images" / (name + ".cdx.json"))
        cyclonedx_validate.validate_bom(
            bom,
            mode="container",
            expected_name=name,
            expected_sha256=expected["manifest_digest"][7:],
        )
        check_image_inventory(bom, json_object(bom_bytes), record["runtime"]["image"])
    with (root / archive_name).open("rb") as stream:
        check_tar(stream, payload, epoch)
    check_deb(root / deb_name, payload, version, epoch)
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--version")
    parser.add_argument("--images", action="store_true")
    parser.add_argument("--docker-host", help="optional explicit local Docker daemon endpoint")
    parser.add_argument("--verify", type=Path, help="verify an existing distribution without building")
    args = parser.parse_args()
    try:
        if args.verify:
            if args.candidate or args.output or args.images or args.version or args.docker_host:
                raise ValueError("--verify cannot be combined with build options")
            result = verify(args.verify)
        else:
            if not args.candidate or not args.output:
                raise ValueError("--candidate and --output are required")
            result = package(args)
        sys.stdout.buffer.write(candidate.encode(result))
    except (KeyError, OSError, RecursionError, TypeError, ValueError, tarfile.TarError) as error:
        print("engineering packaging refused:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

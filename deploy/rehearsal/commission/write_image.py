"""Build a disposable local execution image for the synthetic write rehearsal.

The input is the private copy of the tested service archive made by
kind_read.packaged. Keep every pinned filesystem layer, including the
candidate connector, and append one layer with two test executables.
Neither the release image nor its publication metadata is updated.
"""

from contextlib import contextmanager
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile


REPO = Path(__file__).resolve().parents[3]
SERVICE = "ghcr.io/aisecnomad/tatarusgate"
IMAGE = SERVICE + "-write-check"
PLATFORM = {"os": "linux", "architecture": "amd64"}
LAYOUT = {"imageLayoutVersion": "1.0.0"}
OCI = "application/vnd.oci.image."
DOCKER = "application/vnd.docker."
MANIFESTS = {OCI + "manifest.v1+json", DOCKER + "distribution.manifest.v2+json"}
CONFIGS = {OCI + "config.v1+json", DOCKER + "container.image.v1+json"}
RAW = OCI + "layer.v1.tar"
LAYERS = {RAW: RAW, RAW + "+gzip": RAW + "+gzip",
          DOCKER + "image.rootfs.diff.tar": RAW, DOCKER + "image.rootfs.diff.tar.gzip": RAW + "+gzip"}
DIGEST = re.compile("sha256:[0-9a-f]{64}")
CHUNK = 1 << 20
MAX_JSON = 2 << 20
MAX_PROGRAM = 512 << 20
MAX_IMAGE = 2 << 30
MAX_LAYERS = 128


def _require(condition, message="invalid service image"):
    if not condition:
        raise ValueError(message)


@contextmanager
def _regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "expected a bounded regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            yield stream, info.st_size
        final = os.fstat(fd)
        _require((info.st_size, info.st_ctime_ns) == (final.st_size, final.st_ctime_ns), "input changed")
    finally:
        os.close(fd)


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "ambiguous image metadata")
        result[key] = value
    return result


def _path(descriptor):
    return "blobs/sha256/" + descriptor["digest"][7:]


def _descriptor(media, size, digest):
    return {"mediaType": media, "size": size, "digest": "sha256:" + digest}


def _describe(media, body):
    return _descriptor(media, len(body), hashlib.sha256(body).hexdigest())


def _members(archive):
    # oci-archive.py publishes a standalone USTAR layout. No links,
    # directory entries, alternate paths or duplicate metadata are needed.
    names = set()
    for member in archive:
        _require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and member.sparse is None
                 and member.name not in names and member.size > 0 and len(names) < MAX_LAYERS + 5
                 and (member.name in ("oci-layout", "index.json", "manifest.json")
                      or re.fullmatch("blobs/sha256/[0-9a-f]{64}", member.name)),
                 "unexpected archive member")
        names.add(member.name)
    return names


def _check(archive, descriptor, allowed):
    _require(isinstance(descriptor, dict) and descriptor.get("mediaType") in allowed
             and isinstance(descriptor.get("digest"), str) and DIGEST.fullmatch(descriptor["digest"])
             and type(descriptor.get("size")) is int and descriptor["size"] > 0
             and "urls" not in descriptor and "data" not in descriptor)
    member = archive.getmember(_path(descriptor))
    _require(member.size == descriptor["size"], "incorrect blob size")
    return member


def _document(archive, name, descriptor=None):
    member = archive.getmember(name)
    _require(member.size <= MAX_JSON, "oversized image metadata")
    with archive.extractfile(member) as stream:
        raw = stream.read()
    if descriptor is not None:
        _require(_describe(descriptor["mediaType"], raw)["digest"] == descriptor["digest"], "metadata digest mismatch")
    def _reject_constant(token: str) -> None:
        raise ValueError(f"invalid JSON constant: {token}")
    data = json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    _require(isinstance(data, dict))
    return data


def _base(archive, base_image):
    names = _members(archive)
    _require(_document(archive, "oci-layout") == LAYOUT)
    index = _document(archive, "index.json")
    _require(index.get("schemaVersion") == 2 and isinstance(index.get("manifests"), list)
             and len(index["manifests"]) == 1)
    entry = index["manifests"][0]
    blob = _check(archive, entry, MANIFESTS)
    _require(base_image == SERVICE + "@" + entry["digest"], "wrong service manifest")
    platform = entry.get("platform", PLATFORM)
    _require(all(platform.get(key) == value for key, value in PLATFORM.items()), "wrong platform")
    manifest = _document(archive, blob.name, entry)
    _require(manifest.get("schemaVersion") == 2 and manifest.get("mediaType", entry["mediaType"]) == entry["mediaType"])
    config = manifest["config"]
    raw = _check(archive, config, CONFIGS)
    settings = _document(archive, raw.name, config)
    _require(all(settings.get(key) == value for key, value in PLATFORM.items()), "wrong platform")
    rootfs = settings["rootfs"]
    ids, layers = rootfs["diff_ids"], manifest["layers"]
    _require(rootfs["type"] == "layers" and isinstance(ids, list) and isinstance(layers, list)
             and 0 < len(layers) == len(ids) <= MAX_LAYERS and all(DIGEST.fullmatch(d) for d in ids))
    blobs = {}
    normalized = []
    for desc, diff_id in zip(layers, ids, strict=True):
        member = _check(archive, desc, LAYERS)
        media = LAYERS[desc["mediaType"]]
        row = _descriptor(media, member.size, desc["digest"][7:])
        _require(blobs.setdefault(member.name, (row, diff_id)) == (row, diff_id))
        normalized.append(row)
    _require(names - {"oci-layout", "index.json", "manifest.json", blob.name, raw.name} == blobs.keys(),
             "unreferenced service blob")
    return normalized, ids, blobs


class _HashingReader:
    """Digest the bytes actually written into the archive, without reopening a pathname."""

    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, size):
        chunk = self.stream.read(size)
        self.digest.update(chunk)
        return chunk


def _add(archive, name, size, stream, mode=0o644):
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = mode
    reader = _HashingReader(stream)
    archive.addfile(info, reader)
    return reader.digest.hexdigest()


def _probe(layer, harness, envoy):
    pins = re.findall(r'^[ \t]*envoySHA[ \t]*=[ \t]*"([0-9a-f]{64})"[ \t]*$',
                      (REPO / "examples/envoy-baseline/main.go").read_text(encoding="utf-8"), re.MULTILINE)
    hashes = {}
    with tarfile.open(fileobj=layer, mode="w:", format=tarfile.USTAR_FORMAT, copybufsize=CHUNK) as archive:
        for name, path in (("harness", harness), ("envoy", envoy)):
            with _regular(path, MAX_PROGRAM) as (stream, size):
                hashes[name + "_sha256"] = _add(archive, "probe/" + name, size, stream, 0o555)
    _require(pins == [hashes["envoy_sha256"]], "Envoy differs from the reviewed baseline")
    size = layer.tell()
    layer.seek(0)
    digest = hashlib.file_digest(layer, "sha256").hexdigest()
    layer.seek(0)
    return _descriptor(RAW, size, digest), hashes


def _copy_layers(source, output, blobs):
    remaining = MAX_IMAGE
    for name, (row, diff_id) in blobs.items():
        with source.extractfile(name) as stream:
            digest = _add(output, name, row["size"], stream)
        _require(row["digest"] == "sha256:" + digest, "layer digest mismatch")
        if row["mediaType"] == RAW:
            remaining -= row["size"]
        else:
            uncompressed = hashlib.sha256()
            with source.extractfile(name) as stream, gzip.GzipFile(fileobj=stream) as data:
                while chunk := data.read(CHUNK):
                    remaining -= len(chunk)
                    _require(remaining >= 0, "oversized root filesystem")
                    uncompressed.update(chunk)
            digest = uncompressed.hexdigest()
        _require(remaining >= 0 and diff_id == "sha256:" + digest, "incorrect filesystem layer digest")


def _write(output, source, layers, ids, blobs, layer, probe):
    _require(_path(probe) not in blobs)
    config = _json({**PLATFORM, "config": {"User": "65532:65532"},
                    "rootfs": {"type": "layers", "diff_ids": [*ids, probe["digest"]]}})
    cfg = _describe(OCI + "config.v1+json", config)
    media = OCI + "manifest.v1+json"
    manifest = _json({"schemaVersion": 2, "mediaType": media, "config": cfg, "layers": [*layers, probe]})
    entry = _describe(media, manifest)
    entry["platform"] = PLATFORM
    entry["annotations"] = {"io.containerd.image.name": IMAGE + ":probe", "org.opencontainers.image.ref.name": "probe"}
    index = _json({"schemaVersion": 2, "mediaType": OCI + "index.v1+json", "manifests": [entry]})
    with tarfile.open(fileobj=output, mode="w:", format=tarfile.USTAR_FORMAT, copybufsize=CHUNK) as target:
        for name, body in (("oci-layout", _json(LAYOUT)), ("index.json", index),
                           (_path(entry), manifest), (_path(cfg), config)):
            _add(target, name, len(body), io.BytesIO(body))
        _copy_layers(source, target, blobs)
        _require(_add(target, _path(probe), probe["size"], layer) == probe["digest"][7:])
    return IMAGE + "@" + entry["digest"]


def build(archive: Path, base_image: str, harness: Path, envoy: Path, destination: Path) -> dict:
    """Publish one fresh local image only after all input and layer checks succeed."""
    if os.path.lexists(destination):
        raise FileExistsError(destination)
    with tempfile.NamedTemporaryFile(dir=destination.parent) as output:
        try:
            with _regular(archive, MAX_IMAGE) as (stream, _), tarfile.open(fileobj=stream, mode="r:") as source:
                layers, ids, blobs = _base(source, base_image)
                with tempfile.TemporaryFile(dir=destination.parent) as layer:
                    probe, hashes = _probe(layer, harness, envoy)
                    image = _write(output, source, layers, ids, blobs, layer, probe)
        except (KeyError, TypeError, AttributeError, RecursionError, EOFError, tarfile.TarError) as error:
            raise ValueError("invalid service image") from error
        output.flush()
        os.link(output.name, destination)
    return {"image": image, **hashes}

"""Build or verify a private Linux amd64 Pre-Release 1a distribution."""

import argparse
import gzip
import hashlib
import os
import re
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import engineering_deb as deb
import engineering_image as image
import evaluation_bundle as bundle
from reference_rig import hex_value, require
from release_gate import sha256_file
from release_rebuild import snapshot

CHART = bundle.ROOT / "deploy/helm/tatarusgate"
HELM_PACKAGE = f"tatarusgate-{image.VERSION}.tgz"
ARCHIVE = "tatarus-linux-x86_64.tar"
META = "engineering.json"
VALUES = "image-values.yaml"
SUMS = "SHA256SUMS"
FILES = sorted([*bundle.MEMBERS, image.FLOOR.name, ARCHIVE, deb.FILENAME, image.FILENAME,
                HELM_PACKAGE, VALUES, META])


def normalize_chart(package, output):
    """Retain Helm's packaged content and remove wall-clock timestamps."""
    with tarfile.open(package, "r:gz") as src, output.open("xb") as raw:
        members = sorted(src.getmembers(), key=lambda member: member.name)
        require(len(members) <= 256, "Helm chart contains too many members")
        names = set()
        total_bytes = 0
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as stream:
            with tarfile.open(fileobj=stream, mode="w|", format=tarfile.USTAR_FORMAT) as dst:
                for member in members:
                    name = member.name
                    path = PurePosixPath(name)
                    require(member.isfile() and name not in names and path.as_posix() == name
                            and name.startswith("tatarusgate/") and ".." not in path.parts
                            and 0 <= member.size <= 2 << 20, "unexpected Helm member")
                    total_bytes += member.size
                    require(total_bytes <= 16 << 20, "Helm chart exceeds total size limit")
                    names.add(name)
                    dst.addfile(bundle.header(name, member.size, 0o644), src.extractfile(member))
        require({"tatarusgate/Chart.yaml", "tatarusgate/values.yaml",
                 "tatarusgate/values.schema.json"} <= names, "incomplete Helm chart")


def package_chart(stage, digest, *, helm="helm"):
    """Render the exact normalized archive shipped with the single-image build."""
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) and digest != "sha256:" + "0" * 64,
            "expected a nonzero OCI manifest digest")
    # This private build does not publish an image. Consumers substitute their
    # verified registry reference after importing the archive by digest.
    reference = f"registry.invalid/tatarusgate/services@{digest}"
    (stage / VALUES).write_text(f'images:\n  services: "{reference}"\n', encoding="ascii")
    options = ["-f", CHART / "ci/render-values.yaml", "-f", stage / VALUES]
    with TemporaryDirectory(dir=stage.parent) as work:
        subprocess.run([helm, "lint", "--strict", CHART, *options], check=True, stdout=sys.stderr)
        # The composite source chart and this distribution have distinct versions.
        subprocess.run([helm, "package", CHART, "--version", image.VERSION,
                        "--app-version", image.VERSION, "--destination", work],
                       check=True, stdout=sys.stderr)
        normalize_chart(Path(work) / HELM_PACKAGE, stage / HELM_PACKAGE)
    # Unix millisecond 1 is intentionally expired. Never mint an active
    # initialization window during the offline packaging check.
    for bootstrap in (True, False):
        flags = (["--set", "bootstrap.backend=true,bootstrap.revocation=true,bootstrap.notAfter=1"]
                 if bootstrap else [])
        rendered = subprocess.check_output([
            helm, "template", "engineering", stage / HELM_PACKAGE, *options, *flags,
        ], text=True)
        # Every container image in the rendered chart must be either this
        # packaged single-image reference or the pinned Envoy image from values.
        image_refs = [
            match.group(1).strip().strip('"').strip("'")
            for match in re.finditer(r"^\s*(?:-\s*)?image:\s*(.+?)\s*$", rendered, re.MULTILINE)
        ]
        require(image_refs, "rendered chart emitted no container images")
        non_gateway = [ref for ref in image_refs if "envoyproxy/envoy@" not in ref]
        require(
            non_gateway and all(ref == reference for ref in non_gateway),
            "rendered chart did not select this image manifest for every non-gateway container",
        )
        for flag in ("--bootstrap-seed", "--bootstrap-journal"):
            require((flag in rendered) == bootstrap, f"unexpected {flag} in packaged chart")
        require(rendered.count("--bootstrap-not-after") == (2 if bootstrap else 0),
                "unexpected bootstrap deadlines in packaged chart")


def sums(stage):
    require(not stage.is_symlink() and not (stage / "bin").is_symlink(), "expected real directories")
    files = {p.relative_to(stage).as_posix() for p in stage.rglob("*")}
    require(files - {SUMS, "bin"} == set(FILES), "distribution file set mismatch")
    for name in FILES:
        path = stage / name
        require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= bundle.MAX_BYTES,
                f"invalid artifact {name}")
    return "".join(f"{sha256_file(stage / name)}  {name}\n" for name in FILES).encode("ascii")


def verify(directory, revision, expected):
    """Verify exact artifact bytes against the builder's independently retained checksum."""
    require(hex_value(revision, 40) and hex_value(expected, 64), "expected revision and checksum")
    with TemporaryDirectory() as tmp:
        receipt = Path(tmp) / SUMS
        snapshot(directory / SUMS, receipt, 8192)
        require(sha256_file(receipt) == expected, "checksum list digest mismatch")
        require(receipt.read_bytes() == sums(directory), "artifact digest mismatch")
    require((directory / bundle.MANIFEST).read_bytes() == bundle.manifest(directory, revision),
            "evaluation revision, executable or lockfile mismatch")
    require((directory / "LICENSE").read_bytes() == (bundle.ROOT / "LICENSE").read_bytes() and
            (directory / image.FLOOR.name).read_bytes() == image.FLOOR.read_bytes(),
            "license or floor mismatch")
    return expected


def build(directory, revision, archive=None, checksum=None):
    require(not directory.resolve().is_relative_to(bundle.ROOT), "write outside the source tree")
    require(not directory.exists() and not directory.is_symlink(), "use a new output directory")
    require((archive is None) == (checksum is None), "supply both --archive and --archive-sha256")
    source = bundle.source(revision)
    with TemporaryDirectory(dir=directory.parent.resolve()) as tmp:
        work = Path(tmp)
        local = work / ARCHIVE
        if archive is None:
            checksum = bundle.build(local, revision)
        else:
            snapshot(archive, local, bundle.MAX_BYTES)
        stage = work / "out"
        bundle.verify(local, revision, checksum, stage)
        local.rename(stage / ARCHIVE)
        snapshot(image.FLOOR, stage / image.FLOOR.name, 1 << 20)
        deb.build(stage, stage / deb.FILENAME)
        identity = image.assemble(stage, revision, stage / image.FILENAME)
        package_chart(stage, identity["manifest"])
        record = {
            "schema": "tatarus.engineering-distribution.v1", "version": image.VERSION,
            "release_authorized": False, "target": bundle.TARGET, "source": source,
            "evaluation_sha256": checksum, "image": identity, "chart": HELM_PACKAGE,
            "debian": deb.FILENAME, "floor_sha256": sha256_file(image.FLOOR),
        }
        (stage / META).write_bytes(image.encode(record) + b"\n")
        data = sums(stage)
        (stage / SUMS).write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        require(bundle.source(revision) == source, "checkout changed during assembly")
        # Reserve the output name exclusively. Publish the checksums last.
        directory.mkdir(mode=0o700)
        for item in sorted(stage.iterdir(), key=lambda p: p.name == SUMS):
            item.rename(directory / item.name)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("build", "verify"):
        command = commands.add_parser(name)
        command.add_argument("directory", type=Path)
        command.add_argument("--revision", required=True)
        if name == "build":
            command.add_argument("--archive", type=Path, help="reuse an existing verified evaluation build")
            command.add_argument("--archive-sha256")
        else:
            command.add_argument("--sha256", required=True, help="independently retained SHA-256 of SHA256SUMS")
    args = parser.parse_args()
    try:
        if args.action == "build":
            digest = build(args.directory, args.revision, args.archive, args.archive_sha256)
        else:
            digest = verify(args.directory, args.revision, args.sha256)
        print(digest)
    except (ValueError, OSError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.exit(1, f"engineering distribution refused: {error}\n")


if __name__ == "__main__":
    main()

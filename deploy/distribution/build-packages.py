#!/usr/bin/env python3
"""Package the five engineering pre-release binaries as a Debian amd64 package and a tar archive."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "nexus-tatarusgate"
VERSION = "0.1.0-pre.1a.1"
DEB_VERSION = "0.1.0~pre.1a.1"
SERVICES = ("tatarus-connector", "tatarus-extproc-server", "tatarus-tokend", "tatarus-wald", "tatarusctl")
NOTICES = "THIRD-PARTY-NOTICES.txt"
FLOOR = "share/tatarusgate/policy/release-1a.cedar"
MAINTAINER = "Nexus TatarusGate contributors <193167434+aisecnomad@users.noreply.github.com>"
REPOSITORY = "https://github.com/aisecnomad/Nexus-TatarusGate"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build(bin_dir, output_dir, commit, epoch):
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("--source-commit must be the full Git commit used for the binaries")
    git = ["git", "-C", str(ROOT)]
    commit = subprocess.check_output([*git, "rev-parse", "--verify", commit + "^{commit}"], text=True).strip()
    if epoch is None:
        epoch = int(subprocess.check_output([*git, "show", "-s", "--format=%ct", commit]))
    if not 0 <= epoch <= 0xffffffff:
        raise ValueError("source epoch must fit the gzip timestamp field")
    env = {**os.environ, "LC_ALL": "C", "TZ": "UTC", "SOURCE_DATE_EPOCH": str(epoch)}
    if subprocess.check_output(["dpkg", "--print-architecture"], env=env, text=True).strip() != "amd64":
        raise ValueError("build on Debian amd64 with matching native runtime symbol metadata")

    bundle = f"{PACKAGE}-{VERSION}-linux-amd64"
    filenames = (f"{PACKAGE}_{DEB_VERSION}_amd64.deb", f"{bundle}.tar.gz")
    output_dir.mkdir(parents=True, exist_ok=True)
    for name in filenames:
        if os.path.lexists(output_dir / name):
            raise FileExistsError(f"refusing to replace {output_dir / name}")

    with TemporaryDirectory(prefix=".packaging-", dir=output_dir) as tmp:
        work = Path(tmp)
        deb_root = work / "root"
        binaries = deb_root / "usr/bin"
        docs = deb_root / "usr/share/doc" / PACKAGE
        policy = deb_root / "usr" / FLOOR
        control = deb_root / "DEBIAN"
        for directory in (binaries, docs, policy.parent, control):
            directory.mkdir(parents=True)
        notices = bin_dir / NOTICES
        if notices.is_symlink() or not notices.is_file() or not notices.stat().st_size:
            raise ValueError(f"expected nonempty third-party notices: {notices}")
        shutil.copyfile(notices, docs / NOTICES)
        for name in SERVICES:
            source = bin_dir / name
            if source.is_symlink() or not source.is_file():
                raise ValueError(f"expected a regular release binary: {source}")
            target = binaries / name
            shutil.copyfile(source, target)
            target.chmod(0o755)
            with target.open("rb") as stream:
                header = stream.read(20)
            if not (header.startswith(b"\x7fELF\x02\x01") and header[16:18] in (b"\x02\0", b"\x03\0")
                    and header[18:20] == b"\x3e\0"):
                raise ValueError(f"{name} is not a Linux amd64 executable")
            segments = subprocess.check_output(["readelf", "-lW", target], env=env, text=True)
            if "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]" not in segments:
                raise ValueError(f"{name} does not request the GNU/Linux amd64 runtime")

        # Resolve every imported library using Debian's symbols/shlibs metadata on the build host.
        (work / "debian").mkdir()
        (work / "debian/control").write_text(
            f"Source: {PACKAGE}\nMaintainer: {MAINTAINER}\n\n"
            f"Package: {PACKAGE}\nArchitecture: amd64\nDescription: Nexus TatarusGate services\n"
        )
        shlibs = subprocess.check_output(["dpkg-shlibdeps", "-O", *(binaries / n for n in SERVICES)],
                                         cwd=work, env=env, text=True).strip()
        key, sep, depends = shlibs.partition("=")
        if key != "shlibs:Depends" or not sep or not depends or "\n" in depends:
            raise ValueError("could not determine Debian runtime dependencies")

        (control / "control").write_text(
            f"Package: {PACKAGE}\nVersion: {DEB_VERSION}\nArchitecture: amd64\n"
            f"Maintainer: {MAINTAINER}\nSection: admin\nPriority: optional\n"
            f"Depends: {depends}\nHomepage: {REPOSITORY}\nDescription: Security gateway services for AI agents\n"
            " Engineering pre-release of the processing server, token service, receipt WAL, connector and CLI.\n"
        )
        (docs / "copyright").write_bytes(subprocess.check_output([*git, "show", f"{commit}:LICENSE"]))
        floor_source = f"{commit}:crates/tatarus-policy/floor/release-1a.cedar"
        policy.write_bytes(subprocess.check_output([*git, "show", floor_source]))
        metadata = {"version": VERSION, "source_repository": REPOSITORY, "source_commit": commit,
                    "source_date_epoch": epoch, "target": "x86_64-unknown-linux-gnu",
                    "debian_depends": depends, "sha256": {n: sha256(binaries / n) for n in SERVICES},
                    "asset_sha256": {"LICENSE": sha256(docs / "copyright"), NOTICES: sha256(docs / NOTICES),
                                     FLOOR: sha256(policy)}}
        (docs / "build-info.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")

        # Set modes and timestamps explicitly, including directories created under a private umask.
        for path in [deb_root, *deb_root.rglob("*")]:
            path.chmod(0o755 if path.is_dir() or path.parent == binaries else 0o644)
            os.utime(path, (epoch, epoch))
        deb, archive = (work / name for name in filenames)
        subprocess.run(["dpkg-deb", "--root-owner-group", "--threads-max=1", "-Zgzip", "-z6",
                        "--build", deb_root, deb], check=True, env=env, stdout=subprocess.DEVNULL)
        members = [(docs / "copyright", "LICENSE"), (docs / NOTICES, NOTICES),
                   (docs / "build-info.json", "build-info.json"), (policy, FLOOR)]
        members.extend((binaries / n, "bin/" + n) for n in SERVICES)
        with archive.open("wb") as file, gzip.GzipFile(filename="", fileobj=file, mode="wb",
                                                      mtime=epoch, compresslevel=6) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                for directory in ("", "/bin", "/share", "/share/tatarusgate", "/share/tatarusgate/policy"):
                    entry = tarfile.TarInfo(bundle + directory)
                    entry.type, entry.mode, entry.mtime = tarfile.DIRTYPE, 0o755, epoch
                    entry.uname = entry.gname = "root"
                    tar.addfile(entry)
                for path, name in members:
                    info = tar.gettarinfo(str(path), arcname=f"{bundle}/{name}")
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    with path.open("rb") as stream:
                        tar.addfile(info, stream)

        # A concurrent invocation can pass the preflight check; hard links never replace its output.
        published = []
        try:
            for asset in (deb, archive):
                asset.chmod(0o644)
                destination = output_dir / asset.name
                os.link(asset, destination)
                published.append((asset, destination))
        except OSError:
            for asset, destination in published:
                if destination.exists() and destination.samefile(asset):
                    destination.unlink()
            raise
        return [destination for _, destination in published]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path, help="five service binaries and THIRD-PARTY-NOTICES.txt")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--source-commit", required=True, help="full commit used to build the supplied binaries")
    parser.add_argument("--source-date-epoch", type=int, default=os.environ.get("SOURCE_DATE_EPOCH"),
                        help="defaults to SOURCE_DATE_EPOCH or the binary source commit timestamp")
    args = parser.parse_args()
    for path in build(args.bin_dir.resolve(), args.output_dir.resolve(), args.source_commit, args.source_date_epoch):
        print(f"{sha256(path)}  {path.name}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Packaging failed: {error}")

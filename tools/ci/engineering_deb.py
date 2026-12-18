"""Build an unsigned Debian amd64 package from a verified evaluation archive."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluation_bundle as bundle
from reference_rig import hex_value, require
from release_gate import sha256_file
from release_rebuild import snapshot

PACKAGE = "tatarusgate"
VERSION = "0.1.0~1a.1"
FILENAME = f"{PACKAGE}_{VERSION}_amd64.deb"
HOMEPAGE = "https://github.com/aisecnomad/Nexus-TatarusGate"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"}


def stage(prefix: Path, usr: Path) -> str:
    """Copy only allowlisted files and check the exact bytes that will be packaged."""
    require(not prefix.is_symlink() and not (prefix / "bin").is_symlink(), "expected private directories")
    (usr / "bin").mkdir(parents=True)
    for name, (mode, limit) in bundle.MEMBERS.items():
        snapshot(prefix / name, usr / name, limit)
        (usr / name).chmod(mode)

    manifest = (usr / bundle.MANIFEST).read_bytes()
    record = json.loads(manifest)
    require(isinstance(record, dict) and hex_value(record.get("revision"), 40), "invalid revision")
    revision = record["revision"]
    require(manifest == bundle.manifest(usr, revision), "evaluation manifest mismatch")
    require((usr / "LICENSE").read_bytes() == (bundle.ROOT / "LICENSE").read_bytes(), "license mismatch")

    docs = usr / "share" / "doc" / PACKAGE
    docs.mkdir(parents=True)
    (usr / "LICENSE").rename(docs / "copyright")
    (usr / bundle.MANIFEST).rename(docs / bundle.MANIFEST)
    (docs / "README.Debian").write_text(
        f"TatarusGate {VERSION} for private evaluation\n\n"
        f"Source commit {revision}\n{HOMEPAGE}/tree/{revision}\n\n"
        "This unsigned package starts no services. Supply configuration and\n"
        "identities separately. Run tatarusctl --help to inspect the CLI.\n"
        "See evaluation.json for the original executable and Cargo.lock hashes.\n"
        "Use the repository's Security tab for private vulnerability reports.\n",
        encoding="ascii",
    )
    return revision


def dependencies(work: Path) -> str:
    # Use the host's Debian symbol tables. Never run an input program to inspect it.
    (work / "debian/control").write_text(
        f"Source: {PACKAGE}\n\nPackage: {PACKAGE}\nArchitecture: amd64\n", encoding="ascii"
    )
    binaries = [f"debian/{PACKAGE}/usr/bin/{name}" for name in bundle.SERVICES]
    for binary in binaries:
        description = subprocess.check_output(
            ["readelf", "-Whl", binary], cwd=work, env=ENV, text=True, timeout=30
        )
        require("ELF64" in description and "Advanced Micro Devices X86-64" in description
                and "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]" in description,
                f"expected an amd64 glibc executable for {binary}")
    result = subprocess.check_output(
        ["dpkg-shlibdeps", "-O", *binaries], cwd=work, env=ENV, text=True, timeout=180
    ).strip()
    key, _, value = result.partition("=")
    require(key == "shlibs:Depends" and value and len(value.splitlines()) == 1,
            "missing runtime dependencies")
    return value


def build(prefix: Path, output: Path) -> str:
    """Package a private installation made by evaluation_bundle.verify and return its SHA-256."""
    require(not output.exists() and not output.is_symlink(), "choose a new output filename")
    require(not output.resolve().is_relative_to(bundle.ROOT), "build outside the checkout")
    with TemporaryDirectory(dir=output.parent.resolve()) as tmp:
        work = Path(tmp)
        root = work / "debian" / PACKAGE
        usr = root / "usr"
        revision = stage(prefix, usr)
        (root / "DEBIAN").mkdir()
        depends = dependencies(work)
        # Debian counts each directory as one KiB and rounds each file up separately.
        kib = sum(1 if p.is_dir() else (p.stat().st_size + 1023) // 1024
                  for p in [usr, *usr.rglob("*")])
        (root / "DEBIAN/control").write_text(
            f"Package: {PACKAGE}\nVersion: {VERSION}\nArchitecture: amd64\n"
            "Section: net\nPriority: optional\n"
            "Maintainer: Nexus TatarusGate contributors <193167434+aisecnomad@users.noreply.github.com>\n"
            f"Homepage: {HOMEPAGE}\nInstalled-Size: {kib}\nDepends: {depends}\n"
            f"X-TatarusGate-Revision: {revision}\nX-TatarusGate-Release-Authorized: no\n"
            "Description: AI tool-call gateway and CLI for private evaluation\n"
            " Provides the connector, external processor, Token Service, WAL replica\n"
            " and tatarusctl. Installation starts no services.\n",
            encoding="ascii",
        )
        # Normalise directory permissions even when building under a private umask.
        for path in [root, *root.rglob("*")]:
            path.chmod(0o755 if path.is_dir() or path.parent == usr / "bin" else 0o644)
        package = work / FILENAME
        subprocess.run(
            ["dpkg-deb", "--root-owner-group", "--threads-max=1", "-Zzstd", "-z6",
             "--build", root, package],
            cwd=work, env=ENV, stdout=sys.stderr, check=True, timeout=300,
        )
        package.chmod(0o600)
        digest = sha256_file(package)
        os.link(package, output)
        return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--revision", required=True, help="expected full Git commit")
    parser.add_argument("--sha256", required=True, help="independently retained archive digest")
    args = parser.parse_args()
    try:
        with TemporaryDirectory(dir=args.output.parent.resolve()) as tmp:
            prefix = Path(tmp) / "verified"
            bundle.verify(args.archive, args.revision, args.sha256, prefix)
            print(build(prefix, args.output))
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Debian package refused: {error}\n")


if __name__ == "__main__":
    main()

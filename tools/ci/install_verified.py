"""Install one evaluation program from a signed main build without running it."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "traceability")]
import cyclonedx_validate as cdx  # noqa: E402
import signed_distribution as signed  # noqa: E402

PROGRAMS = ("tatarusctl", "tatarus-extproc-server", "tatarus-tokend")
SERVICES = (*PROGRAMS, "tatarus-connector", "tatarus-wald")


def require(ok, message):
    if not ok:
        raise signed.Refused(message)


def inventories(downloads, expected, sums):
    """Check the service set, each subject, and the source revision in all five BOMs."""
    prefix = signed.artifacts(expected.commit)[1] + "/candidate-build/candidate/"
    for folder, suffix in (("binaries/", ""), ("attachments/", ".cdx.json")):
        entries = {key for key in sums if key.startswith(prefix + folder)}
        require(entries == {prefix + folder + name + suffix for name in SERVICES},
                "unexpected set of service binaries or inventories")
    for name in SERVICES:
        attachment = prefix + "attachments/" + name + ".cdx.json"
        bom, digest = cdx.load_sbom(downloads / attachment)
        require(digest == sums[attachment], "inventory changed during verification")
        cdx.validate_bom(bom, mode="service", expected_name=name,
                         expected_sha256=sums[prefix + "binaries/" + name])
        properties = bom["metadata"].get("properties", [])
        revisions = [row["value"] for row in properties if row["name"] == "tatarus:commit"]
        require(revisions == [expected.commit], "inventory revision missing or ambiguous")
    return prefix + "binaries/"


def publish(source, target, digest):
    """Link a private, checked snapshot into place without replacing an existing file."""
    with tempfile.TemporaryDirectory(dir=target.parent) as staging:
        snapshot = Path(staging) / "program"
        got = hashlib.sha256()
        size = 0
        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as src:
            require(stat.S_ISREG(os.fstat(src.fileno()).st_mode), "expected a plain executable")
            with snapshot.open("xb") as dst:
                while chunk := src.read(1 << 20):
                    size += len(chunk)
                    require(size <= 1 << 30, "oversized executable")
                    got.update(chunk)
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
        require(size and got.hexdigest() == digest, "program differs from signed digest")
        snapshot.chmod(0o500)
        os.link(snapshot, target, follow_symlinks=False)


def install(cosign, expected, run, downloads, signatures, program, directory):
    require(program in PROGRAMS, "unknown evaluation program")
    require(bool(re.fullmatch(r"[1-9][0-9]{0,19}", run)), "expected decimal run ID")
    info = directory.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_mode & 0o077 == 0, "use a private destination directory")
    sums = signed.verify(cosign, expected, downloads, signatures)
    signed.check_record(downloads, sums, expected.commit, expected.repository, run,
                        require_companions=True)
    key = inventories(downloads, expected, sums) + program
    publish(downloads / key, directory / program, sums[key])
    return sums[key]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--run", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--program", choices=PROGRAMS, default="tatarusctl")
    args = parser.parse_args(argv)
    try:
        expected = signed.Expected.pinned(args.commit)
        require(bool(re.fullmatch(r"[1-9][0-9]{0,19}", args.run)), "expected decimal run ID")
        with tempfile.TemporaryDirectory(prefix="tg-evaluation-") as tmp:
            root = Path(tmp).resolve()
            downloads, signatures = root / "downloads", root / "signatures"
            targets = [(name, downloads / name) for name in signed.artifacts(expected.commit)]
            targets.append(("pre-release-1a-signatures-" + expected.commit, signatures))
            for name, path in targets:
                subprocess.run(["gh", "run", "download", args.run, "--repo", expected.repository,
                                "--name", name, "--dir", str(path)], check=True, timeout=1800)
            subprocess.run(["bash", str(HERE / "fetch_cosign.sh"), str(root / "bin")],
                           check=True, timeout=600)
            with signed.Cosign(root / "bin" / "cosign") as cosign:
                digest = install(cosign, expected, args.run, downloads, signatures,
                                 args.program, args.directory)
    except (ValueError, OSError, RecursionError, subprocess.SubprocessError) as error:
        print(signed.refusal(error, "Evaluation install refused: "), file=sys.stderr)
        return 1
    print(f"Evaluation only. Verified {args.program} at {expected.commit}, SHA-256 {digest}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

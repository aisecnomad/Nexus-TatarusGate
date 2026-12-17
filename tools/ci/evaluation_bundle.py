"""Build, verify or privately install an unsigned Linux evaluation bundle."""

import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from deterministic_benchmark import ROOT, source
from reference_rig import hex_value, require
from release_gate import sha256_file
from release_rebuild import snapshot

# Keep the evaluation allowlist independent of the signed release profile.
SERVICES = ("tatarus-connector", "tatarus-extproc-server", "tatarus-tokend", "tatarus-wald", "tatarusctl")
TARGET = "x86_64-unknown-linux-gnu"
FILES = {"LICENSE": (0o644, 1 << 20), **{f"bin/{s}": (0o755, 1 << 30) for s in SERVICES}}
MANIFEST = "evaluation.json"
MEMBERS = {**FILES, MANIFEST: (0o644, 4096)}
MAX_BYTES = sum(limit for _, limit in FILES.values()) + (1 << 20)


def compile_services(target):
    """Use the pinned host compiler and a fresh target, independent of shell build overrides."""
    env = {k: os.environ[k] for k in ("HOME", "PATH", "CARGO_HOME", "RUSTUP_HOME", "CARGO_BUILD_JOBS")
           if k in os.environ}
    compiler = subprocess.check_output(["rustc", "-Vv"], cwd=ROOT, env=env, text=True).splitlines()
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    require(f"host: {TARGET}" in compiler and f"release: {channel}" in compiler,
            f"use the pinned Rust {channel} toolchain on {TARGET}")
    cache = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    paths = [(target, "/target"), (ROOT, "/src"), (cache, "/cargo")]
    env.update(
        SOURCE_DATE_EPOCH=subprocess.check_output(
            ["git", "show", "-s", "--format=%ct", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        CARGO_ENCODED_RUSTFLAGS="\x1f".join(["-Dwarnings"] + [
            f"--remap-path-prefix={path}={replacement}" for path, replacement in paths
        ]),
        # cc-rs otherwise splits quoted remap paths at whitespace.
        CC_SHELL_ESCAPED_FLAGS="1",
        CFLAGS=shlex.join([f"-ffile-prefix-map={path}={replacement}" for path, replacement in paths]),
    )
    command = ["cargo", "build", "--frozen", "--release", "--target", TARGET, "--target-dir", target]
    for name in SERVICES:
        command.extend(["-p", name, "--bin", name])
    subprocess.run(command, check=True, env=env, cwd=ROOT, stdout=sys.stderr)
    return target / TARGET / "release"


def manifest(stage, revision):
    record = {
        "schema": "tatarus.evaluation.v1", "release_authorized": False, "revision": revision,
        "target": TARGET, "lock_sha256": sha256_file(ROOT / "Cargo.lock"),
        "sha256": {name: sha256_file(stage / name) for name in FILES},
    }
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def header(name, size, mode):
    # TarInfo defaults to zero uid, gid and modification time. Never inherit build-host metadata.
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = mode
    return info


def pack(stage, revision, output):
    (stage / MANIFEST).write_bytes(manifest(stage, revision))
    with tarfile.open(output, "x:", format=tarfile.USTAR_FORMAT) as archive:
        for name, (mode, _) in MEMBERS.items():
            path = stage / name
            with path.open("rb") as stream:
                archive.addfile(header(name, path.stat().st_size, mode), stream)
    return sha256_file(output)


def build(output, revision):
    require(not output.resolve().is_relative_to(ROOT), "build outside the checkout")
    require(not output.exists() and not output.is_symlink(), "choose a new output filename")
    before = source(revision)
    with TemporaryDirectory(dir=output.parent.resolve()) as tmp:
        work = Path(tmp)
        binaries = compile_services(work / "target")
        stage = work / "stage"
        (stage / "bin").mkdir(parents=True)
        snapshot(ROOT / "LICENSE", stage / "LICENSE", FILES["LICENSE"][1])
        for name in SERVICES:
            snapshot(binaries / name, stage / "bin" / name, FILES[f"bin/{name}"][1])
        bundle = work / "evaluation.tar"
        digest = pack(stage, revision, bundle)
        bundle.chmod(0o600)
        require(source(revision) == before, "checkout changed during build")
        # Expose only the completed archive. A concurrently created output wins.
        os.link(bundle, output)
    return digest


def stage_files(bundle, stage, revision):
    """Consume only our fixed USTAR layout. Never interpret archive paths or extensions."""
    (stage / "bin").mkdir(parents=True)
    with bundle.open("rb") as archive:
        for name, (mode, limit) in MEMBERS.items():
            block = archive.read(tarfile.BLOCKSIZE)
            size = tarfile.TarInfo.frombuf(block, "ascii", "strict").size
            require(0 < size <= limit and block == header(name, size, mode).tobuf(tarfile.USTAR_FORMAT),
                    f"expected a regular, bounded {name}")
            with (stage / name).open("xb") as target:
                remaining = size
                while remaining:
                    chunk = archive.read(min(remaining, 1 << 20))
                    require(chunk, f"truncated {name}")
                    target.write(chunk)
                    remaining -= len(chunk)
            padding = -size % tarfile.BLOCKSIZE
            require(archive.read(padding) == bytes(padding), "invalid member padding")
        # Two zero blocks terminate the tar, padded to the next full record.
        end = 2 * tarfile.BLOCKSIZE
        end += -(archive.tell() + end) % tarfile.RECORDSIZE
        require(archive.read(end + 1) == bytes(end), "unexpected archive trailer")
    require((stage / "LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes(), "license mismatch")
    require((stage / MANIFEST).read_bytes() == manifest(stage, revision),
            "revision, lockfile or payload mismatch")


def verify(bundle, revision, expected, prefix=None):
    require(hex_value(revision, 40) and hex_value(expected, 64), "expected full revision and SHA-256")
    with TemporaryDirectory(dir=prefix.parent if prefix else None) as tmp:
        local = Path(tmp) / "bundle.tar"
        snapshot(bundle, local, MAX_BYTES)
        require(sha256_file(local) == expected, "archive digest mismatch")
        stage = Path(tmp) / "stage"
        stage_files(local, stage, revision)
        if prefix is not None:
            # Reserve the new prefix exclusively before installing anything executable.
            prefix.mkdir(mode=0o700)
            try:
                for name in SERVICES:
                    (stage / "bin" / name).chmod(0o755)
                for name in ("LICENSE", MANIFEST, "bin"):
                    (stage / name).rename(prefix / name)
            except OSError:
                shutil.rmtree(prefix)
                raise
    return expected


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="command", required=True)
    for action in ("build", "verify", "install"):
        sub = actions.add_parser(action)
        sub.add_argument("archive", type=Path)
        sub.add_argument("--revision", required=True, help="expected full Git commit")
        if action != "build":
            sub.add_argument("--sha256", required=True, help="independently retained archive digest")
        if action == "install":
            sub.add_argument("--prefix", type=Path, required=True, help="new private directory")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            print(build(args.archive, args.revision))
        else:
            print(verify(args.archive, args.revision, args.sha256, getattr(args, "prefix", None)))
        return 0
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"evaluation bundle refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

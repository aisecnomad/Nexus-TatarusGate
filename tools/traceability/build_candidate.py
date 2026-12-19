"""Build unsigned Release 1a candidates with one frozen, per-service recipe.

This prepares local inputs for the independent build and distribution reviews.
It does not sign, publish, qualify a deployment, or establish build isolation.
Run from a clean checkout using reviewed policy kept outside it, in an isolated
builder with an installed toolchain and a preloaded, reviewed Cargo cache.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import release_sbom as sbom  # noqa: E402

candidate = sbom.candidate
rebuild = sbom.rebuild
gate = sbom.gate
TARGET = "x86_64-unknown-linux-gnu"
SCHEMA = "tatarusgate/unsigned-candidate-build/v1"
ENGINEERING = "tatarusgate/engineering-binary-inventory/v1"


def source(tag: str | None, commit: str) -> tuple[str | None, str, str]:
    """Validate the source and derive build inputs from the committed objects."""
    pins = gate.read_lock(rebuild.HERE / "release.lock")
    if not gate.SHA1_RE.fullmatch(commit):
        raise ValueError("expected a full commit")
    if tag is not None:
        tag_oid = rebuild.validate_source(pins, tag, commit)
    else:
        # An engineering candidate is deliberately not a release. Still bind
        # it to the canonical clone and a complete source tree.
        tag_oid = None
        if rebuild.run("clone root", "git", "rev-parse", "--show-prefix").strip():
            raise ValueError("run at the clone root")
        origin = rebuild.run("source lookup", "git", "remote", "get-url", "--all", "origin")
        url = ("https://github.com/" + pins["RELEASE_SOURCE_REPOSITORY"]).encode("ascii")
        if origin not in (url + b"\n", url + b".git\n"):
            raise ValueError("origin differs from the pinned source")
    if rebuild.run("checkout", "git", "rev-parse", "HEAD").strip() != commit.encode("ascii"):
        raise ValueError("checkout differs from the requested commit")
    if rebuild.run("clean checkout", "git", "status", "--porcelain", "--untracked-files=all",
                   "--ignored=matching"):
        raise ValueError("candidate requires a clean checkout, including ignored files")
    toolchain = tomllib.loads(rebuild.run(
        "committed toolchain", "git", "show", commit + ":rust-toolchain.toml"
    ).decode("utf-8"))["toolchain"]["channel"]
    if not isinstance(toolchain, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", toolchain):
        raise ValueError("candidate requires an exact stable Rust toolchain")
    epoch = rebuild.run("source timestamp", "git", "show", "-s", "--format=%ct", commit).decode().strip()
    if not re.fullmatch(r"[0-9]+", epoch):
        raise ValueError("invalid source timestamp")
    return tag_oid, toolchain, epoch


def unsigned_inventory(args: argparse.Namespace, binaries: Path) -> dict:
    if binaries.is_symlink() or {p.name for p in binaries.iterdir()} != set(candidate.BINARIES):
        raise ValueError("stage exactly the five Release 1a service binaries")
    if args.tag is not None:
        return candidate.inventory(binaries, args.tag, args.commit)
    pins = gate.read_lock(rebuild.HERE / "release.lock")
    return {
        "schema": ENGINEERING, "repository": pins["RELEASE_SOURCE_REPOSITORY"],
        "repository_id": pins["RELEASE_SOURCE_REPOSITORY_ID"],
        "owner_id": pins["RELEASE_SOURCE_OWNER_ID"], "commit": args.commit,
        "sha256": {name: candidate.digest(binaries / name, 1 << 30) for name in candidate.BINARIES},
    }


def environment(output: Path, toolchain: str, epoch: str) -> dict[str, str]:
    """Do not forward signing credentials or ambient compiler overrides."""
    env = {key: os.environ[key] for key in ("PATH", "CARGO_HOME", "RUSTUP_HOME") if key in os.environ}
    if "CARGO_HOME" not in env or not Path(env["CARGO_HOME"]).is_absolute():
        raise ValueError("set CARGO_HOME to the absolute path of a preloaded, reviewed cache")
    # Rustup shims must still find the installed toolchain after HOME is isolated.
    if "RUSTUP_HOME" not in env:
        env["RUSTUP_HOME"] = str(Path.home() / ".rustup")
    if not Path(env["RUSTUP_HOME"]).is_absolute():
        raise ValueError("RUSTUP_HOME must be an absolute path")
    home = output / "home"
    home.mkdir(mode=0o700)
    env.update({"HOME": str(home), "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
                "RUSTUP_TOOLCHAIN": toolchain, "RUSTUP_AUTO_INSTALL": "0",
                "CARGO_NET_OFFLINE": "true", "SOURCE_DATE_EPOCH": epoch})
    return env


def remap(checkout: Path, cargo_home: str, target: Path) -> dict[str, str]:
    """Keep the builder's directory layout out of the binaries.

    Panic locations and line tables otherwise carry the checkout, cache and
    target paths, and two builders at different paths get different bytes.
    Cargo reads these flags from the environment before any `rustflags` in a
    configuration file, so a cache's configuration cannot add to them.
    """
    cache = Path(cargo_home)
    pairs = [(target, "/target"), (checkout, "/src"), (cache, "/cargo")]
    if cache.resolve() != cache:
        pairs.append((cache.resolve(), "/cargo"))
    paths = [str(path) for path, _ in pairs]
    for index, path in enumerate(paths):
        # A remapping is PATH=NAME. The compilers split it at an equals sign,
        # and for nested paths the outcome would depend on their order.
        if "=" in path or not path.isprintable() or any(
                (other + "/").startswith(path.rstrip("/") + "/")
                for other in paths[:index] + paths[index + 1:]):
            raise ValueError("checkout, Cargo cache and output must be separate paths without an equals sign")
    return {
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(f"--remap-path-prefix={path}={name}" for path, name in pairs),
        # cc-rs otherwise splits a quoted path at whitespace.
        "CC_SHELL_ESCAPED_FLAGS": "1",
        "CFLAGS": shlex.join(f"-ffile-prefix-map={path}={name}" for path, name in pairs),
    }


def capture(command: list[str], env: dict[str, str], output: Path) -> None:
    """Keep diagnostics private; a failed command never emits a completed candidate."""
    with output.open("xb") as stdout, output.with_suffix(output.suffix + ".stderr").open("xb") as stderr:
        try:
            subprocess.run(command, env=env, stdout=stdout, stderr=stderr, check=True, timeout=3600)
        except subprocess.SubprocessError as error:
            raise ValueError(f"{command[0]} {command[1]} failed; inspect private build captures") from error


def build(args: argparse.Namespace) -> dict:
    if sys.platform != "linux":
        raise ValueError("candidate builder requires Linux")
    initial = source(args.tag, args.commit)
    lock = tomllib.loads(rebuild.run(
        "committed lock", "git", "show", args.commit + ":Cargo.lock"
    ).decode("utf-8"))
    output = args.output.absolute()
    if output.is_symlink():
        raise ValueError("output must not be a symlink")
    output = output.resolve()
    checkout = Path.cwd().resolve()
    if output == checkout or checkout in output.parents:
        raise ValueError("output must be outside the source checkout")
    # Exclusive creation preserves any existing output, including failed builds.
    output.mkdir(mode=0o700)
    captures = output / "captures"
    captures.mkdir(mode=0o700)
    env = environment(output, initial[1], initial[2])
    rustc = captures / "rustc.txt"
    cargo = captures / "cargo.txt"
    capture(["rustc", "-vV"], env, rustc)
    capture(["cargo", "--version"], env, cargo)
    rust_version = rustc.read_text(encoding="utf-8")
    cargo_version = cargo.read_text(encoding="utf-8").strip()
    if (rust_version.splitlines().count("host: " + TARGET) != 1
            or rust_version.splitlines().count("release: " + initial[1]) != 1
            or not cargo_version.startswith("cargo " + initial[1] + " ")):
        raise ValueError("installed tools differ from the pinned native Linux amd64 toolchain")

    with TemporaryDirectory(prefix=".incomplete-", dir=output) as temporary:
        staged = Path(temporary) / "candidate"
        staged.mkdir(mode=0o700)
        binaries, attachments = staged / "binaries", staged / "attachments"
        binaries.mkdir(mode=0o700)
        attachments.mkdir(mode=0o700)
        for service in candidate.BINARIES:
            target = output / ("target-" + service)
            target.mkdir(mode=0o700)
            service_env = {**env, "CARGO_TARGET_DIR": str(target),
                           **remap(checkout, env["CARGO_HOME"], target)}
            metadata = captures / (service + ".metadata.json")
            messages = captures / (service + ".messages.jsonl")
            capture(["cargo", "metadata", "--format-version", "1", "--frozen",
                     "--filter-platform", TARGET], service_env, metadata)
            capture(["cargo", "build", "--frozen", "--release", "-p", service, "--bin", service,
                     "--message-format=json-render-diagnostics"], service_env, messages)
            # Use the same Cargo capture and subject checks in both modes.
            # Engineering mode cannot call a release verifier with a fake tag.
            with TemporaryDirectory(dir=output) as snapshot:
                meta_copy, message_copy = Path(snapshot) / "metadata", Path(snapshot) / "messages"
                rebuild.snapshot(metadata, meta_copy, 64 << 20)
                rebuild.snapshot(messages, message_copy, 128 << 20)
                inventory = candidate.encode(sbom.inventory(
                    sbom.distribution.load_object(meta_copy), message_copy,
                    target / "release" / service, lock, args.commit,
                ))
            if len(inventory) > 32 << 20:
                raise ValueError("inventory exceeds distribution limit")
            attachment = attachments / (service + ".cdx.json")
            attachment.write_bytes(inventory)
            executable = binaries / service
            rebuild.snapshot(target / "release" / service, executable, 1 << 30)
            executable.chmod(0o500)
            sbom.distribution.check_sbom(attachment, service, gate.sha256_file(executable))

        # A build script can change source or refs. Nothing is ready for review
        # unless the exact source still matches and every staged subject checks.
        if source(args.tag, args.commit) != initial:
            raise ValueError("source identity changed during the build")
        inventory = unsigned_inventory(args, binaries)
        if {p.name for p in attachments.iterdir()} != {name + ".cdx.json" for name in candidate.BINARIES}:
            raise ValueError("unexpected candidate inventory attachment")
        for name, digest in inventory["sha256"].items():
            sbom.distribution.check_sbom(attachments / (name + ".cdx.json"), name, digest)
        (staged / "inventory.json").write_bytes(candidate.encode(inventory))
        record = {
            "schema": SCHEMA, "status": "unsigned-unqualified", "build": inventory,
            "target": TARGET, "source_date_epoch": initial[2],
            "rustc": rust_version, "cargo": cargo_version,
            "unsigned_sbom_sha256": {name: gate.sha256_file(attachments / (name + ".cdx.json"))
                                     for name in candidate.BINARIES},
        }
        (staged / "build.json").write_bytes(candidate.encode(record))
        # The completed directory appears as one local rename. On failure the
        # staging directory is removed; captures and targets remain for diagnosis.
        staged.rename(output / "candidate")
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="existing protected release tag; omit for an engineering candidate")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private directory outside checkout")
    try:
        record = build(parser.parse_args())
        sys.stdout.buffer.write(candidate.encode(record))
    except (KeyError, OSError, RecursionError, TypeError, ValueError) as error:
        print("candidate build refused:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Rebuild a tagged source archive, compare an independent signature or verify both builders."""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import release_gate  # noqa: E402

NAMESPACE = "source-rebuild-v1@tatarusgate"
# Keep local Git replacements, caller-supplied Git configuration and credentials
# out of the rebuild. A fresh clone and controlled tools are still required.
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "GIT_NO_REPLACE_OBJECTS": "1",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}


def run(label, *command, data=b"", workspace=None):
    env = ENV if workspace is None else {**ENV, "HOME": str(workspace)}
    try:
        return subprocess.run(command, input=data, capture_output=True, env=env, cwd=workspace,
                              check=True, timeout=180).stdout
    except subprocess.SubprocessError as error:
        # Neither untrusted verifier output nor credential-bearing URLs belong in logs.
        raise ValueError(f"{label} failed") from error


def exact_ref(ref):
    # rev-parse would try alternative namespaces when the given ref is missing.
    oid = run("exact ref lookup", "git", "show-ref", "--verify", "--hash", ref).decode("ascii").rstrip("\n")
    if not release_gate.SHA1_RE.fullmatch(oid):
        raise ValueError("invalid Git object name")
    return oid


def validate_source(lock, tag, commit):
    if lock["RELEASE_SUBJECT_NAME"] != "source.tar.gz":
        raise ValueError("unsupported rebuild recipe")
    if not release_gate.TAG_RE.fullmatch(tag) or not release_gate.SHA1_RE.fullmatch(commit):
        raise ValueError("expected a release tag and full commit")
    if run("clone root", "git", "rev-parse", "--show-prefix").strip(b"\n"):
        raise ValueError("run at the clone root to archive the entire tree")
    url = ("https://github.com/" + lock["RELEASE_SOURCE_REPOSITORY"]).encode("ascii")
    origin = run("source lookup", "git", "remote", "get-url", "--all", "origin")
    if origin not in (url + b"\n", url + b".git\n"):
        raise ValueError("origin differs from the pinned source")
    tagged = exact_ref(f"refs/tags/{tag}")
    tip = run("tag resolution", "git", "rev-parse", "--verify", f"{tagged}^{{commit}}")
    if tip != commit.encode("ascii") + b"\n":
        raise ValueError("tag differs from the selected commit")
    run("main ancestry", HERE / "release_on_main.sh", commit, "true", exact_ref("refs/remotes/origin/main"))
    return tagged


def statement(lock, tag, commit, digest):
    # The checking side reconstructs these exact bytes from its own inputs.
    # It never reads a builder-supplied manifest, identity, digest or policy.
    record = {
        "schema": NAMESPACE,
        "repository": lock["RELEASE_SOURCE_REPOSITORY"],
        "repository_id": lock["RELEASE_SOURCE_REPOSITORY_ID"],
        "owner_id": lock["RELEASE_SOURCE_OWNER_ID"],
        "tag": tag,
        "commit": commit,
        "subject": lock["RELEASE_SUBJECT_NAME"],
        "sha256": digest,
    }
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def snapshot(source, target, limit=None):
    # Both primary checks and the independent comparison must see the same bytes.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    with os.fdopen(os.open(source, flags), "rb") as src, target.open("xb") as dst:
        info = os.fstat(src.fileno())
        if not stat.S_ISREG(info.st_mode) or not info.st_size or (limit and info.st_size > limit):
            raise ValueError(f"invalid {target.name} file")
        remaining = info.st_size
        while chunk := src.read(min(remaining + 1, 1 << 16)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError(f"growing {target.name} file")
            dst.write(chunk)
        if remaining:
            raise ValueError(f"truncated {target.name} file")


FIDO_ED25519 = b"sk-ssh-ed25519@openssh.com"


def trusted_ed25519(line, hardware):
    """Read one canonical public key, excluding comments and allowed-signers syntax."""
    error = "expected one trusted Ed25519 signature key"
    match = re.fullmatch(rb"([^ ]+) ([A-Za-z0-9+/]+={0,2})(?: [ -~]*)?\n?", line)
    if not match or match[1] not in (b"ssh-ed25519", FIDO_ED25519):
        raise ValueError(error)
    algorithm, encoded = match.groups()
    if len(encoded) > 600:
        raise ValueError(error)
    try:
        blob = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise ValueError(error) from exc
    # Require a unique representation for the distinct-role comparisons.
    # Both OpenSSH types encode the algorithm and 32-byte key as SSH strings.
    prefix = len(algorithm).to_bytes(4, "big") + algorithm + (32).to_bytes(4, "big")
    if (base64.b64encode(blob) != encoded or not blob.startswith(prefix)
            or len(blob) < len(prefix) + 32):
        raise ValueError(error)
    rest = blob[len(prefix) + 32:]
    if algorithm == FIDO_ED25519:
        # The SK public key has one more SSH string, its application. Flags
        # belong to the signature, not the public key.
        application = rest[4:]
        if (int.from_bytes(rest[:4], "big") != len(application)
                or not application.startswith(b"ssh:") or b"\0" in application):
            raise ValueError(error)
    elif rest:
        raise ValueError(error)
    elif hardware:
        raise ValueError("expected one hardware-held FIDO2 Ed25519 key")
    return algorithm + b" " + encoded


def verify_detached(trusted_pin, detached_signature, workspace, record, namespace,
                    hardware=False):
    """Verify an SSH signature against one independently provisioned Ed25519 pin.

    Hardware mode requires OpenSSH's security-key format. The provisioning
    ceremony must establish the authenticator's provenance separately.
    """
    pin_copy, signature = workspace / "verifier-pin", workspace / "signature"
    snapshot(trusted_pin, pin_copy, 4096)
    snapshot(detached_signature, signature, 4096)
    trusted = trusted_ed25519(pin_copy.read_bytes(), hardware)
    allowed = workspace / "allowed"
    # ssh-keygen needs the validated public pin in an allowed-signers file.
    # The bytes are the public key only; the private half is never read here.
    # lgtm[py/clear-text-storage-sensitive-data]
    allowed.write_bytes(b"rebuild " + trusted + b"\n")
    run("independent signature or archive comparison", "ssh-keygen", "-Y", "verify",
        "-I", "rebuild", "-n", namespace, "-f", allowed, "-s", signature, data=record)
    return trusted


def compare(args, workspace, record):
    verify_detached(args.trusted_key, args.signature, workspace, record, NAMESPACE)


def primary(args, workspace, artifact, lock):
    proof = workspace / "source.intoto.jsonl"
    snapshot(args.provenance, proof, release_gate.MAX_ENVELOPE_BYTES)
    refusals, _ = release_gate.verify(proof, artifact, args.tag, HERE / "release.lock",
                                      expected_commit=args.commit)
    if refusals:
        raise ValueError("primary provenance differs from release policy")
    binaries = workspace / "bin"
    run("pinned verifier installation", HERE / "fetch_slsa_verifier.sh", binaries, workspace=workspace)
    run("primary Sigstore verification", binaries / "slsa-verifier", "verify-artifact", artifact,
        "--provenance-path", proof, "--source-uri", "github.com/" + lock["RELEASE_SOURCE_REPOSITORY"],
        "--source-tag", args.tag, "--builder-id", lock["RELEASE_BUILDER_ID"], workspace=workspace)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("build", "compare", "verify"):
        sub = commands.add_parser(name)
        sub.add_argument("--tag", required=True)
        sub.add_argument("--commit", required=True)
        if name != "build":
            sub.add_argument("--artifact", type=Path, required=True)
            sub.add_argument("--signature", type=Path, required=True)
            sub.add_argument("--trusted-key", type=Path, required=True, help="independent builder public key")
        if name == "verify":
            sub.add_argument("--provenance", type=Path, required=True)
    args = parser.parse_args()
    try:
        lock = release_gate.read_lock(HERE / "release.lock")
        validate_source(lock, args.tag, args.commit)
        with TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            artifact = workspace / "source.tar.gz"
            if args.action == "build":
                run("source rebuild", "git", "archive", "--format=tar.gz", "--output", artifact, args.commit)
            else:
                snapshot(args.artifact, artifact)
            digest = release_gate.sha256_file(artifact)
            record = statement(lock, args.tag, args.commit, digest)
            if args.action == "build":
                sys.stdout.buffer.write(record)
                return 0
            compare(args, workspace, record)
            if args.action == "verify":
                primary(args, workspace, artifact, lock)
        gate = "both-builders" if args.action == "verify" else "rebuild-only"
        print(json.dumps({"gate": gate, "tag": args.tag, "commit": args.commit, "sha256": digest}))
        return 0
    except (OSError, ValueError) as error:
        print("release rebuild: REFUSED:", error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

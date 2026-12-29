"""Sign or verify a private local 1a run and its exact engineering artifacts.

The signature covers bytes, with no release authority. Run from trusted policy
code with a separately pinned public key. No artifact is executed or published.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from pathlib import Path
import re
import stat
import sys
import tarfile
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
import package_candidate as packaging  # noqa: E402

rebuild = packaging.builder.rebuild
encode = packaging.candidate.encode
NAMESPACE = "local-engineering-v1@tatarusgate"
SCOPE = "local-engineering-only"
MANIFEST = "manifest.json"
SIGNATURE = MANIFEST + ".sig"


def snapshot_distribution(source: Path, target: Path) -> None:
    """Hash only the same private copies whose package contents pass verification."""
    if source.is_symlink() or not source.is_dir():
        raise ValueError("expected a distribution directory")
    target.mkdir()
    # The no-image package has 39 files and 11 directories. Bound staging
    # before the packaging verifier checks the exact set, metadata and payloads.
    for index, path in enumerate(source.rglob("*")):
        relative = path.relative_to(source)
        if index >= 64 or len(relative.parts) > 4 or path.is_symlink():
            raise ValueError("unexpected distribution entry")
        if path.is_dir():
            continue
        dest = target / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        limit = 32 << 20
        if path.name == "binary":
            limit = 1 << 30
        elif path.parent == source and path.name.endswith((".tar.gz", ".deb")):
            limit = 2 << 30
        rebuild.snapshot(path, dest, limit)


def manifest_record(commit: str, hashes: dict) -> bytes:
    return encode({"schema": "tatarus.local-engineering-signature.v1", "scope": SCOPE,
                   "release_authorized": False, "commit": commit, "sha256": hashes})


def manifest(args: argparse.Namespace, expected: bytes | None = None) -> bytes:
    from local_1a import validate

    with TemporaryDirectory() as tmp:
        files = Path(tmp)
        build = packaging.snapshot_candidate(args.candidate, files / "candidate")
        distribution = files / "distribution"
        snapshot_distribution(args.distribution, distribution)
        evidence = files / "evidence.json"
        rebuild.snapshot(args.evidence, evidence, 32 << 20)
        hashes = {path.relative_to(files).as_posix(): packaging.builder.gate.sha256_file(path)
                  for path in files.rglob("*") if path.is_file()}
        record = manifest_record(build["build"]["commit"], hashes)
        # During verification, reject substitutions before parsing the archives or evidence.
        if expected is not None and record != expected:
            raise ValueError("files differ from the signed local manifest")
        if packaging.distribution.load_object(distribution / "distribution.json").get("images") != {}:
            raise ValueError("local signing requires the no-image distribution")
        if packaging.verify(distribution)["build"] != build:
            raise ValueError("distribution differs from the selected candidate")
        report = packaging.distribution.load_object(evidence)
        if (report.get("schema") != "tatarus.local-1a.v1" or report.get("release_authorized") is not False
                or report.get("commit") != build["build"]["commit"]):
            raise ValueError("expected local evidence for this exact engineering revision")
        validate(report, build)
    return record


def verify_signature(public_key: Path, signature: Path, record: bytes) -> str:
    with TemporaryDirectory() as tmp:
        detached = Path(tmp) / "local.sig"
        rebuild.snapshot(signature, detached, 4096)
        # OpenSSH can ignore surrounding text. Accept one armored signature only.
        if not re.fullmatch(rb"-----BEGIN SSH SIGNATURE-----\n(?:[A-Za-z0-9+/=]+\n)+"
                            rb"-----END SSH SIGNATURE-----\n?", detached.read_bytes()):
            raise ValueError("expected a single SSH signature")
        key = rebuild.verify_detached(public_key, detached, Path(tmp), record, NAMESPACE)
    # Use the same fingerprint format as ssh-keygen -l -E sha256.
    digest = hashlib.sha256(base64.b64decode(key.split()[1], validate=True)).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def authenticated_manifest(signed: Path, public_key: Path) -> tuple[bytes, str]:
    if signed.is_symlink() or {p.name for p in signed.iterdir()} != {MANIFEST, SIGNATURE}:
        raise ValueError("expected exactly the local manifest and detached signature")
    with TemporaryDirectory() as tmp:
        saved = Path(tmp) / MANIFEST
        rebuild.snapshot(signed / MANIFEST, saved, 1 << 20)
        record = saved.read_bytes()
    return record, verify_signature(public_key, signed / SIGNATURE, record)


def verify_report(root: Path, public_key: Path) -> dict:
    """Check the compact evidence and signed digest bindings without reading any artifacts."""
    from local_1a import validate

    if any(path.is_symlink() for path in (root, root / "candidate", root / "distribution")):
        raise ValueError("expected real report directories")
    record, fingerprint = authenticated_manifest(root / "signed", public_key)
    hashes = {}

    def read(name: str, limit: int = 1 << 20) -> dict:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "metadata"
            rebuild.snapshot(root / name, path, limit)
            hashes[name] = packaging.builder.gate.sha256_file(path)
            return packaging.distribution.load_object(path)

    build = read("candidate/build.json")
    inventory = read("candidate/inventory.json")
    packaging.validate_build(build, inventory)
    dist = read("distribution/distribution.json")
    report = read("evidence.json", 32 << 20)
    commit, version = inventory["commit"], dist.get("version")
    if (set(dist) != {"schema", "status", "commit", "target", "version", "source_date_epoch",
                      "build", "runtime", "images", "sha256"}
            or not isinstance(version, str) or not packaging.VERSION.fullmatch(version)
            or dist.get("schema") != packaging.SCHEMA or dist.get("status") != "unsigned-unqualified"
            or dist.get("build") != build or dist.get("commit") != commit or dist.get("images") != {}
            or dist.get("runtime") != packaging.runtime_policy() or dist.get("target") != build["target"]
            or type(dist["source_date_epoch"]) is not int or dist["source_date_epoch"] != int(build["source_date_epoch"])):
        raise ValueError("unexpected local distribution metadata")

    # All subjects are logical names. Never open paths supplied in the signed report.
    subjects = {f"tatarusgate-{version}-linux-amd64.tar.gz", f"tatarusgate_{version}_amd64.deb"}
    packages = dist["sha256"]
    if not isinstance(packages, dict):
        raise ValueError("missing package digests")
    for name in packaging.candidate.BINARIES:
        hashes["candidate/binaries/" + name] = inventory["sha256"][name]
        hashes["candidate/attachments/" + name + ".cdx.json"] = build["unsigned_sbom_sha256"][name]
        prefix = f"docker-contexts/{name}/"
        subjects.update({prefix + "binary", prefix + "Dockerfile"})
        subjects.update(prefix + "metadata/" + item for item in (
            "build.json", "inventory.json", "runtime.lock.json", "LICENSE", name + ".cdx.json"))
        if (packages.get(prefix + "binary") != inventory["sha256"][name]
                or packages.get(prefix + "metadata/" + name + ".cdx.json") != build["unsigned_sbom_sha256"][name]):
            raise ValueError("package subjects differ from the selected candidate")
    if (packages.keys() != subjects
            or not all(isinstance(pin, str) and packaging.SHA.fullmatch(pin) for pin in packages.values())):
        raise ValueError("unexpected local package subjects")
    hashes.update({"distribution/" + name: pin for name, pin in packages.items()})
    index = "".join(f"{pin}  {name}\n" for name, pin in sorted(packages.items()))
    index += hashes["distribution/distribution.json"] + "  distribution.json\n"
    hashes["distribution/SHA256SUMS"] = packaging.sha(index.encode("ascii"))
    if manifest_record(commit, hashes) != record:
        raise ValueError("report differs from the signed local manifest")
    validate(report, build)
    return {**report["summary"], "profile": "single-host", "commit": commit, "release_authorized": False,
            "artifact_bytes_verified": False, "signer_fingerprint": fingerprint,
            "manifest_sha256": packaging.sha(record)}


def check(args: argparse.Namespace) -> bytes:
    if args.action == "sign":
        if args.output.exists() or args.output.is_symlink():
            raise ValueError("output must be a fresh directory")
        if any(p.resolve() in args.output.resolve().parents for p in (args.candidate, args.distribution)):
            raise ValueError("keep signatures outside the candidate and distribution")
        mode = args.signer.lstat().st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            raise ValueError("expected a private local signing key")
        record = manifest(args)
        with TemporaryDirectory(dir=args.output.parent) as tmp:
            staged = Path(tmp) / "signed"
            staged.mkdir(mode=0o700)
            (staged / MANIFEST).write_bytes(record)
            signature = staged / SIGNATURE
            signature.write_bytes(rebuild.run(
                "local signing", "ssh-keygen", "-Y", "sign", "-n", NAMESPACE,
                "-f", args.signer.absolute(), data=record,
            ))
            fingerprint = verify_signature(args.public_key, signature, record)
            staged.rename(args.output)
    else:
        record, fingerprint = authenticated_manifest(args.signed, args.public_key)
        manifest(args, expected=record)
    return encode({"scope": SCOPE, "release_authorized": False, "namespace": NAMESPACE,
                   "artifact_bytes_verified": True, "signed_files": len(packaging.json_object(record)["sha256"]),
                   "manifest_sha256": packaging.sha(record), "signer_fingerprint": fingerprint})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("sign", "verify"):
        sub = commands.add_parser(action)
        fields = ("signer", "output") if action == "sign" else ("signed",)
        for name in ("candidate", "distribution", "evidence", "public-key", *fields):
            sub.add_argument("--" + name, type=Path, required=True)
    try:
        sys.stdout.buffer.write(check(parser.parse_args()))
    except (EOFError, KeyError, OSError, RecursionError, TypeError, ValueError, tarfile.TarError) as error:
        print("local signing check refused:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

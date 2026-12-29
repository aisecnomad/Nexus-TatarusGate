"""Prepare one unsigned CycloneDX inventory from the corresponding frozen Cargo build."""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import tomllib

HERE = Path(__file__).resolve().parent
for folder in (HERE, HERE.parent / "ci"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
import release_distribution as distribution  # noqa: E402
import release_candidate as candidate  # noqa: E402
import acceptance  # noqa: E402
import cyclonedx_validate  # noqa: E402
import release_rebuild as rebuild  # noqa: E402
import release_gate as gate  # noqa: E402

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def _reject_constant(_: str) -> None:
    raise ValueError("invalid JSON number")


def observed(messages: Path, executable: Path) -> tuple[str, dict[str, set[str]]]:
    """Read a single cargo build --bin stream, including build-only inputs."""
    finished = False
    primary = None
    units = defaultdict(set)
    with messages.open(encoding="utf-8") as stream:
        for line in stream:
            event = json.loads(
                line,
                object_pairs_hook=acceptance.unique,
                parse_constant=_reject_constant,
            )
            if finished or not isinstance(event, dict):
                raise ValueError("unexpected Cargo message")
            reason = event["reason"]
            if reason == "build-finished":
                if event["success"] is not True:
                    raise ValueError("unsuccessful build")
                finished = True
            elif reason == "compiler-artifact":
                package = event["package_id"]
                profile = event["profile"]
                if profile["test"] is not False or not isinstance(package, str):
                    raise ValueError("expected a non-test build")
                kinds = event["target"]["kind"]
                if not isinstance(kinds, list) or not kinds or not all(isinstance(k, str) for k in kinds):
                    raise ValueError("missing Cargo target kind")
                units[package].update(kinds)
                if "bin" in kinds:
                    if (primary is not None or event["target"]["name"] != executable.name
                            or event["executable"] != str(executable) or event["fresh"] is not False
                            or profile["debug_assertions"] is not False):
                        raise ValueError("expected one freshly built Release 1a executable")
                    primary = package
            elif reason not in ("compiler-message", "build-script-executed"):
                raise ValueError("unknown Cargo message")
    if not finished or not primary:
        raise ValueError("incomplete Cargo capture")
    return primary, units


def component(package: dict, kinds: set[str], locked: dict, workspace: set[str]) -> dict:
    name, version, source = package["name"], package["version"], package["source"]
    if not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip():
        raise ValueError("invalid Cargo package name or version")
    key = name, version, source
    if key not in locked or (source is None and package["id"] not in workspace):
        raise ValueError("package absent from the tagged lock or workspace")
    result = {
        "type": "library", "name": name, "version": version,
        "properties": [{"name": "tatarus:cargo:kinds", "value": ",".join(sorted(kinds))}],
    }
    if source == REGISTRY:
        checksum = locked[key].get("checksum")
        if not isinstance(checksum, str) or not gate.SHA256_RE.fullmatch(checksum):
            raise ValueError("missing crate archive checksum")
        purl = f"pkg:cargo/{name}@{version}"
        result["bom-ref"] = purl
        result["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        result["purl"] = purl
    elif source is not None:
        raise ValueError("unsupported package source")
    else:
        result["bom-ref"] = f"workspace:{name}@{version}"
        result["properties"].append({"name": "tatarus:cargo:workspace", "value": "true"})
    # Cargo license declarations need separate SPDX and policy review.
    license_text = package.get("license")
    if license_text is not None:
        if not isinstance(license_text, str):
            raise ValueError("invalid Cargo package license")
        if license_text:
            result["properties"].append({"name": "tatarus:cargo:license", "value": license_text})
    cyclonedx_validate.add_cargo_license(result, license_text, package.get("license_file"))
    return result


def inventory(metadata: dict, messages: Path, executable: Path, lock: dict, commit: str) -> dict:
    if (type(metadata["version"]) is not int or metadata["version"] != 1
            or metadata["target_directory"] != str(executable.parents[1])
            or metadata["workspace_root"] != str(Path.cwd())):
        raise ValueError("wrong metadata version, workspace or target directory")
    primary, units = observed(messages, executable)
    packages = {p["id"]: p for p in metadata["packages"]}
    workspace = set(metadata["workspace_members"])
    locked = {(p["name"], p["version"], p.get("source")): p for p in lock["package"]}
    if len(locked) != len(lock["package"]) or len(packages) != len(metadata["packages"]):
        raise ValueError("ambiguous package identity")
    if not units.keys() <= packages.keys() or primary not in workspace:
        raise ValueError("unknown Cargo artifact")
    root = packages[primary]
    if root["name"] != executable.name or root["source"] is not None:
        raise ValueError("wrong service package")
    required = {d["name"] for d in root["dependencies"] if d["kind"] is None
                and d["optional"] is False and d["target"] is None}
    if not required or not required <= {packages[p]["name"] for p in units if p != primary}:
        raise ValueError("missing direct dependencies")
    subject = component(root, units[primary], locked, workspace)
    subject["type"] = "application"
    subject["bom-ref"] = f"app:{subject['name']}@{subject['version']}"
    subject["hashes"] = [{"alg": "SHA-256", "content": candidate.digest(executable, 1 << 30)}]
    parts = sorted(
        (component(packages[p], kinds, locked, workspace) for p, kinds in units.items() if p != primary),
        key=lambda p: (p["name"], p["version"], p.get("purl", "")),
    )
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": subject, "properties": [
            {"name": "tatarus:commit", "value": commit},
            {"name": "tatarus:scope", "value": "Cargo compiler artifacts including build dependencies"},
        ]},
        "components": parts,
        "dependencies": [{
            "ref": subject["bom-ref"],
            "dependsOn": [part["bom-ref"] for part in parts],
        }],
        "compositions": [{"aggregate": "incomplete"}],
    }
    cyclonedx_validate.validate_bom(
        bom, mode="service", expected_name=executable.name, expected_sha256=subject["hashes"][0]["content"],
    )
    return bom


def prepare(args: argparse.Namespace) -> bytes:
    pins = gate.read_lock(rebuild.HERE / "release.lock")
    rebuild.validate_source(pins, args.tag, args.commit)
    if rebuild.run("checkout", "git", "rev-parse", "HEAD").strip() != args.commit.encode("ascii"):
        raise ValueError("checkout differs from the protected release request")
    rebuild.run("clean tracked files", "git", "diff", "--quiet", "--no-ext-diff", "HEAD", "--")
    if rebuild.run("clean Cargo configuration", "git", "status", "--porcelain", "--untracked-files=all", "--", ".cargo"):
        raise ValueError("untracked or modified .cargo configuration in checkout")
    raw = rebuild.run("committed lock", "git", "show", args.commit + ":Cargo.lock")
    lock = tomllib.loads(raw.decode("utf-8"))
    executable = args.target_dir.resolve() / "release" / args.service
    with TemporaryDirectory() as tmp:
        metadata, messages = Path(tmp) / "metadata", Path(tmp) / "messages"
        rebuild.snapshot(args.metadata, metadata, 64 << 20)
        rebuild.snapshot(args.messages, messages, 128 << 20)
        bom = inventory(distribution.load_object(metadata), messages, executable, lock, args.commit)
        output = candidate.encode(bom)
        if len(output) > 32 << 20:
            raise ValueError("inventory exceeds distribution limit")
        staged = Path(tmp) / "sbom"
        staged.write_bytes(output)
        expected_sha = bom["metadata"]["component"]["hashes"][0]["content"]
        distribution.check_sbom(staged, args.service, expected_sha)
        return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--service", choices=candidate.BINARIES, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--messages", type=Path, required=True)
    try:
        sys.stdout.buffer.write(prepare(parser.parse_args()))
    except (KeyError, OSError, RecursionError, TypeError, ValueError) as error:
        print("inventory refused:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

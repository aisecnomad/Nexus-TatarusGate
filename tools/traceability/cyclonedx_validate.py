"""Check the CycloneDX 1.6/1.7 fields and dependency graph used by the release inventory."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tomllib
from urllib.parse import quote

MAX_SBOM_BYTES = 32 << 20

VALID_SPEC_VERSIONS = frozenset({"1.6", "1.7"})
VALID_COMPONENT_TYPES = frozenset({
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "operating-system",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
    "cryptographic-asset",
})
VALID_AGGREGATES = frozenset({
    "complete",
    "incomplete",
    "incomplete_first_party_only",
    "incomplete_first_party_proprietary_only",
    "incomplete_first_party_opensource_only",
    "incomplete_third_party_only",
    "incomplete_third_party_proprietary_only",
    "incomplete_third_party_opensource_only",
    "unknown",
    "not_specified",
})
HASH_HEX_LENGTHS = {
    "MD5": 32,
    "SHA-1": 40,
    "SHA-256": 64,
    "SHA-384": 96,
    "SHA-512": 128,
    "SHA3-256": 64,
    "SHA3-384": 96,
    "SHA3-512": 128,
    "BLAKE2b-256": 64,
    "BLAKE2b-384": 96,
    "BLAKE2b-512": 128,
    "BLAKE3": 64,
}
HEX_RE = re.compile(r"^[0-9a-f]+$")
UUID_URN_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
PURL_RE = re.compile(r"^pkg:[a-z][a-z0-9.+-]*/[^\s\x00-\x1f]+$")
DIGEST_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$")


def add_cargo_license(component: dict, expression: str | None, license_file: str | None) -> None:
    """Normalize the reviewed legacy Cargo alternatives. File paths are not SPDX expressions."""
    if expression:
        if not isinstance(expression, str) or not expression.strip():
            raise ValueError("invalid Cargo license")
        if "/" in expression:
            choices = tuple(part.strip() for part in expression.split("/"))
            if choices not in (("MIT", "Apache-2.0"), ("Apache-2.0", "MIT"), ("Unlicense", "MIT")):
                raise ValueError("unreviewed legacy Cargo license")
            expression = " OR ".join(choices)
        component["licenses"] = [{"expression": expression}]
    if license_file:
        if not isinstance(license_file, str) or not Path(license_file).name:
            raise ValueError("invalid Cargo license file")
        component.setdefault("properties", []).append(
            {"name": "tatarus:cargo:license-file", "value": Path(license_file).name})


def _reject_constant(token: str) -> None:
    raise ValueError(f"unsupported JSON constant: {token}")


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_bounded_regular(path: Path, limit: int = MAX_SBOM_BYTES) -> tuple[bytes, str]:
    """Read a bounded regular file without following a final symlink."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path.name} is not a regular file")
        if info.st_size > limit:
            raise ValueError(f"{path.name} exceeds {limit} bytes")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read(limit + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds {limit} bytes")
    return data, hashlib.sha256(data).hexdigest()


def load_sbom(path: Path) -> tuple[dict, str]:
    raw, digest = read_bounded_regular(path, MAX_SBOM_BYTES)
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ValueError(f"invalid JSON in {path.name}: {error}") from error
    if not isinstance(doc, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return doc, digest


def _nonempty_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError(f"{label} must be a non-empty printable string")
    return value


def _validate_hashes(hashes: object, label: str) -> list[tuple[str, str]]:
    if not isinstance(hashes, list) or not hashes:
        raise ValueError(f"{label}.hashes must be a non-empty list")
    parsed: list[tuple[str, str]] = []
    seen_algs: set[str] = set()
    for entry in hashes:
        if not isinstance(entry, dict):
            raise ValueError(f"{label}.hashes entry must be an object")
        alg = entry.get("alg")
        content = entry.get("content")
        if not isinstance(alg, str) or alg not in HASH_HEX_LENGTHS:
            raise ValueError(f"{label} has unsupported hash algorithm {alg!r}")
        if not isinstance(content, str) or len(content) != HASH_HEX_LENGTHS[alg] or not HEX_RE.fullmatch(content):
            raise ValueError(f"{label} has invalid {alg} hex digest")
        if alg in seen_algs:
            raise ValueError(f"{label} has duplicate {alg} hash")
        seen_algs.add(alg)
        parsed.append((alg, content))
    return parsed


def _validate_properties(props: object, label: str) -> dict[str, list[str]]:
    if not isinstance(props, list):
        raise ValueError(f"{label}.properties must be a list")
    out: dict[str, list[str]] = {}
    for entry in props:
        if not isinstance(entry, dict):
            raise ValueError(f"{label}.properties entry must be an object")
        name = _nonempty_text(entry.get("name"), f"{label}.properties[].name")
        value = entry.get("value")
        if not isinstance(value, str):
            raise ValueError(f"{label}.properties[{name!r}].value must be a string")
        out.setdefault(name, []).append(value)
    return out


def _validate_licenses(licenses: object, label: str) -> None:
    if not isinstance(licenses, list) or not licenses:
        raise ValueError(f"{label}.licenses must be a non-empty list")
    for entry in licenses:
        if not isinstance(entry, dict):
            raise ValueError(f"{label}.licenses entry must be an object")
        has_expr = "expression" in entry
        has_lic = "license" in entry
        if has_expr == has_lic:
            raise ValueError(f"{label}.licenses entry must set exactly one of expression or license")
        if has_expr:
            _nonempty_text(entry["expression"], f"{label}.licenses[].expression")
        else:
            lic = entry["license"]
            if not isinstance(lic, dict):
                raise ValueError(f"{label}.licenses[].license must be an object")
            has_id = "id" in lic
            has_name = "name" in lic
            if has_id == has_name:
                raise ValueError(f"{label}.licenses[].license must set exactly one of id or name")
            if has_id:
                _nonempty_text(lic["id"], f"{label}.licenses[].license.id")
            else:
                _nonempty_text(lic["name"], f"{label}.licenses[].license.name")


def _validate_component(comp: object, label: str, bom_refs: set[str]) -> tuple[str, str, str | None]:
    if not isinstance(comp, dict):
        raise ValueError(f"{label} must be an object")
    comp_type = comp.get("type")
    if not isinstance(comp_type, str) or comp_type not in VALID_COMPONENT_TYPES:
        raise ValueError(f"{label}.type {comp_type!r} is not a valid CycloneDX component type")
    name = _nonempty_text(comp.get("name"), f"{label}.name")
    if "version" in comp:
        _nonempty_text(comp["version"], f"{label}.version")
    if "bom-ref" in comp:
        ref = _nonempty_text(comp["bom-ref"], f"{label}.bom-ref")
        if ref in bom_refs:
            raise ValueError(f"duplicate bom-ref {ref!r}")
        bom_refs.add(ref)
    if "hashes" in comp:
        _validate_hashes(comp["hashes"], label)
    if "purl" in comp:
        purl = comp["purl"]
        if not isinstance(purl, str) or not PURL_RE.fullmatch(purl):
            raise ValueError(f"{label}.purl {purl!r} is invalid")
    if "licenses" in comp:
        _validate_licenses(comp["licenses"], label)
    if "properties" in comp:
        _validate_properties(comp["properties"], label)
    return comp_type, name, comp.get("purl") if isinstance(comp.get("purl"), str) else None


def _sha256_of(comp: dict) -> str | None:
    hashes = comp.get("hashes")
    if not isinstance(hashes, list):
        return None
    matches = [h["content"] for h in hashes if isinstance(h, dict) and h.get("alg") == "SHA-256"]
    return matches[0] if len(matches) == 1 else None


CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"


def _load_cargo_lock(path: Path) -> tuple[dict[tuple[str, str], str], set[tuple[str, str]]]:
    raw, _ = read_bounded_regular(path, MAX_SBOM_BYTES)
    lock = tomllib.loads(raw.decode("utf-8"))
    packages = lock.get("package")
    if not isinstance(packages, list):
        raise ValueError("Cargo.lock missing [[package]] entries")
    registry: dict[tuple[str, str], str] = {}
    workspace: set[tuple[str, str]] = set()
    seen: set[tuple[str, str]] = set()
    for idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            raise ValueError(f"Cargo.lock package[{idx}] must be a table")
        name = _nonempty_text(pkg.get("name"), f"Cargo.lock package[{idx}].name")
        version = _nonempty_text(pkg.get("version"), f"Cargo.lock package[{idx}].version")
        key = (name, version)
        if key in seen:
            raise ValueError(f"Cargo.lock has duplicate package entry {name}@{version}")
        seen.add(key)
        source = pkg.get("source")
        checksum = pkg.get("checksum")
        if source is not None:
            if source != CRATES_IO_SOURCE:
                raise ValueError(f"Cargo.lock package {name}@{version} has unsupported source {source!r}")
            if not isinstance(checksum, str) or len(checksum) != 64 or not HEX_RE.fullmatch(checksum):
                raise ValueError(f"Cargo.lock package {name}@{version} missing valid SHA-256 checksum")
            registry[key] = checksum
        else:
            if checksum is not None:
                raise ValueError(f"Cargo.lock workspace package {name}@{version} must not set checksum")
            workspace.add(key)
    return registry, workspace


def validate_bom(
    bom: dict,
    *,
    mode: str = "generic",
    expected_name: str | None = None,
    expected_sha256: str | None = None,
    cargo_lock: Path | None = None,
    required_deb: tuple[str, ...] = ("libc6", "libgcc-s1"),
    require_license: bool = False,
) -> dict:
    """Validate a CycloneDX 1.6/1.7 BOM structurally and for release completeness."""
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("bomFormat must be 'CycloneDX'")
    spec = bom.get("specVersion")
    if not isinstance(spec, str) or spec not in VALID_SPEC_VERSIONS:
        raise ValueError(f"unsupported CycloneDX specVersion: {spec!r}")
    version = bom.get("version")
    if type(version) is not int or version < 1:
        raise ValueError("version must be a positive integer")
    if "serialNumber" in bom:
        serial = bom["serialNumber"]
        if not isinstance(serial, str) or not UUID_URN_RE.fullmatch(serial):
            raise ValueError("serialNumber must match urn:uuid:<lowercase-uuid>")

    metadata = bom.get("metadata")
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    if "properties" in metadata:
        _validate_properties(metadata["properties"], "metadata")

    bom_refs: set[str] = set()
    subject = metadata.get("component")
    if not isinstance(subject, dict):
        raise ValueError("metadata.component must be an object")
    subject_type, subject_name, _ = _validate_component(subject, "metadata.component", bom_refs)

    components = bom.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("components must be a non-empty list")
    seen_identities: set[tuple[str, str, str]] = set()
    for idx, comp in enumerate(components):
        ctype, cname, _ = _validate_component(comp, f"components[{idx}]", bom_refs)
        cver = comp.get("version") if isinstance(comp.get("version"), str) else ""
        identity = (ctype, cname, cver)
        if identity in seen_identities:
            raise ValueError(f"duplicate component entry: {cname}@{cver}")
        seen_identities.add(identity)

    edges = {}
    if "dependencies" in bom:
        deps = bom["dependencies"]
        if not isinstance(deps, list):
            raise ValueError("dependencies must be a list")
        seen_dep_refs: set[str] = set()
        for idx, dep in enumerate(deps):
            if not isinstance(dep, dict):
                raise ValueError(f"dependencies[{idx}] must be an object")
            ref = _nonempty_text(dep.get("ref"), f"dependencies[{idx}].ref")
            if ref not in bom_refs:
                raise ValueError(f"dependencies[{idx}].ref {ref!r} does not match any bom-ref")
            if ref in seen_dep_refs:
                raise ValueError(f"duplicate dependency graph node {ref!r}")
            seen_dep_refs.add(ref)
            depends_on = dep.get("dependsOn", [])
            if not isinstance(depends_on, list):
                raise ValueError(f"dependencies[{idx}].dependsOn must be a list")
            edges[ref] = set()
            for target in depends_on:
                tref = _nonempty_text(target, f"dependencies[{idx}].dependsOn[]")
                if tref in edges[ref] or tref == ref:
                    raise ValueError("repeated or self-referencing dependency")
                edges[ref].add(tref)
                if tref not in bom_refs:
                    raise ValueError(f"dependencies[{idx}] references unknown bom-ref {tref!r}")

    if "compositions" in bom:
        comps = bom["compositions"]
        if not isinstance(comps, list):
            raise ValueError("compositions must be a list")
        for idx, entry in enumerate(comps):
            if (not isinstance(entry, dict) or not isinstance(entry.get("aggregate"), str)
                    or entry["aggregate"] not in VALID_AGGREGATES):
                raise ValueError(f"compositions[{idx}] has invalid aggregate value")

    subject_sha256 = _sha256_of(subject)
    if expected_name is not None and subject_name != expected_name:
        raise ValueError(f"expected subject name {expected_name!r}, found {subject_name!r}")
    if expected_sha256 is not None:
        if not (len(expected_sha256) == 64 and HEX_RE.fullmatch(expected_sha256)):
            raise ValueError("expected_sha256 must be 64 lowercase hex characters")
        if subject_sha256 != expected_sha256:
            raise ValueError("subject SHA-256 does not match expected digest")

    if mode == "service":
        if subject_type != "application":
            raise ValueError("service SBOM subject must have type 'application'")
        if subject_sha256 is None:
            raise ValueError("service SBOM subject must carry a unique SHA-256 hash")
        if not isinstance(subject.get("version"), str) or not subject["version"].strip():
            raise ValueError("service SBOM subject must carry a non-empty version")
    elif mode == "container":
        if subject_type != "container":
            raise ValueError("container SBOM subject must have type 'container'")
        if subject_sha256 is None:
            raise ValueError("container SBOM subject must carry a unique SHA-256 manifest digest")
        subject_props = _validate_properties(subject.get("properties", []), "metadata.component")
        base_images = subject_props.get("tatarusgate:base-image", [])
        if len(base_images) != 1 or not DIGEST_IMAGE_RE.fullmatch(base_images[0]):
            raise ValueError("container SBOM must declare exactly one digest-pinned tatarusgate:base-image")
        apps = [c for c in components if c.get("type") == "application"]
        if (len(apps) != 1 or apps[0]["name"] != subject_name
                or _sha256_of(apps[0]) is None or apps[0].get("version") != subject.get("version")):
            raise ValueError("container SBOM must include its unique application and SHA-256")
        deb_names = set()
        for comp in components:
            if not comp.get("purl", "").startswith("pkg:deb/debian/"):
                continue
            prefix = "pkg:deb/debian/" + quote(comp["name"], safe="") + "@" + quote(comp.get("version", ""), safe="")
            if (comp["type"] != "library" or not comp.get("version") or comp["name"] in deb_names
                    or comp["purl"] not in {prefix + "?arch=amd64", prefix + "?arch=all"}):
                raise ValueError("Debian package identity differs from its purl")
            deb_names.add(comp["name"])
        missing_deb = sorted(set(required_deb) - deb_names)
        if missing_deb:
            raise ValueError(f"container SBOM missing required Debian runtime packages: {', '.join(missing_deb)}")
    elif mode != "generic":
        raise ValueError(f"unknown validation mode: {mode!r}")

    if mode in ("service", "container"):
        locked_registry, locked_workspace = (
            _load_cargo_lock(cargo_lock) if cargo_lock is not None else (None, None)
        )
        for idx, comp in enumerate(components):
            purl = comp.get("purl", "")
            if mode == "container" and (comp["type"] == "application" or purl.startswith("pkg:deb/debian/")):
                continue
            if comp["type"] != "library":
                raise ValueError("expected a Cargo library")
            props = _validate_properties(comp.get("properties", []), f"components[{idx}]")
            if props.get("tatarus:cargo:workspace") == ["true"]:
                if "purl" in comp or "hashes" in comp:
                    raise ValueError("workspace component must not carry registry purl or hashes")
                if comp.get("bom-ref") != f"workspace:{comp['name']}@{comp.get('version', '')}":
                    raise ValueError("invalid workspace component identity")
                if locked_workspace is not None:
                    key = (comp["name"], comp.get("version", ""))
                    if key not in locked_workspace or (locked_registry is not None and key in locked_registry):
                        raise ValueError(
                            f"workspace crate {key[0]}@{key[1]} is not a workspace member in Cargo.lock"
                        )
                continue
            if "tatarus:cargo:workspace" in props:
                raise ValueError("invalid tatarus:cargo:workspace property")
            if purl != f"pkg:cargo/{comp['name']}@{comp.get('version', '')}":
                raise ValueError("registry crate purl differs from package identity")
            digest = _sha256_of(comp)
            if digest is None:
                raise ValueError(f"registry crate {comp['name']} missing SHA-256 checksum")
            license_props = (
                props.get("tatarus:cargo:license", [])
                + props.get("tatarus:cargo:license-file", [])
            )
            has_license = "licenses" in comp or any(
                isinstance(val, str) and bool(val.strip()) and val.isprintable()
                for val in license_props
            )
            if require_license and not has_license:
                raise ValueError(f"registry crate {comp['name']} missing license declaration")
            if locked_registry is not None:
                key = (comp["name"], comp.get("version", ""))
                if locked_registry.get(key) != digest:
                    raise ValueError(f"registry crate {key[0]}@{key[1]} checksum disagrees with Cargo.lock")
        if len(bom_refs) != len(components) + 1 or subject.get("bom-ref") not in edges:
            raise ValueError("release inventory needs a bom-ref for every component and a subject dependency graph")
        pending = [subject["bom-ref"]]
        reached = set()
        while pending:
            ref = pending.pop()
            if ref not in reached:
                reached.add(ref)
                pending.extend(edges.get(ref, ()))
        if reached != bom_refs:
            raise ValueError("inventory includes components unreachable from the subject")
        if any(not c.get("version") for c in (subject, *components)):
            raise ValueError("release inventory needs versioned components")

    return {
        "valid": True,
        "mode": mode,
        "spec_version": spec,
        "subject_type": subject_type,
        "subject_name": subject_name,
        "subject_sha256": subject_sha256,
        "component_count": len(components),
        "has_dependency_graph": "dependencies" in bom,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sbom", type=Path, help="Path to CycloneDX JSON file")
    parser.add_argument("--mode", choices=("generic", "service", "container"), default="generic")
    parser.add_argument("--expected-name")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--cargo-lock", type=Path)
    parser.add_argument("--require-deb", default="libc6,libgcc-s1")
    parser.add_argument("--require-licenses", action="store_true")
    args = parser.parse_args(argv)
    try:
        bom, file_sha256 = load_sbom(args.sbom)
        required_deb = tuple(p.strip() for p in args.require_deb.split(",") if p.strip())
        summary = validate_bom(
            bom,
            mode=args.mode,
            expected_name=args.expected_name,
            expected_sha256=args.expected_sha256,
            cargo_lock=args.cargo_lock,
            required_deb=required_deb,
            require_license=args.require_licenses,
        )
        summary["file_sha256"] = file_sha256
    except (OSError, ValueError) as error:
        print(f"CycloneDX validation refused: {error}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

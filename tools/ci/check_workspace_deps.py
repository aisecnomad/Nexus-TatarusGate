#!/usr/bin/env python3
"""Fail unless the Rust workspace manifests obey docs/how-to/add-a-dependency.md.

Rules enforced over the root Cargo.toml and every workspace member manifest:
1. Every third-party entry in `[workspace.dependencies]` pins an exact version
   (`=X.Y.Z`, optional pre-release/build suffix), sets `default-features = false`,
   and comes from crates.io (no `git`, no non-crates.io `registry`).
2. Every third-party dependency in every member crate (`dependencies`,
   `dev-dependencies`, `build-dependencies`, and `[target.*.*]` tables) inherits
   from the workspace (`workspace = true`) and never adds `features`,
   `default-features`, `version`, `git`, or `registry`.

Standard library only (`tomllib`, Python 3.11+).
"""

from __future__ import annotations

import glob
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

EXACT_VERSION_RE = re.compile(r"^=[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
# Two reviewed member-level feature exceptions documented in docs/how-to/add-a-dependency.md (rule 1).
# Any other member-level `features` addition is rejected.
ALLOWED_MEMBER_FEATURES: dict[tuple[str, str, str], list[str]] = {
    ("crates/tatarus-idp-events/Cargo.toml", "dependencies", "serde_json"): ["raw_value"],
    ("crates/tatarus-revocation-api/Cargo.toml", "dependencies", "http-body-util"): ["channel"],
}


def _member_manifests(root: Path, workspace_cfg: dict[str, Any]) -> list[Path]:
    patterns = workspace_cfg.get("members", [])
    excludes = set()
    for pat in workspace_cfg.get("exclude", []):
        for hit in glob.glob(str(root / pat)):
            excludes.add(Path(hit).resolve())

    manifests: list[Path] = []
    seen: set[Path] = set()
    for pat in patterns:
        for hit in sorted(glob.glob(str(root / pat))):
            member_dir = Path(hit).resolve()
            if member_dir in excludes:
                continue
            manifest = member_dir / "Cargo.toml"
            if manifest.is_file() and manifest not in seen:
                seen.add(manifest)
                manifests.append(manifest)
    return manifests


def _iter_dep_tables(doc: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    tables: list[tuple[str, dict[str, Any]]] = []
    for section in DEP_SECTIONS:
        table = doc.get(section)
        if isinstance(table, dict):
            tables.append((section, table))
    target = doc.get("target")
    if isinstance(target, dict):
        for cfg_name, cfg_table in target.items():
            if not isinstance(cfg_table, dict):
                continue
            for section in DEP_SECTIONS:
                table = cfg_table.get(section)
                if isinstance(table, dict):
                    tables.append((f"target.{cfg_name}.{section}", table))
    return tables


def check_workspace(root: Path) -> list[str]:
    """Return a list of policy violations for the Rust workspace at `root`."""
    errors: list[str] = []
    root_manifest = root / "Cargo.toml"
    if not root_manifest.is_file():
        return [f"{root_manifest}: missing root Cargo.toml"]

    try:
        root_doc = tomllib.loads(root_manifest.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        return [f"{root_manifest}: invalid TOML: {exc}"]

    workspace = root_doc.get("workspace")
    if not isinstance(workspace, dict):
        return [f"{root_manifest}: missing [workspace] table"]

    ws_deps = workspace.get("dependencies", {})
    if not isinstance(ws_deps, dict):
        return [f"{root_manifest}: [workspace.dependencies] must be a table"]

    if "patch" in root_doc:
        errors.append("Cargo.toml:[patch] overrides are forbidden by workspace dependency policy")
    if "replace" in root_doc:
        errors.append("Cargo.toml:[replace] overrides are forbidden by workspace dependency policy")

    manifests = _member_manifests(root, workspace)
    member_dirs = {m.parent.resolve() for m in manifests}
    third_party_ws_deps: set[str] = set()

    # 1. Validate [workspace.dependencies].
    for name, spec in sorted(ws_deps.items()):
        if isinstance(spec, str):
            errors.append(
                f"Cargo.toml:[workspace.dependencies].{name}: shorthand version `{spec}` must be an inline table with exact `=x.y.z` pin and `default-features = false`"
            )
            continue
        if not isinstance(spec, dict):
            errors.append(f"Cargo.toml:[workspace.dependencies].{name}: invalid dependency spec")
            continue
        if "path" in spec:
            # Internal workspace crate must resolve strictly to a declared workspace member
            # and must not carry git/registry/default-features bypass keys.
            raw_path = spec.get("path")
            if not isinstance(raw_path, str):
                errors.append(f"Cargo.toml:[workspace.dependencies].{name}: `path` must be a string")
            else:
                resolved = (root / raw_path).resolve()
                if resolved not in member_dirs:
                    errors.append(
                        f"Cargo.toml:[workspace.dependencies].{name}: path `{raw_path}` is not a declared workspace member"
                    )
            for forbidden in ("git", "registry", "default-features", "default_features", "features"):
                if forbidden in spec:
                    errors.append(
                        f"Cargo.toml:[workspace.dependencies].{name}: internal path dependency must not set `{forbidden}`"
                    )
            continue
        third_party_ws_deps.add(name)
        if "git" in spec:
            errors.append(f"Cargo.toml:[workspace.dependencies].{name}: git dependencies are forbidden")
        if "registry" in spec:
            errors.append(
                f"Cargo.toml:[workspace.dependencies].{name}: custom registry `{spec['registry']}` is forbidden"
            )
        if "default_features" in spec:
            errors.append(
                f"Cargo.toml:[workspace.dependencies].{name}: legacy `default_features` key is forbidden; use `default-features = false`"
            )
        version = spec.get("version")
        if not isinstance(version, str) or not EXACT_VERSION_RE.match(version):
            errors.append(
                f"Cargo.toml:[workspace.dependencies].{name}: version `{version}` must be an exact `=x.y.z` pin"
            )
        if spec.get("default-features") is not False:
            errors.append(
                f"Cargo.toml:[workspace.dependencies].{name}: third-party dependency must set `default-features = false`"
            )

    # 2. Validate every workspace member Cargo.toml.
    if not manifests:
        errors.append("Cargo.toml: no workspace member manifests matched [workspace].members")
        return errors

    for manifest in manifests:
        rel = manifest.relative_to(root.resolve())
        try:
            doc = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{rel}: invalid TOML: {exc}")
            continue

        for section, table in _iter_dep_tables(doc):
            for name, spec in sorted(table.items()):
                loc = f"{rel}:[{section}].{name}"
                if isinstance(spec, str):
                    errors.append(
                        f"{loc}: third-party dependency must inherit `workspace = true` rather than declaring `{spec}`"
                    )
                    continue
                if not isinstance(spec, dict):
                    errors.append(f"{loc}: invalid dependency spec")
                    continue
                if "path" in spec:
                    raw_path = spec.get("path")
                    if not isinstance(raw_path, str):
                        errors.append(f"{loc}: `path` must be a string")
                    else:
                        resolved = (manifest.parent / raw_path).resolve()
                        if resolved not in member_dirs:
                            errors.append(
                                f"{loc}: path `{raw_path}` is not a declared workspace member"
                            )
                    for forbidden in ("git", "registry", "features", "default-features", "default_features"):
                        if forbidden in spec:
                            errors.append(
                                f"{loc}: internal path dependency must not set `{forbidden}`"
                            )
                    continue
                if spec.get("workspace") is not True:
                    errors.append(
                        f"{loc}: third-party dependency must be declared once in [workspace.dependencies] and referenced with `workspace = true`"
                    )
                if "version" in spec:
                    errors.append(f"{loc}: member must not specify `version`; declare it in [workspace.dependencies]")
                if "git" in spec or "registry" in spec:
                    errors.append(f"{loc}: member must not specify `git` or `registry`")
                if "features" in spec:
                    allowed = ALLOWED_MEMBER_FEATURES.get((rel.as_posix(), section, name))
                    if allowed is None or spec["features"] != allowed:
                        errors.append(
                            f"{loc}: member must not add `features = {spec['features']!r}`; declare the single feature set in [workspace.dependencies]"
                        )
                if "default-features" in spec or "default_features" in spec:
                    errors.append(
                        f"{loc}: member must not override `default-features`/`default_features`; declare it in [workspace.dependencies]"
                    )
                if spec.get("workspace") is True and name not in ws_deps:
                    errors.append(f"{loc}: `workspace = true` references `{name}` which is missing from [workspace.dependencies]")

        # Reject member [features] entries that activate features on third-party workspace dependencies.
        features_table = doc.get("features")
        if isinstance(features_table, dict):
            for feat_name, entries in sorted(features_table.items()):
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    if not isinstance(entry, str) or "/" not in entry:
                        continue
                    dep_part = entry.split("/", 1)[0].rstrip("?")
                    dep_part = dep_part.removeprefix("dep:")
                    if dep_part in third_party_ws_deps:
                        errors.append(
                            f"{rel}:[features].{feat_name}: must not activate third-party feature `{entry}`; declare features in [workspace.dependencies]"
                        )

    return errors


def main(argv: list[str]) -> int:
    root = Path(argv[1]).resolve() if len(argv) > 1 else Path.cwd().resolve()
    errors = check_workspace(root)
    for err in errors:
        print(f"error: {err}")
    if errors:
        print(f"workspace dependency policy check failed: {len(errors)} error(s)")
        return 1
    print("workspace dependency policy check passed: exact pins, single declaration, no member-level features")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

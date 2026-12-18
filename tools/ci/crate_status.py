#!/usr/bin/env python3
"""Say which workspace crates a shipped binary links, and keep the page that says so current.

A crate in this workspace is one of two things. It is linked: it builds a binary, or a
crate that builds a binary depends on it through `[dependencies]` or
`[build-dependencies]` (target tables included). Or it is library-only: it compiles and
its tests run, but no binary in this repository contains its code, so no control it
implements is in force in anything this repository ships.

A reader of the crate list cannot tell the two apart, and a library-only crate named
after a control reads as that control being in place. docs/kernel/crate-status.md is
the list. This tool writes it (`--write`) and fails when it is out of date (`--check`,
the default), so that a crate cannot move from one group to the other without the page
changing in the same commit.

What the tool cannot see: whether a linked crate's code is reached at run time. A
linked crate behind a configuration switch that is off is listed as linked. Optional
dependencies are counted as linked for the same reason, so the page can overstate what
is in force and never understates it.

A `[[bin]]` counts only when a default `cargo build` would build it. `required-features`
that the package's default feature set does not enable (directly, or through another
default feature) keep that target out: `cargo build --workspace` does not produce it,
so it is not a binary this repository ships. A required feature the default set turns
on still counts.

Standard library only (`tomllib`, Python 3.11+). No cargo, so it runs in any CI job.
"""

from __future__ import annotations

import argparse
import glob
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PAGE = Path("docs/kernel/crate-status.md")
# Sections whose crates end up in the artifact. `dev-dependencies` are left out on
# purpose: a crate that only a test links is not shipped.
LINK_SECTIONS = ("dependencies", "build-dependencies")


class CrateStatusError(Exception):
    """A manifest the tool cannot read as it expects. Never a pass."""


def _load(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as err:
        raise CrateStatusError(f"{path}: {err}") from err


def _member_dirs(root: Path, workspace: dict[str, Any]) -> list[Path]:
    excluded = {
        Path(hit).resolve()
        for pattern in workspace.get("exclude", [])
        for hit in glob.glob(str(root / pattern))
    }
    found: list[Path] = []
    for pattern in workspace.get("members", []):
        for hit in sorted(glob.glob(str(root / pattern))):
            member = Path(hit).resolve()
            if member not in excluded and (member / "Cargo.toml").is_file() and member not in found:
                found.append(member)
    return found


def _link_tables(doc: dict[str, Any]) -> list[dict[str, Any]]:
    tables = [doc[s] for s in LINK_SECTIONS if isinstance(doc.get(s), dict)]
    targets = doc.get("target")
    if isinstance(targets, dict):
        for target in targets.values():
            if isinstance(target, dict):
                tables.extend(target[s] for s in LINK_SECTIONS if isinstance(target.get(s), dict))
    return tables


def _package_of(key: str, spec: Any, workspace_deps: dict[str, Any]) -> str:
    """The package a dependency entry names: its `package` rename if it has one, else its key."""
    if isinstance(spec, dict):
        if isinstance(spec.get("package"), str):
            return spec["package"]
        if spec.get("workspace") is True:
            inherited = workspace_deps.get(key)
            if isinstance(inherited, dict) and isinstance(inherited.get("package"), str):
                return inherited["package"]
    return key


def _default_features(doc: dict[str, Any]) -> set[str]:
    """Feature names a default `cargo build` enables on this package.

    `default` is always on. Only same-package feature names count: `dep:name`,
    `crate/feature` and `crate?/feature` activate dependencies, not a feature
    `required-features` can name.
    """
    enabled = {"default"}
    features = doc.get("features")
    if not isinstance(features, dict):
        return enabled
    stack = ["default"]
    while stack:
        spec = features.get(stack.pop(), [])
        if not isinstance(spec, list):
            continue
        for item in spec:
            if not isinstance(item, str) or not item:
                continue
            if item.startswith("dep:") or "/" in item or "?" in item:
                continue
            if item not in enabled:
                enabled.add(item)
                stack.append(item)
    return enabled


def _ships_by_default(entry: dict[str, Any], enabled: set[str]) -> bool:
    """True when cargo would build this target without `--features`."""
    required = entry.get("required-features")
    if not isinstance(required, list) or not required:
        return True
    return all(isinstance(feature, str) and feature in enabled for feature in required)


def _binaries(member: Path, doc: dict[str, Any], name: str) -> list[str]:
    """What a default build ships: binaries whose features are on, `src/main.rs`, `src/bin/*`, and a loadable library.

    A `[[bin]]` whose `required-features` the default set does not enable is
    omitted, and that name is withheld from autodiscovery so `src/bin/<name>.rs`
    is not counted in its place.
    """
    names: set[str] = set()
    declared_paths: set[str] = set()
    withheld: set[str] = set()
    enabled = _default_features(doc)
    for entry in doc.get("bin", []):
        if not isinstance(entry, dict):
            continue
        bin_name = entry.get("name")
        path = entry.get("path")
        if isinstance(path, str):
            declared_paths.add(Path(path).as_posix())
        if not isinstance(bin_name, str):
            continue
        if _ships_by_default(entry, enabled):
            names.add(bin_name)
        else:
            withheld.add(bin_name)
    # A library built to be loaded by another program ships as much as a binary does.
    crate_types = doc.get("lib", {}).get("crate-type", [])
    if any(kind in ("cdylib", "staticlib") for kind in crate_types):
        names.add(f"lib{name} ({'/'.join(k for k in crate_types if k in ('cdylib', 'staticlib'))})")
    package = doc.get("package", {})
    if package.get("autobins", True) is not False:
        # `src/main.rs` named by a `[[bin]]` is that binary, not a second one.
        if (
            (member / "src" / "main.rs").is_file()
            and "src/main.rs" not in declared_paths
            and name not in withheld
        ):
            names.add(name)
        bin_dir = member / "src" / "bin"
        if bin_dir.is_dir():
            for child in sorted(bin_dir.iterdir()):
                if child.stem in withheld:
                    continue
                if child.suffix == ".rs" or (child / "main.rs").is_file():
                    names.add(child.stem)
    return sorted(names)


def survey(root: Path) -> dict[str, dict[str, Any]]:
    """Every workspace crate: its binaries, the workspace crates it links, and which binaries link it."""
    top = _load(root / "Cargo.toml")
    workspace = top.get("workspace")
    if not isinstance(workspace, dict):
        raise CrateStatusError(f"{root / 'Cargo.toml'}: no [workspace] table")
    workspace_deps = workspace.get("dependencies", {})

    crates: dict[str, dict[str, Any]] = {}
    raw_links: dict[str, set[str]] = {}
    for member in _member_dirs(root, workspace):
        doc = _load(member / "Cargo.toml")
        name = doc.get("package", {}).get("name")
        if not isinstance(name, str):
            raise CrateStatusError(f"{member / 'Cargo.toml'}: no package name")
        if name in crates:
            raise CrateStatusError(f"two workspace members are named {name}")
        crates[name] = {
            "path": member.relative_to(root.resolve()).as_posix(),
            "binaries": _binaries(member, doc, name),
            "linked_by": [],
        }
        raw_links[name] = {
            _package_of(key, spec, workspace_deps) for table in _link_tables(doc) for key, spec in table.items()
        }
    if not crates:
        raise CrateStatusError("the workspace has no members")

    links = {name: sorted(deps & crates.keys()) for name, deps in raw_links.items()}
    for name, info in crates.items():
        if not info["binaries"]:
            continue
        seen = {name}
        stack = [name]
        while stack:
            for dep in links[stack.pop()]:
                if dep not in seen:
                    seen.add(dep)
                    stack.append(dep)
        for reached in seen:
            crates[reached]["linked_by"].extend(info["binaries"])
    for info in crates.values():
        info["linked_by"].sort()
    return crates


def render(crates: dict[str, dict[str, Any]]) -> str:
    linked = {n: c for n, c in crates.items() if c["linked_by"]}
    library_only = {n: c for n, c in crates.items() if not c["linked_by"]}
    binaries = sorted({b for c in crates.values() for b in c["binaries"]})
    lines = [
        "# Crate status: what a shipped binary links",
        "",
        "<!-- Generated by tools/ci/crate_status.py --write. Do not edit by hand:",
        "     tools/ci/tests/test_crate_status.py fails when this page is out of date. -->",
        "",
        f"The workspace has {len(crates)} crates and builds {len(binaries)} binaries. "
        f"{len(linked)} crates are linked into at least one binary. "
        f"{len(library_only)} are library-only: they compile and their tests run, "
        "but no binary in this repository contains their code.",
        "",
        "**A library-only crate enforces nothing in a deployment built from this repository.** "
        "Read a claim about a control in one of them as a claim about tested library code, "
        "not about a running system. A host that links the crate itself is outside what this page can see.",
        "",
        "Linked is a build-time fact, taken from `[dependencies]` and `[build-dependencies]` "
        "(optional ones included). It does not say the code is reached at run time: "
        "a linked crate behind a switch that is off is still listed as linked.",
        "",
        "## Library-only crates",
        "",
        "| Crate | Path |",
        "|---|---|",
    ]
    lines.extend(f"| `{name}` | `{info['path']}` |" for name, info in sorted(library_only.items()))
    lines.extend(["", "## Linked crates", "", "| Crate | Binaries that link it |", "|---|---|"])
    for name, info in sorted(linked.items()):
        lines.append(f"| `{name}` | {', '.join(f'`{b}`' for b in info['linked_by'])} |")
    lines.extend(
        [
            "",
            "## Keeping this page current",
            "",
            "```sh",
            "python3 tools/ci/crate_status.py --write   # after adding a crate or a dependency between crates",
            "python3 tools/ci/crate_status.py           # what CI checks",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help=f"rewrite {PAGE}")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        wanted = render(survey(args.root))
    except CrateStatusError as err:
        print(f"crate_status: {err}", file=sys.stderr)
        return 2
    page = args.root / PAGE
    if args.write:
        page.write_text(wanted, encoding="utf-8")
        print(f"wrote {PAGE}")
        return 0
    try:
        current = page.read_text(encoding="utf-8")
    except OSError as err:
        print(f"crate_status: {page}: {err}", file=sys.stderr)
        return 2
    if current != wanted:
        print(f"crate_status: {PAGE} is out of date; run tools/ci/crate_status.py --write", file=sys.stderr)
        return 1
    print(f"ok: {PAGE} is current")
    return 0


if __name__ == "__main__":
    sys.exit(main())

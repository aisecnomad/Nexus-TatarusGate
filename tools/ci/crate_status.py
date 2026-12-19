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

The page is one click away from the code, which is one click too many for someone
reading a crate's own documentation. So each library-only crate also says it of
itself: its crate documentation in `src/lib.rs` ends with a "Status: library-only"
section, which rustdoc renders. The tool writes and removes that section with the page
and fails when a library-only crate lacks it or a linked crate still carries it.

That is still a fact someone has to look up. The boundary is also written where the
build reads it, so that nothing crosses it by accident:

- Every crate has a tier. `shipped`: a binary links it; these crates are the trusted
  computing base of what this repository builds. `test-support`: no binary links it, and
  the tests of a shipped crate do. `experimental`: neither.
- A crate outside the trusted computing base declares its tier in its own manifest:
  `[package.metadata.tatarus]` with `tier = "experimental"` or `tier = "test-support"`.
  A shipped crate declares nothing.
- A binary may not link a crate that declares a tier. This is the one thing `--write`
  does not put right: it fails and names the binary, and the crate is promoted by
  deleting its declaration by hand, in a change a reviewer sees. Every other difference
  (a new crate that nothing links, a crate that nothing links any more, a crate whose
  tier moved between the two declared ones) `--write` writes.
- `default-members` in the root manifest lists the shipped crates and nothing else, so
  a plain `cargo build` or `cargo test` covers the trusted computing base and the rest
  takes `--workspace` or `-p`. CI names its packages or passes `--workspace` everywhere.
- docs/kernel/trusted-computing-base.json is the same list for a program: each binary
  with the workspace crates in it, and each crate with its tier.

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
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PAGE = Path("docs/kernel/crate-status.md")
MANIFEST = Path("docs/kernel/trusted-computing-base.json")
SHIPPED = "shipped"
TEST_SUPPORT = "test-support"
EXPERIMENTAL = "experimental"
# The tiers a crate declares. A shipped crate declares nothing.
DECLARED_TIERS = (EXPERIMENTAL, TEST_SUPPORT)
TIER_TABLE = "[package.metadata.tatarus]"
# The declaration exactly as this tool writes it, which is the only form it rewrites.
_TIER_BLOCK = re.compile(
    r"(?:\A|\n)\n?" + re.escape(TIER_TABLE) + r'\ntier = "(?:' + "|".join(DECLARED_TIERS) + r')"\n'
)
DEFAULT_MEMBERS_COMMENT = (
    "# The crates a shipped binary links: the trusted computing base. A plain `cargo build`",
    "# or `cargo test` covers these; the crates outside it take `--workspace` or `-p`.",
    "# Written and checked by tools/ci/crate_status.py.",
)
_DEFAULT_MEMBERS_BLOCK = re.compile(r"(?:^#[^\n]*\n)*^default-members = \[[^\]]*\]\n", re.MULTILINE)
_MEMBERS_LINE = re.compile(r"^members = \[[^\]]*\]\n", re.MULTILINE)
# Sections whose crates end up in the artifact. `dev-dependencies` are left out on
# purpose: a crate that only a test links is not shipped.
LINK_SECTIONS = ("dependencies", "build-dependencies")


# The section a library-only crate's documentation ends with. The first line is
# what is looked for; the rest is written with it and removed with it.
STATUS_SECTION = (
    "//! # Status: library-only",
    "//!",
    "//! No binary in this repository links this crate, so nothing it implements is in",
    "//! force in a deployment built from this repository. See",
    "//! `docs/kernel/crate-status.md`.",
)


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


def _test_tables(doc: dict[str, Any]) -> list[dict[str, Any]]:
    tables = [doc["dev-dependencies"]] if isinstance(doc.get("dev-dependencies"), dict) else []
    targets = doc.get("target")
    if isinstance(targets, dict):
        for target in targets.values():
            if isinstance(target, dict) and isinstance(target.get("dev-dependencies"), dict):
                tables.append(target["dev-dependencies"])
    return tables


def _declared_tier(manifest: Path, doc: dict[str, Any]) -> str | None:
    """The tier a crate declares in `[package.metadata.tatarus]`, or None."""
    metadata = doc.get("package", {}).get("metadata", {})
    table = metadata.get("tatarus") if isinstance(metadata, dict) else None
    if table is None:
        return None
    tier = table.get("tier") if isinstance(table, dict) else None
    if tier not in DECLARED_TIERS:
        raise CrateStatusError(
            f"{manifest}: {TIER_TABLE} must set tier to one of {', '.join(DECLARED_TIERS)}; "
            "a shipped crate has no such table"
        )
    return tier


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
    raw_test_links: dict[str, set[str]] = {}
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
            "declared": _declared_tier(member / "Cargo.toml", doc),
        }
        raw_links[name] = {
            _package_of(key, spec, workspace_deps) for table in _link_tables(doc) for key, spec in table.items()
        }
        raw_test_links[name] = {
            _package_of(key, spec, workspace_deps) for table in _test_tables(doc) for key, spec in table.items()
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

    # What the tests of a shipped crate link, and what that links in turn.
    test_support: set[str] = set()
    stack = sorted(
        {dep for name, deps in raw_test_links.items() if crates[name]["linked_by"] for dep in deps & crates.keys()}
    )
    while stack:
        name = stack.pop()
        if name in test_support:
            continue
        test_support.add(name)
        stack.extend(links[name])
    for name, info in crates.items():
        if info["linked_by"]:
            info["tier"] = SHIPPED
        elif name in test_support:
            info["tier"] = TEST_SUPPORT
        else:
            info["tier"] = EXPERIMENTAL
    return crates


def default_members(root: Path) -> list[str] | None:
    """`default-members` of the root manifest as written, or None when it has none."""
    members = _load(root / "Cargo.toml").get("workspace", {}).get("default-members")
    if members is None:
        return None
    if not isinstance(members, list) or not all(isinstance(member, str) for member in members):
        raise CrateStatusError(f"{root / 'Cargo.toml'}: default-members is not a list of paths")
    return members


def shipped_paths(crates: dict[str, dict[str, Any]]) -> list[str]:
    return sorted(info["path"] for info in crates.values() if info["tier"] == SHIPPED)


def with_default_members(text: str, paths: list[str]) -> str:
    """The root manifest with `default-members` set to `paths`, after `members`."""
    block = "\n".join(
        [*DEFAULT_MEMBERS_COMMENT, "default-members = [", *(f'    "{path}",' for path in paths), "]", ""]
    )
    if _DEFAULT_MEMBERS_BLOCK.search(text):
        return _DEFAULT_MEMBERS_BLOCK.sub(lambda _: block, text, count=1)
    after = _MEMBERS_LINE.search(text)
    if after is None:
        raise CrateStatusError("the root manifest has no `members = [...]` line to write default-members after")
    return text[: after.end()] + block + text[after.end() :]


def with_declared_tier(text: str, tier: str) -> str:
    """A crate manifest that declares `tier`, or declares nothing when it is shipped.

    Only the declaration this tool writes is rewritten. One written another way (an
    inline table, a dotted key, more keys in the table) is left for a person."""
    without = _TIER_BLOCK.sub(lambda found: "\n" if found.group(0).startswith("\n") else "", text, count=1)
    # Asked of the manifest as TOML reads it, so that no spelling of the table hides.
    if _tatarus_metadata(without) is not None:
        raise CrateStatusError(
            f"the tier is declared in a form this tool does not rewrite; write it as\n{TIER_TABLE}\ntier = \"...\""
        )
    if tier == SHIPPED:
        return without
    written = without.rstrip("\n") + f'\n\n{TIER_TABLE}\ntier = "{tier}"\n'
    if _tatarus_metadata(written) != {"tier": tier}:
        raise CrateStatusError("the manifest does not read back with the tier that was written")
    return written


def _tatarus_metadata(text: str) -> Any:
    """`package.metadata.tatarus` of a manifest given as text, or None."""
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise CrateStatusError(f"not a manifest: {err}") from err
    metadata = doc.get("package", {}).get("metadata", {}) if isinstance(doc.get("package"), dict) else {}
    return metadata.get("tatarus") if isinstance(metadata, dict) else None


def tier_problems(root: Path, crates: dict[str, dict[str, Any]]) -> tuple[list[str], dict[Path, str]]:
    """What is wrong with the declared tiers: the crossings of the boundary, which only
    a person puts right, and the manifests `--write` would rewrite, with their text."""
    crossings: list[str] = []
    rewrites: dict[Path, str] = {}
    for name, info in sorted(crates.items()):
        declared, tier = info["declared"], info["tier"]
        if (declared or SHIPPED) == tier:
            continue
        manifest = root / info["path"] / "Cargo.toml"
        if tier == SHIPPED:
            crossings.append(
                f"{manifest.relative_to(root)}: `{name}` declares tier \"{declared}\" and is linked by "
                f"{', '.join(info['linked_by'])}. A binary may not link a crate outside the trusted "
                "computing base. To promote the crate, delete its tier declaration by hand in a change "
                "that says why; to keep it out, remove the dependency"
            )
            continue
        try:
            current = manifest.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as err:
            raise CrateStatusError(f"{manifest}: {err}") from err
        try:
            rewrites[manifest] = with_declared_tier(current, tier)
        except CrateStatusError as err:
            raise CrateStatusError(f"{manifest}: {err}") from err
    return crossings, rewrites


def manifest_json(crates: dict[str, dict[str, Any]]) -> str:
    """The trusted computing base for a program: binaries with their crates, crates with their tiers."""
    binaries: dict[str, list[str]] = {}
    for name, info in sorted(crates.items()):
        for binary in info["linked_by"]:
            binaries.setdefault(binary, []).append(name)
    record = {
        "schema": "tatarus.trusted-computing-base.v1",
        "generated_by": "tools/ci/crate_status.py --write",
        "note": (
            "Workspace crates only. A crate is in a binary when the binary's package depends on it "
            "through [dependencies] or [build-dependencies], optional ones included. Third-party "
            "crates are in the SBOM, not here."
        ),
        "binaries": dict(sorted(binaries.items())),
        "crates": {
            name: {"path": info["path"], "tier": info["tier"], "linked_by": info["linked_by"]}
            for name, info in sorted(crates.items())
        },
    }
    return json.dumps(record, indent=2) + "\n"


def render(crates: dict[str, dict[str, Any]]) -> str:
    linked = {n: c for n, c in crates.items() if c["linked_by"]}
    library_only = {n: c for n, c in crates.items() if not c["linked_by"]}
    experimental = sum(1 for c in library_only.values() if c["tier"] == EXPERIMENTAL)
    test_support = len(library_only) - experimental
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
        "not about a running system. A host that links the crate itself is outside what this page can see. "
        "Each of them says the same at the end of its own crate documentation, under "
        "\"Status: library-only\"; this tool writes that section and fails when it is missing.",
        "",
        "Linked is a build-time fact, taken from `[dependencies]` and `[build-dependencies]` "
        "(optional ones included). It does not say the code is reached at run time: "
        "a linked crate behind a switch that is off is still listed as linked.",
        "",
        "## The boundary",
        "",
        f"The {len(linked)} linked crates are the trusted computing base of what this repository builds: "
        "an audit of a deployment reads those and the third-party crates in the SBOM. "
        "Every crate has one of three tiers.",
        "",
        "| Tier | Crates | What it means |",
        "|---|---|---|",
        f"| `{SHIPPED}` | {len(linked)} | A binary links it. |",
        f"| `{TEST_SUPPORT}` | {test_support} | No binary links it. The tests of a shipped crate do. |",
        f"| `{EXPERIMENTAL}` | {experimental} | No binary links it and no test of a shipped crate does. |",
        "",
        "The boundary is written where the build reads it, and this tool checks each part:",
        "",
        f"- A crate outside the trusted computing base declares its tier in its own manifest, under `{TIER_TABLE}`. "
        "A shipped crate declares nothing.",
        "- **A binary may not link a crate that declares a tier.** The check fails and names the binary. "
        "The crate is promoted by deleting its declaration by hand, in a change a reviewer sees; "
        "`--write` does not do it.",
        "- `default-members` in the root `Cargo.toml` lists the shipped crates and nothing else. "
        "A plain `cargo build` or `cargo test` covers the trusted computing base; "
        "the other crates take `--workspace` or `-p`, which is how CI runs.",
        f"- [`{MANIFEST.name}`]({MANIFEST.name}) is this page for a program: "
        "each binary with the workspace crates in it, and each crate with its tier.",
        "",
        "## Library-only crates",
        "",
        "| Crate | Tier | Path |",
        "|---|---|---|",
    ]
    lines.extend(
        f"| `{name}` | `{info['tier']}` | `{info['path']}` |" for name, info in sorted(library_only.items())
    )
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


def has_status_section(text: str) -> bool:
    return STATUS_SECTION[0] in text.split("\n")


def with_status_section(text: str) -> str:
    """`text` with the status section at the end of the crate documentation: the
    first run of `//!` lines. A file with no crate documentation gets the section
    as its first lines, where it becomes that documentation."""
    if has_status_section(text):
        return text
    lines = text.split("\n")
    start = next((i for i, line in enumerate(lines) if line.startswith("//!")), None)
    if start is None:
        return "\n".join([*STATUS_SECTION, *lines])
    end = start
    while end < len(lines) and lines[end].startswith("//!"):
        end += 1
    return "\n".join([*lines[:end], "//!", *STATUS_SECTION, *lines[end:]])


def without_status_section(text: str) -> str:
    """`text` without the status section and the blank doc line written before it."""
    lines = text.split("\n")
    if STATUS_SECTION[0] not in lines:
        return text
    start = lines.index(STATUS_SECTION[0])
    end = start
    for expected in STATUS_SECTION:
        if end < len(lines) and lines[end] == expected:
            end += 1
    if start > 0 and lines[start - 1] == "//!":
        start -= 1
    return "\n".join([*lines[:start], *lines[end:]])


def wanted_source(text: str, library_only: bool) -> str:
    """A crate's `src/lib.rs` as its group requires it."""
    if not library_only:
        return without_status_section(text)
    # Written afresh, so a section whose wording has drifted is put right too.
    return with_status_section(without_status_section(text))


def status_sources(root: Path, crates: dict[str, dict[str, Any]]) -> dict[Path, tuple[str, str]]:
    """Each crate's `src/lib.rs` whose text differs from what its group requires:
    the path, with what is wrong with it and the text it should have."""
    stale: dict[Path, tuple[str, str]] = {}
    for name, info in sorted(crates.items()):
        source = root / info["path"] / "src" / "lib.rs"
        library_only = not info["linked_by"]
        if not source.is_file():
            if library_only:
                raise CrateStatusError(f"{source}: library-only crate `{name}` has no src/lib.rs")
            continue
        try:
            current = source.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as err:
            raise CrateStatusError(f"{source}: {err}") from err
        wanted = wanted_source(current, library_only)
        if wanted == current:
            continue
        if not library_only:
            problem = "is linked into a binary and still says it is library-only"
        elif has_status_section(current):
            problem = "has a status section that differs from the one this tool writes"
        else:
            problem = "is library-only and its crate documentation does not say so"
        stale[source] = (problem, wanted)
    return stale


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--write",
        action="store_true",
        help=f"rewrite {PAGE}, {MANIFEST}, default-members, the tier declarations and the status sections",
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    root_manifest = args.root / "Cargo.toml"
    try:
        crates = survey(args.root)
        crossings, tiers = tier_problems(args.root, crates)
        wanted = render(crates)
        wanted_json = manifest_json(crates)
        stale = status_sources(args.root, crates)
        members = default_members(args.root)
        wanted_members = shipped_paths(crates)
        wanted_root = None
        if members != wanted_members:
            wanted_root = with_default_members(root_manifest.read_text(encoding="utf-8"), wanted_members)
    except (CrateStatusError, OSError, UnicodeDecodeError) as err:
        print(f"crate_status: {err}", file=sys.stderr)
        return 2
    # A binary that links a crate outside the trusted computing base is never
    # written away: nothing is written until a person has decided.
    for crossing in crossings:
        print(f"crate_status: {crossing}", file=sys.stderr)
    if crossings:
        return 1
    page = args.root / PAGE
    manifest = args.root / MANIFEST
    if args.write:
        page.write_text(wanted, encoding="utf-8")
        print(f"wrote {PAGE}")
        manifest.write_text(wanted_json, encoding="utf-8")
        print(f"wrote {MANIFEST}")
        if wanted_root is not None:
            root_manifest.write_text(wanted_root, encoding="utf-8")
            print("wrote default-members in Cargo.toml")
        for path, text in [*tiers.items(), *((source, text) for source, (_, text) in stale.items())]:
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path.relative_to(args.root)}")
        # What was written is read again: a manifest this tool cannot rewrite into
        # the form it checks is an error here and not a pass later.
        try:
            again = survey(args.root)
            unsettled = tier_problems(args.root, again)[1] or default_members(args.root) != shipped_paths(again)
        except CrateStatusError as err:
            print(f"crate_status: {err}", file=sys.stderr)
            return 2
        if unsettled:
            print("crate_status: what was written does not read back as it should", file=sys.stderr)
            return 2
        return 0
    try:
        current = page.read_text(encoding="utf-8")
    except OSError as err:
        print(f"crate_status: {page}: {err}", file=sys.stderr)
        return 2
    try:
        current_json = manifest.read_text(encoding="utf-8")
    except OSError:
        current_json = None
    fix = "run tools/ci/crate_status.py --write"
    failed = False
    if current != wanted:
        print(f"crate_status: {PAGE} is out of date; {fix}", file=sys.stderr)
        failed = True
    if current_json != wanted_json:
        print(f"crate_status: {MANIFEST} is missing or out of date; {fix}", file=sys.stderr)
        failed = True
    if wanted_root is not None:
        print(
            "crate_status: default-members in Cargo.toml is not the list of shipped crates "
            f"({'absent' if members is None else f'{len(members)} listed'}, {len(wanted_members)} shipped); {fix}",
            file=sys.stderr,
        )
        failed = True
    for path in tiers:
        info = next(info for info in crates.values() if args.root / info["path"] / "Cargo.toml" == path)
        print(
            f"crate_status: {path.relative_to(args.root)} declares tier "
            f"{info['declared'] or 'none'} and the crate is {info['tier']}; {fix}",
            file=sys.stderr,
        )
        failed = True
    for source, (problem, _) in stale.items():
        print(f"crate_status: {source.relative_to(args.root)} {problem}; {fix}", file=sys.stderr)
        failed = True
    if failed:
        return 1
    print(
        f"ok: {PAGE} and {MANIFEST} are current, every crate outside the trusted computing base "
        "declares its tier and says so in its documentation, and default-members is the shipped crates"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

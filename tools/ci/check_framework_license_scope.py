"""Constrain approved MPL exceptions to isolated native framework CI.

Reads the pinned dependency-review action's *unfiltered* dependency-changes
output. An absent, truncated or malformed report fails closed. The action still
checks vulnerabilities and every other licence; this is an additional gate, not
a replacement. No network, third-party imports or execution of manifest text.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

MANIFEST = "sdk/python/framework_tests/requirements.txt"
MANIFEST_GRANTS = {
    MANIFEST: {"certifi", "meteorjson"},
    "sdk/python/adk_tests/requirements.txt": {"certifi"},
    "sdk/python/crewai_tests/requirements.txt": {"certifi", "tqdm"},
}
APPROVED = {
    "tqdm": (
        "4.70.1",
        "c293e525e6fef9c20e8728fd4612df02a0aa31bb5fe91ecd93e123b1b7bffa73",
    ),
    "certifi": (
        "2026.11.20",
        "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f",
    ),
    "meteorjson": (
        "3.13.0",
        "2cebda4463266ab9fa4cb7d6131412c4d3f3e99575a324b26e14648a8c7f196d",
    ),
}


def check_changes(raw: str) -> None:
    """Reject additions of an excepted package outside its exact grant."""
    if not raw or len(raw) > 1_048_576:
        raise ValueError("missing or oversized dependency change report")
    changes = json.loads(raw)
    if not isinstance(changes, list):
        raise ValueError("dependency change report is not a list")  # noqa: TRY004 -- invalid JSON document value
    for change in changes:
        if not isinstance(change, dict) or any(
            not isinstance(change.get(key), str)
            for key in (
                "change_type",
                "manifest",
                "ecosystem",
                "name",
                "version",
                "package_url",
            )
        ):
            raise ValueError("malformed dependency change")
        if change["change_type"] not in {"added", "removed"}:
            raise ValueError("unknown dependency change type")
        if change["change_type"] == "removed":
            continue
        name = re.sub(r"[-_.]+", "-", change["name"].lower())
        # Check names as well as PURLs: no alternate spelling or inconsistent
        # API metadata may evade the scope guard while matching the action.
        purl_name = change["package_url"].split("@", 1)[0]
        matches = [
            package
            for package in APPROVED
            if name == package or purl_name == f"pkg:pypi/{package}"
        ]
        for package in matches:
            version, _ = APPROVED[package]
            if (
                name != package
                or change["version"] != version
                or change["package_url"] != f"pkg:pypi/{package}@{version}"
                or change["ecosystem"] != "pip"
                or package not in MANIFEST_GRANTS.get(change["manifest"], set())
            ):
                raise ValueError("MPL exception used outside the approved CI grant")


def check_lock(root: Path) -> None:
    """Bind each manifest's grants to reviewed versions and wheel hashes."""
    for manifest, grants in MANIFEST_GRANTS.items():
        _check_manifest(root, manifest, grants)


def _check_manifest(root: Path, manifest: str, grants: set[str]) -> None:
    path = root / manifest
    if path.is_symlink() or not path.is_file():
        raise ValueError("framework lock must be a regular file")
    content = path.read_text(encoding="utf-8")
    found: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(
            r"([A-Za-z0-9_.-]+)==([^\s]+) --hash=sha256:([a-f0-9]{64})", line
        )
        if not match:
            raise ValueError(
                "framework lock contains an unpinned or indirect requirement"
            )
        name = re.sub(r"[-_.]+", "-", match[1].lower())
        if name in found:
            raise ValueError("duplicate framework dependency")
        found[name] = line
        if name in APPROVED and (
            name not in grants or (match[2], match[3]) != APPROVED[name]
        ):
            raise ValueError("MPL exception scope, version or wheel hash changed")
    if not grants <= found.keys():
        raise ValueError(
            "unused MPL exception; remove it with the corresponding dependency"
        )


def main() -> int:
    try:
        check_changes(os.environ.get("DEPENDENCY_CHANGES", ""))
        check_lock(Path(__file__).resolve().parents[2])
    except (ValueError, OSError, RecursionError):
        # Do not echo untrusted dependency metadata as workflow commands.
        print(
            "CI-only licence scope check failed; review the report and pinned manifest.",
            file=sys.stderr,
        )
        return 1
    print(
        "Exact-version MPL exceptions are confined to isolated framework CI manifests."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

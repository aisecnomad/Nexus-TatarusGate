#!/usr/bin/env python3
"""Fail unless every GitHub Actions workflow in this repository is pinned and least-privilege.

Rules (each failure names the file and line):

1. Every ``uses:`` of a remote action is pinned to a full 40-hex commit SHA.
   A tag or branch can be moved; a commit cannot. ``docker://`` images must
   carry a ``@sha256:`` digest. Local actions (``./``) are exempt.
   One reviewed exception: the SLSA reusable builders
   (``slsa-framework/slsa-github-generator/.github/workflows/*_slsa3.yml``)
   must be called by their release tag ``@vX.Y.Z``. The generator derives the
   builder id in the attestation from the ref it was called by and refuses or
   mislabels any other ref, so a SHA there breaks every verifier downstream.
   Integrity of that call rests on slsa-verifier checking the builder id
   against the pinned tag, and on the generator verifying its own binary.
   A branch or a SHA on a builder is an error; the tag must be ``vX.Y.Z``.
2. Every workflow declares a top-level ``permissions:`` block, so the default
   token is never the permissive repository default.
3. Every ``actions/checkout`` step sets ``persist-credentials: false``, so the
   token is not written into ``.git/config`` where later steps can read it.

A ``# vX.Y.Z`` comment after a pinned SHA is recommended so a reader can see
which release the SHA came from; its absence is reported as a warning only,
because the comment is documentation and the SHA is the control.

Standard library only: this script must run before anything is installed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

USES_RE = re.compile(r"""^(?P<indent>\s*)(?P<dash>-\s+)?uses:\s*["']?(?P<ref>[^\s"'#]+)["']?\s*(?P<comment>#.*)?$""")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SLSA_BUILDER_RE = re.compile(r"^slsa-framework/slsa-github-generator/\.github/workflows/[a-z0-9_]+_slsa3\.yml$")
RELEASE_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
TAG_COMMENT_RE = re.compile(r"#\s*v?\d+(\.\d+)*")
PERMISSIONS_RE = re.compile(r"^permissions:\s*(\S.*)?$")
STEP_START_RE = re.compile(r"^(\s*)-\s")


def workflow_files(root: Path) -> list[Path]:
    directory = root / ".github" / "workflows"
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.suffix in {".yml", ".yaml"} and p.is_file())


def step_block(lines: list[str], start: int, step_indent: int) -> list[str]:
    """Lines belonging to the step that starts at ``start`` (exclusive of it)."""
    block: list[str] = []
    for line in lines[start + 1 :]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            block.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= step_indent:
            break
        block.append(line)
    return block


def _strip_yaml_comment(text: str) -> str:
    """Strip an unquoted YAML `#` comment tail from a single line."""
    in_single = False
    in_double = False
    escaped = False
    for index, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if index == 0 or text[index - 1].isspace():
                return text[:index].rstrip()
    return text.rstrip()


def _step_has_persist_credentials_false(step_lines: list[str], step_key_indent: int) -> bool:
    """Return True iff the step sets `persist-credentials: false` inside its own `with:` mapping."""
    with_indent: int | None = None
    for raw_line in step_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        dash_match = re.match(r"^(?P<indent>\s*)-\s+(?P<rest>.*)$", raw_line)
        if dash_match:
            col = len(dash_match.group("indent")) + (len(raw_line) - len(dash_match.group("indent")) - len(dash_match.group("rest")))
            content = dash_match.group("rest")
        else:
            col = len(raw_line) - len(raw_line.lstrip(" "))
            content = raw_line.lstrip(" ")

        cleaned = _strip_yaml_comment(content).strip()
        if not cleaned:
            continue

        if with_indent is not None:
            if col <= with_indent:
                with_indent = None
            else:
                if re.match(r"^persist-credentials\s*:\s*false$", cleaned):
                    return True
                continue

        if col == step_key_indent:
            with_match = re.match(r"^with\s*:\s*(?P<rest>.*)$", cleaned)
            if with_match:
                rest = with_match.group("rest").strip()
                if not rest:
                    with_indent = col
                elif rest.startswith("{") and rest.endswith("}"):
                    inner = rest[1:-1]
                    for entry in inner.split(","):
                        if re.match(r"^persist-credentials\s*:\s*false$", entry.strip()):
                            return True
    return False


def check_file(path: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()

    if not any(PERMISSIONS_RE.match(line) for line in lines):
        errors.append(f"{path}:1: no top-level `permissions:` block; declare the least the workflow needs")

    for number, line in enumerate(lines, start=1):
        match = USES_RE.match(line)
        if not match:
            continue
        ref = match.group("ref")
        comment = match.group("comment") or ""
        where = f"{path}:{number}"

        if ref.startswith("./"):
            continue
        if ref.startswith("docker://"):
            if "@sha256:" not in ref:
                errors.append(f"{where}: docker image `{ref}` is not pinned by @sha256 digest")
            continue
        if "@" not in ref:
            errors.append(f"{where}: `{ref}` has no version; pin it to a full commit SHA")
            continue
        action, _, version = ref.rpartition("@")
        if SLSA_BUILDER_RE.match(action):
            if not RELEASE_TAG_RE.match(version):
                errors.append(
                    f"{where}: SLSA builder `{action}` must be called by its release tag `vX.Y.Z`, not `{version}`: "
                    "the generator derives the builder id from the calling ref"
                )
            continue
        if not SHA_RE.match(version):
            errors.append(f"{where}: `{action}` is pinned to `{version}`, not a 40-hex commit SHA")
        elif not TAG_COMMENT_RE.search(comment):
            warnings.append(f"{where}: `{action}` has no `# vX.Y.Z` comment naming the release the SHA came from")

        if action.split("/")[:2] == ["actions", "checkout"]:
            if match.group("dash"):
                # `- uses: actions/checkout@...` starts the step: never scan backward into the prior step.
                step_indent = len(match.group("indent"))
                step_key_indent = step_indent + len(match.group("dash"))
                preceding: list[str] = []
            else:
                uses_indent = len(match.group("indent"))
                step_key_indent = uses_indent
                step_indent = max(0, uses_indent - 2)
                preceding_rev: list[str] = []
                for previous in reversed(lines[: number - 1]):
                    prev_stripped = previous.strip()
                    if not prev_stripped or prev_stripped.startswith("#"):
                        preceding_rev.append(previous)
                        continue
                    prev_indent = len(previous) - len(previous.lstrip(" "))
                    if STEP_START_RE.match(previous) and prev_indent < uses_indent:
                        step_indent = prev_indent
                        preceding_rev.append(previous)
                        break
                    if prev_indent < uses_indent:
                        break
                    preceding_rev.append(previous)
                preceding = list(reversed(preceding_rev))
            block = step_block(lines, number - 1, step_indent)
            step_lines = preceding + [line] + block
            if not _step_has_persist_credentials_false(step_lines, step_key_indent):
                errors.append(f"{where}: actions/checkout without `persist-credentials: false`")
    return errors, warnings


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path.cwd()
    files = workflow_files(root)
    if not files:
        print(f"no workflows under {root / '.github' / 'workflows'}")
        return 0
    all_errors: list[str] = []
    all_warnings: list[str] = []
    for path in files:
        errors, warnings = check_file(path)
        all_errors.extend(errors)
        all_warnings.extend(warnings)
    for warning in all_warnings:
        print(f"warning: {warning}")
    for error in all_errors:
        print(f"error: {error}")
    print(f"checked {len(files)} workflow file(s): {len(all_errors)} error(s), {len(all_warnings)} warning(s)")
    return 1 if all_errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

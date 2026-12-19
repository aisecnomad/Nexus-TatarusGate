#!/usr/bin/env python3
"""Offline local Markdown link checker for repository documentation.

Verifies every local Markdown link in README.md, SECURITY.md, CONTRIBUTING.md,
and docs/**/*.md:
- Ignores fenced code blocks (``` / ~~~), inline code spans (`...`), and
  external URLs (http://, https://, mailto:, fragment-only #...).
- Resolves relative paths against the containing document's directory and
  percent-decodes path segments.
- Rejects links that escape the repository root (path traversal).
- Rejects links whose target file or directory does not exist.

Standard library only (Python 3.12+). Makes zero network calls.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
TOP_LEVEL_DOCS = ("README.md", "SECURITY.md", "CONTRIBUTING.md")

_FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_INLINE_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\n]+)\)")
_IMAGE_LINK_RE = re.compile(r"!\[[^\]]*\]\(([^)\n]+)\)")
_REF_DEF_RE = re.compile(r"^[ \t]*\[[^\]]+\]:[ \t]*(\S+)")
_EXTERNAL_SCHEMES = ("http://", "https://", "mailto:", "tel:", "data:")


def _strip_code_fences(text: str) -> list[tuple[int, str]]:
    """Return `(1-based line_no, line)` outside fenced code blocks."""
    out: list[tuple[int, str]] = []
    fence_char: str | None = None
    fence_len = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        match = _FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and line[match.end() :].strip() == "":
                fence_char = None
                fence_len = 0
                continue
        if fence_char is None:
            out.append((idx, line))
    return out


def _extract_target(raw_dest: str) -> str:
    """Normalize a Markdown link destination by stripping title, angle brackets, and fragment."""
    dest = raw_dest.strip()
    if dest.startswith("<"):
        end = dest.find(">")
        if end != -1:
            dest = dest[1:end].strip()
    else:
        # Split off optional link title (`path "title"` or `path 'title'`).
        parts = dest.split(None, 1)
        dest = parts[0] if parts else ""
    dest = dest.split("#", 1)[0]
    dest = dest.split("?", 1)[0]
    return unquote(dest)


def iter_doc_files(root: Path) -> list[Path]:
    """Return sorted repository documentation files subject to local-link checks."""
    files: list[Path] = []
    for name in TOP_LEVEL_DOCS:
        candidate = root / name
        if candidate.is_file():
            files.append(candidate)
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        files.extend(sorted(p for p in docs_dir.rglob("*.md") if p.is_file()))
    return files


def check_file(root: Path, doc_path: Path) -> list[str]:
    """Return a list of broken or escaping local links in `doc_path`."""
    resolved_root = root.resolve()
    rel_doc = doc_path.resolve().relative_to(resolved_root)
    errors: list[str] = []
    text = doc_path.read_text(encoding="utf-8")

    for line_no, line in _strip_code_fences(text):
        cleaned = _INLINE_CODE_RE.sub("", line)
        raw_targets: list[str] = []
        ref_match = _REF_DEF_RE.match(cleaned)
        if ref_match:
            raw_targets.append(ref_match.group(1))
        else:
            raw_targets.extend(m.group(1) for m in _INLINE_LINK_RE.finditer(cleaned))
            raw_targets.extend(m.group(1) for m in _IMAGE_LINK_RE.finditer(cleaned))

        for raw in raw_targets:
            target = _extract_target(raw)
            if not target or target.startswith("#"):
                continue
            lowered = target.lower()
            if lowered.startswith(_EXTERNAL_SCHEMES):
                continue
            if target.startswith("/"):
                candidate = (resolved_root / target.lstrip("/")).resolve()
            else:
                candidate = (doc_path.parent / target).resolve()
            if not candidate.is_relative_to(resolved_root):
                errors.append(
                    f"{rel_doc}:{line_no}: link `{target}` escapes repository root"
                )
                continue
            if not candidate.exists():
                errors.append(
                    f"{rel_doc}:{line_no}: broken local link `{target}`"
                )
    return errors


def check_repo(root: Path = ROOT) -> list[str]:
    """Check every documentation file under `root` and return all violations."""
    errors: list[str] = []
    for doc_path in iter_doc_files(root):
        errors.extend(check_file(root, doc_path))
    return errors


def main() -> int:
    errors = check_repo(ROOT)
    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        print(f"FAIL: {len(errors)} broken local documentation link(s)", file=sys.stderr)
        return 1
    print("ok: all local documentation links resolve inside the repository")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Fail when a tracked Markdown file links to a path the repository does not hold.

A reader follows a link in the README to learn what a control does. A link to a
chart or a guide that a later change removed sends them nowhere, and nothing in
a build notices: two such links reached ``main`` when two Helm charts were
folded into one. This check reads every tracked ``.md`` file and requires each
link that stays inside the repository to name a tracked file, a directory that
holds one, or a heading that exists.

What is a link:

* inline links and images, ``[text](target)`` and ``![alt](target "title")``;
* reference definitions, ``[label]: target``;
* ``href``, ``src`` and ``srcset`` attributes of HTML written in the page.

Text inside a fenced code block or a code span is an example, not a link.

What is checked:

* a target with a scheme (``https:``, ``mailto:``) or a host (``//host``)
  leaves the repository and is not followed: this check makes no network call;
* any other target is a path, relative to the page or, with a leading ``/``, to
  the repository root. It must not leave the repository and must be tracked.
  ``git ls-files`` is the authority, so a file that exists only in one working
  copy does not hide a broken link from its author;
* a ``#fragment`` on a link to a Markdown page, or on its own, must be a
  heading of that page as GitHub names it, or an ``id``/``name`` written there.

Usage: ``check_doc_links.py`` checks the repository this file is in and exits 1
with one line per broken link. Standard library only.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import unicodedata
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]

FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
CODE_SPAN = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)", re.S)
# The target of an inline link: `<...>` taken whole, or a run without spaces in
# which parentheses pair up one level deep, then an optional title.
INLINE = re.compile(
    r"\]\(\s*(?:<([^<>\n]*)>|((?:[^\s()\\]|\\.|\([^\s()]*\))*))"
    r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^()]*\)))?\s*\)"
)
REFERENCE = re.compile(r"^ {0,3}\[[^\]\n]+\]:[ \t]*(?:<([^<>\n]*)>|(\S+))", re.M)
ATTRIBUTE = re.compile(r"\b(href|src|srcset)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.I)
ANCHOR = re.compile(r"\b(?:id|name)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.I)
HEADING = re.compile(r"^ {0,3}#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$")
SETEXT = re.compile(r"^ {0,3}(=+|-+)[ \t]*$")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def without_fences(text: str) -> str:
    """`text` with fenced code blocks blanked, line count kept."""
    kept: list[str] = []
    fence: str | None = None
    for line in text.split("\n"):
        mark = FENCE.match(line)
        if fence is None:
            if mark:
                fence = mark.group(1)
                kept.append("")
            else:
                kept.append(line)
        else:
            if mark and mark.group(1)[0] == fence[0] and len(mark.group(1)) >= len(fence):
                closing = line.strip()
                if closing == closing[0] * len(closing):
                    fence = None
            kept.append("")
    return "\n".join(kept)


def prose(text: str) -> str:
    """`text` with fenced code blocks and code spans blanked, line count kept."""
    return CODE_SPAN.sub(
        lambda span: re.sub(r"[^\n]", " ", span.group(0)), without_fences(text)
    )


def targets(text: str) -> list[tuple[int, str]]:
    """Every link target in a page, with the line it is written on."""
    body = prose(text)
    found: list[tuple[int, str]] = []

    def line_of(offset: int) -> int:
        return body.count("\n", 0, offset) + 1

    for match in INLINE.finditer(body):
        target = match.group(1) if match.group(1) is not None else match.group(2)
        found.append((line_of(match.start()), re.sub(r"\\(.)", r"\1", target)))
    for match in REFERENCE.finditer(body):
        target = match.group(1) if match.group(1) is not None else match.group(2)
        found.append((line_of(match.start()), target))
    for match in ATTRIBUTE.finditer(body):
        value = match.group(2) if match.group(2) is not None else match.group(3)
        if match.group(1).lower() == "srcset":
            for candidate in value.split(","):
                parts = candidate.split()
                if parts:
                    found.append((line_of(match.start()), parts[0]))
        else:
            found.append((line_of(match.start()), value.strip()))
    return sorted(found)


def slug(heading: str) -> str:
    """The fragment GitHub gives a heading, before it numbers a repeat."""
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]*>", "", text)
    text = re.sub(r"`", "", text)
    text = text.strip().lower()
    kept = []
    for char in text:
        if char in "-_" or char == " ":
            kept.append("-" if char == " " else char)
        elif unicodedata.category(char)[0] in "LN" or unicodedata.category(char) in ("Mn", "Mc"):
            kept.append(char)
    return "".join(kept)


def anchors(text: str) -> set[str]:
    """Every fragment a page answers to: its headings and its written ids."""
    seen: dict[str, int] = {}
    names: set[str] = set()
    # A heading keeps the text of its code spans in its fragment, so headings
    # are read with the spans in place; written ids are read from prose only.
    lines = without_fences(text).split("\n")
    for index, line in enumerate(lines):
        match = HEADING.match(line)
        title = match.group(1) if match else None
        if title is None and index + 1 < len(lines) and line.strip():
            if SETEXT.match(lines[index + 1]) and not SETEXT.match(line):
                title = line.strip()
        if title is None:
            continue
        base = slug(title)
        count = seen.get(base, 0)
        seen[base] = count + 1
        names.add(base if count == 0 else f"{base}-{count}")
    for match in ANCHOR.finditer(prose(text)):
        names.add(match.group(1) if match.group(1) is not None else match.group(2))
    return names


def resolve(page: str, target: str) -> tuple[str | None, str | None]:
    """The repository path and fragment a target names, or `(None, None)` when
    the target leaves the repository on purpose (a scheme or a host)."""
    if SCHEME.match(target) or target.startswith("//"):
        return None, None
    path, _, fragment = target.partition("#")
    path = unquote(path.split("?", 1)[0])
    if not path:
        return page, unquote(fragment)
    if path.startswith("/"):
        joined = PurePosixPath(path.lstrip("/"))
    else:
        joined = PurePosixPath(page).parent / path
    parts: list[str] = []
    for part in joined.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return "..", unquote(fragment)
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts), unquote(fragment)


def broken(pages: dict[str, str], tracked: set[str]) -> list[str]:
    """One line for every link in `pages` that names nothing in `tracked`."""
    directories = {""}
    for path in tracked:
        parent = PurePosixPath(path).parent
        while str(parent) != ".":
            directories.add(str(parent))
            parent = parent.parent
    known: dict[str, set[str]] = {}
    problems: list[str] = []
    for page in sorted(pages):
        for line, target in targets(pages[page]):
            path, fragment = resolve(page, target)
            if path is None:
                continue
            if path == "..":
                problems.append(f"{page}:{line}: `{target}` leaves the repository")
                continue
            if path not in tracked and path not in directories:
                problems.append(f"{page}:{line}: `{target}` names no tracked path ({path})")
                continue
            if fragment and path in pages:
                if path not in known:
                    known[path] = anchors(pages[path])
                if fragment.lower() not in known[path] and fragment not in known[path]:
                    problems.append(f"{page}:{line}: `{target}` names no heading of {path}")
    return problems


def tracked_paths(repo_root: Path = ROOT) -> set[str]:
    listing = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode("utf-8", errors="surrogateescape")
    return {path for path in listing.split("\0") if path}


def repository_problems(repo_root: Path = ROOT) -> list[str]:
    tracked = tracked_paths(repo_root)
    pages: dict[str, str] = {}
    for path in tracked:
        if path.lower().endswith(".md") and (repo_root / path).is_file():
            pages[path] = (repo_root / path).read_text(encoding="utf-8")
    return broken(pages, tracked)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    problems = repository_problems()
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print(f"{len(problems)} broken link(s) in tracked Markdown", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

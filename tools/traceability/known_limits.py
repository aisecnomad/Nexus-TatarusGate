#!/usr/bin/env python3
"""Check that every test `docs/kernel/known-limits.md` cites still exists, and that no section
of the page uses a row number twice.

The page lists review findings the team did not fix, and says "an item leaves this page when a test
pins its fix". That rule only holds if a citation cannot rot: a row that cites a test which was
renamed or deleted either describes a limit that is gone (the row is stale) or one whose evidence is
gone (the claim is unpinned). Either way a reader is misled, so the build fails.

A citation is a backticked token in the text that follows "pinned by" or "covered by", up to the
closing parenthesis, the end of the sentence or the end of the table cell. A table row also cites
a backticked test name written in another phrasing: a `module::test` path, or a bare name with at
least four underscores. Accepted forms:

    name                    a test function defined somewhere in the repository
    tatarus-crate           a workspace crate, cited as "that crate's tests"
    module::name            ... and `module` is a module, file or directory
    ..::name                the qualifier is elided; only `name` is checked
    module::*               a module, file or directory of tests
    tests/file.rs           a file, matched as the tail of a repository path

A Rust function counts as a test when a `#[test]`-style attribute precedes it or it sits inside a
`proptest! { ... }` block. A Python function counts when it is named `test*`, and a Go function when it is named
`Test*`. A helper that happens to share a name does not satisfy a citation.

Documents cite a limit by its row number (`QL-3`). Two changes can each take the next free number
and a merge can keep both rows, so a number used twice under one heading is refused. Two sections
may use the same number.

Usage:
    python3 tools/traceability/known_limits.py --check
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOC = Path("docs") / "kernel" / "known-limits.md"
SOURCE_DIRS = ("crates", "reference", "controller", "conformance", "contracts", "tests", "tools", "sdk", "examples", "fuzz")
SOURCE_SUFFIXES = (".rs", ".py", ".go")
SKIP_DIRS = {"target", "node_modules", ".venv", ".git", "__pycache__"}

CITATION = re.compile(r"\b(?:pinned|covered) by\b", re.IGNORECASE)
TOKEN = re.compile(r"`([^`]+)`")
# A module-qualified test, or a bare test name long enough that the page is
# naming a test rather than a field. Crate paths (`tatarus_token::verify`) and
# type paths (`WalStore::append`) are not citations.
TESTISH = re.compile(
    r"^(?:[a-z_][a-z0-9_]*::)+(?:[a-z][a-z0-9]*_[a-z0-9_]*|\*)$"
    r"|^[a-z][a-z0-9]*(?:_[a-z0-9]+){4,}$"
)
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HEADING = re.compile(r"^#{1,6} ")
# The first cell of a limit's row: `QL-3`, `RS1`, `INS-L1`. A header's first cell is `#`.
ROW_NUMBER = re.compile(r"^\|\s*([A-Z][A-Z0-9-]*)\s*\|")
# What an implicit citation (TESTISH above) may name besides a test: any snake_case identifier
# with this many underscores that appears in a source file, so that a row describing a long
# field or helper is not a finding.
IMPLICIT_UNDERSCORES = 4
SNAKE_IDENT = re.compile(r"\b[a-z][a-z0-9_]*\b")

RUST_FN = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
RUST_MOD = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)")
RUST_TEST_ATTR = re.compile(r"#\[\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*test\b")
PY_DEF = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)")
GO_FUNC = re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)")


@dataclass
class Index:
    """What the source tree defines: test functions, module-like names and file paths."""

    tests: set[str] = field(default_factory=set)
    helpers: set[str] = field(default_factory=set)
    modules: set[str] = field(default_factory=set)
    crates: set[str] = field(default_factory=set)
    paths: list[str] = field(default_factory=list)
    # Every snake_case identifier with IMPLICIT_UNDERSCORES or more underscores that appears
    # anywhere in a source file, test or not: what an implicit citation may name.
    identifiers: set[str] = field(default_factory=set)


def _sources(root: Path):
    for top in SOURCE_DIRS:
        base = root / top
        if not base.is_dir():
            continue
        stack = [base]
        while stack:
            current = stack.pop()
            for entry in current.iterdir():
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    if entry.name not in SKIP_DIRS:
                        stack.append(entry)
                elif entry.suffix in SOURCE_SUFFIXES or entry.name.endswith((".md", ".json")):
                    yield entry


def _has_test_attribute(lines: list[str], function_line: int) -> bool:
    """Whether a test attribute is attached to the function that starts at `function_line`."""
    number = function_line - 1
    bracket_depth = 0
    while number >= 0:
        line = lines[number]
        stripped = line.strip()
        if bracket_depth == 0:
            if not stripped:
                break
            if stripped.startswith("//"):
                number -= 1
                continue
            if stripped.startswith("#["):
                if RUST_TEST_ATTR.search(line):
                    return True
                number -= 1
                continue
            if not (stripped.endswith("]") or stripped.endswith(")")):
                break
        if RUST_TEST_ATTR.search(line):
            return True
        bracket_depth += line.count("]") + line.count(")") - line.count("[") - line.count("(")
        if bracket_depth < 0:
            break
        number -= 1
    return False


def build_index(root: Path = REPO_ROOT) -> Index:
    index = Index()
    crates = root / "crates"
    if crates.is_dir():
        index.crates = {entry.name for entry in crates.iterdir() if (entry / "Cargo.toml").is_file()}
    for path in _sources(root):
        rel = path.relative_to(root).as_posix()
        index.paths.append(rel)
        index.modules.update(part for part in Path(rel).parts[:-1])
        if path.suffix not in SOURCE_SUFFIXES:
            continue
        index.modules.add(path.stem)
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in lines:
            index.identifiers.update(
                word for word in SNAKE_IDENT.findall(line) if word.count("_") >= IMPLICIT_UNDERSCORES
            )
        if path.suffix == ".rs":
            depth = 0  # brace depth inside a `proptest! { ... }` block; its functions are tests
            for number, line in enumerate(lines):
                in_property_block = depth > 0
                if "proptest!" in line and depth == 0:
                    in_property_block = True
                    depth += line.count("{") - line.count("}")
                elif depth > 0:
                    depth += line.count("{") - line.count("}")
                module = RUST_MOD.match(line)
                if module:
                    index.modules.add(module.group(1))
                function = RUST_FN.match(line)
                if not function:
                    continue
                is_test = in_property_block or _has_test_attribute(lines, number)
                (index.tests if is_test else index.helpers).add(function.group(1))
        elif path.suffix == ".py":
            for line in lines:
                match = PY_DEF.match(line)
                if match:
                    (index.tests if match.group(1).startswith("test") else index.helpers).add(match.group(1))
        else:
            for line in lines:
                match = GO_FUNC.match(line)
                if match:
                    (index.tests if match.group(1).startswith("Test") else index.helpers).add(match.group(1))
    return index


def explicit_citations(text: str):
    """Yield (line number, token) for every backticked token after "pinned by" or "covered by"."""
    for number, line in enumerate(text.splitlines(), start=1):
        for match in CITATION.finditer(line):
            rest = line[match.end() :]
            # The citation ends at `)`, at a full stop followed by a space or the end of the line, or at a
            # table pipe. A full stop inside a backticked token (`tests/a.rs`) must not end it.
            segment = _cut_outside_backticks(rest)
            for token in TOKEN.findall(segment):
                yield number, token


def implicit_citations(text: str):
    """Yield (line number, token) for every backticked token in a table row that reads as a
    test name (TESTISH) but stands outside a "pinned by" or "covered by" citation.

    The page cites tests in other phrasings too ("the test `x` covers", "(live: `x`)", a bare
    `x` in parentheses). Those names must resolve as well, or a deleted test can stay cited.
    Crate paths (`tatarus_token::verify`) are API, not tests.
    """
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.startswith("|"):
            continue
        explicit = set()
        for match in CITATION.finditer(line):
            explicit.update(TOKEN.findall(_cut_outside_backticks(line[match.end() :])))
        seen: set[str] = set()
        for token in TOKEN.findall(line):
            if token in explicit or token in seen or token.startswith("tatarus_"):
                continue
            if TESTISH.match(token):
                seen.add(token)
                yield number, token


def citations(text: str):
    """Yield (line number, token) for every citation on the page, explicit then implicit."""
    yield from explicit_citations(text)
    yield from implicit_citations(text)


def _cut_outside_backticks(rest: str) -> str:
    in_code = False
    for position, char in enumerate(rest):
        if char == "`":
            in_code = not in_code
            continue
        if in_code:
            continue
        if char in ")|":
            return rest[:position]
        if char == "." and (position + 1 == len(rest) or rest[position + 1].isspace()):
            return rest[:position]
    return rest


def resolve(token: str, index: Index) -> str | None:
    """Return an error message when `token` does not resolve, or None."""
    if token in index.crates:
        return None
    if "/" in token or token.endswith(SOURCE_SUFFIXES):
        wanted = token.removeprefix("./")
        if any(path == wanted or path.endswith("/" + wanted) for path in index.paths):
            return None
        return f"`{token}` names a file that does not exist"
    parts = token.split("::")
    if parts and parts[0] == "..":
        parts = parts[1:]
    if not parts:
        return f"`{token}` names nothing"
    *qualifiers, last = parts
    for qualifier in qualifiers:
        if qualifier != ".." and qualifier not in index.modules:
            return f"`{token}`: no module, file or directory named `{qualifier}`"
    if last == "*":
        return None if qualifiers else f"`{token}` is a glob with no module"
    if not IDENT.match(last):
        return f"`{token}` is not a recognised citation"
    if last in index.tests:
        return None
    if last in index.helpers:
        return f"`{token}` is defined, but not as a test"
    return f"`{token}` is not defined anywhere in the repository"


def resolve_implicit(token: str, index: Index) -> str | None:
    """Return an error message when an implicitly cited test name does not resolve, or None.

    A name defined as a test passes as a citation does. A name that is some other identifier
    in the tree (a long field or helper) is left alone: the row may be describing code. Only a
    name defined nowhere is reported, since that is what a deleted test leaves behind.
    """
    problem = resolve(token, index)
    if problem is None:
        return None
    if token.split("::")[-1] in index.identifiers and "no module" not in problem:
        return None
    return problem.replace("is not defined anywhere in the repository", "reads as a test name and is defined nowhere in the repository")


def repeated_rows(text: str):
    """Yield (line number, row number, first line) for a row number used again under one heading."""
    seen: dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if HEADING.match(line):
            seen = {}
            continue
        row = ROW_NUMBER.match(line)
        if row:
            first = seen.setdefault(row.group(1), number)
            if first != number:
                yield number, row.group(1), first


def check(root: Path = REPO_ROOT, doc: Path = DOC) -> list[str]:
    text = (root / doc).read_text(encoding="utf-8")
    cited = list(explicit_citations(text))
    if not cited:
        return [f"{doc.as_posix()}: no citations found; the checker's pattern or the page has changed"]
    index = build_index(root)
    errors = []
    for number, token in cited:
        problem = resolve(token, index)
        if problem:
            errors.append(f"{doc.as_posix()}:{number}: {problem}")
    for number, token in implicit_citations(text):
        problem = resolve_implicit(token, index)
        if problem:
            errors.append(f"{doc.as_posix()}:{number}: {problem}")
    for number, row, first in repeated_rows(text):
        errors.append(f"{doc.as_posix()}:{number}: `{row}` already numbers the row at line {first}")
    return errors


def main(argv: list[str]) -> int:
    if argv != ["--check"]:
        print(__doc__)
        return 2
    errors = check()
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        print(f"{len(errors)} problem(s): fix the row or restore the test.", file=sys.stderr)
        return 1
    print("ok: every test cited by docs/kernel/known-limits.md exists and no section repeats a row number")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

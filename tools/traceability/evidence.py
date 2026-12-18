#!/usr/bin/env python3
"""Evidence that a requirement is met: the named tests that exercise it.

`docs/traceability/evidence.yaml` says, for a requirement of the register, which
tests show it and what they do not show. This script is the gate that keeps those
statements honest.

    python3 tools/traceability/evidence.py --check        # the file is well formed, every
                                                          # requirement exists, every test exists
    python3 tools/traceability/evidence.py --run          # as --check, then run every named test
    python3 tools/traceability/evidence.py --write        # regenerate docs/traceability/evidence.md

A test is named `<package>::<target>::<path>`: the package of the workspace, the test target
(`lib` for the unit tests inside `src/`, otherwise the name of the file under `tests/`, or of its
directory when it has a `main.rs`), and the path that `cargo test -- --list` prints.

What this does not do: it does not judge whether a test shows what the entry says it shows. That
is a reviewer's reading of the test, which is why an entry carries `shows` and `not_shown` in words
and why a requirement is `qualified` only when a second session has reproduced it (the ledger's rule).
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

import coverage
import validate

REPO_ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = REPO_ROOT / "docs" / "traceability" / "evidence.yaml"
REPORT = REPO_ROOT / "docs" / "traceability" / "evidence.md"

COVERS = {"full", "partial"}
ENTRY_KEYS = {"requirement", "covers", "tests", "shows", "not_shown"}
TOP_KEYS = {"schema_version", "branch", "evidence"}
TEST_ID = re.compile(r"^(tatarus-[a-z0-9-]+)::([A-Za-z0-9_]+)::([A-Za-z0-9_:]+)$")


def load_evidence(path: Path = EVIDENCE) -> dict:
    import yaml

    return yaml.safe_load(path.read_text(encoding="utf-8"))


def check_static(data: dict, register: dict[str, dict]) -> list[str]:
    """Everything that can be checked without a compiler. Returns the problems."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["the evidence file is not a mapping"]
    for key in sorted(set(data) - TOP_KEYS):
        errors.append(f"unknown top-level key {key!r}")
    for key in sorted(TOP_KEYS - set(data)):
        errors.append(f"missing top-level key {key!r}")
    if data.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    seen: set[str] = set()
    previous = None
    for index, entry in enumerate(data.get("evidence") or []):
        where = f"entry {index + 1}"
        if not isinstance(entry, dict):
            errors.append(f"{where}: not a mapping")
            continue
        rid = entry.get("requirement")
        where = f"{rid}" if isinstance(rid, str) else where
        for key in sorted(set(entry) - ENTRY_KEYS):
            errors.append(f"{where}: unknown key {key!r}")
        for key in ("requirement", "covers", "tests", "shows"):
            if not entry.get(key):
                errors.append(f"{where}: missing {key!r}")
        if rid in seen:
            errors.append(f"{where}: appears twice; list all its tests in one entry")
        seen.add(rid)
        if isinstance(rid, str) and rid not in register:
            errors.append(f"{where}: no such requirement in the register")
        if previous is not None and isinstance(rid, str) and order_key(rid) < order_key(previous):
            errors.append(f"{where}: out of order after {previous}")
        previous = rid if isinstance(rid, str) else previous
        covers = entry.get("covers")
        if covers is not None and covers not in COVERS:
            errors.append(f"{where}: covers must be one of {sorted(COVERS)}")
        if covers == "partial" and not (entry.get("not_shown") or "").strip():
            errors.append(f"{where}: a partial entry must say what is not shown")
        if covers == "full" and entry.get("not_shown"):
            errors.append(f"{where}: a full entry has nothing that is not shown; make it partial")
        tests = entry.get("tests") or []
        if not isinstance(tests, list):
            errors.append(f"{where}: tests must be a list")
            tests = []
        if len(set(tests)) != len(tests):
            errors.append(f"{where}: a test is named twice")
        for test in tests:
            if not isinstance(test, str) or not TEST_ID.fullmatch(test):
                errors.append(f"{where}: {test!r} is not <package>::<target>::<path>")
    return errors


def order_key(rid: str) -> tuple:
    """Register order: the file's section order, then the number."""
    prefix, _, number = rid.partition("-")
    return (PREFIX_ORDER.get(prefix, 99), int(number) if number.isdigit() else 0, number)


PREFIX_ORDER: dict[str, int] = {}


def split_test(test: str) -> tuple[str, str, str]:
    match = TEST_ID.fullmatch(test)
    assert match, test
    return match.group(1), match.group(2), match.group(3)


def group_tests(entries: list[dict]) -> dict[tuple[str, str], list[str]]:
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for entry in entries:
        for test in entry["tests"]:
            package, target, path = split_test(test)
            if path not in groups[(package, target)]:
                groups[(package, target)].append(path)
    return groups


def cargo_args(package: str, target: str) -> list[str]:
    selector = ["--lib"] if target == "lib" else ["--test", target]
    return ["cargo", "test", "--locked", "-p", package, *selector]


def _parse_test_list(stdout: str) -> set[str]:
    return {line[: -len(": test")] for line in stdout.splitlines() if line.endswith(": test")}


def listed(package: str, target: str) -> set[str]:
    run = subprocess.run(
        [*cargo_args(package, target), "--", "--list"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False,
    )
    if run.returncode != 0:
        raise RuntimeError(f"cargo could not list {package}::{target}:\n{run.stderr[-800:]}")
    return _parse_test_list(run.stdout)


def listed_ignored(package: str, target: str) -> set[str]:
    run = subprocess.run(
        [*cargo_args(package, target), "--", "--list", "--ignored"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False,
    )
    if run.returncode != 0:
        raise RuntimeError(f"cargo could not list ignored tests for {package}::{target}:\n{run.stderr[-800:]}")
    return _parse_test_list(run.stdout)


def check_exist(groups: dict[tuple[str, str], list[str]], lister=listed, ignored_lister=None) -> list[str]:
    if ignored_lister is None:
        ignored_lister = listed_ignored if lister is listed else (lambda _package, _target: set())
    errors = []
    for (package, target), paths in sorted(groups.items()):
        try:
            have = lister(package, target)
            ignored = ignored_lister(package, target)
        except RuntimeError as err:
            errors.append(str(err))
            continue
        for path in paths:
            if path not in have:
                errors.append(f"{package}::{target}::{path}: no such test")
            elif path in ignored:
                errors.append(f"{package}::{target}::{path}: test is #[ignore]")
    return errors


def passed_exactly(stdout: str, paths: list[str]) -> bool:
    """Require every expected name exactly once in a successful Rust test harness."""
    summaries = re.findall(r"^test result: (.*)$", stdout, re.M)
    if not paths or len(summaries) != 1:
        return False
    if not re.fullmatch(
        rf"ok\. {len(paths)} passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;(?: finished in \d+\.\d+s)?",
        summaries[0],
    ):
        return False
    results = re.findall(r"^test ([A-Za-z0-9_:]+)(?: - should panic)? \.\.\. (.*)$", stdout, re.M)
    return Counter(results) == Counter((path, "ok") for path in paths)


def manifest_digest(groups: dict[tuple[str, str], list[str]]) -> str:
    names = sorted(f"{package}::{target}::{name}\n"
                   for (package, target), paths in groups.items() for name in paths)
    return hashlib.sha256("".join(names).encode("ascii")).hexdigest()


def run_groups(groups: dict[tuple[str, str], list[str]]) -> list[str]:
    errors = []
    if not groups:
        return ["empty evidence register"]
    for (package, target), paths in sorted(groups.items()):
        run = subprocess.run(
            [*cargo_args(package, target), "--", "--exact", "--color", "never", *paths],
            cwd=REPO_ROOT, capture_output=True, text=True, check=False,
        )
        if run.returncode != 0 or not passed_exactly(run.stdout, paths):
            errors.append(
                f"{package}::{target}: expected {len(paths)} exact named passes, "
                f"exit {run.returncode}. Re-run this target with cargo test --locked."
            )
    return errors


def report(data: dict, reqs: list[dict], comp_map: dict) -> str:
    by_id = {r["id"]: r for r in reqs}
    comps = comp_map["components"]
    entries = data["evidence"]
    total, total_sec = len(reqs), sum(1 for r in reqs if r["security_critical"])
    full = [e for e in entries if e["covers"] == "full"]
    partial = [e for e in entries if e["covers"] == "partial"]
    sec = sum(1 for e in entries if by_id[e["requirement"]]["security_critical"])
    per_prefix: dict[str, Counter] = defaultdict(Counter)
    sections: dict[str, str] = {}
    for r in reqs:
        sections[r["_prefix"]] = r["_section"]
        per_prefix[r["_prefix"]]["total"] += 1
    for e in entries:
        per_prefix[by_id[e["requirement"]]["_prefix"]][e["covers"]] += 1
    tests = {t for e in entries for t in e["tests"]}
    out = [
        "# What named tests show about the requirements",
        "",
        "This page is generated by `tools/traceability/evidence.py` from",
        "[`evidence.yaml`](evidence.yaml) and the register. Do not edit it by hand.",
        "",
        "**It is a list of claims that a test shows something, not a measure of the product.** An entry names",
        "the tests that exercise a requirement and says in words what they show and what they do not. The",
        "script checks that the requirement exists, that every named test exists and, with `--run`, that every",
        "named test passes. It cannot check that the test shows what the entry says: that is a reading, and it",
        "is mine, on one branch. No entry is *qualified*, which the ledger reserves for a control whose test",
        "another session has reproduced on the same commit.",
        "",
        f"Branch `{data['branch']}`. {len(entries)} of {total:,} requirements have an entry "
        f"({sec} of {total_sec:,} security-critical): {len(full)} full and {len(partial)} partial, "
        f"over {len(tests)} named tests.",
        "",
        "## By section",
        "",
        "| Section | Prefix | Requirements | Full | Partial |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    order = []
    for r in reqs:
        if r["_prefix"] not in order:
            order.append(r["_prefix"])
    for prefix in order:
        c = per_prefix[prefix]
        out.append(f"| {sections[prefix]} | {prefix} | {c['total']:,} | {c['full']} | {c['partial']} |")
    out += ["", "## The entries", ""]
    for e in entries:
        r = by_id[e["requirement"]]
        level = ", ".join(sorted({comps[c]["level"] for c in r["components"]}))
        flag = "security-critical" if r["security_critical"] else "not security-critical"
        out += [
            f"### {r['id']}: {r['title']}",
            "",
            f"{e['covers'].capitalize()}; {flag}; components at level {level}.",
            "",
            f"**Shows.** {' '.join(e['shows'].split())}",
            "",
        ]
        if e.get("not_shown"):
            out += [f"**Does not show.** {' '.join(e['not_shown'].split())}", ""]
        out += ["Tests:"] + [f"- `{t}`" for t in e["tests"]] + [""]
    return "\n".join(out)


def main(argv: list[str]) -> int:
    flags = set(argv[1:])
    unknown = flags - {"--check", "--run", "--write"}
    if unknown or not flags:
        print(__doc__)
        return 2
    comp_map, map_errors = coverage.load_map()
    reqs = coverage.load_requirements()
    PREFIX_ORDER.update({p: i for i, p in enumerate(dict.fromkeys(r["_prefix"] for r in reqs))})
    register = {r["id"]: r for r in reqs}
    data = load_evidence()
    errors = list(map_errors) + check_static(data, register)
    if not errors and ({"--check", "--run"} & flags):
        groups = group_tests(data["evidence"])
        errors += check_exist(groups)
        if not errors and "--run" in flags:
            errors += run_groups(groups)
            if not errors:
                print(f"ran {sum(len(v) for v in groups.values())} named tests in {len(groups)} groups: all passed")
                print(f"named tests sha256: {manifest_digest(groups)}")
                print(f"evidence.yaml sha256: {hashlib.sha256(EVIDENCE.read_bytes()).hexdigest()}")
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    text = report(data, reqs, comp_map)
    if "--write" in flags:
        REPORT.write_text(text, encoding="utf-8")
        print(f"wrote {REPORT.relative_to(REPO_ROOT)}")
    elif not REPORT.exists() or REPORT.read_text(encoding="utf-8") != text:
        print("error: docs/traceability/evidence.md is stale; run with --write", file=sys.stderr)
        return 1
    print(f"ok: {len(data['evidence'])} requirement(s) with evidence")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

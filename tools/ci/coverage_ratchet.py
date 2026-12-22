"""Compare a cargo-llvm-cov JSON export against the committed baseline.

The Coverage lane measures the locked default workspace test suite and runs
this on the result. The lane fails when the measured line coverage drops
below the baseline by more than the baseline's tolerance. There is
no lowering by accident: raising the baseline means committing the JSON this
script prints, which a reviewer reads like any other change (see
docs/how-to/track-coverage.md).

Until a measurement is committed, compare with a fresh measurement of
the exact source revision in the baseline. An absent measurement or a
zero floor never counts as a passing comparison.

Exit codes: 0 pass, 1 coverage regressed, 2 malformed input. Standard
library only, like every tools/ci checker.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import stat
import sys
from pathlib import Path

SCHEMA = "tatarus.coverage-baseline/v1"
MAX_JSON_BYTES = 256 * 1024 * 1024


class InputError(Exception):
    """A file exists but does not carry what the ratchet needs."""


def read_object(path: Path) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise InputError(f"duplicate JSON key in {path}: {key!r}")
            result[key] = value
        return result

    def reject_constant(token: str):
        raise InputError(f"non-standard JSON constant in {path}: {token!r}")

    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_JSON_BYTES:
                raise InputError(f"expected a bounded regular file in {path}")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_JSON_BYTES + 1)
            if len(raw) > MAX_JSON_BYTES:
                raise InputError(f"file exceeds size bound in {path}")
        finally:
            os.close(fd)
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique,
            parse_constant=reject_constant,
        )
    except InputError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise InputError(f"expected an object in {path}")
    return value


def percentage(value: object) -> bool:
    return type(value) in (float, int) and 0 <= value <= 100


def current_percent(export: dict) -> tuple[float, int, int]:
    """Use the counts, with the LLVM percentage as a cross-check."""
    data = export.get("data")
    if (export.get("type") != "llvm.coverage.json.export"
            or not isinstance(data, list) or len(data) != 1):
        raise InputError("expected one LLVM coverage dataset")
    try:
        totals = data[0]["totals"]["lines"]
        percent, covered, count = totals["percent"], totals["covered"], totals["count"]
    except (KeyError, TypeError) as exc:
        raise InputError(f"no line totals in the coverage export: {exc}") from exc
    if (not percentage(percent) or type(covered) is not int or type(count) is not int
            or not 0 < count < 2**64 or not 0 <= covered <= count):
        raise InputError("implausible line totals")
    measured = 100 * covered / count
    if abs(measured - percent) > 0.005001:
        raise InputError("reported percentage disagrees with covered and total lines")
    return round(measured, 2), covered, count


def read_baseline(path: Path) -> dict:
    baseline = read_object(path)
    if baseline.get("schema") != SCHEMA or "lines_percent" not in baseline:
        raise InputError(f"expected {SCHEMA!r} with lines_percent")
    tolerance = baseline.get("tolerance_pp")
    if not percentage(tolerance) or tolerance > 0.5:
        raise InputError("tolerance must be between 0 and 0.5 percentage points")
    value = baseline["lines_percent"]
    source = baseline.get("source")
    if not isinstance(source, dict):
        raise InputError("baseline requires a source provenance object")
    commit = source.get("commit")
    run = source.get("run")
    date = source.get("date")
    if value is None:
        if not isinstance(commit, str) or not re.fullmatch("[0-9a-f]{40}", commit):
            raise InputError("bootstrap requires a pinned source revision")
    elif not percentage(value) or value <= tolerance:
        raise InputError("the measured baseline must establish a positive floor")
    if commit is not None and (not isinstance(commit, str) or not re.fullmatch("[0-9a-f]{40}", commit)):
        raise InputError("baseline source.commit must be a 40-hex commit SHA")
    if run is not None and (not isinstance(run, str) or not run.startswith("https://")):
        raise InputError("baseline source.run must be an https:// URL")
    if date is not None:
        if not isinstance(date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
            raise InputError("baseline source.date must be YYYY-MM-DD")
        try:
            datetime.date.fromisoformat(date)
        except ValueError as exc:
            raise InputError("baseline source.date must be a valid calendar date") from exc
    return baseline


def effective_baseline(baseline: dict, reference: Path | None, commit: str | None) -> float:
    if baseline["lines_percent"] is not None:
        if reference is not None or commit is not None:
            raise InputError("a reference cannot override a recorded baseline")
        return baseline["lines_percent"]
    if reference is None or commit != baseline["source"]["commit"]:
        raise InputError("measure the pinned source and supply --reference and --reference-commit")
    measured, _, _ = current_percent(read_object(reference))
    if measured <= baseline["tolerance_pp"]:
        raise InputError("reference does not establish a positive floor")
    return measured


def run_url() -> str | None:
    server = os.environ.get("GITHUB_SERVER_URL")
    repository = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    if (server and server.startswith("https://")
            and repository and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
            and run_id and re.fullmatch(r"[0-9]+", run_id)):
        return f"{server.rstrip('/')}/{repository}/actions/runs/{run_id}"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true",
                      help="print the reference_commit workflow output for this baseline")
    mode.add_argument("--current", type=Path,
                        help="cargo-llvm-cov JSON export for this run")
    parser.add_argument("--reference", type=Path, help="export for the bootstrap revision")
    parser.add_argument("--reference-commit", help="actual Git HEAD of the reference checkout")
    parser.add_argument("--baseline", type=Path, required=True,
                        help="committed baseline JSON")
    parser.add_argument("--summary", type=Path, default=None,
                        help="append a Markdown report to this file (GitHub step summary)")
    args = parser.parse_args(argv)

    try:
        baseline = read_baseline(args.baseline)
        bootstrap = baseline["lines_percent"] is None
        if args.plan:
            revision = baseline["source"]["commit"] if bootstrap else ""
            print(f"reference_commit={revision}")
            return 0
        if args.reference is not None and args.reference.exists() and args.current.exists():
            if os.path.samefile(args.reference, args.current):
                raise InputError("current and reference must use separate exports")
        target = effective_baseline(baseline, args.reference, args.reference_commit)
        percent, covered, count = current_percent(read_object(args.current))
    except InputError as e:
        print(f"coverage ratchet input error: {e}", file=sys.stderr)
        return 2

    floor = round(target - baseline["tolerance_pp"], 2)
    passed = floor > 0 and percent >= floor
    delta = round(percent - target, 2)
    date = datetime.date.today().isoformat()
    raw_sha = os.environ.get("GITHUB_SHA")
    source = {
        "commit": raw_sha if raw_sha and re.fullmatch("[0-9a-f]{40}", raw_sha) else None,
        "run": run_url(),
        "date": date,
    }

    lines = [
        "## Workspace line coverage",
        "",
        "| Measured | Baseline | Tolerance | Verdict |",
        "|---|---|---|---|",
        f"| {percent:.2f}% ({covered}/{count} lines) | {target:.2f}% | "
        f"{baseline['tolerance_pp']:.2f} pp | {'pass' if passed else 'REGRESSION'} |",
        "",
        "Scope: locked default tests of the workspace on the pinned toolchain; "
        "ignored live tests (pinned Envoy, Vault, PostgreSQL, OpenFGA, OPA, collectors) "
        "and the fuzz workspace are not in this number.",
    ]
    if bootstrap:
        lines += ["", f"Reference measured in this run at `{args.reference_commit}`."]
    if passed and (delta > 0.0 or bootstrap):
        # Do not suggest lowering a newly measured reference within tolerance.
        if bootstrap and delta < 0:
            source["commit"] = args.reference_commit
        lines += [
            "",
            "Proposed reviewed baseline for `tools/ci/coverage-baseline.json`:",
            "",
            "```json",
            json.dumps(
                {
                    "schema": SCHEMA,
                    "lines_percent": max(percent, target),
                    "tolerance_pp": baseline["tolerance_pp"],
                    "source": source,
                },
                indent=2,
            ),
            "```",
        ]
    if not passed:
        lines += [
            "",
            f"Coverage dropped {abs(delta):.2f} pp below the baseline "
            f"(floor {floor:.2f}%). Either restore the removed test surface or, "
            "for an intentional removal of covered-but-dead code, lower the baseline "
            "in the same pull request with the reason in the body.",
        ]
    report = "\n".join(lines) + "\n"
    if args.summary is not None:
        try:
            fd = os.open(
                args.summary,
                os.O_WRONLY
                | os.O_APPEND
                | os.O_CREAT
                | os.O_NOFOLLOW
                | os.O_NONBLOCK
                | os.O_NOCTTY,
                0o600,
            )
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise InputError(f"summary path is not a regular file: {args.summary}")
                with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as fh:
                    fh.write(report)
            finally:
                os.close(fd)
        except (InputError, OSError) as exc:
            print(f"coverage ratchet input error: {exc}", file=sys.stderr)
            return 2
    sys.stdout.write(report)
    if not passed:
        print(
            f"coverage ratchet: {percent:.2f}% is below the floor {floor:.2f}% "
            f"(baseline {target:.2f}%)",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

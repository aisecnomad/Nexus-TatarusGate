"""Compare a cargo-llvm-cov JSON export against the committed baseline.

The Coverage lane measures the locked default workspace test suite and runs
this on the result. The lane fails when the measured line coverage drops
below the committed baseline by more than the baseline's tolerance. There is
no lowering by accident: raising the baseline means committing the JSON this
script prints, which a reviewer reads like any other change (see
docs/how-to/track-coverage.md).

The baseline ships at 0.0 and the lane always passes until the first
recorded run arms the ratchet. A baseline percent is a floor, never a claim
about the quality of what the tests assert; the two live alongside each
other.

Exit codes: 0 pass, 1 coverage regressed, 2 malformed input. Standard
library only, like every tools/ci checker.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from pathlib import Path

SCHEMA = "tatarus.coverage-baseline/v1"


class InputError(Exception):
    """A file exists but does not carry what the ratchet needs."""


def current_percent(export: dict) -> tuple[float, int, int]:
    """(lines percent, covered, total) from an llvm-cov JSON export."""
    try:
        totals = export["data"][0]["totals"]["lines"]
        percent = float(totals["percent"])
        covered = int(totals["covered"])
        count = int(totals["count"])
    except (KeyError, IndexError, TypeError, ValueError) as e:
        raise InputError(f"no line totals in the coverage export: {e}") from e
    if not 0.0 <= percent <= 100.0 or count < 0 or covered < 0 or covered > count:
        raise InputError(
            f"implausible line totals: percent={percent} covered={covered} count={count}"
        )
    return round(percent, 2), covered, count


def read_baseline(path: Path) -> dict:
    try:
        baseline = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise InputError(f"cannot read the baseline: {e}") from e
    if baseline.get("schema") != SCHEMA:
        raise InputError(f"baseline schema is not {SCHEMA!r}")
    for name in ("lines_percent", "tolerance_pp"):
        value = baseline.get(name)
        # bool is a subclass of int, and a JSON `true` is not a percentage.
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not 0.0 <= value <= 100.0
        ):
            raise InputError(f"baseline {name} is not a percentage: {value!r}")
    return baseline


def run_url() -> str | None:
    server = os.environ.get("GITHUB_SERVER_URL")
    repository = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    if server and repository and run_id:
        return f"{server}/{repository}/actions/runs/{run_id}"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--current", type=Path, required=True,
                        help="cargo-llvm-cov JSON export for this run")
    parser.add_argument("--baseline", type=Path, required=True,
                        help="committed baseline JSON")
    parser.add_argument("--summary", type=Path, default=None,
                        help="append a Markdown report to this file (GitHub step summary)")
    args = parser.parse_args(argv)

    try:
        current_export = json.loads(args.current.read_text(encoding="utf-8"))
        percent, covered, count = current_percent(current_export)
        baseline = read_baseline(args.baseline)
    except InputError as e:
        print(f"coverage ratchet input error: {e}", file=sys.stderr)
        return 2

    floor = round(baseline["lines_percent"] - baseline["tolerance_pp"], 2)
    passed = percent >= max(floor, 0.0)
    delta = round(percent - baseline["lines_percent"], 2)
    date = datetime.date.today().isoformat()
    source = {
        "commit": os.environ.get("GITHUB_SHA"),
        "run": run_url(),
        "date": date,
    }

    lines = [
        "## Workspace line coverage",
        "",
        "| Measured | Baseline | Tolerance | Verdict |",
        "|---|---|---|---|",
        f"| {percent:.2f}% ({covered}/{count} lines) | {baseline['lines_percent']:.2f}% | "
        f"{baseline['tolerance_pp']:.2f} pp | {'pass' if passed else 'REGRESSION'} |",
        "",
        "Scope: locked default tests of the workspace on the pinned toolchain; "
        "ignored live tests (pinned Envoy, Vault, PostgreSQL, OpenFGA, OPA, collectors) "
        "and the fuzz workspace are not in this number.",
    ]
    if passed and delta > 0.0:
        lines += [
            "",
            "The ratchet floor is below this run's number. Arm the higher floor by "
            "committing this over `tools/ci/coverage-baseline.json` in a pull request:",
            "",
            "```json",
            json.dumps(
                {
                    "schema": SCHEMA,
                    "lines_percent": percent,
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
            f"Coverage dropped {abs(delta):.2f} pp below the committed baseline "
            f"(floor {floor:.2f}%). Either restore the removed test surface or, "
            "for an intentional removal of covered-but-dead code, lower the baseline "
            "in the same pull request with the reason in the body.",
        ]
    report = "\n".join(lines) + "\n"
    if args.summary is not None:
        with args.summary.open("a", encoding="utf-8") as fh:
            fh.write(report)
    sys.stdout.write(report)
    if not passed:
        print(
            f"coverage ratchet: {percent:.2f}% is below the floor {floor:.2f}% "
            f"(baseline {baseline['lines_percent']:.2f}%)",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Measure local RC-6 watcher denial and exercise journal recovery on one Linux host.

The watcher timestamp is first denial after durable commit. It cannot establish
last mint, dispatch, backend arrival, or a rolling 30-day deployment series.
"""

import argparse
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "examples")]
from deterministic_benchmark import ROOT, digest, save  # noqa: E402
import local_drill  # noqa: E402
from reference_rig import hex_value, positive_integer, require  # noqa: E402
from release_rebuild import snapshot  # noqa: E402
import revocation_latency as drill  # noqa: E402
from route_latency import fields  # noqa: E402

SCHEMA = "tatarus.local-revocation.v1"
ROUNDS, WATCHERS = 50, 2


def validate(report, binary_sha256, commit):
    """Replay the whole short series, requiring every watcher and a distinct head per kill."""
    fields(report, {"schema", "scope", "release_authorized", "commit", "binary_sha256",
                    "recovery", "started_ms", "finished_ms", "start_ns", "end_ns", "samples"})
    require(report["schema"] == SCHEMA and report["scope"] == "local"
            and report["release_authorized"] is False and hex_value(commit, 40)
            and report["commit"] == commit and hex_value(binary_sha256, 64)
            and report["binary_sha256"] == binary_sha256, "unexpected local drill identity")
    recovery = report["recovery"]
    fields(recovery, {"journal_sha256", "receipts_sha256", "checkpoint_sha256"})
    require(all(hex_value(pin, 64) for pin in recovery.values())
            and len(set(recovery.values())) == 3, "missing recovery evidence")
    start, end = report["started_ms"], report["finished_ms"]
    earliest, latest = report["start_ns"], report["end_ns"]
    require(all(positive_integer(v) for v in (start, end, earliest, latest))
            and start <= end <= time.time_ns() // 1_000_000 and earliest < latest,
            "invalid local drill interval")
    samples = report["samples"]
    require(isinstance(samples, list) and len(samples) == ROUNDS, "incomplete local drill")
    for row in samples:
        fields(row, {"schema", "run", "unix_ms", "head", "committed_monotonic_ns",
                     "gateways", "slowest", "binaries"})
        fields(row["head"], {"sequence", "hash"})
        require(row["binaries"] == {"tatarusctl": binary_sha256}
                and isinstance(row["gateways"], list) and len(row["gateways"]) == WATCHERS,
                "wrong executable or watcher count")
        for watcher in row["gateways"]:
            fields(watcher, {"gateway", "outcome", "denied_monotonic_ns", "latency_ns"})
            require(watcher["outcome"] == "denied", "missing local denial")
    # Reuse the CLI's checks for unique rounds, signed head identities, timing
    # arithmetic, exact watcher names and each drill's slowest denial.
    history = io.StringIO("".join(json.dumps(row, allow_nan=False) + "\n" for row in samples))
    rows = drill.load_evidence(history, end, drill.SCHEMA, WATCHERS)
    require(len(rows) == ROUNDS, "incomplete local history")
    for row in rows:
        require(row["unix_ms"] >= start and row["committed_monotonic_ns"] >= earliest,
                "overlapping rounds or observation before start")
        earliest = row["slowest"]["denied_monotonic_ns"]
        require(earliest <= latest, "denial after end of run")
    result = drill.summarize(rows)
    require(result["meets_local_target"], "first denial p99 must be below one second")
    return {"rounds": ROUNDS, "watchers": WATCHERS, "denials": result["outcomes"]["denied"],
            "first_denial_p99_ns": result["p99_ns"],
            "max_first_denial_ns": max(row["slowest"]["latency_ns"] for row in rows),
            "restart_recovery": True}


def capture(binary: Path, binary_sha256: str, commit: str) -> dict:
    # The recovery exercise uses assertions to verify rollback and checkpoint refusals.
    require(__debug__, "run the recovery exercise without Python optimization")
    require(hex_value(commit, 40) and hex_value(binary_sha256, 64)
            and os.access(binary, os.X_OK), "expected a pinned tatarusctl executable and revision")
    with TemporaryDirectory() as work:
        private = Path(work) / "tatarusctl"
        snapshot(binary, private, 1 << 30)
        require(digest(private) == binary_sha256, "wrong tatarusctl digest")
        private.chmod(0o500)
        with TemporaryDirectory() as state, redirect_stdout(io.StringIO()):
            local_drill.run_drill(private, state)
            recovery = {"journal_sha256": digest(Path(state) / "revocations.jsonl"),
                        "receipts_sha256": digest(Path(state) / "receipts.jsonl"),
                        "checkpoint_sha256": digest(Path(state) / "revocation-checkpoint.json")}
        report = {"schema": SCHEMA, "scope": "local", "release_authorized": False, "commit": commit,
                  "binary_sha256": binary_sha256, "recovery": recovery,
                  "started_ms": time.time_ns() // 1_000_000, "start_ns": time.monotonic_ns(), "samples": []}
        for _ in range(ROUNDS):
            row = drill.measure(private, WATCHERS)
            require("error" not in row and all(g["outcome"] == "denied" for g in row["gateways"]),
                    "local revocation drill missed a denial")
            report["samples"].append({**row, "binaries": {"tatarusctl": binary_sha256}})
        report.update(end_ns=time.monotonic_ns(), finished_ms=time.time_ns() // 1_000_000)
        require(digest(private) == binary_sha256, "tatarusctl changed during the run")
        validate(report, binary_sha256, commit)
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--binary-sha256", required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args(argv)
    try:
        require(not args.output.resolve().is_relative_to(ROOT) and not args.output.exists()
                and not args.output.is_symlink(), "choose a new file outside the checkout")
        report = capture(args.binary, args.binary_sha256, args.revision)
        summary = validate(report, args.binary_sha256, args.revision)
        pin = save(report, args.output)
    except (AssertionError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Local revocation drill failed ({type(error).__name__})", file=sys.stderr)
        return 1
    print(json.dumps({"release_authorized": False, "summary": summary, "sha256": pin}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

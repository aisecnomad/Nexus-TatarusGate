#!/usr/bin/env python3
"""Record a caller's scheduled requests and assemble RC-10 from reviewed run windows."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
from qualify_1a import document, read  # noqa: E402
from reference_rig import MAX_REPORT_BYTES, hex_value, require  # noqa: E402
from route_latency import WITNESSED_CAPTURE, compare, count, fields, identifier, profiled_plan, validate_plan  # noqa: E402

NS_PER_MS = 1_000_000
ARMS = ("baseline", "gateway")
OUTCOMES = ("ok", "denied", "error", "timeout")


def save(path, value):
    """Publish a complete private file once and return the digest of those exact bytes."""
    data = (json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n").encode()
    require(len(data) <= MAX_REPORT_BYTES, "measurement exceeds 32 MiB")
    with NamedTemporaryFile(dir=path.parent) as pending:
        pending.write(data)
        pending.flush()
        os.link(pending.name, path)
    return hashlib.sha256(data).hexdigest()


def deployment(plan, arm):
    require(arm in ARMS, "unknown route arm")
    return plan["baseline_sha256"] if arm == "baseline" else plan["candidate"]["deployment_sha256"]


def reviewed_schedule(plan, schedule):
    """Check every offered case before the first call. Never include the fixture bytes in a trace."""
    rows = []
    digest = hashlib.sha256()
    previous = 0
    for i, (offset, case) in enumerate(schedule, 1):
        require(i <= plan["attempts"] and count(offset, 0)
                and previous <= offset < plan["window_ms"] * NS_PER_MS
                and isinstance(case, bytes) and case, "invalid case or offer time")
        previous = offset
        pin = hashlib.sha256(case).hexdigest()
        digest.update(f"{i} {offset} {pin}\n".encode("ascii"))
        rows.append((i, offset, case, pin))
    require(len(rows) == plan["attempts"] and digest.hexdigest() == plan["workload_sha256"],
            "workload differs from reviewed plan")
    return rows


def wait_until(deadline):
    while (remaining := deadline - time.monotonic_ns()) > 0:
        time.sleep(remaining / 1_000_000_000)


def record_arm(plan_path: Path, plan_sha256: str, *, arm: str, condition: str, run_id: str,
               deployment_sha256: str, collector_sha256: str, schedule: Iterable[tuple[int, bytes]],
               invoke: Callable[[int, bytes], str], directory: Path) -> str:
    """Time a single approved caller. The operator owns warm-up, timeouts and outage control.

    invoke(attempt, case_bytes) must return a terminal outcome after consuming the reply.
    It may raise TimeoutError or OSError. Other exceptions invalidate collection.
    """
    plan, pin = document(plan_path, plan_sha256)
    validate_plan(plan)
    require(hex_value(plan_sha256, 64) and identifier(run_id)
            and condition in ("normal", *plan["dependencies"])
            and deployment_sha256 == deployment(plan, arm)
            and collector_sha256 == plan["collector_sha256"], "unexpected run identity")
    path = directory / f"{run_id}.trace"
    require(directory.is_dir() and not path.exists() and not path.is_symlink(), "use a fresh run ID")
    rows = reviewed_schedule(plan, schedule)

    def observe(attempt, offset, case, digest):
        started = time.monotonic_ns()
        try:
            outcome = invoke(attempt, case)
        except TimeoutError:
            outcome = "timeout"
        except OSError:
            outcome = "error"
        finished = time.monotonic_ns()
        require(outcome in OUTCOMES and finished > started,
                "missing terminal outcome or elapsed time")
        return {"attempt": attempt, "offset_ns": offset, "case_sha256": digest,
                "started_ns": started, "finished_ns": finished, "outcome": outcome}

    with ThreadPoolExecutor(max_workers=min(plan["concurrency"], len(rows))) as workers:
        start = time.monotonic_ns()
        pending = []
        for row in rows:
            wait_until(start + row[1])
            pending.append(workers.submit(observe, *row))
        # The outage must remain in force through the end of the window and drain.
        wait_until(start + plan["window_ms"] * NS_PER_MS)
        samples = [future.result() for future in pending]
    return save(path, {
        "schema": "tatarus.route-arm.v1", "scope": plan["scope"], "plan_sha256": pin,
        "run_id": run_id, "arm": arm, "condition": condition, "deployment_sha256": deployment_sha256,
        "collector_sha256": collector_sha256, "start_ns": start, "samples": samples,
    })


def measured_arm(plan, pin, run_id, witness, trace):
    """Account for queueing and compare observed occupancy to the concurrency ceiling."""
    fields(trace, {"schema", "scope", "plan_sha256", "run_id", "arm", "condition",
                   "deployment_sha256", "collector_sha256", "start_ns", "samples"})
    require(trace["schema"] == "tatarus.route-arm.v1" and trace["scope"] == plan["scope"]
            and trace["plan_sha256"] == pin and trace["run_id"] == run_id
            and trace["arm"] == witness["arm"] and trace["condition"] == witness["condition"]
            and trace["collector_sha256"] == plan["collector_sha256"]
            and trace["deployment_sha256"] == witness["deployment_sha256"]
            == deployment(plan, trace["arm"]), "trace and observed run differ")
    start = trace["start_ns"]
    first, last = witness["from_ns"], witness["through_ns"]
    require(count(first, 0) and count(start) and count(last)
            and first + plan["warmup_ms"] * NS_PER_MS <= start
            and start + plan["window_ms"] * NS_PER_MS <= last, "incomplete observation window")
    expected = [] if trace["condition"] == "normal" else [trace["condition"]]
    require(witness["unavailable"] == expected, "wrong dependency outage")
    require(isinstance(trace["samples"], list) and len(trace["samples"]) == plan["attempts"],
            "incomplete trace")
    events, samples = [], []
    for row in trace["samples"]:
        fields(row, {"attempt", "offset_ns", "case_sha256", "started_ns", "finished_ns", "outcome"})
        offset, begin, end = row["offset_ns"], row["started_ns"], row["finished_ns"]
        require(count(offset, 0) and count(begin) and count(end)
                and start + offset <= begin < end <= last, "early call or unobserved drain")
        # Reject unbounded fields before retaining samples across multiple files.
        require(count(row["attempt"]) and hex_value(row["case_sha256"], 64)
                and row["outcome"] in OUTCOMES, "invalid raw sample")
        events.extend(((begin, 1), (end, -1)))
        samples.append({"attempt": row["attempt"], "offset_ns": offset, "case_sha256": row["case_sha256"],
                        "outcome": row["outcome"], "elapsed_ns": end - (start + offset)})
    active = 0
    # End events precede new starts at the same instant.
    for _, delta in sorted(events):
        active += delta
        require(active <= plan["concurrency"], "more simultaneous requests than planned")
    return {"deployment_sha256": trace["deployment_sha256"], "samples": samples}


def assemble(plan, pin, windows, directory, *, windows_sha256=None):
    """Build the existing route-capture format only from a full cross-product of observed runs."""
    validate_plan(plan)
    fields(windows, {"schema", "scope", "plan_sha256", "runs"})
    conditions = ("normal", *plan["dependencies"])
    runs = windows["runs"]
    require(windows["schema"] == "tatarus.route-windows.v1" and windows["scope"] == plan["scope"]
            and windows["plan_sha256"] == pin and isinstance(runs, dict)
            and len(runs) == 2 * len(conditions), "incomplete or mismatched run inventory")
    pairs = {name: {} for name in conditions}
    witnessed = windows_sha256 is not None and profiled_plan(plan)
    for run_id, witness in runs.items():
        names = {"arm", "condition", "trace_sha256", "deployment_sha256", "from_ns", "through_ns", "unavailable"}
        fields(witness, names | {"evidence_sha256"} if witnessed else names)
        condition, arm = witness["condition"], witness["arm"]
        require(identifier(run_id) and hex_value(witness["trace_sha256"], 64)
                and identifier(condition) and condition in pairs and arm in ARMS
                and arm not in pairs[condition], "unknown or duplicate run")
        trace, _ = document(directory / f"{run_id}.trace", witness["trace_sha256"])
        pairs[condition][arm] = measured_arm(plan, pin, run_id, witness, trace)
        if witnessed:
            require(hex_value(witness["evidence_sha256"], 64), "missing monitor evidence pin")
            evidence, _ = read(directory / f"{run_id}.monitor", witness["evidence_sha256"])
            require(bool(evidence), "empty monitor evidence")
            if condition in ("revocation", "openfga"):
                require(trace["start_ns"] - witness["from_ns"] > (5_000 + plan["warmup_ms"]) * NS_PER_MS,
                        "unobserved cache expiry before warmup")
    capture = {"schema": "tatarus.route-capture.v1", "scope": plan["scope"],
               "candidate": plan["candidate"], "plan_sha256": pin, "runs": pairs}
    if witnessed:
        capture.update(schema=WITNESSED_CAPTURE, sources_sha256=windows_sha256)
    # Reuse the qualifier's schedule, outcome and percentile checks.
    return capture, compare(plan, capture, pin)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plan", "windows", "traces", "baseline", "deployment", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    for name in ("plan-sha256", "windows-sha256", "commit", "environment"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--scope", choices=("fixture", "measured"), required=True)
    args = parser.parse_args(argv)
    try:
        plan, pin = document(args.plan, args.plan_sha256)
        validate_plan(plan)
        candidate = {"commit": args.commit, "environment": args.environment,
                     "deployment_sha256": read(args.deployment)[1]}
        require(plan["candidate"] == candidate and plan["scope"] == args.scope
                and plan["baseline_sha256"] == read(args.baseline)[1], "unexpected deployment")
        windows, digest = document(args.windows, args.windows_sha256)
        capture, report = assemble(plan, pin, windows, args.traces, windows_sha256=digest)
        capture_digest = save(args.output, capture)
    except (ValueError, OSError, RecursionError, OverflowError):
        parser.exit(1, "Refused route capture. Check reviewed inputs, traces, windows and output.\n")
    print(json.dumps({**report, "capture_sha256": capture_digest, "windows_sha256": digest},
                     sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

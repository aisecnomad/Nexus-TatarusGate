#!/usr/bin/env python3
"""Predeclare and compare the isolated Envoy engineering fixture for RC-10."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve()
sys.path[:0] = [str(HERE.parents[2] / "ci")]
import route_latency  # noqa: E402
from reference_rig import object_members, require  # noqa: E402

ATTEMPTS = 12
INTERVAL_MS = 5


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def workload() -> str:
    """Pin the exact ordered canonical requests and their scheduled offer times."""
    schedule = hashlib.sha256()
    for attempt in range(1, ATTEMPTS + 1):
        body = encode({
            "id": attempt, "jsonrpc": "2.0", "method": "tools/call",
            "params": {"arguments": {"record_id": f"inv-2026-{attempt:03}"}, "name": "get_record"},
        })
        offset = (attempt - 1) * INTERVAL_MS * 1_000_000
        schedule.update(f"{attempt} {offset} {digest(body)}\n".encode("ascii"))
    return schedule.hexdigest()


def make_plan(qual: Path, commit: str) -> dict:
    deployment = (qual / "deployment.json").read_bytes()
    manifest = json.loads(deployment, object_pairs_hook=object_members)
    floor = (HERE.parents[3] / "crates/tatarus-policy/floor/release-1a.cedar").read_bytes()
    plan = {
        "schema": "tatarus.route-plan.v1",
        "scope": "fixture",
        "candidate": {
            "commit": commit,
            "deployment_sha256": digest(deployment),
            "environment": manifest["environment"],
        },
        "baseline_sha256": digest((qual / "baseline.json").read_bytes()),
        "collector_sha256": manifest["harness_sha256"],
        "rig": "isolated-netns",
        "versions": {"envoy": manifest["envoy_version"], "extproc": "0.1.0", "connector": "0.1.0"},
        "bundles": {digest(floor): floor.count(b"@id(")},
        "request_mix": "buffered-mcp-tools-call-read",
        "workload_sha256": workload(),
        "attempts": ATTEMPTS,
        "concurrency": 1,
        "window_ms": ATTEMPTS * INTERVAL_MS,
        "warmup_ms": 0,
        "caches_warm": False,
        "dependencies": ["exchange", "wal", "revocation"],
    }
    route_latency.validate_plan(plan)
    return plan


def prepare(qual: Path, commit: str) -> None:
    plan_bytes = encode(make_plan(qual, commit))
    with (qual / "RC-10.plan").open("xb") as output:
        output.write(plan_bytes)
    print(f"RC-10 fixture plan SHA-256 {digest(plan_bytes)}")


def project(rows: list) -> list:
    """Check actual sequential starts before projecting onto the shared offer schedule."""
    samples = []
    previous_finish = 0
    for row in rows:
        offset, started, elapsed = row["offset_ns"], row["started_ns"], row["elapsed_ns"]
        require(route_latency.count(offset, 0) and route_latency.count(started, 0)
                and route_latency.count(elapsed)
                and max(offset, previous_finish) <= started <= offset + elapsed,
                "invalid start or queued completion time")
        previous_finish = offset + elapsed
        samples.append({key: row[key] for key in
                        ("attempt", "offset_ns", "case_sha256", "elapsed_ns", "outcome")})
    return samples


def assemble(qual: Path) -> dict:
    report = json.loads((qual / "report.json").read_bytes(), object_pairs_hook=object_members)
    plan_bytes = (qual / "RC-10.plan").read_bytes()
    plan = make_plan(qual, report["commit"])
    require(plan_bytes == encode(plan) and report["plan_sha256"] == digest(plan_bytes),
            "fixture inputs differ from the predeclared plan")
    candidate = plan["candidate"]
    require(report["release_authorized"] is False
            and all(report[key] == value for key, value in candidate.items())
            and all(report[key] == plan[key] for key in ("rig", "versions", "warmup_ms"))
            and report["harness_sha256"] == plan["collector_sha256"]
            and {report["floor_sha256"]: report["floor_rules"]} == plan["bundles"],
            "unexpected fixture identity or conditions")
    runs = {}
    for name, pair in report["samples"].items():
        route_latency.fields(pair, {"baseline", "gateway"})
        runs[name] = {
            "baseline": {"deployment_sha256": plan["baseline_sha256"],
                         "samples": project(pair["baseline"])},
            "gateway": {"deployment_sha256": candidate["deployment_sha256"],
                        "samples": project(pair["gateway"])},
        }
    capture = {
        "schema": "tatarus.route-capture.v1",
        "scope": plan["scope"],
        "candidate": candidate,
        "plan_sha256": report["plan_sha256"],
        "runs": runs,
    }
    summary = route_latency.compare(plan, capture, digest(plan_bytes))
    require(summary["runs"]["normal"]["paired_successes"] == ATTEMPTS,
            "normal arm lost calls")
    capture_bytes = encode(capture)
    summary["capture_sha256"] = digest(capture_bytes)
    with (qual / "RC-10.capture").open("xb") as output:
        output.write(capture_bytes)
    with (qual / "route-latency.json").open("x", encoding="utf-8") as output:
        output.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--prepare", metavar="COMMIT")
    args = parser.parse_args()
    try:
        if args.prepare is not None:
            prepare(args.directory, args.prepare)
            return 0
        normal = assemble(args.directory)["runs"]["normal"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Refused RC-10 fixture: {error}", file=sys.stderr)
        return 1
    print(
        "RC-10 fixture gateway p50={p50} p95={p95} p99={p99} added_p99={delta} successes={ok}/{n}".format(
            p50=normal["gateway"]["p50_ns"],
            p95=normal["gateway"]["p95_ns"],
            p99=normal["gateway"]["p99_ns"],
            delta=normal["p99_difference_ns"],
            ok=normal["gateway"]["successes"],
            n=normal["gateway"]["attempts"],
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Turn the isolated-harness report into an RC-10 route comparison."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path[:0] = [str(HERE.parents[2] / "ci")]
import route_latency  # noqa: E402


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    qual = Path(sys.argv[1])
    report = json.loads((qual / "report.json").read_text(encoding="utf-8"))
    deployment = (qual / "deployment.json").read_bytes()
    baseline = (qual / "baseline.json").read_bytes()
    commit = report["commit"]
    environment = report["environment"]
    candidate = {
        "commit": commit,
        "deployment_sha256": digest(deployment),
        "environment": environment,
    }
    if candidate["deployment_sha256"] != report["deployment_sha256"]:
        raise SystemExit("deployment manifest changed after the run")
    samples = report["samples"]
    names = ("normal", "exchange", "wal", "revocation")
    first = samples["normal"]["gateway"]
    schedule = "".join(
        f"{row['attempt']} {row['offset_ns']} {row['case_sha256']}\n" for row in first
    ).encode("ascii")
    plan = {
        "schema": "tatarus.route-plan.v1",
        "scope": "measured",
        "candidate": candidate,
        "baseline_sha256": digest(baseline),
        "collector_sha256": report["harness_sha256"],
        "rig": report["rig"],
        "versions": report["versions"],
        "bundles": {report["floor_sha256"]: report["floor_rules"]},
        "request_mix": "buffered-mcp-tools-call-read",
        "workload_sha256": digest(schedule),
        "attempts": len(first),
        "concurrency": 1,
        "window_ms": 60_000,
        "warmup_ms": report["warmup_ms"],
        "caches_warm": True,
        "dependencies": ["exchange", "wal", "revocation"],
    }
    plan_bytes = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    plan_sha = digest(plan_bytes)
    def project(rows):
        return [
            {
                "attempt": row["attempt"],
                "offset_ns": row["offset_ns"],
                "case_sha256": row["case_sha256"],
                "elapsed_ns": row["elapsed_ns"],
                "outcome": row["outcome"],
            }
            for row in rows
        ]

    runs = {}
    for name in names:
        arm = samples[name]
        runs[name] = {
            "baseline": {
                "deployment_sha256": plan["baseline_sha256"],
                "samples": project(arm["baseline"]),
            },
            "gateway": {
                "deployment_sha256": candidate["deployment_sha256"],
                "samples": project(arm["gateway"]),
            },
        }
    capture = {
        "schema": "tatarus.route-capture.v1",
        "scope": "measured",
        "candidate": candidate,
        "plan_sha256": plan_sha,
        "runs": runs,
    }
    capture_bytes = json.dumps(capture, sort_keys=True, separators=(",", ":")).encode("utf-8")
    compared = route_latency.compare(plan, capture, plan_sha)
    if not compared["runs"]["normal"]["gateway"]["successes"]:
        raise SystemExit("normal gateway arm had no successes")
    if not compared["runs"]["normal"]["baseline"]["successes"]:
        raise SystemExit("normal baseline arm had no successes")
    (qual / "RC-10.plan").write_bytes(plan_bytes)
    (qual / "RC-10.capture").write_bytes(capture_bytes)
    summary = {
        "plan_sha256": plan_sha,
        "capture_sha256": digest(capture_bytes),
        "runs": compared["runs"],
        "release_authorized": False,
    }
    (qual / "route-latency.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    normal = compared["runs"]["normal"]
    print(
        "RC-10 gateway p50={p50} p95={p95} p99={p99} added_p99={delta} successes={ok}/{n}".format(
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

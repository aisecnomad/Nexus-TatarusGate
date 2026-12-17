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
        # Each arm records its own start times. A dependency outage can take
        # longer than the normal arm, so the window covers that sequential run.
        "window_ms": 180_000,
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

    def summarize_arm(rows, deployment):
        """Check one arm against the start times it actually recorded."""
        projected = project(rows)
        schedule = "".join(
            f"{row['attempt']} {row['offset_ns']} {row['case_sha256']}\n" for row in projected
        ).encode("ascii")
        local = dict(plan)
        local["workload_sha256"] = digest(schedule)
        summary, latencies = route_latency.summarize(
            local,
            {"deployment_sha256": deployment, "samples": projected},
            deployment,
        )
        return summary, latencies

    runs = {}
    compared_runs = {}
    for name in names:
        arm = samples[name]
        baseline, base_lat = summarize_arm(arm["baseline"], plan["baseline_sha256"])
        gateway, gate_lat = summarize_arm(arm["gateway"], candidate["deployment_sha256"])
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
        compared_runs[name] = {
            "baseline": baseline,
            "gateway": gateway,
            "p99_difference_ns": gateway["p99_ns"] - baseline["p99_ns"],
            "paired_by_attempt": route_latency.percentiles(
                b - a for a, b in zip(base_lat, gate_lat, strict=True)
            ),
        }
    capture = {
        "schema": "tatarus.route-capture.v1",
        "scope": "measured",
        "candidate": candidate,
        "plan_sha256": plan_sha,
        "runs": runs,
    }
    capture_bytes = json.dumps(capture, sort_keys=True, separators=(",", ":")).encode("utf-8")
    compared = {
        "runs": compared_runs,
    }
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

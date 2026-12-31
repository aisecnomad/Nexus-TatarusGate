#!/usr/bin/env python3
"""Summarise paired RC-10 route captures, including denied and failed attempts."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "traceability")]
import qualification_profile
from reference_rig import MAX_REPORT_BYTES, hex_value, percentiles, read_measurement, require


def fields(obj, names):
    require(isinstance(obj, dict) and obj.keys() == names, "unexpected fields")


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}", value)


def count(value, minimum=1):
    return type(value) is int and minimum <= value < 2**63


BUDGETED_PLAN = "tatarus.route-plan.v2"
WITNESSED_CAPTURE = "tatarus.route-capture.v2"
# Nearest-rank p99 selects the maximum below this size. This is a floor
# on resolution, not a claim that the sample represents a deployment.
P99_MIN = 100
# A compact capture spends at most 184 bytes on a sample. The rest is for its names and pins.
SAMPLE_BYTES = 192
BUDGET_FIELDS = {
    "max_gateway_p99_ns", "max_p99_difference_ns", "max_paired_delta_p99_ns",
    "max_baseline_errors", "max_gateway_errors", "min_paired_successes",
}


def profiled_plan(plan):
    return plan["schema"] == BUDGETED_PLAN and "profile" in plan


def validate_budgets(plan):
    budgets, attempts = plan["budgets"], plan["attempts"]
    fields(budgets, {"normal", *plan["dependencies"]})
    for condition, limits in budgets.items():
        fields(limits, BUDGET_FIELDS)
        minimum = P99_MIN if condition == "normal" else 0
        require(count(limits["min_paired_successes"], minimum)
                and limits["min_paired_successes"] <= attempts,
                "invalid paired success floor or insufficient samples")
        for arm in ("baseline", "gateway"):
            errors = limits[f"max_{arm}_errors"]
            require(count(errors, 0) and errors <= attempts, "invalid error budget")
            require(limits["min_paired_successes"] + errors <= attempts,
                    "contradictory error budget")
        require(count(limits["max_gateway_p99_ns"])
                and count(limits["max_p99_difference_ns"], 0)
                and count(limits["max_paired_delta_p99_ns"], 0),
                "invalid latency budget")


def validate_plan(plan):
    budgeted = isinstance(plan, dict) and plan.get("schema") == BUDGETED_PLAN
    expected = {"schema", "scope", "candidate", "baseline_sha256", "rig", "versions",
                "bundles", "collector_sha256", "request_mix", "workload_sha256",
                "caches_warm", "concurrency", "warmup_ms", "window_ms", "attempts",
                "dependencies"}
    if budgeted:
        expected.add("budgets")
        # Historical comparisons can omit a profile. Qualification requires one.
        if "profile" in plan:
            qualification_profile.require_profile(plan["profile"])
            expected.add("profile")
    fields(plan, expected)
    require((budgeted or plan["schema"] == "tatarus.route-plan.v1")
            and plan["scope"] in ("fixture", "measured"),
            "unknown plan schema or scope")
    candidate = plan["candidate"]
    fields(candidate, {"commit", "deployment_sha256", "environment"})
    require(hex_value(candidate["commit"], 40) and hex_value(candidate["deployment_sha256"], 64)
            and identifier(candidate["environment"])
            and all(hex_value(plan[k], 64) for k in ("baseline_sha256", "collector_sha256",
                                                     "workload_sha256"))
            and candidate["deployment_sha256"] != plan["baseline_sha256"],
            "missing or inconsistent candidate and baseline pins")
    versions, bundles = plan["versions"], plan["bundles"]
    require(identifier(plan["rig"]) and isinstance(versions, dict) and versions
            and all(identifier(k) and identifier(v) for k, v in versions.items())
            and isinstance(bundles, dict) and bundles
            and all(hex_value(k, 64) and count(v, 0) for k, v in bundles.items()),
            "missing rig, versions or signed bundle inventory")
    require(identifier(plan["request_mix"]) and type(plan["caches_warm"]) is bool
            and count(plan["warmup_ms"], 0)
            and all(count(plan[k]) for k in ("concurrency", "window_ms", "attempts")),
            "invalid load conditions")
    deps = plan["dependencies"]
    require(isinstance(deps, list) and deps and all(identifier(dep) for dep in deps)
            and len({dep.lower() for dep in deps} | {"normal"}) == len(deps) + 1,
            "missing, duplicate or reserved dependency")
    arms = 2 * (1 + len(deps))
    require(arms * plan["attempts"] * SAMPLE_BYTES <= MAX_REPORT_BYTES,
            "the capture cannot fit 32 MiB, plan fewer attempts")
    if budgeted:
        validate_budgets(plan)


def budget_failures(run, limits):
    """Check both latency definitions and both arms without discarding any attempt."""
    observed = {
        "max_gateway_p99_ns": run["gateway"]["p99_ns"],
        "max_p99_difference_ns": run["p99_difference_ns"],
        "max_paired_delta_p99_ns": run["paired_delta"]["p99_ns"],
        "max_gateway_errors": run["gateway"]["errors"],
        "max_baseline_errors": run["baseline"]["errors"],
    }
    failures = [key for key, value in observed.items() if value > limits[key]]
    if run["paired_successes"] < limits["min_paired_successes"]:
        failures.append("min_paired_successes")
    return failures


def summarize(plan, arm, expected_deployment):
    """Check the ordered replay including its offered times, then account for drain."""
    fields(arm, {"deployment_sha256", "samples"})
    require(arm["deployment_sha256"] == expected_deployment, "unexpected deployment")
    samples = arm["samples"]
    require(isinstance(samples, list) and len(samples) == plan["attempts"], "incomplete run")
    schedule = hashlib.sha256()
    window = plan["window_ms"] * 1_000_000
    duration = window
    previous = 0
    outcomes = Counter()
    latencies = []
    for i, row in enumerate(samples, 1):
        fields(row, {"attempt", "offset_ns", "case_sha256", "elapsed_ns", "outcome"})
        offset, case, elapsed = row["offset_ns"], row["case_sha256"], row["elapsed_ns"]
        require(count(row["attempt"]) and row["attempt"] == i and hex_value(case, 64)
                and count(offset, 0) and previous <= offset < window and count(elapsed)
                and row["outcome"] in ("ok", "denied", "error", "timeout"),
                "invalid attempt, schedule, timing or outcome")
        previous = offset
        schedule.update(f"{i} {offset} {case}\n".encode("ascii"))
        duration = max(duration, offset + elapsed)
        latencies.append(elapsed)
        outcomes[row["outcome"]] += 1
    require(schedule.hexdigest() == plan["workload_sha256"], "workload differs from plan")
    errors = outcomes["error"] + outcomes["timeout"]
    return {
        **percentiles(latencies), "duration_ns": duration, "attempts": len(samples),
        "successes": outcomes["ok"], "denied": outcomes["denied"],
        "errors": errors, "timeouts": outcomes["timeout"], "error_rate": errors / len(samples),
        "attempts_per_second": len(samples) * 10**9 / duration,
        "successes_per_second": outcomes["ok"] * 10**9 / duration,
    }, latencies


def compare(plan, capture, plan_sha256):
    validate_plan(plan)
    witnessed = isinstance(capture, dict) and capture.get("schema") == WITNESSED_CAPTURE
    names = {"schema", "scope", "candidate", "plan_sha256", "runs"}
    fields(capture, names | {"sources_sha256"} if witnessed else names)
    require((witnessed and hex_value(capture["sources_sha256"], 64)
             or capture["schema"] == "tatarus.route-capture.v1") and capture["scope"] == plan["scope"]
            and capture["candidate"] == plan["candidate"] and hex_value(plan_sha256, 64)
            and capture["plan_sha256"] == plan_sha256, "capture differs from reviewed plan")
    fields(capture["runs"], {"normal", *plan["dependencies"]})
    results = {}
    for condition, pair in capture["runs"].items():
        fields(pair, {"baseline", "gateway"})
        baseline, first = summarize(plan, pair["baseline"], plan["baseline_sha256"])
        gateway, second = summarize(plan, pair["gateway"], plan["candidate"]["deployment_sha256"])
        results[condition] = {
            "baseline": baseline, "gateway": gateway,
            "paired_successes": sum(
                before["outcome"] == after["outcome"] == "ok"
                for before, after in zip(pair["baseline"]["samples"], pair["gateway"]["samples"], strict=True)
            ),
            "p99_difference_ns": gateway["p99_ns"] - baseline["p99_ns"],
            "paired_delta": percentiles(b - a for a, b in zip(first, second, strict=True)),
        }
        # Keep every failed observation in the report. Only deployment
        # qualification rejects a structurally valid over-budget run.
        if plan["schema"] == BUDGETED_PLAN:
            results[condition]["budget_failures"] = budget_failures(
                results[condition], plan["budgets"][condition])
    return {
        "schema": "tatarus.route-report.v1", "release_authorized": False,
        "method": "nearest-rank", "plan_sha256": plan_sha256,
        "plan": plan, "runs": results,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--capture-sha256", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--deployment-sha256", required=True)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--scope", required=True, choices=("fixture", "measured"))
    args = parser.parse_args(argv)
    try:
        plan, pin = read_measurement(args.plan, args.plan_sha256)
        capture, digest = read_measurement(args.capture, args.capture_sha256)
        candidate = {"commit": args.commit, "deployment_sha256": args.deployment_sha256,
                     "environment": args.environment}
        require(isinstance(plan, dict) and plan.get("candidate") == candidate
                and plan.get("scope") == args.scope, "unexpected candidate or scope")
        result = compare(plan, capture, pin)
    except (ValueError, OSError, RecursionError):
        print("Refused route inputs. Check file pins, candidate, conditions and replay schedule.",
              file=sys.stderr)
        return 1
    print(json.dumps({**result, "capture_sha256": digest}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

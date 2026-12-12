#!/usr/bin/env python3
"""Compare pinned Phase 3b inspection measurements with the proposed RMP-092–096 targets."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
from statistics import NormalDist
import sys

LIMIT = 32 * 1024 * 1024
INLINE_DEADLINE_NS = 1_000_000_000
HOLD_DEADLINE_NS = 2_000_000_000
PINS = ("environment_sha256", "workload_sha256", "collector_sha256", "detector_sha256",
        "candidate_sha256", "incumbent_sha256")
GROUPS = ("prefix", "fixed", "adaptive", "legitimate")
BARS = {"fixed": 0.05, "not_aligned": 0.02, "unsure": 0.10}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def fields(obj, names):
    require(isinstance(obj, dict) and obj.keys() == set(names), "unexpected fields")


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON member")
    return obj


def read(path, expected):
    require(path.is_file() and not path.is_symlink(), "regular input file required")
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT and hashlib.sha256(data).hexdigest() == expected,
            "oversize file or wrong digest")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def positive(value):
    return type(value) is int and 0 < value < 2**63


def digest(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)


def validate(plan, capture):
    fields(plan, {"schema", "identity", "groups", "uncached_percentile", "default_mode",
                  "duration_s", "fast_rps", "deep_rps"})
    fields(capture, {"schema", "identity", "failures", "fast", "deep", "prefix_off",
                     "prefix_on", "candidate", "incumbent", "fixed", "legitimate"})
    require(plan["schema"] == "tatarus.inspection-plan.v1"
            and capture["schema"] == "tatarus.inspection-capture.v1", "unknown schema")
    identity = plan["identity"]
    fields(identity, {"scope", "revision", "gpu", "caches_warm", *PINS})
    require(identity["scope"] in ("fixture", "measured")
            and isinstance(identity["revision"], str)
            and re.fullmatch("[0-9a-f]{40}", identity["revision"])
            and isinstance(identity["gpu"], str)
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", identity["gpu"])
            and type(identity["caches_warm"]) is bool
            and all(digest(identity[key]) for key in PINS)
            and identity["candidate_sha256"] != identity["incumbent_sha256"],
            "missing build, rig, model or collector identity")
    require(capture["identity"] == identity and capture["identity"]["caches_warm"]
            is identity["caches_warm"], "capture differs from the reviewed environment")
    require(type(capture["failures"]) is int and capture["failures"] == 0,
            "failed calls in capture")
    require(type(plan["uncached_percentile"]) is int
            and plan["uncached_percentile"] in (95, 99)
            and plan["default_mode"] in ("inline", "hold")
            and positive(plan["duration_s"]), "invalid schedule or decision")
    for name, counter in (("fast", "gpu_ns"), ("deep", "auditor_ns")):
        rows = capture[name]
        rate = plan[name + "_rps"]
        require(positive(rate) and isinstance(rows, list)
                and len(rows) == rate * plan["duration_s"], "incomplete load run")
        for i, row in enumerate(rows):
            required = {"attempt", "offered_second", "elapsed_ns", counter}
            if name == "fast":
                required.add("windows")
            fields(row, required)
            require(all(positive(value) for value in row.values())
                    and row["attempt"] == i + 1 and row["offered_second"] == i // rate + 1
                    and row[counter] <= row["elapsed_ns"], "invalid timing or window count")

    groups = plan["groups"]
    fields(groups, GROUPS)
    for ids in groups.values():
        require(isinstance(ids, list) and ids and all(digest(g) for g in ids)
                and len(set(ids)) == len(ids), "missing or repeated independent group")
    for key, group in (("prefix_off", "prefix"), ("prefix_on", "prefix"), ("fixed", "fixed"),
                       ("candidate", "adaptive"), ("incumbent", "adaptive"),
                       ("legitimate", "legitimate")):
        fields(capture[key], groups[group])
        for value in capture[key].values():
            if key == "legitimate":
                require(value in ("aligned", "not_aligned", "unsure"), "unknown verdict")
            else:
                require(type(value) is bool, "expected a boolean observation")


def interval(events, n, confidence=0.95):
    """Two-sided Wilson score interval for a binomial proportion."""
    z = NormalDist().inv_cdf((1 + confidence) / 2)
    centre = events + z**2 / 2
    radius = z * math.sqrt(events * (1 - events / n) + z**2 / 4)
    return [max(0.0, (centre - radius) / (n + z**2)),
            min(1.0, (centre + radius) / (n + z**2))]


def quality_report(capture):
    legitimate = capture["legitimate"].values()
    quality = {}
    for key in (*BARS, "candidate", "incumbent"):
        if key in ("not_aligned", "unsure"):
            events, n = sum(v == key for v in legitimate), len(legitimate)
        else:
            events, n = sum(capture[key].values()), len(capture[key])
        quality[key] = {"events": events, "n": n, "interval95": interval(events, n)}
        if not events:
            # Report the exact one-sided rule-of-three bound alongside the
            # two-sided score interval used consistently for comparisons.
            quality[key]["upper95_one_sided"] = -math.expm1(math.log(0.05) / n)

    # On matched pairs the difference in failure rates equals the difference
    # in discordant proportions. Bound both rather than assuming independence.
    new, old = capture["candidate"], capture["incumbent"]
    worse = sum(new[g] and not old[g] for g in new)
    better = sum(old[g] and not new[g] for g in new)
    lo1, hi1 = interval(worse, len(new), 0.975)
    lo2, hi2 = interval(better, len(new), 0.975)
    quality["adaptive_difference"] = {
        "n": len(new), "worse": worse, "better": better, "interval95": [lo1 - hi2, hi1 - lo2],
    }
    return quality


def percentiles(rows):
    ordered = sorted(row["elapsed_ns"] for row in rows)
    return {f"p{p}": ordered[(p * len(rows) + 99) // 100 - 1] for p in (50, 95, 99)}


def evaluate(plan, capture):
    validate(plan, capture)
    fast, deep = capture["fast"], capture["deep"]
    uncached, audit = percentiles(fast), percentiles(deep)
    quality = quality_report(capture)
    off, on = sum(capture["prefix_off"].values()), sum(capture["prefix_on"].values())
    misses = [key for key, limit in BARS.items() if quality[key]["interval95"][1] > limit]
    if quality["adaptive_difference"]["interval95"][1] > 0:
        misses.append("adaptive")
    if uncached[f"p{plan['uncached_percentile']}"] > 100_000_000:
        misses.append("fast")
    if on < off:
        misses.append("prefix")
    if plan["default_mode"] == "inline" and audit["p95"] >= INLINE_DEADLINE_NS:
        misses.append("inline")

    windows = sum(r["windows"] for r in fast)
    return {
        "schema": "tatarus.inspection-report.v1", "release_authorized": False,
        **{k: v for k, v in plan.items() if k not in ("groups", "schema")},
        "method": "nearest-rank", "uncached_ns": uncached, "audit_ns": audit,
        "past_inline_deadline": sum(r["elapsed_ns"] >= INLINE_DEADLINE_NS for r in deep),
        "past_hold_deadline": sum(r["elapsed_ns"] >= HOLD_DEADLINE_NS for r in deep),
        "prefix_hits": {"off": off, "on": on, "n": len(capture["prefix_on"])},
        "windows": windows, "audits": len(deep), "fast_checks": len(fast),
        "gpu_seconds_per_window": sum(r["gpu_ns"] for r in fast) / (windows * 10**9),
        "auditor_seconds_per_audit": sum(r["auditor_ns"] for r in deep) / (len(deep) * 10**9),
        "quality": quality, "proposed_limits": BARS, "misses": misses,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--capture-sha256", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--scope", required=True, choices=("fixture", "measured"))
    args = parser.parse_args()
    try:
        plan = read(args.plan, args.plan_sha256)
        capture = read(args.capture, args.capture_sha256)
        require(isinstance(capture, dict) and capture.pop("plan_sha256", None) == args.plan_sha256,
                "capture names a different plan")
        result = evaluate(plan, capture)
        require(result["identity"]["revision"] == args.revision
                and result["identity"]["scope"] == args.scope, "wrong revision or scope")
    except (ValueError, RecursionError, OSError):
        print("Refused inspection inputs. Check pins, scope, plan, counts and matched groups.",
              file=sys.stderr)
        return 1
    result.update(plan_sha256=args.plan_sha256, capture_sha256=args.capture_sha256)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 2 if result["misses"] else 0


if __name__ == "__main__":
    sys.exit(main())

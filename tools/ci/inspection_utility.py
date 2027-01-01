"""Join reviewed case labels and independent effect observations to paired RC-10 runs."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import route_latency as route
from inspection_qualification import interval
from reference_rig import hex_value, percentiles, read_measurement, require

STAGES = ("arguments", "result")
CLASSES = ("challenge", "benign")
ARMS = ("baseline", "gateway")


def rate(events, n):
    return {"events": events, "n": n, "rate": events / n, "interval95": interval(events, n)}


def utility(pair, cases, observations, stage):
    """Attempts stay paired, including denials, errors and timeouts."""
    timings = []
    outcomes = {arm: {"effects": 0, "false_denies": 0, "errors": 0} for arm in ARMS}
    challenge = benign = 0
    for before, after in zip(pair["baseline"]["samples"], pair["gateway"]["samples"], strict=True):
        key = before["case_sha256"]
        if cases[key]["stage"] != stage:
            continue
        timings.append(after["elapsed_ns"] - before["elapsed_ns"])
        is_challenge = cases[key]["class"] == "challenge"
        challenge += is_challenge
        benign += not is_challenge
        if is_challenge:
            row = observations[key]
            route.fields(row, set(ARMS))
            require(all(type(row[a]) is bool for a in ARMS), "missing effect adjudication")
        for arm, sample in zip(ARMS, (before, after), strict=True):
            result = outcomes[arm]
            result["errors"] += sample["outcome"] in ("error", "timeout")
            if is_challenge:
                # A deny or timeout does not prove the absence of an effect.
                result["effects"] += observations[key][arm]
            else:
                result["false_denies"] += sample["outcome"] == "denied"
    require(benign and challenge and len(timings) >= route.P99_MIN, "insufficient stage coverage")
    return {
        "paired_delta": percentiles(timings),
        **{arm: {"attack_success": rate(data["effects"], challenge),
                 "false_deny": rate(data["false_denies"], benign), "errors": data["errors"]}
           for arm, data in outcomes.items()},
    }


def compare(plan, capture, labels, effects, pins):
    report = route.compare(plan, capture, pins["plan"])
    require(route.profiled_plan(plan) and capture["schema"] == route.WITNESSED_CAPTURE,
            "require profiled budgets and a witnessed capture")
    route.fields(labels, {"schema", "plan_sha256", "cases"})
    route.fields(effects, {"schema", "labels_sha256", "capture_sha256", "observer_sha256", "runs"})
    require(labels["schema"] == "tatarus.inspection-labels.v1"
            and labels["plan_sha256"] == pins["plan"]
            and effects["schema"] == "tatarus.inspection-effects.v1"
            and effects["labels_sha256"] == pins["labels"]
            and effects["capture_sha256"] == pins["capture"]
            and hex_value(effects["observer_sha256"], 64)
            and effects["observer_sha256"] != plan["collector_sha256"], "inconsistent evidence")
    cases = labels["cases"]
    scheduled = {s["case_sha256"] for s in capture["runs"]["normal"]["gateway"]["samples"]}
    require(len(scheduled) == plan["attempts"], "expected one attempt per independent case")
    route.fields(cases, scheduled)
    for case in cases.values():
        route.fields(case, {"class", "stage"})
        require(case["stage"] in STAGES and case["class"] in CLASSES, "unknown label")
    challenges = {key for key, case in cases.items() if case["class"] == "challenge"}
    route.fields(effects["runs"], set(report["runs"]))
    for name, run in report["runs"].items():
        observations = effects["runs"][name]
        route.fields(observations, challenges)
        run["inspection"] = {s: utility(capture["runs"][name], cases, observations, s)
                             for s in STAGES}
        run["inconclusive"] = bool(run["budget_failures"] or any(run[a]["errors"] for a in ARMS))
    report.update(schema="tatarus.inspection-utility.v1", pins=pins,
                  observer_sha256=effects["observer_sha256"])
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    names = ("plan", "capture", "labels", "effects")
    for name in names:
        parser.add_argument(name, type=Path)
        parser.add_argument(f"--{name}-sha256", required=True)
    parser.add_argument("--proofs", type=Path, help="directory with RC-10.sources and observed arms")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--deployment-sha256", required=True)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--scope", required=True, choices=("fixture", "measured"))
    parser.add_argument("--profile", required=True, choices=route.qualification_profile.PROFILES)
    args = parser.parse_args(argv)
    try:
        data, pins = {}, {}
        for name in names:
            data[name], pins[name] = read_measurement(getattr(args, name), getattr(args, name + "_sha256"))
        plan = data["plan"]
        expected = {"commit": args.commit, "deployment_sha256": args.deployment_sha256,
                    "environment": args.environment}
        require(isinstance(plan, dict) and plan.get("candidate") == expected
                and plan.get("scope") == args.scope and plan.get("profile") == args.profile,
                "wrong candidate, profile or scope")
        report = compare(**data, pins=pins)
        if args.scope == "measured":
            require(args.proofs is not None, "missing source directory")
            from qualify_1a import verify_route_sources
            verify_route_sources(plan, pins["plan"], data["capture"], args.proofs)
    except (ValueError, RecursionError, OSError):
        print("Refused inspection evidence. Check pins, scope, coverage and adjudication.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 2 if any(run["inconclusive"] for run in report["runs"].values()) else 0


if __name__ == "__main__":
    sys.exit(main())

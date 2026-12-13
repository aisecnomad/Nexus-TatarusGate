"""Check recorded drill coverage and recovery measurements without changing acceptance."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/ci"))
from reference_rig import hex_value, read_measurement, require  # noqa: E402

MINUTE = 60_000
FOUR_WEEKS = 28 * 24 * 60 * MINUTE
# OPS-065 and DEP-212/215/216/223/224. Keep the two databases separate.
STORE_TARGETS = {
    "postgres_1": (30 * MINUTE, 5 * MINUTE),
    "postgres_2": (30 * MINUTE, 5 * MINUTE),
    "vault": (30 * MINUTE, 5 * MINUTE),
    "policy_registry_configuration": (30 * MINUTE, 0),
}


def fields(value, keys):
    require(isinstance(value, dict) and value.keys() == set(keys), "unexpected record fields")


def duration(value):
    require(type(value) is int and 0 <= value < 2**63, "expected nonnegative milliseconds")
    return value


def timestamp(value, now):
    require(0 < duration(value) <= now, "invalid or future timestamp")
    return value


def runbooks(directory=ROOT / "docs/how-to"):
    """Use the versioned table. A reformatted or missing row must be reviewed."""
    table = (directory / "runbooks.md").read_text(encoding="utf-8").splitlines()
    rows = [line for line in table if line.startswith("|")][2:]
    inventory = {}
    for line in rows:
        link = re.match(r"^\| \[[^]]+\]\(([a-z0-9-]+\.md)\) \|", line)
        require(link and link[1] not in inventory, "invalid or duplicate runbook")
        inventory[link[1]] = hashlib.sha256((directory / link[1]).read_bytes()).hexdigest()
    # Review changes to the 16-row RMP-080 contract before accepting a new index.
    require(len(inventory) == 16, "expected exactly 16 indexed runbooks")
    return inventory


def drills(data, now):
    required = runbooks()
    fields(data, required)
    missed = []
    for name, record in data.items():
        fields(record, {"runbook_sha256", "receipt_sha256", "completed_ms", "outcome"})
        timestamp(record["completed_ms"], now)
        require(record["runbook_sha256"] == required[name] and hex_value(record["receipt_sha256"], 64),
                "missing receipt or stale runbook")
        require(record["outcome"] in ("pass", "fail", "inconclusive"), "invalid outcome")
        if record["outcome"] != "pass":
            missed.append(name)
    return {"runbooks_recorded": len(data), "review_required": sorted(missed)}


def recovery(data, now):
    fields(data, {"declared_ms", "traffic_moved_ms", "stores", "report_sha256"})
    require(hex_value(data["report_sha256"], 64), "missing recovery report")
    start = timestamp(data["declared_ms"], now)
    traffic = duration(timestamp(data["traffic_moved_ms"], now) - start)
    missed = ["traffic"] if traffic > 15 * MINUTE else []
    fields(data["stores"], STORE_TARGETS)
    times = {}
    for name, (rto, rpo) in STORE_TARGETS.items():
        store = data["stores"][name]
        fields(store, {"restored_ms", "loss_ms"})
        elapsed = duration(timestamp(store["restored_ms"], now) - start)
        loss = duration(store["loss_ms"])
        times[name] = {"restore_ms": elapsed, "loss_ms": loss}
        if elapsed > rto:
            missed.append(name + ".restore")
        if loss > rpo:
            missed.append(name + ".loss")
    return {"traffic_move_ms": traffic, "stores": times, "review_required": missed}


def soak(data, now):
    fields(data, {"intervals", "game_days", "external_report_sha256"})
    require(hex_value(data["external_report_sha256"], 64), "missing outside report")
    periods = data["intervals"]
    require(isinstance(periods, list) and periods, "missing soak intervals")
    last = None
    elapsed = 0
    for row in periods:
        fields(row, {"start_ms", "end_ms", "report_sha256"})
        start, end = (timestamp(row[key], now) for key in ("start_ms", "end_ms"))
        require(hex_value(row["report_sha256"], 64) and start < end, "invalid interval")
        require(last is None or last == start, "gap, overlap or reordered soak intervals")
        elapsed += end - start
        last = end
    days = data["game_days"]
    require(isinstance(days, list) and days, "missing game day records")
    for day in days:
        fields(day, {"completed_ms", "receipt_sha256"})
        timestamp(day["completed_ms"], now)
        require(hex_value(day["receipt_sha256"], 64), "missing game day receipt")
    require(len({d["receipt_sha256"] for d in days}) == len(days), "repeated game day receipt")
    return {"continuous_ms": elapsed, "game_day_records": len(days),
            "review_required": ["soak_duration"] if elapsed < FOUR_WEEKS else []}


CHECKS = {"RMP-080": drills, "RMP-112": recovery, "RMP-120": soak}


def check(record, expected, requirement, scope, now):
    fields(record, {"schema", "candidate", "scope", "requirement", "data"})
    require(record["schema"] == "tatarus.operations.v1" and record["requirement"] == requirement
            and scope in ("fixture", "measured") and record["scope"] == scope,
            "wrong schema, requirement or scope")
    fields(expected, {"commit", "deployment_sha256", "environment"})
    require(hex_value(expected["commit"], 40) and hex_value(expected["deployment_sha256"], 64)
            and isinstance(expected["environment"], str) and expected["environment"].strip()
            and record["candidate"] == expected, "unexpected candidate")
    summary = CHECKS[requirement](record["data"], now)
    return {"schema": "tatarus.operations-report.v1", "candidate": expected, "scope": scope,
            "requirement": requirement, "release_authorized": False, **summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--requirement", choices=CHECKS, required=True)
    parser.add_argument("--scope", choices=("fixture", "measured"), required=True)
    for arg in ("commit", "deployment-sha256", "environment"):
        parser.add_argument("--" + arg, required=True)
    args = parser.parse_args()
    candidate = {"commit": args.commit, "deployment_sha256": args.deployment_sha256,
                 "environment": args.environment}
    try:
        record, pin = read_measurement(args.record, args.sha256)
        result = check(record, candidate, args.requirement, args.scope, time.time_ns() // 1_000_000)
    except (OSError, ValueError, RecursionError) as error:
        reason = str(error) if type(error) is ValueError else "unreadable evidence"
        print(f"Operational evidence refused ({reason})", file=sys.stderr)
        return 2
    print(json.dumps({**result, "record_sha256": pin}, indent=2, sort_keys=True))
    return 1 if result["review_required"] else 0


if __name__ == "__main__":
    sys.exit(main())

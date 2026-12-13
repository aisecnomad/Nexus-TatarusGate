"""Check recorded drill coverage and recovery measurements without changing acceptance."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/ci"))
from reference_rig import (  # noqa: E402
    MAX_REPORT_BYTES, hex_value, object_members, read_measurement, require,
)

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


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", value),
            "expected a canonical identifier")
    return value


def count(value):
    require(type(value) is int and 0 <= value < 2**63, "expected nonnegative integer count")
    return value


def _reject_constant(_):
    raise ValueError("invalid JSON number")


class Sources:
    """Read only the content-addressed objects referenced by the reviewed record."""

    def __init__(self, directory, record, *, record_pin=None):
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            self._dir_fd = os.open(directory, dir_flags)
        except OSError as error:
            raise ValueError("expected evidence directory") from error
        self.directory = directory
        self.binding = {key: record[key] for key in ("candidate", "scope", "requirement")}
        self.record_pin = record_pin
        self.verified = set()
        self.remaining = 512 * 1024 * 1024

    def close(self):
        if self._dir_fd is not None:
            os.close(self._dir_fd)
            self._dir_fd = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _read(self, pin):
        require(
            hex_value(pin, 64) and pin not in self.verified and pin != self.record_pin,
            "invalid or reused source digest",
        )
        open_flags = (
            os.O_RDONLY
            | os.O_NOFOLLOW
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOCTTY", 0)
        )
        try:
            fd = os.open(pin, open_flags, dir_fd=self._dir_fd)
        except OSError as error:
            raise ValueError("missing regular evidence file") from error
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode), "missing regular evidence file")
        except Exception:
            os.close(fd)
            raise
        limit = min(self.remaining, MAX_REPORT_BYTES)
        with os.fdopen(fd, "rb") as source:
            raw = source.read(limit + 1)
        require(len(raw) <= limit and raw.strip(), "empty or oversized evidence")
        require(hashlib.sha256(raw).hexdigest() == pin, "source digest mismatch")
        self.verified.add(pin)
        self.remaining -= len(raw)
        return raw

    def observation(self, pin, kind):
        source = json.loads(
            self._read(pin).decode("utf-8"),
            object_pairs_hook=object_members,
            parse_constant=_reject_constant,
        )
        keys = {"schema", "kind", "data", *self.binding}
        fields(source, keys if kind == "plan" else keys | {"source_sha256"})
        require(source["schema"] == "tatarus.operations-source.v1" and source["kind"] == kind
                and all(source[key] == value for key, value in self.binding.items()),
                "source does not match candidate, scope or purpose")
        if kind != "plan":
            self._read(source["source_sha256"])
        return source["data"]


def verify_drills(sources, data, summary):
    durations = {}
    for page, row in data.items():
        receipt = sources.observation(row["receipt_sha256"], "runbook")
        fields(receipt, {"page", "started_ms", "completed_ms", "outcome", "runbook_sha256",
                         "reviewer", "targets_met"})
        require(receipt["page"] == page and receipt["runbook_sha256"] == row["runbook_sha256"]
                and receipt["outcome"] == row["outcome"]
                and timestamp(receipt["completed_ms"], row["completed_ms"]) == row["completed_ms"],
                "runbook receipt disagrees with index")
        identifier(receipt["reviewer"])
        durations[page] = row["completed_ms"] - timestamp(receipt["started_ms"], row["completed_ms"])
        require(type(receipt["targets_met"]) is bool, "missing drill target assessment")
        if not receipt["targets_met"] and page not in summary["review_required"]:
            summary["review_required"].append(page)
    summary["execution_ms"] = durations


def reconcile(sample, missed):
    """Compare the same successful recovery probes across independently exported populations."""
    fields(sample, {"intents", "mints", "outcomes", "receipts", "backend", "unresolved"})
    populations = {}
    for key, rows in sample.items():
        require(isinstance(rows, list) and all(hex_value(value, 64) for value in rows),
                "missing operation fingerprints")
        populations[key] = set(rows)
        if len(populations[key]) != len(rows):
            missed.append("duplicate." + key)
    require(populations["intents"], "no post-recovery probes")
    if populations["unresolved"]:
        missed.append("unresolved_operations")
    for key in ("mints", "outcomes", "receipts", "backend"):
        if populations[key] != populations["intents"]:
            missed.append("mismatch." + key)
    return {key: len(rows) for key, rows in sample.items()}


def verify_recovery(sources, data, summary, now):
    raw = sources.observation(data["report_sha256"], "regional")
    fields(raw, {"declared_ms", "traffic_moved_ms", "lost_region", "recovery_region", "stores",
                 "fenced_ms", "pinned_tenants_moved", "revocations_replayed_ms", "first_delegation_ms",
                 "limits_rebuilt_ms", "first_high_impact_ms", "first_completed_ms", "reconciliation"})
    require(identifier(raw["lost_region"]) != identifier(raw["recovery_region"]),
            "regional failover needs two regions")
    start = data["declared_ms"]
    traffic = data["traffic_moved_ms"]
    require(timestamp(raw["declared_ms"], now) == start and timestamp(raw["traffic_moved_ms"], now) == traffic,
            "timeline disagrees with regional report")
    missed = summary["review_required"]
    fields(raw["stores"], STORE_TARGETS)
    for name, store in raw["stores"].items():
        row = data["stores"][name]
        if name == "policy_registry_configuration":
            fields(store, {"restored_ms", "expected_sha256", "applied_sha256"})
            require(all(hex_value(store[k], 64) for k in ("expected_sha256", "applied_sha256")),
                    "missing signed configuration inventory digests")
            if store["expected_sha256"] != store["applied_sha256"]:
                missed.append("configuration_mismatch")
        else:
            fields(store, {"restored_ms", "last_ack_ms", "recovered_through_ms"})
            last_ack = timestamp(store["last_ack_ms"], start)
            recovered = timestamp(store["recovered_through_ms"], last_ack)
            require(last_ack - recovered == row["loss_ms"], "data loss disagrees with source")
        require(timestamp(store["restored_ms"], now) == row["restored_ms"],
                "restore timestamp disagrees with source")
    events = ("fenced_ms", "revocations_replayed_ms", "first_delegation_ms",
              "limits_rebuilt_ms", "first_completed_ms")
    for key in events:
        require(timestamp(raw[key], now) >= start, "event precedes failover")
    if count(raw["pinned_tenants_moved"]) or raw["fenced_ms"] > traffic:
        missed.append("routing")
    require(raw["first_completed_ms"] >= max(traffic, raw["first_delegation_ms"]),
            "governed call precedes routing or delegation")
    # DEP-172 requires the primary. The numbered rows do not identify it.
    restored = [raw["stores"][key]["restored_ms"] for key in ("postgres_1", "postgres_2")]
    if raw["first_completed_ms"] < min(restored):
        missed.append("governed_before_primary")
    elif raw["first_completed_ms"] < max(restored):
        missed.append("primary_restore_unverified")
    if raw["first_delegation_ms"] < raw["revocations_replayed_ms"]:
        missed.append("delegation_before_replay")
    if raw["first_high_impact_ms"] is not None:
        first = timestamp(raw["first_high_impact_ms"], now)
        require(first >= start, "high-impact observation precedes failover")
        last_restore = max(store["restored_ms"] for store in raw["stores"].values())
        if first < max(traffic, last_restore, raw["first_delegation_ms"],
                       raw["revocations_replayed_ms"], raw["limits_rebuilt_ms"]):
            missed.append("early_high_impact")
    summary["operation_counts"] = reconcile(raw["reconciliation"], missed)


def verify_soak(sources, data, summary, plan_pin, now):
    require(plan_pin is not None, "RMP-120 source checks need the approved plan digest")
    plan = sources.observation(plan_pin, "plan")
    fields(plan, {"approved_ms", "games", "sample_ms", "min_attempts", "operator_org", "assessor_org"})
    approved = timestamp(plan["approved_ms"], data["intervals"][0]["start_ms"])
    require(identifier(plan["operator_org"]) != identifier(plan["assessor_org"]),
            "outside assessment requires distinct organisations")
    cadence, minimum = duration(plan["sample_ms"]), count(plan["min_attempts"])
    require(cadence and minimum, "missing planned workload")
    missed = summary["review_required"]
    attempts = 0
    for interval in data["intervals"]:
        period = sources.observation(interval["report_sha256"], "soak")
        fields(period, {"start_ms", "end_ms", "attempts_per_sample"})
        start, end = timestamp(period["start_ms"], now), timestamp(period["end_ms"], now)
        samples = period["attempts_per_sample"]
        require(start == interval["start_ms"] and end == interval["end_ms"]
                and isinstance(samples, list) and len(samples) * cadence == end - start,
                "missing or mismatched soak samples")
        for sample in samples:
            attempts += count(sample)
            if sample < minimum and "workload" not in missed:
                missed.append("workload")
    windows = {}
    require(isinstance(plan["games"], list) and plan["games"], "missing approved games")
    for game in plan["games"]:
        fields(game, {"id", "start_ms", "end_ms"})
        name = identifier(game["id"])
        start, end = duration(game["start_ms"]), duration(game["end_ms"])
        require(approved <= start < end and name not in windows, "invalid game schedule")
        windows[name] = (start, end)
    for day in data["game_days"]:
        receipt = sources.observation(day["receipt_sha256"], "game")
        fields(receipt, {"id", "completed_ms", "outcome"})
        name = identifier(receipt["id"])
        require(name in windows, "unscheduled or duplicate game")
        start, end = windows.pop(name)
        completed = timestamp(receipt["completed_ms"], now)
        require(completed == day["completed_ms"] and start <= completed < end,
                "game day outside approved window")
        require(receipt["outcome"] in ("pass", "fail", "inconclusive"), "invalid game outcome")
        if receipt["outcome"] != "pass":
            missed.append("game." + name)
    require(not windows, "scheduled game missing")
    outside = sources.observation(data["external_report_sha256"], "outside")
    fields(outside, {"assessor_org", "completed_ms", "findings", "unresolved"})
    require(outside["assessor_org"] == plan["assessor_org"]
            and timestamp(outside["completed_ms"], now) >= approved, "unexpected outside review")
    require(count(outside["unresolved"]) <= count(outside["findings"]), "invalid findings counts")
    if outside["unresolved"]:
        missed.append("outside_findings")
    summary.update(plan_sha256=plan_pin, attempts=attempts, findings=outside["findings"])


CHECKS = {"RMP-080": drills, "RMP-112": recovery, "RMP-120": soak}


def check(record, expected, requirement, scope, now, *, evidence_dir=None, plan_pin=None, record_pin=None):
    fields(record, {"schema", "candidate", "scope", "requirement", "data"})
    require(record["schema"] == "tatarus.operations.v1" and requirement in CHECKS
            and record["requirement"] == requirement
            and scope in ("fixture", "measured") and record["scope"] == scope,
            "wrong schema, requirement or scope")
    fields(expected, {"commit", "deployment_sha256", "environment"})
    require(hex_value(expected["commit"], 40) and hex_value(expected["deployment_sha256"], 64)
            and isinstance(expected["environment"], str) and expected["environment"].strip()
            and record["candidate"] == expected, "unexpected candidate")
    summary = CHECKS[requirement](record["data"], now)
    require(scope == "fixture" or evidence_dir is not None, "measured records need source evidence")
    require(plan_pin is None or (requirement == "RMP-120" and evidence_dir is not None),
            "unexpected plan digest")
    if evidence_dir is not None:
        with Sources(evidence_dir, record, record_pin=record_pin) as sources:
            if requirement == "RMP-080":
                verify_drills(sources, record["data"], summary)
            elif requirement == "RMP-112":
                verify_recovery(sources, record["data"], summary, now)
            else:
                verify_soak(sources, record["data"], summary, plan_pin, now)
            summary["verified_files"] = len(sources.verified)
    return {"schema": "tatarus.operations-report.v1", "candidate": expected, "scope": scope,
            "requirement": requirement, "release_authorized": False, **summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--evidence-dir", type=Path, help="source objects, required for measured evidence")
    parser.add_argument("--plan-sha256", help="independent digest of the approved RMP-120 plan")
    parser.add_argument("--requirement", choices=CHECKS, required=True)
    parser.add_argument("--scope", choices=("fixture", "measured"), required=True)
    for arg in ("commit", "deployment-sha256", "environment"):
        parser.add_argument("--" + arg, required=True)
    args = parser.parse_args()
    candidate = {"commit": args.commit, "deployment_sha256": args.deployment_sha256,
                 "environment": args.environment}
    try:
        record, pin = read_measurement(args.record, args.sha256)
        result = check(record, candidate, args.requirement, args.scope, time.time_ns() // 1_000_000,
                       evidence_dir=args.evidence_dir, plan_pin=args.plan_sha256, record_pin=pin)
    except (OSError, ValueError, RecursionError) as error:
        reason = str(error) if type(error) is ValueError else "unreadable evidence"
        print(f"Operational evidence refused ({reason})", file=sys.stderr)
        return 2
    print(json.dumps({**result, "record_sha256": pin}, indent=2, sort_keys=True))
    return 1 if result["review_required"] else 0


if __name__ == "__main__":
    sys.exit(main())

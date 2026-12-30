"""Recompute RC-6 from the full connected population and account for every other gateway."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
from reference_rig import hex_value, percentiles, require  # noqa: E402
from route_latency import count, fields, identifier  # noqa: E402
import qualification_profile as profile  # noqa: E402

DAYS = profile.PRODUCTION_DRILL_DAYS
MINUTES = profile.PRODUCTION_DRILL_MINUTES
MINUTE_MS = 60_000
SECOND_NS = 1_000_000_000


def population(names):
    require(isinstance(names, list) and names and all(identifier(n) for n in names)
            and len(names) == len(set(names)), "invalid gateway inventory")
    return set(names)


def last_event(row, name):
    # Null is explicit evidence of no event in the observation interval.
    value = row[name]
    require(value is None or (type(value) is int and -(2**63) < value < 2**63),
            "expected signed offset from durable revocation or null")
    return value


def disconnected(row):
    fields(row, {"state", "age_ms", "writes", "high_impact", "delegations",
                 "new_trees", "existing_reads"})
    age = row["age_ms"]
    if row["state"] == "unverified":
        require(age is None and count(row["existing_reads"], 0) and row["existing_reads"] == 0,
                "unverified gateway admitted work")
    else:
        require(row["state"] == "stale" and count(age, 5000)
                and count(row["existing_reads"], 0), "invalid stale-heartbeat read observation")
    for field in ("writes", "high_impact", "delegations", "new_trees", "existing_reads"):
        require(count(row[field], 0) and row[field] == 0, "disconnected node admitted new work")


def boundary_observations(receipt, candidate, qualification, start, end):
    """Bind the measured v2 receipt to this review and its half-open UTC window."""
    fields(receipt, {"schema", "scope", "candidate", "profile", "observed_ms", "boundary"})
    require(receipt["schema"] == "tatarus.drill-boundary.v2"
            and receipt["scope"] == "measured" and receipt["candidate"] == candidate,
            "expected measurements for this deployment in a v2 boundary receipt")
    require(receipt["profile"] == qualification, "boundary profile differs from the review")
    observed = receipt["observed_ms"]
    require(count(observed) and start <= observed < end, "boundary observations outside selected window")
    return receipt["boundary"]


def read_boundary(probes, roster):
    """Require positive controls and explicit freshness refusals on every gateway."""
    fields(probes, roster)
    ages = {"control": 4999, "stale": 5000, "unverified": None}
    for cases in probes.values():
        fields(cases, ages.keys())
        for state, age in ages.items():
            case = cases[state]
            fields(case, {"age_ms", "existing", "new"})
            require(case["age_ms"] == age and (age is None or count(case["age_ms"])),
                    "unexpected read probe age")
            for tree in ("existing", "new"):
                result = case[tree]
                fields(result, {"attempts", "accepted", "stale_freshness"})
                attempts = result["attempts"]
                require(count(attempts) and count(result["accepted"], 0)
                        and count(result["stale_freshness"], 0), "missing read probe counts")
                allowed = attempts if state == "control" else 0
                require(result["accepted"] == allowed and result["stale_freshness"] == attempts - allowed,
                        "read probes must succeed before the boundary and fail closed on freshness")


def validate_minute(row, slot, rosters, deadline, now):
    """Apply the same per-minute rules at collection and final review."""
    fields(row, {"commit_ms", "roster", "last_mint_ns", "gateways"})
    commit = row["commit_ms"]
    require(count(commit) and slot <= commit < slot + MINUTE_MS,
            "missing, repeated or misplaced drill")
    mint = last_event(row, "last_mint_ns")
    require(mint is None or mint <= 0, "mint after durable revocation")
    require(identifier(row["roster"]) and row["roster"] in rosters, "unknown roster")
    nodes = row["gateways"]
    fields(nodes, rosters[row["roster"]])
    connected = {}
    for name, sample in nodes.items():
        require(isinstance(sample, dict), "missing gateway observation")
        if sample.get("state") != "connected":
            disconnected(sample)
            continue
        fields(sample, {"state", "first_deny_ns", "last_dispatch_ns", "last_arrival_ns"})
        deny = sample["first_deny_ns"]
        last = last_event(sample, "last_dispatch_ns")
        arrival = last_event(sample, "last_arrival_ns")
        require(count(deny, 0) and commit * 1_000_000 + deny <= now * 1_000_000,
                "invalid first denial")
        require(last is None or last <= deny, "dispatch after first denial")
        # The last arrival can be for an earlier request if the final dispatch timed out.
        require(arrival is None or (last is not None and arrival <= last + deadline
                and commit * 1_000_000 + arrival <= now * 1_000_000),
                "arrival outside the route deadline")
        # An observed absence after commit contributes zero, never a dropped pair.
        connected[name] = max(0, last or 0)
    require(connected, "no connected gateway in drill minute")
    return connected


def evaluate(manifest, candidate, load_day, *, include_series=False,
             qualification=profile.PRODUCTION):
    """Use actual last dispatch for RC-6. First denial is an additional REV-097 measure."""
    qualification = profile.require_profile(qualification)
    days_needed, minutes = profile.drill_window(qualification)
    require(isinstance(manifest, dict) and manifest.get("profile") == qualification,
            "drill series profile differs from the review")
    expected = {"start_ms", "deadline_ns", "days", "boundary_receipt", "profile"}
    if qualification == profile.PRODUCTION:
        expected.add("renewals_sha256")
    fields(manifest, expected)
    if qualification == profile.PRODUCTION:
        require(hex_value(manifest["renewals_sha256"], 64), "missing renewal evidence pin")
    start, deadline = manifest["start_ms"], manifest["deadline_ns"]
    days = manifest["days"]
    require(count(start) and count(deadline) and isinstance(days, list)
            and len(days) == days_needed and all(hex_value(d, 64) for d in days)
            and len(set(days)) == days_needed, "missing or duplicate drill day")
    short_run = qualification == profile.TEST_ENVIRONMENT
    require(start % MINUTE_MS == 0, "drill window must start on a UTC minute")
    now = time.time_ns() // 1_000_000
    end = start + days_needed * minutes * MINUTE_MS
    require(end <= now, "incomplete drill window")
    # Exercise the two boundaries separately, even if all nodes stayed connected.
    boundary = boundary_observations(manifest["boundary_receipt"], candidate, qualification, start, end)
    fields(boundary, {"stale", "unverified", "read_probes"})
    for state in ("stale", "unverified"):
        case = boundary[state]
        disconnected(case)
        require(case["state"] == state, "missing heartbeat boundary")
    require(boundary["stale"]["age_ms"] == 5000, "missing five-second boundary")

    observed_gateways = set()
    dispatches, denials, slowest = [], [], []
    by_gateway = {}
    other = Counter()
    maxima = {"last_mint_ns": None, "last_dispatch_ns": None, "last_arrival_ns": None}
    for day_index, pin in enumerate(days):
        day = load_day(day_index, pin)
        fields(day, {"schema", "candidate", "scope", "rosters", "drills"})
        require(day["schema"] == "tatarus.drill-day.v1" and day["candidate"] == candidate
                and day["scope"] == "measured", "drill day differs from deployment")
        require(isinstance(day["rosters"], dict) and day["rosters"]
                and all(identifier(key) for key in day["rosters"]), "invalid inventory")
        rosters = {key: population(nodes) for key, nodes in day["rosters"].items()}
        rows = day["drills"]
        require(isinstance(rows, list) and len(rows) == minutes, "missing drill minutes")
        for minute, row in enumerate(rows):
            slot = start + (day_index * minutes + minute) * MINUTE_MS
            connected = validate_minute(row, slot, rosters, deadline, now)
            observed_gateways.update(row["gateways"])
            if short_run:
                # Include even a gateway that stayed disconnected for the whole run.
                for name in row["gateways"]:
                    samples = by_gateway.setdefault(name, [])
                    if name in connected:
                        samples.append(connected[name])
            mint = row["last_mint_ns"]
            if mint is not None and (maxima["last_mint_ns"] is None or mint > maxima["last_mint_ns"]):
                maxima["last_mint_ns"] = mint
            for name, sample in row["gateways"].items():
                if name not in connected:
                    other[sample["state"]] += 1
                    continue
                for field in ("last_dispatch_ns", "last_arrival_ns"):
                    value = sample[field]
                    if value is not None and (maxima[field] is None or value > maxima[field]):
                        maxima[field] = value
                dispatches.append(connected[name])
                denials.append(sample["first_deny_ns"])
            if include_series:
                worst = max(sorted(connected), key=connected.get)
                slowest.append({"commit_ms": row["commit_ms"], "gateway": worst,
                                "dispatch_ns": connected[worst]})
    require(dispatches, "no connected gateway measurements")
    read_boundary(boundary["read_probes"], observed_gateways)
    result = {"drills": days_needed * minutes, "connected_pairs": len(dispatches),
              "other_pairs": dict(other), "last_dispatch": percentiles(dispatches),
              "first_deny": percentiles(denials), "maxima": maxima,
              "deadline_ns": deadline, "start_ms": start, "profile": qualification,
              "supports_thirty_day_claim": qualification == profile.PRODUCTION}
    result["read_boundary_gateways"] = len(observed_gateways)
    if short_run:
        # ADR 0035 requires 60 connected samples per gateway. A fleet-wide p99
        # alone could hide the slowest dispatch when several gateways took part.
        require(all(len(samples) == minutes for samples in by_gateway.values()),
                "expected one connected sample per gateway in every test minute")
        per_gateway = {name: percentiles(samples) for name, samples in by_gateway.items()}
        require(all(stats["p99_ns"] < SECOND_NS for stats in per_gateway.values()),
                "RC-6 gateway p99 misses one second")
        result["last_dispatch_by_gateway"] = per_gateway
    if include_series:
        result["slowest_by_drill"] = slowest
    require(result["last_dispatch"]["p99_ns"] < SECOND_NS, "RC-6 p99 misses one second")
    return result

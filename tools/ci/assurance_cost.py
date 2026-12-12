#!/usr/bin/env python3
"""Compare two independently pinned, matched end-to-end runs for RMP-047."""

import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re
import sys

SCHEMA = "tatarus.assurance-run.v1"
LIMIT = 64 * 1024 * 1024
TIMES = ("elapsed_ns", "tls_rtt_ns", "postgres_ack_ns", "wal_ack_ns",
         "agent_sign_ns", "token_verify_ns")
PINS = ("binary_sha256", "common_config_sha256", "collector_sha256", "workload_sha256")
SHARED = ("revision", "rig", "attempts", *PINS)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def read(path, digest):
    require(not path.is_symlink() and path.is_file(), "expected a regular measurement file")
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT, "measurement input too large")
    require(hashlib.sha256(data).hexdigest() == digest, "measurement digest mismatch")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def positive(value):
    return type(value) is int and 0 < value < 2**63


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value)


def validate(run, mode, revision):
    require(isinstance(run, dict) and run.keys() == {
        "schema", "mode", "cpu_ns", "failures", "samples", *SHARED
    } and run["schema"] == SCHEMA and run["mode"] == mode, "wrong schema or mode")
    require(re.fullmatch(r"[0-9a-f]{40}", revision) and run["revision"] == revision,
            "unexpected candidate revision")
    require(all(isinstance(run[k], str) and re.fullmatch(r"[0-9a-f]{64}", run[k]) for k in PINS),
            "missing binary, configuration, collector or workload pin")
    rig = run["rig"]
    require(isinstance(rig, dict) and rig.keys() == {"id", "vcpus", "zones", "cpu_max"}
            and identifier(rig["id"]) and type(rig["vcpus"]) is int and rig["vcpus"] == 8
            and isinstance(rig["zones"], list) and len(rig["zones"]) == 3
            and all(identifier(zone) for zone in rig["zones"])
            and len({zone.lower() for zone in rig["zones"]}) == 3,
            "expected an eight-vCPU rig in three distinct zones")
    quota = rig["cpu_max"]
    require(isinstance(quota, str) and re.fullmatch(r"(?:max|[1-9][0-9]{0,18}) [1-9][0-9]{0,18}", quota),
            "missing effective CPU quota")
    amount, period = quota.split()
    require(amount == "max" or int(amount) >= 8 * int(period), "CPU quota below eight cores")
    samples = run["samples"]
    require(positive(run["cpu_ns"]) and positive(run["attempts"])
            and type(run["failures"]) is int and run["failures"] == 0
            and isinstance(samples, list) and len(samples) == run["attempts"],
            "invalid CPU interval, failed calls or missing samples")
    by_id = {}
    for row in samples:
        require(isinstance(row, dict) and row.keys() == {"pair", "case_sha256", *TIMES}
                and positive(row["pair"]) and row["pair"] not in by_id
                and isinstance(row["case_sha256"], str)
                and re.fullmatch(r"[0-9a-f]{64}", row["case_sha256"]),
                "malformed sample or duplicate pair")
        for name in TIMES:
            value = row[name]
            if mode == "default" and name in ("agent_sign_ns", "token_verify_ns"):
                require(type(value) is int and value == 0, "default run reports an agent proof")
            else:
                require(positive(value), "missing or invalid span")
        require(max(row[name] for name in TIMES) <= row["elapsed_ns"],
                "component span exceeds the end-to-end duration")
        by_id[row["pair"]] = row
    return by_id


def percentiles(values):
    ordered = sorted(values)
    return {f"p{p}": ordered[(p * len(ordered) + 99) // 100 - 1] for p in (50, 95, 99)}


def per_call(ns, count):
    return format(Decimal(ns) / Decimal(count * 1_000_000_000), ".12f")


def summarize(run):
    return {
        "cpu_seconds_per_call": per_call(run["cpu_ns"], run["attempts"]),
        **{field: percentiles(row[field] for row in run["samples"]) for field in TIMES},
    }


def compare(default, proof, revision):
    left = validate(default, "default", revision)
    right = validate(proof, "svid-proof", revision)
    require(all(default[key] == proof[key] for key in SHARED) and left.keys() == right.keys()
            and all(left[key]["case_sha256"] == right[key]["case_sha256"] for key in left),
            "different rig, build, workload, collector or call pairs")
    return {
        "schema": "tatarus.assurance-cost.v1",
        **{key: default[key] for key in SHARED},
        "default": summarize(default),
        "svid-proof": summarize(proof),
        "paired_elapsed_delta_ns": percentiles(
            right[key]["elapsed_ns"] - left[key]["elapsed_ns"] for key in left),
        "cpu_seconds_delta_per_call": per_call(proof["cpu_ns"] - default["cpu_ns"], len(left)),
    }


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("default", type=Path)
    args.add_argument("proof", type=Path)
    args.add_argument("--revision", required=True)
    args.add_argument("--default-sha256", required=True)
    args.add_argument("--proof-sha256", required=True)
    options = args.parse_args()
    try:
        result = compare(read(options.default, options.default_sha256),
                         read(options.proof, options.proof_sha256), options.revision)
    except (OSError, ValueError, RecursionError):
        print("Refused measurement inputs. Check pins, schema, completeness and pairing.",
              file=sys.stderr)
        return 1
    result.update(default_sha256=options.default_sha256, proof_sha256=options.proof_sha256)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

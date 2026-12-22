#!/usr/bin/env python3
"""Compare paired measurements of the Phase 0 in-process reference path."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


SCHEMA = "tatarusgate/reference-rig/v1"
MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_P99_NS = 1_000_000
PERCENTILES = (50, 95, 99)


def object_members(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate member in measurement report")
        result[name] = value
    return result


def _reject_constant(token):
    raise ValueError(f"non-standard JSON constant in measurement report: {token!r}")


def read_measurement(path, expected_digest):
    import os
    import stat

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise ValueError("expected a regular measurement file") from error
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode), "expected a regular measurement file")
        require(info.st_size <= MAX_REPORT_BYTES, "measurement report exceeds 32 MiB")
        with os.fdopen(fd, "rb", closefd=False) as report:
            data = report.read(MAX_REPORT_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("measurement report exceeds 32 MiB")
    digest = hashlib.sha256(data).hexdigest()
    if expected_digest is not None:
        require(digest == expected_digest, "measurement digest mismatch")
    return (
        json.loads(
            data.decode("utf-8"),
            object_pairs_hook=object_members,
            parse_constant=_reject_constant,
        ),
        digest,
    )


def load_report(path, expected_sha256=None):
    return read_measurement(path, expected_sha256)[0]


def reviewed_revisions(path=Path(__file__).with_name("agentgateway.lock")):
    """Read the same data-only pins used by the fork rehearsal."""
    pins = {}
    for line in path.read_bytes().decode("ascii").split("\n"):
        line = line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"(AGENTGATEWAY_[A-Z0-9_]+)=([A-Za-z0-9._/:@+=-]+)", line)
        require(match and match[1] not in pins, "invalid or duplicate agentgateway.lock entry")
        pins[match[1]] = match[2]
    revisions = pins.get("AGENTGATEWAY_UPSTREAM_COMMIT"), pins.get("AGENTGATEWAY_FORK_COMMIT")
    require(all(hex_value(rev, 40) for rev in revisions), "missing agentgateway.lock source pin")
    return revisions


def require(condition, message):
    if not condition:
        raise ValueError(message)


def hex_value(value, size):
    return isinstance(value, str) and len(value) == size and re.fullmatch(r"[0-9a-f]+", value)


def positive_integer(value):
    return type(value) is int and value > 0


def validate(report, expected_revision):
    fields = {"schema", "revision", "binary_sha256", "configuration_sha256", "rig", "workload",
              "duration_ms", "attempts", "failures", "latencies_ns"}
    require(isinstance(report, dict) and report.keys() == fields and report["schema"] == SCHEMA,
            "invalid measurement report schema")
    require(hex_value(expected_revision, 40) and report["revision"] == expected_revision,
            "measurement revision differs from the expected source")
    require(all(hex_value(report[name], 64) for name in ("binary_sha256", "configuration_sha256")),
            "missing executable or configuration digest")

    rig = report["rig"]
    require(isinstance(rig, dict) and rig.keys() == {"id", "cpu_model", "kernel", "cpu_ids", "cpu_max"},
            "invalid reference-rig description")
    require(all(isinstance(rig[name], str) and 0 < len(rig[name]) <= 256
                for name in ("id", "cpu_model", "kernel")), "missing reference-rig identity")
    cpus = rig["cpu_ids"]
    require(isinstance(cpus, list) and len(cpus) == 8
            and all(type(cpu) is int and cpu >= 0 for cpu in cpus)
            and len(set(cpus)) == 8, "reference workload must be bound to eight vCPUs")
    cpu_max = rig["cpu_max"]
    require(isinstance(cpu_max, str) and re.fullmatch(r"(?:max|[1-9][0-9]*) [1-9][0-9]*", cpu_max),
            "missing effective CPU quota")
    quota, period = cpu_max.split()
    require(quota == "max" or int(quota) >= 8 * int(period),
            "effective CPU quota is below eight vCPUs")

    workload = report["workload"]
    require(isinstance(workload, dict) and workload.keys() == {
        "boundary", "body_bytes", "offered_rps", "warm_caches", "request_mix", "collector_sha256",
    }, "invalid workload description")
    require(workload["boundary"] == "in-process-gates-1-3"
            and type(workload["body_bytes"]) is int and workload["body_bytes"] == 2048
            and type(workload["offered_rps"]) is int and workload["offered_rps"] == 10_000
            and workload["warm_caches"] is True,
            "reference workload requires warm gates 1–3, 2,048-byte bodies and 10,000 requests/s")
    require(isinstance(workload["request_mix"], str) and 0 < len(workload["request_mix"]) <= 4096
            and hex_value(workload["collector_sha256"], 64), "missing request mix or collector digest")

    duration = report["duration_ms"]
    attempts = report["attempts"]
    latencies = report["latencies_ns"]
    require(positive_integer(duration) and positive_integer(attempts) and attempts == duration * 10,
            "sample count does not match the offered load and interval")
    require(type(report["failures"]) is int and report["failures"] == 0
            and isinstance(latencies, list) and len(latencies) == attempts
            and all(positive_integer(sample) for sample in latencies),
            "measurement omitted or failed requests")


def percentiles(samples):
    ordered = sorted(samples)
    return {f"p{p}_ns": ordered[(len(ordered) * p + 99) // 100 - 1] for p in PERCENTILES}


def compare(baseline, candidate, upstream_revision, candidate_revision):
    require(upstream_revision != candidate_revision, "expected two different source revisions")
    validate(baseline, upstream_revision)
    validate(candidate, candidate_revision)
    require(all(baseline[name] == candidate[name] for name in ("rig", "workload", "duration_ms")),
            "upstream and fork measurements must use the same rig, workload and sampling interval")
    require(baseline["configuration_sha256"] == candidate["configuration_sha256"],
            "upstream and fork must use the same configuration")
    upstream = percentiles(baseline["latencies_ns"])
    fork = percentiles(candidate["latencies_ns"])
    within_upstream_budget = 100 * fork["p99_ns"] <= 115 * upstream["p99_ns"]
    within_path_budget = fork["p99_ns"] < MAX_P99_NS
    return {
        "rig": baseline["rig"], "workload": baseline["workload"], "samples_per_build": baseline["attempts"],
        "upstream": {"revision": upstream_revision, "binary_sha256": baseline["binary_sha256"],
                     "configuration_sha256": baseline["configuration_sha256"], **upstream},
        "fork": {"revision": candidate_revision, "binary_sha256": candidate["binary_sha256"],
                 "configuration_sha256": candidate["configuration_sha256"], **fork},
        "p99_within_15_percent": within_upstream_budget,
        "p99_under_1_ms": within_path_budget,
        "passes": within_upstream_budget and within_path_budget,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("fork", type=Path)
    parser.add_argument("--upstream-revision", required=True)
    parser.add_argument("--fork-revision", required=True)
    parser.add_argument("--upstream-sha256", help="expected SHA-256 of the raw upstream report")
    parser.add_argument("--fork-sha256", help="expected SHA-256 of the raw fork report")
    args = parser.parse_args(argv)
    try:
        revisions = reviewed_revisions()
        require((args.upstream_revision, args.fork_revision) == revisions,
                "source revisions differ from agentgateway.lock")
        require((args.upstream_sha256 is None) == (args.fork_sha256 is None),
                "supply both measurement digests together")
        upstream, base_digest = read_measurement(args.upstream, args.upstream_sha256)
        fork, fork_digest = read_measurement(args.fork, args.fork_sha256)
        result = compare(upstream, fork, *revisions)
        result["upstream"]["report_sha256"] = base_digest
        result["fork"]["report_sha256"] = fork_digest
        result["report_digests_checked"] = args.upstream_sha256 is not None
    except (OSError, ValueError, RecursionError) as error:
        print(f"reference rig: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passes"] else 1


if __name__ == "__main__":
    sys.exit(main())

"""Qualify one private Pre-Release 1a build on Linux loopback. No publication or cluster approval."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
COMMISSION = ROOT / "deploy/rehearsal/commission"
sys.path[:0] = [str(HERE), str(HERE.parent / "traceability"), str(COMMISSION)]
import acceptance  # noqa: E402
import engineering_claims as engineering  # noqa: E402
import evidence  # noqa: E402
import isolated_pilot  # noqa: E402
import local_read  # noqa: E402
import local_revocation  # noqa: E402
import package_candidate  # noqa: E402
import qualify_1a  # noqa: E402
import release_rebuild  # noqa: E402
from deterministic_benchmark import digest, save  # noqa: E402
from reference_rig import hex_value, percentiles, require  # noqa: E402
from route_latency import count, fields  # noqa: E402

SCHEMA = "tatarus.local-1a.v1"
PROFILE = "single-host"
MAX_ROUTE_P99_NS = 5_000_000_000
CASES = dict(engineering.CASES)
CASES["RC-6"] += ("tatarus-revocation::freshness::gateway_freshness_changes_at_the_specified_boundaries",)
RECOVERY = engineering.EXCHANGE + "approved::an_unrecorded_approved_write_through_stock_envoy_recovers_its_original_outcome"
for claim in ("RC-7", "RC-9"):
    CASES[claim] += (RECOVERY,)

# Keep the exact acceptance scope alongside the results wherever a report travels.
CRITERIA = {
    "RC-1": "Credential refusals on the private backend socket, authenticated connector and gateway read.",
    "RC-2": "Signed policy loaded by the processor, floor substitution and evaluation errors refused in tests.",
    "RC-3": "203 unique certificate-bound roots and 100 scoped read exchanges, audience and lifetime tests.",
    "RC-4": "Unenrolled annotation denied without an effect, restrictive advice and task grant tests.",
    "RC-5": "Exact seeded responses on the read route, approved single-effect write and retraction in the Envoy pilot.",
    "RC-6": "50 local kills, two watchers, first denial p99 below one second, stale and recovery tests.",
    "RC-7": "Live two-replica outage and recovery, unrecorded outcome and signed replay in the write pilot.",
    "RC-8": "Fixture floor publication and signed load, probe, corpus and structural publication tests.",
    "RC-9": "Signed read intents, exchanges and outcomes joined on WAL quorum, write recovery and omission tests.",
    "RC-10": "100 direct and routed reads per condition, healthy and connector offline, route p99 at most 5 s.",
}


def test_groups():
    require(CASES.keys() == CRITERIA.keys() == set(acceptance.RELEASE_1A), "local contract mismatch")
    return evidence.group_tests([{"tests": tests} for tests in CASES.values()])


def check_wal(data):
    wal = data["wal"]
    reads = local_read.SAMPLES
    roots = reads * 2 + 3  # session, denied write, quorum outage and both sets of reads
    expected = {"replicas": 3, "quorum": 2, "root_mints": roots,
                "exchange_mints": reads, "verified_reads": reads}
    fields(wal, expected.keys() | {"access_sha256", "records_per_replica", "uncommitted_intents", "not_sent"})
    require(all(count(wal[key]) and wal[key] == value for key, value in expected.items())
            and count(data["roots_checked"]) and data["roots_checked"] == roots
            and wal["access_sha256"] == data["wal_access_sha256"], "missing signed read evidence")
    # Only the surviving replica may have an intent and a NotSent for the loss probe.
    failed, not_sent = wal["uncommitted_intents"], wal["not_sent"]
    require(count(failed, 0) and count(not_sent, 0) and not_sent <= failed <= 1,
            "unexpected uncommitted dispatch")
    population = roots + 3 * reads
    copies = wal["records_per_replica"]
    require(isinstance(copies, list) and len(copies) == 3 and all(count(n) for n in copies)
            and copies[0] <= population + failed + not_sent and max(copies[1:]) <= population
            and sum(copies) >= population * 2 + failed + not_sent, "inconsistent WAL replica counts")


def route_summary(data):
    pins = {"trust_root_sha256", "wal_access_sha256", "signed_policy_sha256",
            "registry_sha256", "envoy_config_sha256", "fixture_sha256"}
    fields(data, pins | {"roles", "backend_denials", "ungranted_write", "wal_quorum_loss", "runs",
                         "wal", "roots_checked"})
    require(all(hex_value(data[key], 64) for key in pins) and data["roles"] == local_read.ROLES,
            "incomplete local deployment")
    check_wal(data)
    require(data["backend_denials"] == [401, 401] and all(count(n) for n in data["backend_denials"])
            and count(data["ungranted_write"]["http_status"]) and count(data["wal_quorum_loss"]["http_status"])
            and data["ungranted_write"] == {
        "http_status": 403, "reason": "tool_unavailable", "stage": "gate4",
    } and data["wal_quorum_loss"] == {
        "http_status": 503, "reason": "record_unavailable", "stage": "gate7",
    }, "unexpected local authorization or quorum result")
    fields(data["runs"], {"healthy", "connector_offline"})
    result = {}
    for name, expected in (("healthy", 200), ("connector_offline", 503)):
        row = data["runs"][name]
        keys = {"http_status", "route_ns", "backend_ns"}
        fields(row, keys if name == "healthy" else keys | {"refusal"})
        if name == "connector_offline":
            require(row["refusal"] == {"reason": "dependency_unavailable", "stage": "gate4"},
                    "unexpected connector outage reason")
        require(count(row["http_status"]) and row["http_status"] == expected, "wrong local route result")
        route, direct = row["route_ns"], row["backend_ns"]
        for times in (route, direct):
            require(isinstance(times, list) and len(times) == local_read.SAMPLES
                    and all(count(value) for value in times), "incomplete paired timings")
        p99 = percentiles(route)["p99_ns"]
        require(p99 <= MAX_ROUTE_P99_NS, "local route p99 over budget")
        result[name] = {"pairs": len(route), "http_status": expected, "route_p99_ns": p99,
                        "backend_p99_ns": percentiles(direct)["p99_ns"]}
        if name == "healthy":
            # An outage refusal and a successful direct read are different outcomes.
            delta = [a - b for a, b in zip(route, direct, strict=True)]
            result[name]["paired_delta_p99_ns"] = percentiles(delta)["p99_ns"]
    return result


def summary(report):
    """Recompute all gates. There is no result when any check is missing."""
    groups = test_groups()
    tests = report["tests"]
    fields(tests, {"binaries_sha256", "manifest_sha256", "by_claim", "pilot", "outputs"})
    require(tests["by_claim"] == {k: list(v) for k, v in CASES.items()}
            and tests["manifest_sha256"] == evidence.manifest_digest(groups),
            "local tests missing or changed")
    fields(tests["binaries_sha256"], {f"{pkg}::{name}" for pkg, name in groups})
    fields(tests["outputs"], tests["binaries_sha256"].keys())
    for (pkg, target), names in groups.items():
        log = tests["outputs"][f"{pkg}::{target}"]
        require(isinstance(log, str) and len([line for line in log.splitlines() if line]) == len(names) + 1
                and evidence.passed_exactly(log, names), "incomplete or unexpected test output")
    require(all(hex_value(value, 64) for value in tests["binaries_sha256"].values()),
            "missing local test executable")
    isolated_pilot.validate_timings(tests["pilot"])
    route = route_summary(report["deployment"])
    revocation = local_revocation.validate(report["revocation"], report["binaries_sha256"]["tatarusctl"],
                                           report["commit"])
    results = {claim: {"outcome": "pass", "criterion": CRITERIA[claim]} for claim in acceptance.RELEASE_1A}
    return {"qualified": len(results), "total": len(acceptance.RELEASE_1A), "claims": results,
            "unique_tests": sum(map(len, groups.values())), "route": route, "revocation": revocation}


def validate(report, build):
    """Validate the local record without executing artifacts or contacting the deployment."""
    fields(report, {"schema", "profile", "release_authorized", "commit", "tree", "binaries_sha256",
                    "envoy_sha256", "floor_sha256", "collector_sha256", "started_utc", "finished_utc",
                    "host", "deployment", "revocation", "tests", "summary"})
    inventory = build["build"]
    require(report["schema"] == SCHEMA and report["profile"] == PROFILE
            and report["release_authorized"] is False and report["commit"] == inventory["commit"]
            and report["binaries_sha256"] == inventory["sha256"]
            and report["envoy_sha256"] == isolated_pilot.ENVOY_DIGEST
            and hex_value(report["tree"], 40) and hex_value(report["floor_sha256"], 64)
            and report["collector_sha256"] == collector_digest()
            and (report["tree"], report["floor_sha256"]) == candidate_pins(report["commit"]),
            "local build or scope mismatch")
    fields(report["host"], {"platform", "logical_cpus"})
    require(report["host"]["platform"] == "Linux-x86_64" and count(report["host"]["logical_cpus"]),
            "expected Linux amd64")
    start, end = [datetime.strptime(report[key], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                  for key in ("started_utc", "finished_utc")]
    drill = report["revocation"]
    require(start <= end <= datetime.now(timezone.utc)
            and start.timestamp() * 1000 <= drill["started_ms"] <= drill["finished_ms"]
            < (end.timestamp() + 1) * 1000, "drill outside the selected run")
    # Compare serialized values too: Python considers True == 1.
    require(package_candidate.candidate.encode(report["summary"]) == package_candidate.candidate.encode(summary(report)),
            "local summary differs from the measurements")


def candidate_pins(commit, repo=ROOT):
    require(hex_value(commit, 40), "expected exact candidate commit")
    tree = release_rebuild.run("candidate tree", "git", "-c", "protocol.allow=never",
                               "-C", repo, "rev-parse", "--verify",
                               commit + "^{tree}").decode().strip()
    return tree, qualify_1a.floor_sha256_for_commit(commit, repo=repo)


def source_identity(source, commit):
    def git(*args):
        return release_rebuild.run("candidate checkout", "git", "-C", source, *args).decode().strip()

    require(not git("rev-parse", "--show-prefix") and git("rev-parse", "HEAD") == commit
            and not git("status", "--porcelain", "--untracked-files=all", "--ignored=matching"),
            "expected clean candidate source at the exact build commit")
    return candidate_pins(commit, source)


def collector_digest():
    examples = ROOT / "crates/tatarus-extproc-server/examples"
    inputs = [Path(__file__), HERE / "local_revocation.py", HERE / "engineering_claims.py",
              HERE / "isolated_pilot.py", HERE / "reference_rig.py", HERE / "route_latency.py",
              HERE.parent / "traceability/evidence.py", HERE.parent / "traceability/qualify_1a.py",
              ROOT / "examples/local_drill.py", ROOT / "examples/revocation_latency.py",
              COMMISSION / "local_read.py", COMMISSION / "read_smoke.py", COMMISSION / "kind_read.py",
              local_read.TEMPLATE, examples / "commission_fixture.rs",
              *sorted((examples / "commission_fixture").rglob("*.rs"))]
    return hashlib.sha256(b"".join(bytes.fromhex(digest(path)) for path in inputs)).hexdigest()


def fixture_binary():
    # Use Cargo's exact output and the reviewed collector checkout. The fixture is
    # test infrastructure and is never packaged as one of the five services.
    messages = subprocess.check_output(
        ["cargo", "build", "--frozen", "-p", "tatarus-extproc-server", "--example", "commission_fixture",
         "--message-format=json-render-diagnostics"], cwd=ROOT, text=True, timeout=3600)
    matches = [item["executable"] for item in map(json.loads, messages.splitlines())
               if item["reason"] == "compiler-artifact" and item["target"]["kind"] == ["example"]
               and item["target"]["name"] == "commission_fixture" and item["executable"]]
    require(len(matches) == 1, "missing or duplicate commissioning executable")
    return Path(matches[0])


def utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def capture(args):
    source = args.source.resolve()
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        build = package_candidate.snapshot_candidate(args.candidate, root / "candidate")
        pins = build["build"]["sha256"]
        commit = build["build"]["commit"]
        require(commit == args.commit, "wrong candidate revision")
        tree, floor = source_identity(source, commit)
        collector = collector_digest()
        binaries = root / "candidate/binaries"
        envoy = root / "envoy"
        release_rebuild.snapshot(args.envoy, envoy, 256 << 20)
        require(digest(envoy) == isolated_pilot.ENVOY_DIGEST, "wrong stock Envoy digest")
        envoy.chmod(0o500)
        fixture = root / "commission_fixture"
        release_rebuild.snapshot(fixture_binary(), fixture, 512 << 20)
        fixture.chmod(0o500)
        fixture_pin = digest(fixture)
        groups = test_groups()
        paths = engineering.compile_tests(groups, source=source)
        outputs = {}
        start = utc()
        hashes, pilot = engineering.run_cases(groups, paths, envoy, root / "timing.json",
                                              evidence.passed_exactly, source=source, outputs=outputs)
        deployment = local_read.capture(binaries, fixture, envoy)
        revocation = local_revocation.capture(binaries / "tatarusctl", pins["tatarusctl"], commit)
        require(source_identity(source, commit) == (tree, floor) and collector_digest() == collector
                and digest(envoy) == isolated_pilot.ENVOY_DIGEST
                and digest(fixture) == deployment["fixture_sha256"] == fixture_pin
                and all(digest(binaries / name) == pin for name, pin in pins.items()),
                "local inputs changed during the exercise")
        report = {"schema": SCHEMA, "profile": PROFILE, "release_authorized": False,
                  "commit": commit, "tree": tree, "binaries_sha256": pins, "floor_sha256": floor,
                  "collector_sha256": collector, "envoy_sha256": digest(envoy), "deployment": deployment,
                  "started_utc": start, "finished_utc": utc(), "revocation": revocation,
                  "host": {"platform": f"{platform.system()}-{platform.machine()}",
                           "logical_cpus": len(os.sched_getaffinity(0))},
                  "tests": {"binaries_sha256": hashes, "manifest_sha256": evidence.manifest_digest(groups),
                            "by_claim": {k: list(v) for k, v in CASES.items()}, "pilot": pilot, "outputs": outputs}}
        report["summary"] = summary(report)
        validate(report, build)
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--source", default=ROOT, type=Path, help="clean candidate checkout")
    parser.add_argument("--envoy", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        require(not args.output.exists() and not args.output.is_symlink()
                and all(not args.output.resolve().is_relative_to(parent.resolve())
                        for parent in (args.source, ROOT, args.candidate)), "choose a new private evidence path")
        report = capture(args)
        pin = save(report, args.output)
    except (AssertionError, KeyError, TypeError, OSError, RuntimeError, ValueError,
            ImportError, subprocess.SubprocessError) as error:
        print(f"Local 1a qualification failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"profile": PROFILE, "release_authorized": False, "evidence_sha256": pin,
                      **report["summary"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

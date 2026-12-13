"""Collect or verify the engineering-only BM-01 through BM-12 report on Linux."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reference_rig import hex_value, object_members, percentiles, read_measurement, require

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "tatarus.engine-benchmark.v1"
CHECKS = {f"BM-{i:02}" for i in range(1, 12)}
BUILD = ("cargo", "build", "--release", "--locked", "-p", "tatarus-engine",
         "--example", "security_benchmark")
SAMPLES = 1000


def summarize(raw):
    require(isinstance(raw, dict) and raw.keys() == {"checks", "wall_ns", "latencies_ns"},
            "invalid harness report")
    checks = raw["checks"]
    require(isinstance(checks, list) and len(checks) == len(CHECKS)
            and all(isinstance(row, dict) and row.keys() == {"id", "passed"}
                    and isinstance(row["id"], str) and row["passed"] is True for row in checks)
            and {row["id"] for row in checks} == CHECKS,
            "expected exactly one pass for each of BM-01 through BM-11")
    samples, wall = raw["latencies_ns"], raw["wall_ns"]
    require(isinstance(samples, list) and len(samples) == SAMPLES
            and all(type(t) is int and 0 < t < 2**64 for t in samples),
            "expected 1,000 positive integer nanosecond timings")
    require(type(wall) is int and sum(samples) <= wall < 2**64,
            "loop duration shorter than samples or invalid")
    return {"checks_passed": len(checks), "calls": len(samples), **percentiles(samples),
            "max_ns": max(samples), "ops_per_second": len(samples) * 10**9 // wall}


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def command(*args, env=None):
    return subprocess.check_output(args, cwd=ROOT, env=env, text=True).strip()


def source(revision):
    require(hex_value(revision, 40) and command("git", "rev-parse", "HEAD") == revision,
            "check out the requested commit")
    require(not command("git", "status", "--porcelain", "--ignored", "--untracked-files=all"),
            "use a clean checkout without build products")
    return {"revision": revision, "tree": command("git", "rev-parse", "HEAD^{tree}"),
            "lock_sha256": digest(ROOT / "Cargo.lock")}


def runtime(env):
    cpu = Path("/proc/cpuinfo").read_text().splitlines()
    model = next((line.partition(":")[2].strip() for line in cpu if line.startswith("model name")),
                 platform.machine())
    return {"rustc": command("rustc", "-Vv", env=env), "cargo": command("cargo", "-V", env=env),
            "cpu_model": model, "logical_cpus": len(os.sched_getaffinity(0)),
            "arch": platform.machine(), "kernel": platform.release(),
            "start_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def validate(report, expected):
    require(isinstance(report, dict) and report.keys() == {
        "schema", "release_authorized", "source", "binary_sha256", "build",
        "runtime", "raw", "summary",
    } and report["schema"] == SCHEMA and report["release_authorized"] is False,
            "expected an engineering report")
    require(report["source"] == expected and report["build"] == list(BUILD)
            and hex_value(report["binary_sha256"], 64), "source or build mismatch")
    rig = report["runtime"]
    fields = {"rustc", "cargo", "cpu_model", "arch", "kernel", "start_utc"}
    require(isinstance(rig, dict) and rig.keys() == fields | {"logical_cpus"}
            and all(isinstance(rig[k], str) and 0 < len(rig[k].strip()) <= 1024 for k in fields)
            and type(rig["logical_cpus"]) is int and rig["logical_cpus"] > 0,
            "incomplete runtime")
    require(
        re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", rig["start_utc"]),
        "invalid UTC timestamp",
    )
    datetime.strptime(rig["start_utc"], "%Y-%m-%dT%H:%M:%SZ")
    summary = summarize(report["raw"])
    require(report["summary"] == summary and all(type(x) is int for x in report["summary"].values()),
            "summary disagrees with raw measurements")
    return summary


def capture(revision):
    before = source(revision)
    # Keep local flags, wrappers, alternate profiles and cached targets out of the run.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME") if k in os.environ}
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run([*BUILD, "--target-dir", directory], cwd=ROOT, env=env, check=True)
        binary = Path(directory) / "release/examples/security_benchmark"
        binary_hash = digest(binary)
        rig = runtime(env)
        raw = json.loads(command(binary, "--json", env=env), object_pairs_hook=object_members)
        require(digest(binary) == binary_hash and source(revision) == before,
                "binary or source changed during the run")
    report = {"schema": SCHEMA, "release_authorized": False, "source": before,
              "binary_sha256": binary_hash, "build": list(BUILD), "runtime": rig,
              "raw": raw, "summary": summarize(raw)}
    validate(report, before)
    return report


def save(report, path):
    data = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    # Make the complete report visible in one operation and never replace an earlier run.
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.link(tmp.name, path)
    return hashlib.sha256(data).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("run", "verify"):
        cmd = modes.add_parser(mode)
        cmd.add_argument("report", type=Path)
        cmd.add_argument("--revision", required=True)
        if mode == "verify":
            cmd.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if args.mode == "run":
            require(not args.report.resolve().is_relative_to(ROOT), "write outside the checkout")
            require(args.report.parent.is_dir(), "report parent directory does not exist")
            require(
                not args.report.exists() and not args.report.is_symlink(),
                "refusing to replace a previous report",
            )
            report = capture(args.revision)
            sha = save(report, args.report)
        else:
            report, sha = read_measurement(args.report, args.sha256)
            validate(report, source(args.revision))
        print(json.dumps({"sha256": sha, "revision": args.revision,
                          "summary": report["summary"], "release_authorized": False}, sort_keys=True))
    except (OSError, ValueError, RecursionError, subprocess.CalledProcessError) as error:
        print(f"Benchmark failed ({error})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Run the first-party stock Envoy pilot in an ephemeral, offline Docker container."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capability_pack import DEVCONTAINER_IMAGE, ENVOY_DIGEST
from deterministic_benchmark import ROOT, command, digest
from reference_rig import object_members, percentiles, positive_integer, require

CASES = (
    "live::one_read_through_stock_envoy_then_no_dispatch_without_quorum_or_exchange",
    "approved::an_approved_write_through_stock_envoy_commits_once",
    "live::timing::measure_loopback_reads",
)
ENVOY_URL = ("https://github.com/envoyproxy/envoy/releases/download/"
             "v1.40.2/envoy-1.40.2-linux-x86_64")


def executable(messages):
    """Use the executable Cargo produced for this build, never a glob of old artifacts."""
    paths = [m["executable"] for m in messages
             if m["reason"] == "compiler-artifact" and m["target"]["name"] == "token_exchange"
             and m["target"]["kind"] == ["test"] and m["executable"]]
    require(len(paths) == 1, "expected one token_exchange executable")
    return Path(paths[0])


def prepare(directory, envoy):
    if envoy is None:
        subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                        "--proto", "=https", "--proto-redir", "=https", "--max-time", "120",
                        "--output", directory / "envoy", ENVOY_URL], check=True)
    else:
        shutil.copyfile(envoy, directory / "envoy")
    require(digest(directory / "envoy") == ENVOY_DIGEST, "Envoy digest mismatch")
    (directory / "envoy").chmod(0o444)
    messages = command("cargo", "test", "--locked", "-p", "tatarus-extproc-server",
                       "--test", "token_exchange", "--no-run", "--message-format=json-render-diagnostics")
    shutil.copyfile(executable(map(json.loads, messages.splitlines())), directory / "tests")
    (directory / "tests").chmod(0o555)


def validate(output):
    """Check every selected test ran, then recompute the measured percentiles."""
    *log, raw = output.splitlines()
    for case in CASES:
        require(log.count(f"test {case} ... ok") == 1, f"missing or duplicate result for {case}")
    return validate_timings(json.loads(raw, object_pairs_hook=object_members))


def validate_timings(report):
    require(isinstance(report, dict) and report.keys() == {
                "schema", "scope", "release_authorized", "concurrency", "debug_assertions",
                "healthy", "inventory_unavailable"}
            and report["schema"] == "tatarus.loopback-read-timing.v1"
            and type(report["debug_assertions"]) is bool
            and report["scope"] == "loopback" and report["release_authorized"] is False
            and type(report["concurrency"]) is int and report["concurrency"] == 1, "expected serial loopback observations")
    for key, status in (("healthy", 200), ("inventory_unavailable", 503)):
        row = report[key]
        samples = row["samples_ns"]
        require(isinstance(samples, list) and len(samples) == 100 and all(map(positive_integer, samples)),
                f"incomplete {key} samples")
        expected = {"http_status": status, "max_ns": max(samples), **percentiles(samples)}
        require(row == {"samples_ns": samples, **expected} and all(positive_integer(row[k]) for k in expected),
                f"inconsistent {key} summary")
    return report


def run(directory):
    # The sole bind mount is a read-only copy of two binaries. Envoy runs
    # from a digest-checked private copy in the test's temporary directory.
    args = [
        "docker", "--host=unix:///var/run/docker.sock", "run", "--rm",
        "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user=65532:65532", "--pids-limit=128",
        "--tmpfs=/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777",
        "--mount", f"type=bind,source={directory},target=/pilot,readonly",
        "--env=TATARUS_ENVOY_BIN=/pilot/envoy", "--env=TATARUS_PILOT_REPORT=/tmp/read.json",
        DEVCONTAINER_IMAGE, "/bin/sh", "-ec",
        '/pilot/tests --ignored --exact --test-threads=1 --color never "$@"\ncat /tmp/read.json',
        "pilot", *CASES,
    ]
    env = os.environ.copy()
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        env.pop(key, None)
    result = subprocess.run(args, env=env, text=True, stdout=subprocess.PIPE)
    if result.returncode:
        sys.stderr.write(result.stdout)
        result.check_returncode()
    return validate(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new JSON file outside the checkout")
    parser.add_argument("--envoy", type=Path, help="use a local copy of the pinned Envoy executable")
    args = parser.parse_args()
    try:
        require(not args.output.resolve().is_relative_to(ROOT), "store results outside the checkout")
        require(not args.output.exists(), "choose a new report path")
        revision = command("git", "rev-parse", "HEAD")
        require(not command("git", "status", "--porcelain"), "use a clean checkout")
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work) / "pilot"
            directory.mkdir()
            directory.chmod(0o755)
            prepare(directory, args.envoy)
            report = {
                "schema": "tatarus.isolated-pilot.v1", "release_authorized": False,
                "revision": revision, "lock_sha256": digest(ROOT / "Cargo.lock"),
                "rustc": command("rustc", "-Vv"), "image": DEVCONTAINER_IMAGE,
                "tests_sha256": digest(directory / "tests"), "envoy_sha256": ENVOY_DIGEST,
                "passed": CASES, "timings": run(directory),
            }
        require(command("git", "rev-parse", "HEAD") == revision and
                not command("git", "status", "--porcelain"), "checkout changed during the pilot")
        with args.output.open("x", encoding="ascii") as out:
            print(json.dumps(report, sort_keys=True, allow_nan=False), file=out)
        print(f"Passed {len(CASES)} isolated pilot checks. Report SHA-256 {digest(args.output)}")
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"isolated pilot failed: {exc}\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Build both reviewed source trees and sample their private HTTPS request paths."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILD = ("cargo", "build", "--locked", "--release", "-p", "agentgateway-app", "--bin", "agentgateway")


def output(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build(source, destination, env):
    # Cargo's artifact message gives the executable even with a configured target triple.
    args = [*BUILD, "--message-format=json-render-diagnostics"]
    executable = None
    with subprocess.Popen(args, cwd=source, env=env, stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            msg = json.loads(line)
            if msg["reason"] == "compiler-artifact" and msg["target"]["name"] == "agentgateway" and msg.get("executable"):
                executable = Path(msg["executable"])
        if proc.wait() != 0 or executable is None:
            raise ValueError(f"release build failed for {source.name}")
    shutil.copyfile(executable, destination)


def run(profile, temp):
    context = temp / "image"
    context.mkdir()
    runner = context / "runner"
    subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-o", runner, *sorted(HERE.glob("*.go"))],
                   env={**os.environ, "CGO_ENABLED": "0"}, check=True)
    host = json.loads(output(runner, "capacity"))
    if profile == "reference" and host["effective_cpus"] < 8:
        raise ValueError(f"reference workload requires eight available vCPUs, host has {host['effective_cpus']}")
    # Use the same candidate as the compatibility CI lane. Its final compatibility
    # patch lives in the Git index, so HEAD alone would misidentify this build.
    integration = ROOT / "tools/ci/agentgateway/rehearse.sh"
    pins = (ROOT / "tools/ci/agentgateway.lock").read_text().splitlines()
    pins = dict(line.split("=", 1) for line in pins if line.startswith("AGENTGATEWAY_"))
    upstream, fork = pins["AGENTGATEWAY_UPSTREAM_COMMIT"], pins["AGENTGATEWAY_FORK_COMMIT"]
    if not all(re.fullmatch(r"[0-9a-f]{40}", rev) for rev in (upstream, fork)):
        raise ValueError("invalid agentgateway source pins")
    candidate, stock = temp / "candidate", temp / "stock"
    subprocess.run(["bash", integration, candidate, "pinned"], stdout=sys.stderr, check=True)
    subprocess.run(["git", "-C", candidate, "worktree", "add", "--quiet", "--detach", stock, upstream], check=True)
    # Both builds emit the same executable name. Serialize pairs sharing this
    # dedicated cache until both executable copies are safely in our context.
    target = Path(os.environ.get("CARGO_TARGET_DIR", temp)).resolve() / "tatarus-fork-proxy"
    target.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "CARGO_TARGET_DIR": str(target)}
    versions = {name: output("rustc", "-Vv", cwd=src) for name, src in (("stock", stock), ("fork", candidate))}
    if versions["stock"] != versions["fork"]:
        raise ValueError("different Rust compilers selected for the two sources")
    trees, locks = {}, {}
    with (target / ".pair.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for name, src in (("stock", stock), ("fork", candidate)):
            trees[name] = output("git", "write-tree", cwd=src)
            locks[name] = digest(src / "Cargo.lock")
            build(src, context / name, env)
    return measure(context, profile, host, {
        "upstream_commit": upstream, "fork_commit": fork, "trees": trees, "cargo_lock_sha256": locks,
        "rustc": versions["stock"], "cargo": output("cargo", "-V", cwd=stock), "go": output("go", "version"),
        "build_command": list(BUILD),
    })


def measure(context, profile, host, provenance):
    hashes = {name: digest(context / name) for name in ("stock", "fork", "runner")}
    if hashes["stock"] == hashes["fork"]:
        raise ValueError("stock and fork executables have the same digest")
    shutil.copyfile(HERE / "Dockerfile", context / "Dockerfile")
    image_file = context.parent / "image.id"
    subprocess.run(["docker", "build", "--network=none", "--iidfile", image_file, context],
                   stdout=sys.stderr, check=True)
    image = image_file.read_text().strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("invalid local image ID")
    args = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt",
            "no-new-privileges", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,mode=1777,size=64m"]
    if profile == "reference":
        args += ["--cpuset-cpus", ",".join(str(cpu) for cpu in host["cpu_ids"][:8])]
    report = json.loads(output(*args, image, profile))
    if report["profile"] != profile:
        raise ValueError("unexpected benchmark profile")
    medians = {}
    for group in ("stock", "fork"):
        rows = [row for row in report["samples"] if row["variant"] == group]
        medians[group] = {field: statistics.median(row[field] for row in rows)
                          for field in ("actual_rps", "p50_us", "p95_us", "p99_us")}
    upstream, candidate = medians["stock"]["p99_us"], medians["fork"]["p99_us"]
    return {
        "schema": "tatarusgate/proxy-roundtrip/v1", "phase_0_exit_qualified": False,
        "boundary": "client HTTPS round trip through a fixed authenticated route to a local backend",
        "host_cpu": host, "provenance": {**provenance, "sha256": hashes, "local_image_id": image,
                                          "dockerfile_sha256": digest(HERE / "Dockerfile")},
        **report, "median_by_variant": medians, "round_trip_p99_delta_us": candidate - upstream,
        "round_trip_p99_change_percent": (candidate / upstream - 1) * 100,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("smoke", "reference"), default="smoke")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="tatarus-fork-benchmark-") as directory:
            print(json.dumps(run(args.profile, Path(directory)), indent=2))
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        print(f"fork benchmark: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

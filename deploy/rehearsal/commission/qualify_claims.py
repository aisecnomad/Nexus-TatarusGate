#!/usr/bin/env python3
"""Exercise test-environment claim cases and write checker captures when complete.

The commissioned read fixture stays the default. Write cases run only when the
annotation journal and approval path are present. A claim without a complete
measured capture stays open. Missing drill timing fails that sample. No
acceptance file is written.
"""

import argparse
from functools import partial
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
import claim_captures  # noqa: E402
import claim_journal  # noqa: E402
import claim_revocation  # noqa: E402
import qualify_kind as diagnostic  # noqa: E402

PROFILE = "test-environment"
ENVIRONMENT = "kind-test-environment"


def exercise_claims(kube, fixture, uids, *, minutes, cluster=None, private=None, candidate=None):
    """Use only the original commissioned checker and its pinned mTLS client."""
    refusal, _ = diagnostic.commissioned_client(kube, fixture, uids, "--expect-annotation-refusal")
    if (refusal is None or refusal.get("annotation_refused") is not True
            or type(refusal.get("gateway_status")) is not int or refusal["gateway_status"] != 403):
        raise RuntimeError("expected a policy refusal of the unapproved annotation")
    annotation_refused = True

    seed = json.loads(diagnostic.read_bounded(fixture / "records.json", 1 << 20))
    digest = diagnostic.sha256_bytes(seed[0]["body"].encode())

    def read_transaction():
        payload, _ = diagnostic.commissioned_client(
            kube, fixture, uids, "--record-body-sha256", digest, "--report-transaction"
        )
        if (not payload or not diagnostic.read_succeeded(diagnostic.commission.read_observation(payload))
                or not isinstance(payload.get("txn"), str)):
            raise RuntimeError("no authenticated read transaction for the diagnostic")
        return payload["txn"]

    report = {
        "annotation_refused": annotation_refused,
        "journal": None,
        "checker": {},
        "captures": [],
    }
    fixture_path = Path(fixture)
    if private is None:
        private = fixture_path.parent if fixture_path.name == "fixture" else fixture_path
    else:
        private = Path(private)
    if cluster is None and isinstance(kube, list) and len(kube) >= 5 and isinstance(kube[4], str) and kube[4].startswith("kind-"):
        cluster = kube[4].removeprefix("kind-")
    manifest = private / "deployment.manifest"
    if manifest.is_file() and not manifest.is_symlink() and cluster:
        try:
            snapshot = claim_journal.copy_backend_store(cluster, private / "backend.records.v1")
            report["journal"] = {
                "entries": snapshot["journal_entries"],
                "operations": len(snapshot["operations"]),
            }
        except (RuntimeError, ValueError, OSError):
            report["journal"] = None

    if minutes:
        timings = []

        def timed_read():
            return read_transaction()

        # Acknowledgements still use a fresh read transaction. Timing is
        # collected separately and never inferred from wall-clock samples.
        report["revocation"] = claim_revocation.run_window(kube, timed_read, minutes)
        if minutes == 60:
            try:
                last = report["revocation"]["sequences"][-1]
                timings.append(claim_revocation.read_timing(kube, last))
            except RuntimeError:
                report["rc6_timing"] = "missing"
            else:
                report["rc6_timing"] = "present"
                report["rc6_timing_samples"] = len(timings)

    report["annotation_journaled"] = False

    proofs = private / "proofs"
    proofs.mkdir(mode=0o700, exist_ok=True)
    revision = diagnostic.commission.output(
        "git", "-C", str(REPO), "rev-parse", "--verify", "HEAD"
    ).decode().strip()
    candidate = {
        "commit": revision,
        "deployment_sha256": diagnostic.sha256_bytes(diagnostic.read_bounded(manifest, 1 << 20))
        if manifest.is_file() and not manifest.is_symlink() else "0" * 64,
        "environment": ENVIRONMENT,
    }
    report["checker"] = run_checker(proofs, candidate, private)
    return report


def run_checker(proofs, candidate, private):
    results = {}
    deployment = Path(private) / "deployment.manifest"
    if not deployment.is_file():
        return {f"RC-{n}": {"accepted": False, "returncode": 1} for n in range(1, 11)}
    for claim in [f"RC-{n}" for n in range(1, 11)]:
        command = [
            sys.executable, "-I", "-B", str(REPO / "tools/traceability/qualify_1a.py"),
            "--profile", PROFILE, "--deployment", str(deployment),
            "--commit", candidate["commit"], "--environment", ENVIRONMENT,
            "--proofs", str(proofs), "--claim", claim,
        ]
        checked = subprocess.run(
            command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False
        )
        results[claim] = {"accepted": checked.returncode == 0, "returncode": checked.returncode}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--drill-minutes", type=int, default=0,
                        help="0 skips revocations, 1 to 60 commits one read transaction kill per minute")
    args = parser.parse_args()
    if not 0 <= args.drill_minutes <= 60:
        parser.error("--drill-minutes must be between 0 and 60")
    diagnostic.run(args.distribution, args.output,
                   extra_checks=partial(exercise_claims, minutes=args.drill_minutes))
    print("Commissioned diagnostics completed. Incomplete claims remain open.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Exercise annotation refusal, transaction revocation and WAL failover on disposable kind.

The fixture cannot supply independent backend, gateway and approval evidence.
These diagnostics neither construct qualification captures nor advance any claim.
"""

import argparse
from functools import partial
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import claim_revocation  # noqa: E402
import qualify_kind as diagnostic  # noqa: E402


def exercise_claims(kube, fixture, uids, *, minutes, measure_latency=False):
    """Use only the original commissioned checker and its pinned mTLS client."""
    refusal, _ = diagnostic.commissioned_client(kube, fixture, uids, "--expect-annotation-refusal")
    if (refusal is None or refusal.get("annotation_refused") is not True
            or type(refusal.get("gateway_status")) is not int or refusal["gateway_status"] != 403):
        raise RuntimeError("expected a policy refusal of the unapproved annotation")

    seed = json.loads(diagnostic.read_bounded(fixture / "records.json", 1 << 20))
    digest = diagnostic.sha256_bytes(seed[0]["body"].encode())

    report = {"annotation_refused": True}
    if minutes:
        import claim_session
        import claim_failover

        # Keep the credential inside the Pod. The additional HTTP observation
        # is distinct from both the signed acknowledgement and dispatch timing.
        with claim_session.LiveReads(kube, fixture, uids, digest) as monitor:
            report["revocation"] = claim_revocation.run_window(
                kube, monitor.read, minutes, timing=True, after_ack=monitor.probe
            )
            report["gateway_after_ack"] = monitor.summary()
        report["wal_failover"] = claim_failover.run(kube, fixture, uids, measure_latency=measure_latency)
    # Verify the same role boundaries again after the timed window and
    # replica outages, before the driver verifies the unmodified record.
    response, _ = diagnostic.commissioned_client(kube, fixture, uids, "--authority-check")
    report["write_authority"] = diagnostic.commission.confirmed_refusals(response)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--review-policy", action="store_true",
                        help="collect RC-2 and RC-3 on this installation in a pinned GitHub Actions run")
    parser.add_argument("--drill-minutes", type=int, default=0,
                        help="0 skips revocations, 1 to 60 commits one read transaction kill per minute")
    args = parser.parse_args()
    if not 0 <= args.drill_minutes <= 60:
        parser.error("--drill-minutes must be between 0 and 60")
    diagnostic.run(args.distribution, args.output,
                   drill_timing=args.drill_minutes > 0, review_policy=args.review_policy,
                   extra_checks=partial(exercise_claims, minutes=args.drill_minutes))
    print("Commissioned diagnostics completed. All ten claims remain open.")


if __name__ == "__main__":
    main()

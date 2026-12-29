#!/usr/bin/env python3
"""Check a refused annotation and signed revocation acknowledgements on disposable kind.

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


def exercise_claims(kube, fixture, uids, *, minutes):
    """Use only the original commissioned checker and its pinned mTLS client."""
    refusal, _ = diagnostic.commissioned_client(kube, fixture, uids, "--expect-annotation-refusal")
    if (refusal is None or refusal.get("annotation_refused") is not True
            or type(refusal.get("gateway_status")) is not int or refusal["gateway_status"] != 403):
        raise RuntimeError("expected a policy refusal of the unapproved annotation")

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

    # No synthetic transaction identifiers. The acknowledgement only establishes
    # the operator commit, never dispatch or arrival latency, or denial at a gateway.
    report = {"annotation_refused": True}
    if minutes:
        report["revocation"] = claim_revocation.run_window(kube, read_transaction, minutes, timing=True)
    return report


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
                   drill_timing=args.drill_minutes > 0,
                   extra_checks=partial(exercise_claims, minutes=args.drill_minutes))
    print("Commissioned diagnostics completed. All ten claims remain open.")


if __name__ == "__main__":
    main()

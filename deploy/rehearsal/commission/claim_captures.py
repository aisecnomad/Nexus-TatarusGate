"""Stage independently collected test measurements for offline review.

The operator must establish provenance and supply the reviewed source digest.
Only the measured capture is staged. No pass index or acceptance is created.
The complete bundle, including cross-claim joins, still needs qualify_1a.
"""

from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools" / "traceability"))
import qualify_1a  # noqa: E402
import revocation_capture  # noqa: E402

PROFILE = qualify_1a.profile.TEST_ENVIRONMENT


def stage_claim(proofs, candidate, claim, source, source_sha256, *, deployment, image_inventory):
    """Check and privately publish the same bytes, without overwriting a prior run."""
    require = qualify_1a.require
    require(claim in qualify_1a.acceptance.RELEASE_1A, "unknown claim")
    require(isinstance(candidate, dict), "missing candidate")
    qualify_1a.acceptance.verify_results({"candidate": candidate, "results": {}}, set())
    revocation_capture.private_location(proofs)
    info = proofs.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            "expected an owner-private evidence directory")
    installed = qualify_1a.deployment_manifest.load(deployment, image_inventory)
    require(candidate["deployment_sha256"] == installed.sha256 and candidate["commit"] == installed.commit,
            "capture candidate does not match the supplied deployment")
    qualify_1a.cluster_record.inspect(proofs, candidate, installed, qualify_1a.document, PROFILE)
    qualify_1a.require_receipt_adapters(claim, installed)
    require(qualify_1a.hex_value(source_sha256, 64), "missing source digest")
    raw, digest = qualify_1a.read(source, source_sha256)
    with NamedTemporaryFile(dir=proofs) as pending:
        pending.write(raw)
        pending.flush()
        os.fsync(pending.fileno())
        capture, _ = qualify_1a.document(Path(pending.name), digest)
        if claim == "RC-10":
            # The reviewed route plan pins the profile. The checker compares both
            # arms, the schedule and budgets before we make the capture visible.
            observations = capture
        else:
            qualify_1a.fields(capture, {"schema", "claim", "candidate", "scope", "profile", "observations"})
            require(capture["schema"] == "tatarus.capture.v1" and capture["claim"] == claim
                    and capture["candidate"] == candidate and capture["scope"] == "measured"
                    and capture["profile"] == PROFILE, "capture is not for this test deployment")
            observations = capture["observations"]
        measured = qualify_1a.observations(claim, observations, candidate, proofs, False, PROFILE)
        if claim == "RC-10":
            qualify_1a.outages(measured, installed.adapters)
        os.link(pending.name, proofs / f"{claim}.capture")
    return digest


def cases(attempts, accepted):
    if (type(attempts) is not int or attempts < 1 or type(accepted) is not int
            or not 0 <= accepted <= attempts):
        raise ValueError("invalid case counts")
    return {"attempts": attempts, "accepted": accepted}

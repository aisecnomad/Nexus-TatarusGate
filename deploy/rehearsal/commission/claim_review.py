"""Check one measured policy or delegation claim from the installed test cluster.

The collector supplies the attempts and public labels. It publishes the capture
and a machine proposal. It does not write the reviewer index that
``qualify_1a.py`` accepts as a deployed pass. This module never edits the
acceptance matrix, signs evidence, or authorizes a release.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory

from claim_captures import PROFILE, qualify_1a as checker, revocation_capture

CLAIMS = ("RC-2", "RC-3", "RC-8")
MAX_PUBLIC_BYTES = 16 * 1024
REFUSED = "test-environment claim review refused"
PROPOSAL_SCHEMA = "tatarus.machine-proposal.v1"
PROPOSAL_FIELDS = {"schema", "claim", "producer", "status", "profile", "candidate",
                   "capture_sha256", "release_authorized"}


def _public(value):
    """Bound the exact JSON that can enter the public report."""
    raw = checker.deployment_manifest.encode(value)
    checker.require(len(raw) <= MAX_PUBLIC_BYTES, REFUSED)
    return raw


def _write(path, value):
    raw = _public(value)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    return hashlib.sha256(raw).hexdigest()


def _check_labels(capture):
    # The checker already enforces exact observation fields, case counts,
    # opaque IDs, numeric timestamps and key digests. Scopes are also public
    # here, so restrict them to short labels instead of arbitrary text.
    if capture["claim"] == "RC-3":
        data = capture["observations"]
        groups = list(data["root_scopes"].values())
        for hop in data["hops"]:
            groups.extend(hop[key] for key in ("parent_scopes", "permitted_scopes", "granted_scopes"))
        checker.require(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:_-]{0,63}", scope)
                            for group in groups for scope in group), REFUSED)


def _prepare(proofs, pending, candidate, deployment, claim, observations, evidence_url, conditions, producer):
    checker.require(isinstance(deployment, checker.deployment_manifest.Deployment)
                    and claim in CLAIMS and isinstance(candidate, dict), REFUSED)
    # The checker accepts only a reviewer index. Build that index in the private
    # staging directory so the measurements are still checked, and never publish it.
    result = {"candidate": candidate, "conditions": conditions, "evidence": evidence_url,
              "level": "deployed", "outcome": "pass"}
    checker.acceptance.verify_results({"candidate": candidate, "results": {claim: result}}, {claim})
    checker.require(candidate["commit"] == deployment.commit
                    and candidate["deployment_sha256"] == deployment.sha256
                    and checker.identifier(candidate["environment"])
                    and len(conditions) <= 512 and conditions.isascii() and conditions.isprintable()
                    and len(evidence_url) <= 512 and evidence_url.isascii(), REFUSED)

    # Use bounded, no-follow snapshots. The regular checker verifies the
    # profile, candidate, hashes and running images against these exact bytes.
    files = ("cluster", "cluster.nodes", "cluster.pods")
    for name in files:
        checker.release_rebuild.snapshot(proofs / name, pending / name, checker.MAX_REPORT_BYTES)
    capture = {"schema": "tatarus.capture.v1", "profile": PROFILE, "scope": "measured",
               "claim": claim, "candidate": candidate, "observations": observations}
    capture_pin = _write(pending / f"{claim}.capture", capture)
    index = {"schema": "tatarus.release-evidence.v1", "claim": claim, "result": result,
             "capture_sha256": capture_pin}
    index_pin = _write(pending / claim, index)
    # A claim that joins others is refused here, because only its own index is staged.
    checked = checker.collect(pending, candidate, deployment, selected=checker.joined(claim), qualification=PROFILE)
    checker.require(checked["profile"] == PROFILE and checked["release_authorized"] is False
                    and checked["reports_sha256"] == {claim: index_pin}, REFUSED)
    # Publish the exact validated JSON even if the caller reuses its mutable
    # observation dictionary immediately after submitting it.
    capture, _ = checker.document(pending / f"{claim}.capture", capture_pin)
    _check_labels(capture)
    checker.require(producer in ("ci-collector", "operator-collector"), REFUSED)
    proposal = {"schema": PROPOSAL_SCHEMA, "claim": claim, "producer": producer,
                "status": "proposed", "profile": PROFILE, "candidate": capture["candidate"],
                "capture_sha256": capture_pin, "release_authorized": False}
    proposal_pin = _write(pending / f"{claim}.proposal", proposal)
    proposal, _ = checker.document(pending / f"{claim}.proposal", proposal_pin)

    record_pin = checked["cluster"]["record_sha256"]
    record, _ = checker.document(pending / "cluster", record_pin)
    pins = {"record_sha256": record_pin, "nodes_sha256": record["nodes_sha256"],
            "pods_sha256": record["pods_sha256"]}
    for name, key in zip(files, ("record_sha256", "nodes_sha256", "pods_sha256"), strict=True):
        checker.read(proofs / name, pins[key])
    # Public output has no raw cluster inventories, credentials, transaction
    # identifiers or signed access links. Return a detached copy.
    return json.loads(_public({
        "claim": claim, "profile": PROFILE, "candidate": capture["candidate"],
        "observations": capture["observations"],
        "proposal": proposal, "capture_sha256": capture_pin, "proposal_sha256": proposal_pin,
        "cluster": pins, "release_authorized": False,
    }))


def _check_private_proofs(proofs):
    revocation_capture.private_location(proofs)
    info = proofs.lstat()
    checker.require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                    and not info.st_mode & 0o077, REFUSED)


def recheck_capture(proofs, candidate, deployment, claim, observations, capture_pin):
    """Re-run the claim checker on the published capture without writing a reviewer index."""
    try:
        _check_private_proofs(proofs)
        checker.require(claim in CLAIMS and not os.path.lexists(proofs / claim), REFUSED)
        with TemporaryDirectory(dir=proofs) as directory:
            pending = Path(directory)
            for name in ("cluster", "cluster.nodes", "cluster.pods"):
                checker.release_rebuild.snapshot(proofs / name, pending / name, checker.MAX_REPORT_BYTES)
            checker.release_rebuild.snapshot(proofs / f"{claim}.capture", pending / f"{claim}.capture",
                                             checker.MAX_REPORT_BYTES)
            capture, pin = checker.document(pending / f"{claim}.capture", capture_pin)
            checker.require(capture["observations"] == observations and pin == capture_pin, REFUSED)
            # Private only. The published proposal is not an acceptance result.
            result = {"candidate": candidate, "conditions": "recheck", "evidence": "https://example.invalid/recheck",
                      "level": "deployed", "outcome": "pass"}
            index = {"schema": "tatarus.release-evidence.v1", "claim": claim, "result": result,
                     "capture_sha256": capture_pin}
            _write(pending / claim, index)
            checked = checker.collect(pending, candidate, deployment, selected=checker.joined(claim),
                                      qualification=PROFILE)
            checker.require(checked["release_authorized"] is False and checked["profile"] == PROFILE, REFUSED)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError,
            AttributeError, OverflowError, RecursionError):
        raise ValueError(REFUSED) from None


def review(proofs, candidate, deployment, claim, observations, *, evidence_url, conditions, producer="ci-collector"):
    """Validate a single claim privately and publish the capture and proposal.

    Supply only reviewed public text for conditions and a stable evidence URL.
    A missing, failed or incomplete case must stay outside this path. The
    reviewer index named ``RC-2``, ``RC-3`` or ``RC-8`` is left for two
    maintainers to write after they accept the capture.
    """
    try:
        _check_private_proofs(proofs)
        with TemporaryDirectory(dir=proofs) as directory:
            pending = Path(directory)
            report = _prepare(proofs, pending, candidate, deployment, claim, observations,
                              evidence_url, conditions, producer)
            # Neither link can replace an earlier observation or follow a
            # destination symlink. Never publish an index without its capture.
            if (os.path.lexists(proofs / claim)
                    or os.path.lexists(proofs / f"{claim}.capture")
                    or os.path.lexists(proofs / f"{claim}.proposal")):
                raise FileExistsError
            capture = proofs / f"{claim}.capture"
            proposal = proofs / f"{claim}.proposal"
            os.link(pending / capture.name, capture)
            try:
                os.link(pending / proposal.name, proposal)
            except OSError:
                if os.path.samestat(capture.lstat(), (pending / capture.name).lstat()):
                    capture.unlink()
                raise
            return report
    except FileExistsError:
        raise FileExistsError("claim evidence already exists") from None
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError,
            AttributeError, OverflowError, RecursionError):
        # Upstream validation errors can include private inventory values.
        raise ValueError(REFUSED) from None

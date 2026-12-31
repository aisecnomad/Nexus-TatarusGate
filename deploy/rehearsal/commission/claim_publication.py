"""Rehearse RC-8 with deployed observations and disposable same-host signers.

This path deliberately produces no pass index. Evidence of independent
custody cannot come from keys generated together on the commissioning host.
"""

import hashlib
import json
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path

from claim_installation import _context
import kind_read as commission


MARKER = b"TATARUS_PUBLICATION_V1"
REASONS = {"weaker_probe": "probe", "weaker_corpus": "recorded_input", "weaker_structure": "subsumption"}
LOG_LIMIT = 64 * 1024
SUMMARY_LIMIT = 4096
SIGNERS = ["person:7f3a9c04", "person:7f3a9c05"]
PRIVATE_FILES = (
    "publication-predecessor.dsse", "publication-trust-roots.json", "publication-corpus.json",
    "publication-proposal.dsse", "publication-successor.dsse", "publication-review.json",
)


def require(condition):
    if not condition:
        raise ValueError("unexpected publication result")


def recording(kube, fixture, transaction):
    """Validate the single bounded marker. Do not retain the surrounding log."""
    _context(kube, fixture)
    name = commission.stateful_pod_name("processor")
    rc, log = commission.bounded_output([*kube, "logs", name, "-c", "processor", "--tail=-1"], LOG_LIMIT, 30)
    require(rc == 0 and len(log) <= LOG_LIMIT and log.count(MARKER) == 1)
    prefix = MARKER + b" "
    (line,) = (line for line in log.split(b"\n")[:-1] if line.startswith(prefix))
    raw = line[len(prefix):]
    require(0 < len(raw) <= 512)
    data = commission.strict_json(raw)
    pin = data.pop("txn_sha256")
    require(pin == hashlib.sha256(transaction.encode("ascii")).hexdigest())
    _check_corpus(data)
    return data, pin


def _check_corpus(data):
    require(data.keys() == {"get_record", "annotate_record"})
    for name, decision in (("get_record", "allow"), ("annotate_record", "deny")):
        row = data[name]
        require(row.keys() == {"input_sha256", "decision"} and row["decision"] == decision
                and commission.HEX64.fullmatch(row["input_sha256"]))


def verify_result(data, floor, predecessor, corpus_pin, successor, people):
    require(data.keys() == {"version", "floor_sha256", "current_sha256", "envelope_sha256",
                            "corpus_sha256", "refusals", "signers", "release_authorized"})
    require(type(data["version"]) is int and data["version"] == 2 and data["release_authorized"] is False
            and data["floor_sha256"] == floor and data["current_sha256"] == predecessor
            and data["corpus_sha256"] == corpus_pin and data["envelope_sha256"] == successor
            and isinstance(data["signers"], list) and sorted(data["signers"]) == people and data["refusals"].keys() == REASONS.keys())
    for case, reason in REASONS.items():
        result = data["refusals"][case]
        require(result.keys() == {"refused_by", "candidate_sha256", "rule", "previous", "candidate", "description"}
                and result["refused_by"] == reason and commission.HEX64.fullmatch(result["candidate_sha256"])
                and all(isinstance(s, str) and 0 < len(s) <= 512 and s.isascii() and s.isprintable()
                        for s in result.values()))
    require(len({r["candidate_sha256"] for r in data["refusals"].values()} | {floor}) == 4)


def public_review(reviewed):
    """Only retain case identifiers and digests. The CLI witnesses can name workloads."""
    results = {}
    for name, row in reviewed["refusals"].items():
        details = json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        results[name] = {"refused_by": row["refused_by"], "candidate_sha256": row["candidate_sha256"],
                         "witness_sha256": hashlib.sha256(details).hexdigest()}
    return {**reviewed, "refusals": results}


def _envelope(raw, count):
    envelope = commission.strict_json(raw)
    require(envelope.keys() == {"payloadType", "payload", "signatures"}
            and envelope["payloadType"] == "application/vnd.tatarusgate.policy-bundle.v1+json"
            and isinstance(envelope["payload"], str) and envelope["payload"])
    signatures = envelope["signatures"]
    require(isinstance(signatures, list) and len(signatures) == count
            and all(row.keys() == {"keyid", "sig"}
                    and all(isinstance(s, str) and s for s in row.values()) for row in signatures)
            and len({row["keyid"] for row in signatures}) == count)
    return envelope


def check_material(source, public, roots_pin):
    """Cross-check retained bytes against a separately trusted report and roots pin.

    This never invokes a binary. Signature verification and proof replay belong
    to the packaged CLI. A matching digest cannot establish separate custody.
    """
    try:
        require({key for key in source if key.startswith("publication-")} == set(PRIVATE_FILES))
        current, roots, corpus, proposal, successor, review = (source[key] for key in PRIVATE_FILES)
        require(all(type(source[key]) is bytes and 0 < len(source[key]) <= 1 << 20 for key in PRIVATE_FILES)
                and len(review) <= SUMMARY_LIMIT and len(corpus) <= 512)
        require(hashlib.sha256(roots).hexdigest() == roots_pin)
        _check_corpus(public["corpus"])
        require(corpus == json.dumps(public["corpus"], separators=(",", ":"), sort_keys=True,
                                     allow_nan=False).encode("ascii"))
        previous = _envelope(current, 2)
        first = _envelope(proposal, 1)
        second = _envelope(successor, 2)
        require(previous["payload"] != first["payload"] == second["payload"]
                and first["signatures"][0] in second["signatures"])
        reviewed = commission.strict_json(review)
        floor = public["review"]["floor_sha256"]
        require(commission.HEX64.fullmatch(floor))
        verify_result(reviewed, floor, hashlib.sha256(current).hexdigest(), hashlib.sha256(corpus).hexdigest(),
                      hashlib.sha256(successor).hexdigest(), SIGNERS)
        require(public["accepted"] is False and public["release_authorized"] is False
                and public["review"]["release_authorized"] is False and type(public["review"]["version"]) is int
                and public == _report(public["corpus"], hashlib.sha256(proposal).hexdigest(), reviewed))
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        raise ValueError("invalid retained publication material") from None


def _report(corpus, proposal_pin, reviewed):
    return {"claim": "RC-8", "scope": "rehearsal", "custody": "same-host", "corpus": corpus,
            "proposal_sha256": proposal_pin, "review": public_review(reviewed),
            "accepted": False, "release_authorized": False}


def exercise(directory, fixture, distribution, deployment, receipt, predecessor, corpus, *, source=None):
    """Use the actual packaged CLI. The final verification gets no signing key."""
    require(deployment.publication_check and commission.HEX64.fullmatch(predecessor))
    binary = directory / "tatarusctl"
    pin, _ = commission._snapshot_regular(distribution / "bin/tatarusctl", binary, 256 << 20)
    require(pin == deployment.programs["tatarusctl"])
    binary.chmod(0o500)
    config = fixture / "inputs/configs/processor"
    keys = fixture / "publication-keys"
    corpus_path = directory / "corpus"
    payload = json.dumps(corpus, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")
    with corpus_path.open("xb") as out:
        out.write(payload)
    corpus_pin = hashlib.sha256(payload).hexdigest()
    base = [binary, "policy", "test-publication", "--trust-roots", config / "trust-roots.json",
            "--trust-roots-digest", receipt["trust_roots_sha256"],
            "--current", config / "policy-bundle.json", "--current-digest", predecessor,
            "--corpus", corpus_path, "--corpus-digest", corpus_pin]
    floor = receipt["installed_policy"]["floor_sha256"]

    def run(command, target, people):
        rc, raw = commission.bounded_output([*base, *command], SUMMARY_LIMIT, 120)
        require(rc == 0 and len(raw) <= SUMMARY_LIMIT)
        result = commission.strict_json(raw)
        pin, envelope = commission._snapshot_regular(target, limit=1 << 20)
        verify_result(result, floor, predecessor, corpus_pin, pin, people)
        return result, envelope, raw

    proposal, successor = directory / "proposal", directory / "successor"
    first, proposed, _ = run(["propose", "--signer-key", keys / "first", "--output", proposal],
                             proposal, SIGNERS[:1])
    second, _, _ = run(["cosign", "--proposal", proposal, "--signer-key", keys / "second", "--output", successor],
                       successor, SIGNERS)
    reviewed, signed, raw = run(["review", "--successor", successor], successor, SIGNERS)
    require(reviewed == second and first["refusals"] == second["refusals"])
    report = _report(corpus, first["envelope_sha256"], reviewed)
    if source is not None:
        require(type(source) is dict and not any(name.startswith("publication-") for name in source))
        _, current = commission._snapshot_regular(config / "policy-bundle.json", limit=1 << 20)
        _, roots = commission._snapshot_regular(config / "trust-roots.json", limit=1 << 20)
        material = dict(zip(PRIVATE_FILES, (current, roots, payload, proposed, signed, raw), strict=True))
        check_material(material, report, receipt["trust_roots_sha256"])
        source.update(material)
    return report


def rehearse(kube, fixture, distribution, deployment, receipt, transaction, predecessor, *, source=None):
    try:
        corpus, transaction_pin = recording(kube, fixture, transaction)
        with TemporaryDirectory(dir=fixture.parent) as private:
            report = exercise(Path(private), fixture, distribution, deployment, receipt, predecessor, corpus,
                              source=source)
        if source is not None:
            source["publication-recording.json"] = json.dumps(
                {**corpus, "txn_sha256": transaction_pin}, separators=(",", ":"), sort_keys=True,
                allow_nan=False).encode("ascii")
        return report
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError,
            subprocess.SubprocessError):
        raise RuntimeError("recorded floor publication rehearsal failed") from None

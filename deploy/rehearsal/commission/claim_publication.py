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


def require(condition):
    if not condition:
        raise ValueError("unexpected publication result")


def recording(kube, fixture, transaction):
    _context(kube, fixture)
    name = commission.stateful_pod_name("processor")
    rc, log = commission.bounded_output([*kube, "logs", name, "-c", "processor", "--tail=-1"], LOG_LIMIT, 30)
    require(rc == 0 and len(log) <= LOG_LIMIT and log.count(MARKER) == 1)
    prefix = MARKER + b" "
    (line,) = (line for line in log.split(b"\n")[:-1] if line.startswith(prefix))
    raw = line[len(prefix):]
    require(0 < len(raw) <= 512)
    data = commission.strict_json(raw)
    require(data.pop("txn_sha256") == hashlib.sha256(transaction.encode("ascii")).hexdigest())
    require(data.keys() == {"get_record", "annotate_record"})
    for name, decision in (("get_record", "allow"), ("annotate_record", "deny")):
        row = data[name]
        require(row.keys() == {"input_sha256", "decision"} and row["decision"] == decision
                and commission.HEX64.fullmatch(row["input_sha256"]))
    return data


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


def exercise(directory, fixture, distribution, deployment, receipt, predecessor, corpus):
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
        pin, _ = commission._snapshot_regular(target, limit=1 << 20)
        verify_result(result, floor, predecessor, corpus_pin, pin, people)
        return result

    people = ["person:7f3a9c04", "person:7f3a9c05"]
    proposal, successor = directory / "proposal", directory / "successor"
    first = run(["propose", "--signer-key", keys / "first", "--output", proposal], proposal, people[:1])
    second = run(["cosign", "--proposal", proposal, "--signer-key", keys / "second", "--output", successor],
                 successor, people)
    reviewed = run(["review", "--successor", successor], successor, people)
    require(reviewed == second and first["refusals"] == second["refusals"])
    return {"claim": "RC-8", "scope": "rehearsal", "custody": "same-host", "corpus": corpus,
            "proposal_sha256": first["envelope_sha256"], "review": public_review(reviewed),
            "accepted": False, "release_authorized": False}


def rehearse(kube, fixture, distribution, deployment, receipt, transaction, predecessor):
    try:
        corpus = recording(kube, fixture, transaction)
        with TemporaryDirectory(dir=fixture.parent) as private:
            return exercise(Path(private), fixture, distribution, deployment, receipt, predecessor, corpus)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError,
            subprocess.SubprocessError):
        raise RuntimeError("recorded floor publication rehearsal failed") from None

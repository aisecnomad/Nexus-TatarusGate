"""Retain and independently replay one test installation's private sources.

Authenticate the manifest digest separately. This checks consistency, never
authority, signatures on the original WAL, or the independence of a reviewer.
"""

import argparse
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import claim_delegation  # noqa: E402
import claim_installation  # noqa: E402
import claim_policy  # noqa: E402
import claim_publication  # noqa: E402
import claim_review  # noqa: E402
import kind_read as commission  # noqa: E402


checker = claim_review.checker
encode = checker.deployment_manifest.encode
parse = commission.strict_json
PROFILE = claim_review.PROFILE
REFUSED = "private review refused"
SCHEMA = "tatarus.private-review.v1"
MARKER = "manifest.json"
CLAIMS = ("RC-2", "RC-3")
INVENTORY = ("values.json", "nodes.json", "pods.json")
BUILD = ("deployment.json", "distribution.json")
PROOFS = ("cluster", "cluster.nodes", "cluster.pods",
          "RC-2.capture", "RC-2.proposal", "RC-3.capture", "RC-3.proposal")
FILES = (*PROOFS, *BUILD, *INVENTORY, *("final-" + name for name in INVENTORY),
         "policy-review.json", "policy-controls.json", "delegation.json", "records.json",
         "publication-recording.json", *claim_publication.PRIVATE_FILES)
ERRORS = (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError, IndexError,
          OverflowError, RecursionError, subprocess.SubprocessError, commission.ExportRefused)


def require(ok):
    if not ok:
        raise ValueError(REFUSED)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def limit(name):
    if name.endswith((".nodes", ".pods", "nodes.json", "pods.json")):
        return checker.MAX_REPORT_BYTES
    if name in (MARKER, "policy-review.json", "policy-controls.json", "delegation.json"):
        return claim_review.MAX_PUBLIC_BYTES
    return 1 << 20


class Sources:
    """Hold only named inputs. Never enumerate the fixture or its identity directory."""

    def __init__(self):
        self.before = {}
        self.after = {}
        self.publication = {}
        self.delegation = {}
        self.audit = None
        self.policy = None

    def record_policy(self, receipt, response):
        self.policy = {
            "read": commission.read_observation(response),
            "installed_policy": receipt["installed_policy"],
            "evaluation_error_refused": response["evaluation_error_refused"],
            "classified_annotation_refused": response["classified_annotation_refused"],
            "transaction_sha256": digest(response["txn"].encode("ascii")),
        }

    def freeze(self, review):
        """Detach the validated inputs before the temporary cluster directory is removed."""
        try:
            review.recheck()
            require(self.before.keys() == self.after.keys() == set(BUILD + INVENTORY))
            require(all(self.before[key] == self.after[key] for key in BUILD))
            require(set(self.publication) == {*claim_publication.PRIVATE_FILES, "publication-recording.json"})
            files = {name: checker.read(review.proofs / name)[0] for name in PROOFS}
            files.update(self.before)
            files.update({"final-" + k: self.after[k] for k in INVENTORY})
            files.update(self.publication)
            files["records.json"] = self.audit
            files["policy-controls.json"] = encode(self.policy)
            files["delegation.json"] = encode(self.delegation)
            files["policy-review.json"] = review.public_report()
            return files
        except ERRORS:
            raise ValueError(REFUSED) from None


def _identity(nodes_raw, pods_raw):
    nodes = checker.cluster_record.listed(parse(nodes_raw), "Node")
    identities = {node["metadata"]["name"]: node["metadata"]["uid"] for node in nodes}
    require(len(set(identities.values())) == len(nodes)
            and all(checker.cluster_record.text(uid) for uid in identities.values()))
    pods = parse(pods_raw)
    claim_installation._workload_uids(pods, retained=True)
    workloads = {pod["metadata"]["name"]: (pod["metadata"]["uid"], pod["spec"]["nodeName"])
                 for pod in checker.cluster_record.listed(pods, "Pod")}
    return identities, workloads


def _installation(files, candidate):
    before, after = [
        claim_installation.replay({**{name: files[name] for name in BUILD},
                                   **{name: files[prefix + name] for name in INVENTORY}})
        for prefix in ("", "final-")
    ]
    summary, deployment = before
    require(before == after and files["values.json"] == files["final-values.json"])
    require(deployment.delegation_check and deployment.publication_check)
    require(deployment.commit == candidate["commit"] and deployment.sha256 == candidate["deployment_sha256"])
    require(_identity(files["nodes.json"], files["pods.json"])
            == _identity(files["cluster.nodes"], files["cluster.pods"])
            == _identity(files["final-nodes.json"], files["final-pods.json"]))

    def document(path, pin=None):
        data = files[path.name]
        require(pin is None or digest(data) == pin)
        return parse(data), digest(data)

    checker.cluster_record.inspect(Path("."), candidate, deployment, document, PROFILE)
    return summary, deployment


def _observations(files, review):
    """The WAL listing carries a transaction ID. Keep it off stdout and out of the index."""
    controls = parse(files["policy-controls.json"])
    require(files["policy-controls.json"] == encode(controls))
    require(set(controls) == {"read", "installed_policy", "transaction_sha256",
                              "evaluation_error_refused", "classified_annotation_refused"})
    require(commission.read_observation(controls["read"]) == controls["read"])
    require(controls["read"]["reason"] is None and controls["read"]["stage"] is None)
    values = parse(files["values.json"])
    raw = files["records.json"]
    records = parse(raw)["verified"]
    intent, = (row["statement"] for row in records if row["kind"] == "dispatch_intent")
    transaction = intent["txn"]
    require(digest(transaction.encode("ascii")) == controls["transaction_sha256"])
    audit = commission.audit_export(raw, 0, values["walAccess"]["sha256"],
                                    values["trustRootsSha256"], transaction)
    audit["refusal"] = None
    require(encode(audit) == encode(review["audit_export"]))
    floor = checker.floor_sha256_for_commit(review["candidate"]["commit"])
    require(encode(controls["installed_policy"]) == encode({
        "floor_sha256": floor, "processors": 1, "version": 1, "verified_distinct_signers": 2}))
    receipt = {**controls, "audit_export": audit, "success": True, "release_authorized": False}
    policy = claim_policy.policy_observations(receipt, controls)
    delegation_doc = parse(files["delegation.json"])
    require(files["delegation.json"] == encode(delegation_doc))
    delegation = claim_delegation.replay(delegation_doc, records)
    return policy, delegation


def _candidate(files, commit):
    return {"environment": claim_policy.qualify_kind.ENVIRONMENT, "commit": commit,
            "deployment_sha256": digest(files["deployment.json"])}


def _manifest(files, commit, producer):
    return encode({"schema": SCHEMA, "candidate": _candidate(files, commit), "profile": PROFILE,
                   "producer": producer, "release_authorized": False,
                   "files": {name: digest(data) for name, data in files.items()}})


def _check(files, commit, producer):
    require(re.fullmatch("[a-f0-9]{40}", commit) and set(files) == set(FILES))
    require(all(isinstance(raw, bytes) and 0 < len(raw) <= limit(name) for name, raw in files.items()))
    candidate = _candidate(files, commit)
    summary, deployment = _installation(files, candidate)
    review = parse(files["policy-review.json"])
    image = parse(files["distribution.json"])["oci_image"]
    conformance = {"scope": "candidate-source", "commit": commit, "image": image,
                   "passed": list(claim_policy.CONFORMANCE)}
    expected = {"schema": "tatarus.test-environment-review.v1", "candidate": candidate,
                "profile": PROFILE, "release_authorized": False, "installation": summary,
                "audit_export": review["audit_export"], "publication_rehearsal": review["publication_rehearsal"],
                "conformance": conformance, "source_conformance_sha256": digest(encode(conformance)),
                "programs": deployment.programs, "checks": []}
    cluster = dict(zip(("record_sha256", "nodes_sha256", "pods_sha256"),
                       (digest(files[name]) for name in ("cluster", "cluster.nodes", "cluster.pods")), strict=True))
    for claim, data in zip(CLAIMS, _observations(files, review), strict=True):
        checker.observations(claim, data, candidate, None, False, PROFILE)
        capture = {"schema": "tatarus.capture.v1", "profile": PROFILE, "scope": "measured",
                   "claim": claim, "candidate": candidate, "observations": data}
        claim_review._check_labels(capture)
        require(files[claim + ".capture"] == encode(capture))
        proposal = {"schema": claim_review.PROPOSAL_SCHEMA, "profile": PROFILE, "claim": claim,
                    "producer": producer, "candidate": candidate, "capture_sha256": digest(encode(capture)),
                    "status": "proposed", "release_authorized": False}
        require(files[claim + ".proposal"] == encode(proposal))
        expected["checks"].append({"claim": claim, "candidate": candidate, "profile": PROFILE,
                                   "proposal": proposal, "proposal_sha256": digest(encode(proposal)),
                                   "capture_sha256": digest(encode(capture)), "observations": data,
                                   "cluster": cluster, "release_authorized": False})
    require(encode(expected) == files["policy-review.json"])
    publication = review["publication_rehearsal"]
    recording = parse(files["publication-recording.json"])
    txn_pin = parse(files["policy-controls.json"])["transaction_sha256"]
    require(recording.pop("txn_sha256") == txn_pin)
    require(files["publication-recording.json"] == json.dumps(
        {**recording, "txn_sha256": txn_pin}, separators=(",", ":"), sort_keys=True, allow_nan=False
    ).encode("ascii"))
    require(encode(recording) == encode(publication["corpus"]))
    require(publication["review"]["floor_sha256"] == expected["checks"][0]["observations"]["floor_sha256"])
    claim_publication.check_material({name: files[name] for name in claim_publication.PRIVATE_FILES},
                                     publication, parse(files["values.json"])["trustRootsSha256"])


@contextmanager
def _directory(path, *, create=False, preflight=False, forbidden=()):
    """Pin each component, including the private parent, before creating anything."""
    require(path.is_absolute() and path.anchor == "/" and ".." not in path.parts and len(path.parts) >= 3)
    require(not path.is_relative_to(commission.REPO))
    forbidden_stats = []
    for blocked in (commission.REPO, *forbidden):
        try:
            forbidden_stats.append(os.stat(blocked))
        except FileNotFoundError:
            pass
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        root_owner = os.fstat(fd).st_uid
        for index, part in enumerate(path.parent.parts[1:]):
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            info = os.fstat(fd)
            require(not any(os.path.samestat(info, blocked) for blocked in forbidden_stats))
            # A user namespace can map both / and sticky /tmp to an unmapped uid.
            system_tmp = (index == 0 and part == "tmp" and info.st_uid == root_owner
                          and stat.S_IMODE(info.st_mode) == 0o1777)
            require((info.st_uid in (0, os.geteuid()) or system_tmp)
                    and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX))
            try:
                git = os.open(".git", flags, dir_fd=fd)
            except FileNotFoundError:
                continue
            try:
                # Some sandboxes reserve an empty, read-only mount at /tmp/.git.
                with os.scandir(git) as entries:
                    require(system_tmp and next(entries, None) is None)
            finally:
                os.close(git)
        parent = os.fstat(fd)
        require(parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700)
        if preflight:
            try:
                os.stat(path.name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                yield None
                return
            raise ValueError(REFUSED)
        if create:
            os.mkdir(path.name, 0o700, dir_fd=fd)
            os.fsync(fd)
        folder = os.open(path.name, flags, dir_fd=fd)
        try:
            info = os.fstat(folder)
            require(not any(os.path.samestat(info, blocked) for blocked in forbidden_stats))
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
            yield folder
        finally:
            os.close(folder)
    finally:
        os.close(fd)


def preflight(path, distribution, report):
    try:
        require("CI" not in os.environ and "GITHUB_ACTIONS" not in os.environ)
        resolved_dist = distribution.resolve()
        require(not path.is_relative_to(resolved_dist) and not report.resolve().is_relative_to(path))
        with _directory(path, preflight=True, forbidden=(resolved_dist,)):
            pass
    except ERRORS:
        raise ValueError(REFUSED) from None


def _read(folder, name):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    original = os.stat(name, dir_fd=folder, follow_symlinks=False)
    require(stat.S_ISREG(original.st_mode))
    with os.fdopen(os.open(name, flags, dir_fd=folder), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(os.path.samestat(info, original) and stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_uid == os.geteuid() and info.st_nlink == 1 and 0 < info.st_size <= limit(name))
        raw = stream.read(limit(name) + 1)
        require(len(raw) == info.st_size)
        return raw


def _contents(folder, expected):
    remaining = set(expected)
    with os.scandir(folder) as entries:
        for entry in entries:
            require(entry.name in remaining)
            remaining.remove(entry.name)
    require(not remaining)


def _write(folder, name, raw):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=folder), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def save(path, files, commit, *, rehearsal=False):
    """Never copy a directory. Publish the manifest last after a bounded readback."""
    try:
        producer = "ci-collector" if rehearsal else "operator-collector"
        _check(files, commit, producer)
        marker = _manifest(files, commit, producer)
        with _directory(path, create=True) as folder:
            for name in FILES:
                _write(folder, name, files[name])
            _contents(folder, FILES)
            for name in FILES:
                require(_read(folder, name) == files[name])
            os.fsync(folder)
            _write(folder, MARKER, marker)
            os.fsync(folder)
            require(_read(folder, MARKER) == marker)
            _contents(folder, (*FILES, MARKER))
        return digest(marker)
    except ERRORS:
        raise ValueError(REFUSED) from None


def verify(path, commit, pin, *, rehearsal=False):
    """Use the independently supplied digest, never one read from the directory."""
    try:
        require(isinstance(pin, str) and re.fullmatch("[a-f0-9]{64}", pin))
        with _directory(path) as folder:
            _contents(folder, (*FILES, MARKER))
            marker = _read(folder, MARKER)
            require(hmac.compare_digest(digest(marker), pin))
            files = {name: _read(folder, name) for name in FILES}
        producer = "ci-collector" if rehearsal else "operator-collector"
        require(_manifest(files, commit, producer) == marker)
        _check(files, commit, producer)
    except ERRORS:
        raise ValueError(REFUSED) from None


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        verify(args.directory, args.commit, args.manifest_sha256)
    except ValueError:
        raise SystemExit(REFUSED) from None
    print("RC-2 and RC-3 sources match their proposals. RC-8 rehearsal materials match.")
    print("No independent acceptance, signature custody or release authorization inferred.")


if __name__ == "__main__":
    main()

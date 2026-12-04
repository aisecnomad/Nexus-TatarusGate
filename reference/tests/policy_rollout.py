"""Exercise a rejected policy canary and higher-generation rollback over mTLS."""

import argparse
import json
import os
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tatarusgate import evidence, lab
from tatarusgate.config import Snapshot, sign
from tatarusgate.protocol import TOOL, digest, parse
from tatarusgate.symbiote import signer_key_id

from .drill import start_listener

CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": TOOL["name"], "arguments": {"protocol": "MCP"}}}
SUCCESS = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "Model Context Protocol"}]}}


def install(root, envelope):
    # A restarting listener sees either complete envelope. This rig has one writer.
    path = root / "node" / "route.json"
    staging = path.with_name("route.next")
    with staging.open("xb") as output:
        output.write(envelope)
    staging.replace(path)


def canary_state(stable, baseline):
    root = stable / "canary"
    root.mkdir(mode=0o700)
    node = root / "node"
    node.mkdir(mode=0o700)
    # Both listeners represent the same reference gateway to the fixture
    # issuer and backend. Each has its own activation state, MAC and audit key.
    for name in ("ca.pem", "server.pem", "server.key", "egress.pem", "egress.key", "exchange.key",
                 "issuer.pub", "reviewer-1.pub", "reviewer-2.pub"):
        os.link(stable / "node" / name, node / name)
    signer = Ed25519PrivateKey.generate()
    lab.write_key(node / "audit.key", signer)
    (root / "audit.pub").write_bytes(lab.pub(signer))
    lab.write_secret(node / "arguments.key", os.urandom(32))
    evidence.initialize(node / "evidence.db")
    install(root, baseline)
    return root


def signed(payload, reviewers):
    return rfc8785.dumps({"payload": payload, "signatures": [sign(payload, key) for key in reviewers]})


def verify_chain(root, expected_count, terminal_receipt, reviewers):
    db = root / "node" / "evidence.db"
    key = serialization.load_pem_public_key((root / "audit.pub").read_bytes())
    count, head = evidence.verify(db, key)
    if (count, head) != (expected_count, terminal_receipt):
        raise ValueError("receipt chain differs from the observed calls")
    trusted = sorted(signer_key_id(reviewer.public_key()) for reviewer in reviewers)
    with evidence.transaction(db) as conn, (root / "receipts.jsonl").open("xb") as export:
        for body, wire in conn.execute("SELECT body,wire FROM receipt ORDER BY seq"):
            event, projected = parse(body), parse(wire)
            if (event["route_reviewers"] != trusted or projected["snapshot_signers"] != trusted
                    or projected["snapshot_serial"] != event["route_generation"]
                    or projected["snapshot_digest"] != "sha256:" + event["policy"]):
                raise ValueError("receipt does not commit to the verified route and reviewers")
            export.write(wire + b"\n")
    return {"count": count, "head": head}


def run(stable):
    reviewers = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
    lab.init(stable, reviewers=reviewers)  # Exclusive creation. The signers stay in this process.
    baseline = (stable / "node" / "route.json").read_bytes()
    original = parse(baseline)["payload"]
    canary = canary_state(stable, baseline)
    last_good = Snapshot(canary / "node")
    generation = original["generation"]
    candidate = dict(original, generation=generation + 1,
                     team=original["team"] + "\nforbid(principal, action, resource);")
    restored = dict(original, generation=candidate["generation"] + 1)
    client = stable / "client"

    def probe(root, port, txn, payload, status, reason):
        actual, response, receipt = lab.post(client, port, lab.issue(client, txn), rfc8785.dumps(CALL))
        if (actual, response) != (status, SUCCESS if status == 200 else {"error": reason}):
            raise ValueError(f"{txn}: unexpected catalog decision (HTTP {actual})")
        db = root / "node" / "evidence.db"
        with evidence.transaction(db) as conn:
            rows = conn.execute("SELECT body FROM receipt WHERE json_extract(CAST(body AS TEXT), '$.txn')=? "
                                "ORDER BY seq", (txn,)).fetchall()
        events = [parse(body) for body, in rows]
        expected = [("token_mint", "tools/list"), ("token_mint", "tools/call")] if status == 200 else []
        expected.append((reason, None if reason == "stale_configuration" else "tools/call"))
        if [(e["reason"], e.get("method")) for e in events] != expected:
            raise ValueError(f"{txn}: unexpected mint or decision sequence")
        if any(e["route_generation"] != payload["generation"] or e["policy"] != digest(payload) for e in events):
            raise ValueError(f"{txn}: receipt refers to the wrong snapshot")
        if digest(events[-1]) != receipt or events[-1]["status"] != status:
            raise ValueError(f"{txn}: response does not match its decision receipt")
        return receipt

    with ExitStack() as stack:
        cmd = [sys.executable, "-m", "tatarusgate", "--state"]
        backend = start_listener(stack, [*cmd, str(stable), "backend"])

        def serve(root):
            return start_listener(stack, [*cmd, str(root), "serve", "--backend-port", str(backend)])

        stable_v1 = serve(stable)
        canary_v1 = serve(canary)
        probe(stable, stable_v1, "stable-baseline", original, 200, "allow")
        probe(canary, canary_v1, "canary-baseline", original, 200, "allow")

        install(canary, signed(candidate, reviewers))
        canary_v2 = serve(canary)
        probe(canary, canary_v2, "candidate", candidate, 403, "team_deny")
        probe(stable, stable_v1, "stable-during-canary", original, 200, "allow")
        if (stable / "node" / "route.json").read_bytes() != baseline:
            raise ValueError("rejected candidate changed the stable restart configuration")

        canary_db = canary / "node" / "evidence.db"
        try:
            last_good.activate(canary_db)
        except ValueError as refusal:
            if str(refusal) != "route rollback or equivocation":
                raise
        else:
            raise ValueError("canary activated an older signed generation")
        with evidence.transaction(canary_db) as conn:
            Snapshot(canary / "node").current(conn)

        rollback = signed(restored, reviewers)
        install(canary, rollback)
        canary_v3 = serve(canary)
        probe(canary, canary_v3, "canary-restored", restored, 200, "allow")
        canary_head = probe(canary, canary_v2, "fenced-canary", candidate, 503, "stale_configuration")

        # Only the envelope that passed the recovery probe reaches stable.
        install(stable, rollback)
        stable_v3 = serve(stable)
        probe(stable, stable_v3, "stable-restored", restored, 200, "allow")
        stable_head = probe(stable, stable_v1, "fenced-stable", original, 503, "stale_configuration")

    stable_bundle = (stable / "node" / "route.json").read_bytes()
    if stable_bundle != (canary / "node" / "route.json").read_bytes():
        raise ValueError("stable and canary ended with different signed envelopes")
    if parse(stable_bundle)["payload"] != dict(original, generation=generation + 2):
        raise ValueError("rollback did not restore the entire last-good payload at the new generation")
    return {"baseline": generation, "rejected": candidate["generation"], "restored": restored["generation"],
            "restored_digest": digest(restored), "stable": verify_chain(stable, 10, stable_head, reviewers),
            "canary": verify_chain(canary, 8, canary_head, reviewers)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_state_directory", type=Path, nargs="?", help="keep the rig and its signed evidence")
    args = parser.parse_args()
    if args.new_state_directory is None:
        with tempfile.TemporaryDirectory() as scratch:
            print(json.dumps(run(Path(scratch) / "rig"), sort_keys=True))
    else:
        print(json.dumps(run(args.new_state_directory), sort_keys=True))

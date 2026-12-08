"""Qualify a signed Cedar policy on the local catalog canary before publishing it to stable."""

import argparse
import http.client
import json
import os
import sqlite3
import sys
import tempfile
from contextlib import ExitStack, suppress
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tatarusgate import evidence, lab, shadow
from tatarusgate.canary import ProbeNode
from tatarusgate.config import Snapshot, sign
from tatarusgate.policy import Policy
from tatarusgate.protocol import CATALOG, MAX_BODY, Refusal, digest, parse
from tatarusgate.symbiote import signer_key_id

from .drill import start_listener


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
    evidence.sync_anchor(node / "evidence.db", signer, anchor_path=node / evidence.ANCHOR_FILENAME)
    install(root, baseline)
    return root


def signed(payload, reviewers):
    return rfc8785.dumps({"payload": payload, "signatures": [sign(payload, key) for key in reviewers]})


def require_healthy(counts, stage):
    if counts["allowed"] != len(CATALOG):
        raise ValueError(f"{stage} failed catalog qualification")


def require_decision(node, port, payload, label, expected):
    if node.probe(port, payload, "MCP", label) != expected:
        raise ValueError(f"{label} returned an unexpected catalog decision")


def failure_reason(error):
    if isinstance(error, InvalidSignature):
        return "invalid signature"
    if isinstance(error, (ValueError, OSError, RuntimeError, sqlite3.Error, http.client.HTTPException, Refusal)):
        return str(error) or type(error).__name__
    # Unexpected exceptions can carry request data. Only expose their type at the CLI.
    return f"unexpected {type(error).__name__}"


def run(stable, team_policy=None):
    default_drill = team_policy is None
    if team_policy is not None:
        Policy(team_policy)  # Parse the caller's Cedar before provisioning a rig.
    reviewers = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
    lab.init(stable, reviewers=reviewers)
    baseline = (stable / "node" / "route.json").read_bytes()
    original = parse(baseline)["payload"]
    canary = canary_state(stable, baseline)
    last_good = Snapshot(canary / "node")
    generation = original["generation"]
    if team_policy is None:
        team_policy = original["team"] + "\nforbid(principal, action, resource);"
    candidate = dict(original, generation=generation + 1, team=team_policy)
    candidate_bundle = signed(candidate, reviewers)
    if len(candidate_bundle) > MAX_BODY:
        raise ValueError("signed candidate exceeds the reference envelope size limit")
    client = stable / "client"
    trusted = sorted(signer_key_id(key.public_key()) for key in reviewers)
    stable_node = ProbeNode(stable, client, trusted)
    canary_node = ProbeNode(canary, client, trusted)

    with ExitStack() as stack:
        cmd = [sys.executable, "-m", "tatarusgate", "--state"]
        backend = start_listener(stack, [*cmd, str(stable), "backend"])

        def serve(root, listeners=stack, *, record_policy_inputs=False):
            command = [*cmd, str(root), "serve", "--backend-port", str(backend)]
            if record_policy_inputs:
                command.append("--record-policy-inputs")
            return start_listener(listeners, command)

        stable_v1, canary_v1 = serve(stable), serve(canary, record_policy_inputs=True)
        require_decision(stable_node, stable_v1, original, "stable-baseline", (200, "allow"))
        baseline_health = canary_node.window(canary_v1, original, "canary-baseline")
        require_healthy(baseline_health, "baseline canary")

        changes = []
        comparison = shadow.compare(canary, candidate_bundle, canary_node.key, canary_node.head, changes.append)
        if comparison["evaluated"] != len(CATALOG) or comparison["unrecorded"]:
            raise ValueError("shadow replay did not cover the baseline canary requests")
        comparison["changes"] = changes

        install(canary, candidate_bundle)
        canary_v2 = serve(canary)
        candidate_health = canary_node.window(canary_v2, candidate, "candidate")
        require_decision(stable_node, stable_v1, original, "stable-during-canary", (200, "allow"))

        # A rollback must be issued at a new generation even when the old envelope is authentic.
        try:
            last_good.activate(canary_node.db)
        except ValueError as refusal:
            if str(refusal) != "route rollback or equivocation":
                raise
        else:
            raise ValueError("canary activated an older signed generation")

        if candidate_health == baseline_health:
            chosen, bundle = candidate, candidate_bundle
            superseded, previous = canary_v1, original
            result = {"outcome": "promoted"}
        else:
            chosen = dict(original, generation=candidate["generation"] + 1)
            bundle = signed(chosen, reviewers)
            install(canary, bundle)
            recovery = canary_node.window(serve(canary), chosen, "recovery")
            require_healthy(recovery, "recovery canary")
            superseded, previous = canary_v2, candidate
            result = {"outcome": "rolled_back", "rejected": candidate["generation"], "restored": chosen["generation"],
                      "restored_digest": digest(chosen), "recovery_health": recovery}

        if default_drill and (result["outcome"] != "rolled_back" or candidate_health["denied"] != len(CATALOG)):
            raise ValueError("default deny drill did not demonstrate the expected rollback")

        require_decision(canary_node, superseded, previous, "fenced-canary", (503, "stale_configuration"))
        if (canary / "node" / "route.json").read_bytes() != bundle:
            raise ValueError("qualified canary envelope changed")
        qualified = Snapshot(canary / "node")
        with evidence.transaction(canary_node.db) as conn:
            qualified.current(conn)
        if qualified.id != digest(chosen) or qualified.reviewers != trusted:
            raise ValueError("active canary differs from the qualified snapshot")
        result["canary"] = canary_node.export()

        if (stable / "node" / "route.json").read_bytes() != baseline:
            raise ValueError("stable restart configuration changed during qualification")
        if evidence.verify(stable_node.db, stable_node.key) != (stable_node.count, stable_node.head):
            raise ValueError("stable history changed during qualification")
        install(stable, bundle)
        try:
            # Listener shutdown is part of verification. Stop all writers before exporting stable.
            with stack.pop_all() as listeners:
                require_decision(stable_node, serve(stable, listeners), chosen, "stable-published", (200, "allow"))
                require_decision(stable_node, stable_v1, original, "fenced-stable", (503, "stale_configuration"))
                if (stable / "node" / "route.json").read_bytes() != bundle:
                    raise ValueError("stable did not receive the qualified envelope")
            return dict(result, baseline=generation, baseline_health=baseline_health, shadow=comparison,
                        candidate_health=candidate_health,
                        published_generation=chosen["generation"], published_digest=digest(chosen),
                        stable=stable_node.export())
        except Exception as error:
            raise RuntimeError(f"stable restart envelope for generation {chosen['generation']} was installed. "
                               f"Post-publication verification failed: {failure_reason(error)}") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--team-policy", type=Path, help="qualify this UTF-8 Cedar team policy")
    parser.add_argument("new_state_directory", type=Path, nargs="?", help="keep the rig and its signed evidence")
    args = parser.parse_args()
    result = None
    try:
        if sys.stdout is None:
            raise OSError("standard output is unavailable")
        with ExitStack() as stack:
            policy = None
            if args.team_policy is not None:
                with args.team_policy.open("rb") as source:
                    raw = source.read(MAX_BODY + 1)
                if len(raw) > MAX_BODY:
                    raise ValueError("team policy exceeds the reference envelope size limit")
                policy = raw.decode("utf-8")
            root = args.new_state_directory
            if root is None:
                root = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "rig"
            result = run(root, policy)
        print(json.dumps(result, sort_keys=True), flush=True)
        return 1 if policy is not None and result["outcome"] == "rolled_back" else 0
    except Exception as error:
        detail = failure_reason(error)
        if result is not None:
            detail = (f"stable restart envelope for generation {result['published_generation']} was installed. "
                      f"Could not complete reporting: {detail}")
        parser.exit(2, f"qualification failed: {detail}\n")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        # A pipeline can close either the report or its diagnostics. Close a
        # failed buffer before interpreter shutdown can replace our status with 120.
        for stream in (sys.stdout, sys.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.flush()
                except OSError:
                    with suppress(OSError):
                        stream.close()
        raise

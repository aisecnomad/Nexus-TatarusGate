"""Read-only Cedar comparison over a pinned snapshot of recorded catalog decisions."""

import json
import shutil
import tempfile
import time

from . import evidence
from .config import Snapshot, verify
from .identity import ACTOR
from .policy import Policy
from .protocol import digest, parse


class ShadowError(ValueError):
    """A fixed operator diagnostic that is safe to include in CLI output."""


def compare(root, envelope, audit_key, expected_head, on_change):
    """Replay sampled decisions for the active signed route. Never activate the candidate."""
    node = root / "node"
    active = Snapshot(node)
    candidate = verify(parse(envelope), active.roots, time.time())
    if (candidate["generation"] <= active.generation or candidate["pin"] != active.pin
            or candidate["backend"] != active.backend):
        raise ShadowError("shadow requires a newer policy for the same pinned catalog backend")
    proposed = Policy(candidate["team"])
    evaluated = changed = unrecorded = 0
    with evidence.transaction(node / "evidence.db") as conn:
        active.current(conn)
        count, head = evidence.verify_snapshot(conn, audit_key)
        if head != expected_head:
            raise ShadowError("shadow receipt head differs from the retained head")
        for body, in conn.execute("SELECT body FROM receipt ORDER BY seq"):
            event = parse(body)
            if event.get("policy") != active.id or event["reason"] == "token_mint":
                continue
            sample = event.get("policy_sample")
            if sample is None:
                unrecorded += 1
                continue
            if (not isinstance(sample, dict) or set(sample) != {"scopes", "decision"}
                    or type(event.get("route_generation")) is not int or event["route_generation"] != active.generation
                    or event.get("route_reviewers") != active.reviewers or event.get("actor") != ACTOR
                    or not isinstance(event.get("sub"), str)):
                raise ShadowError("recorded decision does not match the active catalog route")
            scopes = sample["scopes"]
            if (not isinstance(scopes, list)
                    or not all(isinstance(scope, str) and scope.split() == [scope] for scope in scopes)):
                raise ShadowError("invalid recorded scope set")
            claims = {"act": {"sub": event["actor"]}, "sub": event["sub"], "scope": " ".join(scopes)}
            before = active.policy.decision(claims)
            if before != sample["decision"]:
                raise ShadowError("live Cedar decision differs from baseline replay")
            after = proposed.decision(claims)
            evaluated += 1
            if before != after:
                changed += 1
                on_change({"sequence": event["seq"], "receipt": digest(event), "from": before, "to": after})
        if not evaluated:
            raise ShadowError("no recorded Cedar decisions for the active route")
        active.current(conn)
        if candidate["expires"] <= time.time():
            raise ShadowError("shadow candidate expired during replay")
    return {"baseline": active.id, "candidate": digest(candidate), "receipt_count": count, "head": head,
            "evaluated": evaluated, "changed": changed, "unrecorded": unrecorded}


def write_report(root, envelope, audit_key, expected_head, output):
    """Stage JSONL on disk so an incomplete replay publishes no change records."""
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as staged:
        def record(change):
            print(json.dumps({"change": change}), file=staged)

        summary = compare(root, envelope, audit_key, expected_head, record)
        print(json.dumps({"summary": summary}), file=staged)
        staged.seek(0)
        shutil.copyfileobj(staged, output)

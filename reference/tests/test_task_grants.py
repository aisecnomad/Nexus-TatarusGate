"""Replay the shared refund bounds against the shipped task rule in stock Cedar."""

import json
from pathlib import Path
import unittest

from cedarpy import is_authorized
import rfc8785

ROOT = Path(__file__).resolve().parents[2]


class TaskGrantFloor(unittest.TestCase):
    def test_verified_refund_clauses(self):
        fixture = json.loads((ROOT / "conformance/vectors/task-grants.json").read_text())
        floor = (ROOT / "crates/tatarus-policy/floor/release-1a.cedar").read_text()
        start = floor.index('@id("outside-task-needs-approval")')
        policy = "permit(principal, action, resource);\n" + floor[start : floor.index(";", start) + 1]
        orders, recipient, amount = [clause["bound"] for clause in fixture["clauses"]]
        limit = amount["max_minor_units"]
        spent = []
        resource = {"type": "Tatarus::Tool", "id": "stripe-mcp/issue_refund"}
        entities = [{"uid": resource, "attrs": {"effect": "additive"}, "parents": []}]
        for proposal in fixture["proposals"]:
            args, now = proposal["arguments"], proposal["at_ms"]
            with self.subTest(proposal["id"]):
                previous = sum(n for at, n in spent if now - at < limit["window_ms"])
                covered = (
                    rfc8785.dumps(args["order"]).decode() in orders["one_of"]
                    and rfc8785.dumps(args["recipient"]).decode() == recipient["equals"]
                    and type(args["amount"]) is int
                    and 0 <= args["amount"] <= limit["max"] - previous
                )
                request = {
                    "principal": {"type": "Tatarus::Agent", "id": "billing-agent"},
                    "action": 'Tatarus::Action::"tools/call"',
                    "resource": resource,
                    "context": {
                        "task_grant_covered": covered,
                        "task_grant_clauses": [rfc8785.dumps(c).decode() for c in fixture["clauses"]],
                        "arg_zones": {key: 1 for key in args},
                        "approved_rules": [],
                    },
                }
                result = is_authorized(request, policy, entities)
                self.assertFalse(list(result.diagnostics.errors))
                self.assertEqual("allow" if result.allowed else "hold", proposal["expect"])
                if result.allowed:
                    spent.append((now, args["amount"]))

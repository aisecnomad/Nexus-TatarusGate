"""The published decision vectors as an oracle for the cedarpy stage (CR-18).

``conformance/vectors/decisions.json`` records each scenario's call and its
verdict. The reference gateway is a fixed single-tenant slice, so it cannot
replay the fixture's ``input`` schema; what it does share with every
enforcement point is how the policy stages compose. The three Policy rows
that composition decides (``floor-wins``, ``policy-error``, ``nobody-asked``)
are reproduced here by driving ``tatarusgate.policy.Policy`` into the same
situation and comparing the decision class and HTTP status with the oracle,
so cedarpy is checked against the record instead of being trusted on its own.
The reason vocabulary differs and is pinned as a mapping, not hidden.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from tatarusgate.identity import ACTOR
from tatarusgate.oauth import CATALOG_SCOPE
from tatarusgate.policy import TEAM, Policy
from tatarusgate.protocol import Refusal

REPO_ROOT = Path(__file__).resolve().parents[2]
ORACLE = REPO_ROOT / "conformance" / "vectors" / "decisions.json"

# The HTTP status each decision class of the oracle may carry.
HTTP_BY_DECISION = {
    "allow": {200},
    "deny": {400, 401, 403, 413, 429},
    "require_approval": {403},
    "unavailable": {503},
    "unknown": {504},
}

# The reference's reason for each oracle reason it can reproduce. The classes
# agree; the words do not, and a consumer must not pretend they do.
REASON_MAP = {
    "floor": "insufficient_scope",
    "policy_error": "policy_error",
    "no_permit": "team_deny",
}

CLAIMS = {"scope": CATALOG_SCOPE, "act": {"sub": ACTOR}, "sub": "usr_reference"}


def _oracle() -> dict:
    document = json.loads(ORACLE.read_text(encoding="utf-8"))
    if document["profile"] != "safe-integer":
        raise AssertionError("the oracle is not the safe-integer decision profile")
    if len(document["vectors"]) != 27:
        raise AssertionError("a decision vector was added or removed: update this count")
    return document


def _outcome(policy: Policy, claims: dict) -> tuple[str, int | None, str]:
    try:
        policy.check(claims)
    except Refusal as refusal:
        return ("deny", refusal.status, refusal.reason)
    return ("allow", 200, "forwarded")


class DecisionOracle(unittest.TestCase):
    def setUp(self) -> None:
        self.by_id = {vector["id"]: vector for vector in _oracle()["vectors"]}

    def test_every_vector_is_internally_consistent(self) -> None:
        seen = set()
        for vector in _oracle()["vectors"]:
            with self.subTest(vector["id"]):
                self.assertNotIn(vector["id"], seen)
                seen.add(vector["id"])
                result, expect = vector["result"], vector["expect"]
                self.assertEqual(result["decision"], expect["decision"])
                self.assertEqual(result["reason"], expect["reason"])
                if "tainted" in expect:
                    self.assertEqual(result["tainted"], expect["tainted"])
                self.assertIn(result["http"], HTTP_BY_DECISION[result["decision"]])
                self.assertEqual(result["retry_after"], "present" if result["http"] in (429, 503) else "absent")
                if result["decision"] == "require_approval":
                    self.assertTrue(result["holds"])

    def test_the_floor_beats_a_team_permit(self) -> None:
        # The team permits the reader; the floor requires the catalog scope,
        # which the claims lack. Oracle `floor-wins`: deny, 403.
        oracle = self.by_id["floor-wins"]["result"]
        claims = dict(CLAIMS, scope="other:scope")
        decision, status, reason = _outcome(Policy(TEAM), claims)
        self.assertEqual((decision, status), (oracle["decision"], oracle["http"]))
        self.assertEqual(reason, REASON_MAP[oracle["reason"]])
        # The same claims with the scope are allowed: the floor was the reason.
        self.assertEqual(_outcome(Policy(TEAM), CLAIMS)[0], "allow")

    def test_an_evaluation_error_is_a_deny(self) -> None:
        # A team rule that cannot be evaluated against the request. Oracle
        # `policy-error`: deny, 403, `policy_error`; the reason is shared.
        oracle = self.by_id["policy-error"]["result"]
        broken = 'permit(principal, action, resource) when { context.subject.missing == 1 };'
        decision, status, reason = _outcome(Policy(broken), CLAIMS)
        self.assertEqual((decision, status, reason), (oracle["decision"], oracle["http"], oracle["reason"]))
        self.assertEqual(REASON_MAP[oracle["reason"]], reason)

    def test_no_permit_anywhere_is_a_deny(self) -> None:
        # The floor permits, the team permits someone else. Oracle
        # `nobody-asked`: deny, 403, `no_permit`.
        oracle = self.by_id["nobody-asked"]["result"]
        other = 'permit(principal == Agent::"spiffe://tatarusgate.test/ns/reference/sa/other", action, resource);'
        decision, status, reason = _outcome(Policy(other), CLAIMS)
        self.assertEqual((decision, status), (oracle["decision"], oracle["http"]))
        self.assertEqual(reason, REASON_MAP[oracle["reason"]])

    def test_the_rows_the_reference_cannot_replay_are_named(self) -> None:
        # Everything outside the three composition rows needs the fixture's
        # call model (delegation, admission, inspection, approval, dispatch),
        # which the reference does not have. They are listed so that a row
        # moving into reach is noticed, not silently skipped.
        replayed = {"floor-wins", "policy-error", "nobody-asked"}
        out_of_reach = {vector_id for vector_id in self.by_id if vector_id not in replayed}
        self.assertEqual(len(out_of_reach), 24)
        self.assertIn("advisor-down", out_of_reach)  # the reference has no advisor
        self.assertEqual({self.by_id[v]["group"] for v in replayed}, {"Policy"})


if __name__ == "__main__":
    unittest.main()

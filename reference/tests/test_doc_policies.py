"""Published Cedar examples must parse, decide as the page says, and fail closed.

The examples are written in the schema of `crates/tatarus-policy`. That crate
has its own test of the same examples, through its loader and its Engine
(`crates/tatarus-policy/tests/docs_examples.rs`). This file is the second
opinion: it evaluates each example with stock Cedar and no schema, so a
mistake shared by the loader and the examples still shows.

Stock Cedar skips a policy whose condition errors. A skipped forbid does not
forbid, so a matching permit allows the request. Every case below therefore
requires a decision with no evaluation error, and every restricting rule has
a case for the fact it reads being missing.

The schema makes most facts required, so "missing" is what the Engine writes
when the Registry or the taint record has nothing: a tool with no class is in
every high-impact class, a tool with no effect is destructive, an agent with
no tier is untrusted, and a tree with no readable taint record carries both
kinds of taint. Only tool arguments can be absent from a request.

A control at the bottom shows that an unguarded read of an argument still
allows. That is the defect the examples must not have.
"""

import re
import unittest
from pathlib import Path

from cedarpy import is_authorized

ROOT = Path(__file__).resolve().parents[2]
DOC_FILES = [
    ROOT / "docs" / "getting-started.md",
    ROOT / "docs" / "policy-guide.md",
]

BROAD_PERMIT = "permit(principal, action, resource);\n"
OWNER_LINE = re.compile(r"^// Team bundle, namespace ([a-z0-9][a-z0-9._-]*)\.$")
RULE_ID = re.compile(r'@id\("([^"]+)"\)')

CALL = 'Tatarus::Action::"tools/call"'
HIGH_IMPACT = [
    "code_execution",
    "financial_transaction",
    "production_filesystem",
    "production_database",
    "external_sink",
]
# What the Engine writes for a tool the Registry gives no class.
NO_CLASS = HIGH_IMPACT
# What it writes for a tool with no recorded effect, and an agent with no tier.
NO_EFFECT = "destructive"
NO_TIER = 3


def cedar_blocks(path):
    text = path.read_text()
    blocks = []
    cursor = 0
    while True:
        start = text.find("```cedar", cursor)
        if start < 0:
            break
        body_at = text.find("\n", start)
        end = text.find("```", body_at + 1)
        blocks.append(text[body_at + 1 : end])
        cursor = end + 3
    return blocks


def bundles():
    """Every example as (page, namespace, rule ids, Cedar text)."""
    found = []
    for path in DOC_FILES:
        for block in cedar_blocks(path):
            first = block.splitlines()[0] if block.strip() else ""
            owner = OWNER_LINE.match(first)
            namespace = owner.group(1) if owner else None
            found.append((path.name, namespace, RULE_ID.findall(block), block))
    return found


def agent(name, namespace="demo", tier=1):
    uid = f"spiffe://prod.example/ns/{namespace}/sa/{name}"
    return {
        "uid": {"type": "Tatarus::Agent", "id": uid},
        "attrs": {
            "namespace": namespace,
            "trust_domain": "prod.example",
            "entry": name,
            "trust_tier": tier,
            "autonomy_level": 3,
        },
        "parents": [],
    }


def tool(uid, classes=("internal_record",), effect="read_only", agentic=False):
    backend, name = uid.split("/", 1)
    return {
        "uid": {"type": "Tatarus::Tool", "id": uid},
        "attrs": {
            "namespace": "tools",
            "backend": backend,
            "name": name,
            "classes": list(classes),
            "effect": effect,
            "high_impact": any(c in HIGH_IMPACT for c in classes),
            "server_trust_tier": 1,
            "agentic": agentic,
        },
        "parents": [],
    }


def context(**changes):
    base = {
        "sub": "user-1",
        "sub_is_user": True,
        "scope": [],
        "tree": {"untrusted_content": False, "sensitive_data": False},
        "input": {},
        "arg_zones": {},
        "record_in_task_scope": False,
        "mode": "gateway",
        "boundary": True,
        "high_assurance": False,
        "hops_left": 3,
        "key_custody": "hardware",
        "approved_rules": [],
    }
    base.update(changes)
    return base


def usd(amount):
    return {"amount_usd": {"__extn": {"fn": "decimal", "arg": amount}}}


def tree(untrusted=False, sensitive=False):
    return {"untrusted_content": untrusted, "sensitive_data": sensitive}


def uid_text(entity):
    uid = entity["uid"]
    return f'{uid["type"]}::"{uid["id"]}"'


def decide(policy, principal, resource, ctx):
    request = {
        "principal": uid_text(principal),
        "action": CALL,
        "resource": uid_text(resource),
        "context": ctx,
    }
    result = is_authorized(request, policy, [principal, resource])
    errors = list(result.diagnostics.errors)
    return ("allow" if result.allowed else "deny"), errors


ANY = agent("worker")
REFUND = "erp/issue_refund"
PAY = "erp/pay_invoice"
MAIL = "mail/send"
SQL = "postgres/execute"
CONTACT = "crm/update-contact"
SEARCH = "product-catalog/search"

# (namespace, rule id) -> whether the bundle is tried under a broad permit,
# and its cases as (what, principal, resource, context, decision).
CASES = {
    ("payments", "refund-limit"): (
        True,
        [
            ("below the limit", ANY, tool(REFUND), context(input=usd("100.0000")), "allow"),
            ("at the limit", ANY, tool(REFUND), context(input=usd("500.0000")), "allow"),
            ("above the limit", ANY, tool(REFUND), context(input=usd("500.0001")), "deny"),
            ("no amount", ANY, tool(REFUND), context(), "deny"),
            ("another tool, no amount", ANY, tool(PAY), context(), "allow"),
        ],
    ),
    ("payments", "refunds-need-approval"): (
        True,
        [
            ("not approved", ANY, tool(REFUND), context(), "deny"),
            (
                "approved for this rule",
                ANY,
                tool(REFUND),
                context(approved_rules=["payments::refunds-need-approval"]),
                "allow",
            ),
            (
                "approved for another rule",
                ANY,
                tool(REFUND),
                context(approved_rules=["finance::financial-needs-approval"]),
                "deny",
            ),
            ("another tool", ANY, tool(PAY), context(), "allow"),
        ],
    ),
    ("commerce", "inventory-reader-may-search"): (
        False,
        [
            ("the agent, the tool, a read", agent("inventory-reader", "commerce"), tool(SEARCH), context(), "allow"),
            (
                "a write",
                agent("inventory-reader", "commerce"),
                tool(SEARCH, effect="additive"),
                context(),
                "deny",
            ),
            (
                "no recorded effect",
                agent("inventory-reader", "commerce"),
                tool(SEARCH, effect=NO_EFFECT),
                context(),
                "deny",
            ),
            ("another agent", agent("other", "commerce"), tool(SEARCH), context(), "deny"),
            ("another tool", agent("inventory-reader", "commerce"), tool(MAIL), context(), "deny"),
        ],
    ),
    ("finance", "financial-needs-approval"): (
        True,
        [
            ("financial", ANY, tool(PAY, ["financial_transaction"]), context(), "deny"),
            ("no recorded class", ANY, tool(PAY, NO_CLASS), context(), "deny"),
            ("an internal record", ANY, tool(PAY, ["internal_record"]), context(), "allow"),
            (
                "approved for this rule",
                ANY,
                tool(PAY, ["financial_transaction"]),
                context(approved_rules=["finance::financial-needs-approval"]),
                "allow",
            ),
            (
                "approved for the rule of the same name in another namespace",
                ANY,
                tool(PAY, ["financial_transaction"]),
                context(approved_rules=["demo::financial-needs-approval"]),
                "deny",
            ),
        ],
    ),
    ("support", "no-sensitive-data-to-external-sink"): (
        True,
        [
            ("sensitive data", ANY, tool(MAIL, ["external_sink"]), context(tree=tree(sensitive=True)), "deny"),
            ("no sensitive data", ANY, tool(MAIL, ["external_sink"]), context(), "allow"),
            (
                "no class and no taint record",
                ANY,
                tool(MAIL, NO_CLASS),
                context(tree=tree(untrusted=True, sensitive=True)),
                "deny",
            ),
            (
                "an internal record",
                ANY,
                tool(MAIL, ["internal_record"]),
                context(tree=tree(sensitive=True)),
                "allow",
            ),
        ],
    ),
    ("finance", "large-amount-two-approvers"): (
        True,
        [
            ("at the limit", ANY, tool(PAY, ["financial_transaction"]), context(input=usd("5000.0000")), "allow"),
            ("above the limit", ANY, tool(PAY, ["financial_transaction"]), context(input=usd("5000.0001")), "deny"),
            ("no amount", ANY, tool(PAY, ["financial_transaction"]), context(), "deny"),
            (
                "no amount, approved",
                ANY,
                tool(PAY, ["financial_transaction"]),
                context(approved_rules=["finance::large-amount-two-approvers"]),
                "allow",
            ),
            ("no class, no amount", ANY, tool(PAY, NO_CLASS), context(), "deny"),
            ("an internal record, no amount", ANY, tool(PAY, ["internal_record"]), context(), "allow"),
        ],
    ),
    ("support", "zone3-to-external-sink-needs-approval"): (
        True,
        [
            ("Zone 3 content", ANY, tool(MAIL, ["external_sink"]), context(tree=tree(untrusted=True)), "deny"),
            (
                "Zone 3 content, approved",
                ANY,
                tool(MAIL, ["external_sink"]),
                context(
                    tree=tree(untrusted=True),
                    approved_rules=["support::zone3-to-external-sink-needs-approval"],
                ),
                "allow",
            ),
            ("no Zone 3 content", ANY, tool(MAIL, ["external_sink"]), context(), "allow"),
            (
                "no class and no taint record",
                ANY,
                tool(MAIL, NO_CLASS),
                context(tree=tree(untrusted=True, sensitive=True)),
                "deny",
            ),
        ],
    ),
    ("partners", "partners-do-not-delegate"): (
        True,
        [
            ("a partner calls an agent", agent("p", tier=2), tool("planner/run", agentic=True), context(), "deny"),
            ("no recorded tier", agent("p", tier=NO_TIER), tool("planner/run", agentic=True), context(), "deny"),
            ("an internal agent", agent("p", tier=1), tool("planner/run", agentic=True), context(), "allow"),
            ("a partner calls a plain tool", agent("p", tier=2), tool(SEARCH), context(), "allow"),
        ],
    ),
    ("data", "no-zone3-sql"): (
        True,
        [
            ("a statement from Zone 3", ANY, tool(SQL), context(arg_zones={"query": 3}), "deny"),
            ("a statement from Zone 1", ANY, tool(SQL), context(arg_zones={"query": 1}), "allow"),
            ("no zone recorded", ANY, tool(SQL), context(), "deny"),
            ("another tool", ANY, tool(SEARCH), context(), "allow"),
        ],
    ),
    ("crm", "update-contact-in-scope"): (
        False,
        [
            ("inside the task scope", ANY, tool(CONTACT), context(record_in_task_scope=True), "allow"),
            ("outside it", ANY, tool(CONTACT), context(), "deny"),
            ("another tool", ANY, tool(SEARCH), context(record_in_task_scope=True), "deny"),
        ],
    ),
    # The getting-started bundle holds a permit and an approval rule. They are
    # tried together, as the page publishes them.
    ("demo", "assistant-read-only"): (
        False,
        [
            ("a read of an internal record", agent("assistant"), tool(SEARCH), context(), "allow"),
            ("a write", agent("assistant"), tool(SEARCH, effect="additive"), context(), "deny"),
            ("no recorded effect", agent("assistant"), tool(SEARCH, effect=NO_EFFECT), context(), "deny"),
            ("another agent", agent("other"), tool(SEARCH), context(), "deny"),
        ],
    ),
    ("demo", "financial-needs-approval"): (
        False,
        [
            ("a financial read", agent("assistant"), tool(PAY, ["financial_transaction"]), context(), "deny"),
            ("no recorded class", agent("assistant"), tool(PAY, NO_CLASS), context(), "deny"),
            (
                "a financial read, approved",
                agent("assistant"),
                tool(PAY, ["financial_transaction"]),
                context(approved_rules=["demo::financial-needs-approval"]),
                "allow",
            ),
            (
                "approved for another namespace's rule",
                agent("assistant"),
                tool(PAY, ["financial_transaction"]),
                context(approved_rules=["finance::financial-needs-approval"]),
                "deny",
            ),
        ],
    ),
}


class DocPolicies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundles = bundles()
        cls.by_rule = {}
        for page, namespace, rules, text in cls.bundles:
            for rule in rules:
                cls.by_rule.setdefault((namespace, rule), []).append((page, text))

    def test_every_example_names_its_owner_and_its_rules_and_parses(self):
        self.assertEqual(len(self.bundles), 11)
        for page, namespace, rules, text in self.bundles:
            self.assertIsNotNone(namespace, f"{page}: the first line does not name the team\n{text}")
            self.assertTrue(rules, f"{page}: no @id in\n{text}")
            _, errors = decide(text, ANY, tool(SEARCH), context())
            self.assertEqual(errors, [], f"{page} ({namespace}): failed to parse or evaluate cleanly: {errors}\n{text}")
        # Control: cedarpy reports syntax errors via diagnostics/exceptions rather than silently succeeding.
        try:
            _, bad_errors = decide("permit(principal, action, resource) when { ??? };", ANY, tool(SEARCH), context())
        except Exception:
            bad_errors = ["raised"]
        self.assertTrue(bad_errors)

    def test_no_example_uses_a_name_the_schema_does_not_declare(self):
        gone = [
            'Action::"tool_call"',
            'Action::"delegation"',
            "context.action_class",
            "context.taint",
            "context.approval.",
            "context.cost",
            "context.data_zones",
            "context.delegation",
            "context.relationships",
            "tg:scenario",
            ".check(",
        ]
        for page, _, _, text in self.bundles:
            for name in gone:
                self.assertNotIn(name, text, page)
            # Every entity type is written with its namespace.
            self.assertIsNone(re.search(r'(?<!Tatarus::)\b(Agent|Tool|Action)::"', text), page)

    def test_every_published_rule_has_cases_and_every_case_names_a_published_rule(self):
        self.assertEqual(sorted(self.by_rule), sorted(CASES))
        for rule, found in self.by_rule.items():
            self.assertEqual(len(found), 1, f"{rule} is published more than once")

    def test_each_rule_decides_as_the_page_says_and_fails_closed(self):
        for rule, (compose, cases) in CASES.items():
            page, text = self.by_rule[rule][0]
            policy = (BROAD_PERMIT + text) if compose else text
            for what, principal, resource, ctx, expected in cases:
                decision, errors = decide(policy, principal, resource, ctx)
                where = f"{page} {rule[0]}::{rule[1]}: {what}"
                self.assertEqual(errors, [], where)
                self.assertEqual(decision, expected, where)

    def test_every_restricting_rule_has_a_case_for_a_missing_fact(self):
        missing = ("no ", "not approved", "outside")
        for rule, (_, cases) in CASES.items():
            _, text = self.by_rule[rule][0]
            if "forbid" not in text:
                continue
            denied_when_missing = [
                what for what, _, _, _, expected in cases if expected == "deny" and what.startswith(missing)
            ]
            self.assertTrue(denied_when_missing, f"{rule} has no case for a missing fact")

    def test_an_unguarded_read_of_an_argument_still_fails_open(self):
        """The harness can see the defect. Do not copy this policy."""
        policy = """
        permit(principal, action, resource);
        forbid(principal, action == Tatarus::Action::"tools/call", resource) when {
          context.input.amount_usd.greaterThan(decimal("500.0000"))
        };
        """
        decision, errors = decide(policy, ANY, tool(REFUND), context())
        self.assertEqual(decision, "allow")
        self.assertTrue(errors)

    def test_an_and_guard_in_a_forbid_does_not_apply_to_a_call_without_the_argument(self):
        """Why the guide says to write `if ... then ... else true`."""
        policy = """
        permit(principal, action, resource);
        forbid(principal, action == Tatarus::Action::"tools/call", resource) when {
          context.input has amount_usd &&
          context.input.amount_usd.greaterThan(decimal("500.0000"))
        };
        """
        decision, errors = decide(policy, ANY, tool(REFUND), context())
        self.assertEqual(decision, "allow")
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()

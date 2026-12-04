"""Published Cedar examples must parse and fail closed.

Stock Cedar skips a policy whose condition errors. A skipped forbid does not
forbid, so a matching permit allows the request. These tests evaluate the
snippets in the documentation, including the case where the attribute the
rule is about is missing, and require a deny with no evaluation error.

A control at the bottom shows the unguarded form still allows. That is the
defect the snippets used to have.
"""

import unittest
from pathlib import Path

from cedarpy import is_authorized

ROOT = Path(__file__).resolve().parents[2]
DOC_FILES = [
    ROOT / "docs" / "getting-started.md",
    ROOT / "docs" / "policy-guide.md",
]

BROAD_PERMIT = "permit(principal, action, resource);\n"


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


def scenarios(block):
    """Split one fence into (name, policy) pairs on `// tg:scenario` markers."""
    found = []
    current_name = None
    current_lines = []
    for line in block.splitlines(keepends=True):
        marker = "// tg:scenario "
        if marker in line:
            if current_name is not None:
                found.append((current_name, "".join(current_lines)))
            current_name = line.split(marker, 1)[1].strip()
            current_lines = [line]
        elif current_name is not None:
            current_lines.append(line)
    if current_name is not None:
        found.append((current_name, "".join(current_lines)))
    return found


def decide(policy, principal, action, resource, context, entities):
    request = {
        "principal": principal,
        "action": action,
        "resource": resource,
        "context": context,
    }
    result = is_authorized(request, policy, entities)
    errors = list(result.diagnostics.errors)
    return ("allow" if result.allowed else "deny"), errors


class DocPolicies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blocks = []
        for path in DOC_FILES:
            for block in cedar_blocks(path):
                cls.blocks.append((path.name, block))
        cls.by_name = {}
        for name, block in cls.blocks:
            for scenario, policy in scenarios(block):
                cls.by_name.setdefault(scenario, []).append((name, policy))

    def test_every_published_snippet_parses_and_is_not_a_known_bad_form(self):
        self.assertGreaterEqual(len(self.blocks), 8)
        for filename, block in self.blocks:
            self.assertNotIn("decimal(", block, filename)
            self.assertNotIn(".check(", block, filename)
            # Parsing is the authorization of an empty request: a syntax error
            # raises, and a policy that does not parse never reaches a decision.
            decide(
                block,
                'Agent::"assistant-v1"',
                'Action::"tool_call"',
                'Tool::"pay"',
                {},
                [],
            )

    def test_named_scenarios_fail_closed(self):
        missing = sorted(set(CASES) - set(self.by_name))
        self.assertEqual(missing, [], "documentation is missing a scenario marker")
        for name, cases in CASES.items():
            for filename, policy in self.by_name[name]:
                for case in cases:
                    composed = (BROAD_PERMIT + policy) if case.get("compose") else policy
                    decision, errors = decide(
                        composed,
                        case.get("principal", 'Agent::"assistant-v1"'),
                        case["action"],
                        case["resource"],
                        case["context"],
                        case.get("entities", []),
                    )
                    where = f"{filename} {name} {case['context']}"
                    self.assertEqual(errors, [], where)
                    self.assertEqual(decision, case["expect"], where)

    def test_unguarded_forbid_still_fails_open(self):
        """The harness can see the defect. Do not copy this policy."""
        policy = """
        permit(principal, action, resource);
        forbid(principal, action, resource) when {
          context.action_class == "financial" &&
          context.approval.status != "approved"
        };
        """
        decision, errors = decide(
            policy,
            'Agent::"assistant-v1"',
            'Action::"tool_call"',
            'Tool::"pay"',
            {"action_class": "financial"},
            [],
        )
        self.assertEqual(decision, "allow")
        self.assertTrue(errors)


TOOL = 'Action::"tool_call"'
DELEGATION = 'Action::"delegation"'
PAY = 'Tool::"pay"'
CATALOG_ENTITY = [
    {
        "uid": {"type": "Tool", "id": "product-catalog/search"},
        "attrs": {"method": "read"},
        "parents": [],
    }
]
ZONE = lambda zone: {"__entity": {"type": "Zone", "id": zone}}

CASES = {
    "read-only-permit": [
        {
            "action": TOOL,
            "resource": 'Tool::"catalog"',
            "context": {"action_class": "read_only"},
            "expect": "allow",
        },
        {
            "action": TOOL,
            "resource": 'Tool::"catalog"',
            "context": {"action_class": "financial"},
            "expect": "deny",
        },
        {
            "action": TOOL,
            "resource": 'Tool::"catalog"',
            "context": {},
            "expect": "deny",
        },
    ],
    "financial-requires-approval": [
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {"action_class": "financial"},
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {"action_class": "financial", "approval": {}},
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {
                "action_class": "financial",
                "approval": {"status": "approved"},
            },
            "expect": "allow",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {"action_class": "read_only"},
            "expect": "allow",
        },
    ],
    "catalog-read-permit": [
        {
            "principal": 'Agent::"spiffe://prod/ns/commerce/sa/inventory-reader"',
            "action": TOOL,
            "resource": 'Tool::"product-catalog/search"',
            "context": {},
            "entities": CATALOG_ENTITY,
            "expect": "allow",
        },
        {
            "principal": 'Agent::"spiffe://prod/ns/commerce/sa/inventory-reader"',
            "action": TOOL,
            "resource": 'Tool::"product-catalog/search"',
            "context": {},
            "entities": [
                {
                    "uid": {"type": "Tool", "id": "product-catalog/search"},
                    "attrs": {},
                    "parents": [],
                }
            ],
            "expect": "deny",
        },
        {
            "principal": 'Agent::"someone-else"',
            "action": TOOL,
            "resource": 'Tool::"product-catalog/search"',
            "context": {},
            "entities": CATALOG_ENTITY,
            "expect": "deny",
        },
    ],
    "tainted-external-sink": [
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {"action_class": "external_sink"},
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {
                "action_class": "external_sink",
                "taint": {"sensitive_data": True},
            },
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {
                "action_class": "external_sink",
                "taint": {"sensitive_data": False},
            },
            "expect": "allow",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {"action_class": "read_only"},
            "expect": "allow",
        },
    ],
    "spend-cap": [
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {
                "action_class": "financial",
                "cost": {
                    "currency": "USD",
                    "accumulated_minor": 4000,
                    "this_call_minor": 2000,
                },
            },
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {
                "action_class": "financial",
                "cost": {
                    "currency": "USD",
                    "accumulated_minor": 1000,
                    "this_call_minor": 1000,
                },
            },
            "expect": "allow",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {"action_class": "financial"},
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {
                "action_class": "read_only",
                "cost": {
                    "currency": "USD",
                    "accumulated_minor": 9000,
                    "this_call_minor": 9000,
                },
            },
            "expect": "allow",
        },
    ],
    "zone3-external-approval": [
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {"action_class": "external_sink"},
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {
                "action_class": "external_sink",
                "data_zones": [ZONE("zone_3")],
            },
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {
                "action_class": "external_sink",
                "data_zones": [ZONE("zone_3")],
                "approval": {"status": "approved"},
            },
            "expect": "allow",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": PAY,
            "context": {
                "action_class": "external_sink",
                "data_zones": [ZONE("zone_1")],
            },
            "expect": "allow",
        },
    ],
    "hop-limit": [
        {
            "compose": True,
            "action": DELEGATION,
            "resource": PAY,
            "context": {"trust_tier": 2, "delegation": {"hop_count": 2}},
            "expect": "deny",
        },
        {
            "compose": True,
            "action": DELEGATION,
            "resource": PAY,
            "context": {"trust_tier": 2, "delegation": {"hop_count": 1}},
            "expect": "allow",
        },
        {
            "compose": True,
            "action": DELEGATION,
            "resource": PAY,
            "context": {"trust_tier": 1, "delegation": {"hop_count": 5}},
            "expect": "allow",
        },
        {
            "compose": True,
            "action": DELEGATION,
            "resource": PAY,
            "context": {},
            "expect": "deny",
        },
    ],
    "argument-zone": [
        {
            "compose": True,
            "action": TOOL,
            "resource": 'Tool::"postgres/execute"',
            "context": {"arguments": {"query": {"zone": ZONE("zone_3")}}},
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": 'Tool::"postgres/execute"',
            "context": {"arguments": {"query": {"zone": ZONE("zone_1")}}},
            "expect": "allow",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": 'Tool::"postgres/execute"',
            "context": {},
            "expect": "deny",
        },
        {
            "compose": True,
            "action": TOOL,
            "resource": 'Tool::"other"',
            "context": {},
            "expect": "allow",
        },
    ],
    "record-owner-permit": [
        {
            "action": TOOL,
            "resource": 'Tool::"crm/update-contact"',
            "context": {"relationships": {"user_owns_contact": True}},
            "expect": "allow",
        },
        {
            "action": TOOL,
            "resource": 'Tool::"crm/update-contact"',
            "context": {},
            "expect": "deny",
        },
        {
            "action": TOOL,
            "resource": 'Tool::"crm/update-contact"',
            "context": {"relationships": {"user_owns_contact": False}},
            "expect": "deny",
        },
    ],
}


if __name__ == "__main__":
    unittest.main()

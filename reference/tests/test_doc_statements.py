"""The published docs must match the specification on the points they used to miss.

These are statements a reader would implement. The test fails if a known
misstatement returns, and if the corrected statement disappears.
"""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


class PublishedStatements(unittest.TestCase):
    def test_hop_budget_is_spent_by_agents_and_agentic_tool_servers(self):
        for relative in ("README.md", "docs/architecture.md", "docs/policy-guide.md"):
            body = read(relative)
            self.assertNotIn("each callee kind", body, relative)
            self.assertIn("agentic: true", body, relative)
            self.assertIn("do not", body, relative)

    def test_core_includes_the_open_weight_auditor(self):
        readme = read("README.md")
        self.assertIn("| Deep-path auditor | Open-weight auditor | Customer-supplied auditor model |", readme)
        self.assertNotIn("| Deep-path auditor model | — | Yes |", readme)

    def test_state_isolation_uses_the_four_specification_names(self):
        names = ("per_txn_pod", "single_user", "per_request", "shared_mutable")
        for relative in ("docs/architecture.md", "docs/getting-started.md", "docs/policy-guide.md"):
            body = read(relative)
            for name in names:
                self.assertIn(name, body, relative)
            for gone in ("per_txn_process", "per_session", "per_txn_tree", "`shared`"):
                self.assertNotIn(gone, body, relative)
        self.assertIn("high-impact routes refuse multi-user `shared_mutable`", read("docs/policy-guide.md"))

    def test_partner_is_tier_2_and_tiers_0_and_1_are_internal(self):
        body = read("docs/policy-guide.md")
        self.assertIn("| **2** | Partner |", body)
        self.assertIn("| **0** | Internal |", body)
        self.assertIn("| **1** | Internal |", body)
        self.assertNotIn("verified partner", body)

    def test_high_impact_lists_every_gated_class(self):
        body = read("docs/policy-guide.md")
        for name in (
            "code_execution",
            "financial_transaction",
            "production_filesystem",
            "production_database",
            "external_sink",
        ):
            self.assertIn(f"`{name}`", body)
        self.assertNotIn("production_database` with a destructive verb", body)
        self.assertNotIn("The deep-path auditor flags it", body)
        cedar_basics = body.split("## Cedar Basics for TatarusGate", 1)[1].split("### Writing a forbid", 1)[0]
        self.assertNotIn("| Default deny |", cedar_basics)
        self.assertNotIn("No conflicting fire", body)
        self.assertNotIn("context.relationships.check()", body)

    def test_examples_do_not_claim_the_tatarusgate_dev_domain(self):
        for relative in ("README.md", "SECURITY.md", "docs/getting-started.md", "CONTRIBUTING.md"):
            body = read(relative)
            self.assertNotIn("tatarusgate.dev", body, relative)
        started = read("docs/getting-started.md")
        self.assertIn("tatarus.example/v1alpha1", started)
        self.assertIn("API group is not decided", started)
        self.assertNotIn("--sign-with key1.pem", started)
        self.assertIn("--trust-roots-digest", started)
        self.assertNotIn("or a verified projection of", read("docs/phase-0-hooks.md"))


if __name__ == "__main__":
    unittest.main()

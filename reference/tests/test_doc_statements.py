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

    def test_deployment_distinguishes_the_default_hop_budget_from_the_ceiling(self):
        limits = read("crates/tatarus-core/src/limits.rs")
        topology = read("docs/deployment.md")
        row = next(line for line in topology.splitlines() if line.startswith("| **Multi-agent orchestrator**"))
        self.assertIn("HOPS_DEFAULT: u8 = 2;", limits)
        self.assertIn("HOPS_CEILING: u8 = 3;", limits)
        self.assertIn("default of 2 hops", row)
        self.assertIn("ceiling of 3", row)

    def test_enforcement_boundary_follows_release_1a(self):
        readme = read("README.md")
        headline = readme.split("## The Why", 1)[0]
        self.assertIn("A deterministic MCP gateway for tool calls routed through Envoy.", headline)
        self.assertIn("[Enforcement boundary](#enforcement-boundary)", headline)
        self.assertIn("default-deny egress", headline)
        self.assertIn("Only the connector should hold the backend credential", headline)
        self.assertIn("Authorization does not screen", headline)
        self.assertEqual(readme.count("\n## Enforcement boundary\n"), 1)
        before, boundary = readme.split("\n## Enforcement boundary\n")
        self.assertIn("\n## Release 1a\n", before)
        self.assertNotIn("\n## ", boundary)
        self.assertIn("default-deny egress", boundary)
        self.assertIn("Only the connector should hold the backend credential", boundary)
        self.assertIn("Authorization does not screen", boundary)
        for relative in ("README.md", "docs/background.md"):
            body = read(relative)
            self.assertNotIn("## Proposed editions", body)
            self.assertNotIn("| Feature | Core (MIT) | Enterprise |", body)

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

    def test_mutation_rule_holds_every_state_changing_call(self):
        body = read("docs/architecture.md")
        self.assertNotIn("cannot perform a destructive action without approval", body)
        self.assertIn("needs approval for every call that changes state", body)
        self.assertIn("for code execution whatever effect", body)
        self.assertIn("by an agent at autonomy L3 or above", body)

    def test_route_policy_offers_no_default_zone_or_fast_path_switch(self):
        body = read("docs/getting-started.md")
        for gone in ("defaultInputZone", "dataZones", "fastPath:", "spec.inspection.fastPath`", "on_escalation"):
            self.assertNotIn(gone, body)
        self.assertIn("`spec.inspection.fastPathOnMiss`", body)
        self.assertIn("cannot be set to `fast_only`", body)
        self.assertIn("a source with no valid grant in the Registry is Zone 3", body)

    def test_route_policy_names_are_proposed_and_state_isolation_is_not_a_route_setting(self):
        body = read("docs/getting-started.md")
        # The specification defines no RoutePolicy resource and none of these keys.
        for key in ("routerMode", "deepPath", "maxHops"):
            self.assertRegex(body, rf"`spec\.[a-z]+\.{key}` \(proposed\)", key)
        self.assertIn("RoutePolicy and its field names are proposed", body)
        # stateIsolation is declared and signed in each Registry entry.
        start = body.index("kind: RoutePolicy")
        example = body[start : body.index("```", start)]
        self.assertNotIn("stateIsolation", example)
        self.assertNotIn("`spec.delegation.stateIsolation`", body)
        self.assertIn("| `stateIsolation` | Registry entry |", body)
        # The fast-path miss is specified, not built.
        self.assertIn("That handling is not built yet", body)

    def test_pages_use_the_specifications_action_classes_and_fast_path_outage_list(self):
        started = read("docs/getting-started.md")
        # read_only and additive are a tool's effect, not action classes.
        self.assertNotIn("read_only,additive_write", started)
        self.assertIn("--action-classes internal_record", started)
        architecture = read("docs/architecture.md")
        self.assertNotIn("A fast-path outage on high-impact routes returns 503", architecture)
        self.assertIn("unless it sets `inspection.fastPathOnMiss` to `pass_tainted`", architecture)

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

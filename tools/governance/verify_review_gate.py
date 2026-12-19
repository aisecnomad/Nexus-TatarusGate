"""Verify a ruleset export matches the committed expected ruleset.

The repository keeps the independent-review baseline in
docs/governance/recommended-ruleset.json. This tool reads that expected file
and a live export from ``gh api repos/OWNER/REPO/rulesets/ID`` and reports
every place the live export is weaker than the baseline. It exits 0 only when
the live ruleset enforces at least what the baseline names.

Only the controls that matter for the independent-review gate are compared;
extra fields the API adds (ids, timestamps, source) are ignored. A missing or
weakened control is a finding. An unexpected bypass actor is a finding.

Standard library only, like every tools/ci checker: it can run before any
dependency installation and inside apply-review-gate.sh on a bare maintainer
machine.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# The pull-request rule parameters the gate depends on. Each expected value is
# the strongest the baseline asks for; a live value weaker than it is a finding.
PR_PARAMETERS = (
    "required_approving_review_count",
    "dismiss_stale_reviews_on_push",
    "require_code_owner_review",
    "require_last_push_approval",
    "required_review_thread_resolution",
    "require_extra_approval_for_unattributed_changes",
    "allowed_merge_methods",
)


def _index_rules(rules):
    """Map rule type to parameters; parameters may be absent for simple rules."""
    return {rule["type"]: rule.get("parameters") for rule in rules}


def check(live: dict, expected: dict) -> list[str]:
    """Every way ``live`` is weaker than ``expected``; empty means compliant."""
    problems: list[str] = []
    if live.get("enforcement") != expected.get("enforcement"):
        problems.append(
            "enforcement: expected %r, live is %r"
            % (expected.get("enforcement"), live.get("enforcement"))
        )
    live_bypass = live.get("bypass_actors") or []
    if live_bypass:
        problems.append(
            "bypass_actors: expected none, live has %d" % len(live_bypass)
        )
    live_conditions = (live.get("conditions") or {}).get("ref_name") or {}
    expected_conditions = (expected.get("conditions") or {}).get("ref_name") or {}
    for key in ("include", "exclude"):
        if set(live_conditions.get(key) or []) != set(
            expected_conditions.get(key) or []
        ):
            problems.append(
                "conditions.ref_name.%s: expected %r, live is %r"
                % (key, expected_conditions.get(key), live_conditions.get(key))
            )
    live_rules = _index_rules(live.get("rules") or [])
    expected_rules = _index_rules(expected.get("rules") or [])
    for rule_type, expected_params in expected_rules.items():
        if rule_type not in live_rules:
            problems.append("rule %r: expected, but missing from the live ruleset" % rule_type)
            continue
        live_params = live_rules[rule_type] or {}
        if expected_params is None:
            continue
        if rule_type == "pull_request":
            for name in PR_PARAMETERS:
                if name not in expected_params:
                    continue
                expected_value = expected_params[name]
                live_value = live_params.get(name)
                if name == "allowed_merge_methods":
                    if set(live_value or []) != set(expected_value or []):
                        problems.append(
                            "pull_request.%s: expected %r, live is %r"
                            % (name, expected_value, live_value)
                        )
                elif live_value != expected_value:
                    problems.append(
                        "pull_request.%s: expected %r, live is %r"
                        % (name, expected_value, live_value)
                    )
        elif rule_type == "required_status_checks":
            expected_checks = {
                (c["context"], c.get("integration_id"))
                for c in expected_params.get("required_status_checks", [])
            }
            live_checks = {
                (c["context"], c.get("integration_id"))
                for c in live_params.get("required_status_checks", [])
            }
            if not expected_checks <= live_checks:
                problems.append(
                    "required_status_checks: expected checks %r, live has %r"
                    % (sorted(expected_checks), sorted(live_checks))
                )
            for flag in ("strict_required_status_checks_policy",):
                if live_params.get(flag) != expected_params.get(flag):
                    problems.append(
                        "required_status_checks.%s: expected %r, live is %r"
                        % (flag, expected_params.get(flag), live_params.get(flag))
                    )
        elif rule_type == "code_scanning":
            expected_tools = {
                (t["tool"], t["security_alerts_threshold"], t["alerts_threshold"])
                for t in expected_params.get("code_scanning_tools", [])
            }
            live_tools = {
                (t["tool"], t["security_alerts_threshold"], t["alerts_threshold"])
                for t in live_params.get("code_scanning_tools", [])
            }
            if not expected_tools <= live_tools:
                problems.append(
                    "code_scanning: expected %r, live has %r"
                    % (sorted(expected_tools), sorted(live_tools))
                )
        else:
            for name, expected_value in expected_params.items():
                if live_params.get(name) != expected_value:
                    problems.append(
                        "%s.%s: expected %r, live is %r"
                        % (rule_type, name, expected_value, live_params.get(name))
                    )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--expected",
        type=Path,
        required=True,
        help="committed ruleset baseline, e.g. docs/governance/recommended-ruleset.json",
    )
    parser.add_argument(
        "live",
        type=Path,
        help="live ruleset export JSON; use - for standard input",
    )
    args = parser.parse_args(argv)
    expected = json.loads(args.expected.read_text(encoding="utf-8"))
    if str(args.live) == "-":
        live = json.load(sys.stdin)
    else:
        live = json.loads(args.live.read_text(encoding="utf-8"))
    problems = check(live, expected)
    if problems:
        print("the live ruleset is weaker than the expected baseline:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print("the live ruleset enforces the expected baseline")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Check an owner-supplied GitHub ruleset export against the main branch policy.

Run from a reviewed checkout. This offline check cannot authenticate the export,
determine who can review, or attest that a particular pull request was approved.
"""

import argparse
import json
from pathlib import Path


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def require(condition, setting):
    if not condition:
        raise ValueError(f"review required for {setting}")


def check_policy(policy):
    """Check both the proposed configuration in CI and the exported policy."""
    require(isinstance(policy, dict), "ruleset object")
    require(policy.get("name") == "main" and policy.get("target") == "branch", "branch")
    require(policy.get("enforcement") == "active", "enforcement")
    require(policy.get("bypass_actors") == [], "empty bypass list")
    conditions = policy["conditions"]
    require(isinstance(conditions, dict) and set(conditions.keys()) == {"ref_name"}, "conditions")
    refs = conditions["ref_name"]
    require(refs["exclude"] == [], "branch exclusions")
    targets = refs["include"]
    require(
        isinstance(targets, list) and {"~DEFAULT_BRANCH", "refs/heads/main"} <= set(targets),
        "branch targets",
    )
    rules = policy["rules"]
    require(isinstance(rules, list), "rules")
    indexed = {rule["type"]: rule for rule in rules}
    require(len(indexed) == len(rules), "duplicate rule")
    require({"deletion", "non_fast_forward"} <= indexed.keys(), "branch history")
    review = indexed["pull_request"]["parameters"]
    count = review["required_approving_review_count"]
    require(type(count) is int and count >= 1, "required_approving_review_count")
    for setting in (
        "dismiss_stale_reviews_on_push",
        "require_last_push_approval",
        "required_review_thread_resolution",
        "require_extra_approval_for_unattributed_changes",
    ):
        require(review[setting] is True, setting)

    status = indexed["required_status_checks"]["parameters"]
    require(status["strict_required_status_checks_policy"] is True, "up-to-date head")
    require(status["do_not_enforce_on_create"] is False, "checks on create")
    checks = status["required_status_checks"]
    require(
        isinstance(checks, list)
        and {"context": "Verified CI", "integration_id": 15368} in checks,
        "Verified CI from GitHub Actions",
    )
    scanners = indexed["code_scanning"]["parameters"]["code_scanning_tools"]
    require(isinstance(scanners, list), "CodeQL")
    tool_names = [tool["tool"] for tool in scanners]
    require(len(set(tool_names)) == len(tool_names), "duplicate code scanning tool")
    require(
        any(
            tool["tool"] == "CodeQL"
            and tool["security_alerts_threshold"] in ("high_or_higher", "medium_or_higher", "all")
            and tool["alerts_threshold"] in ("errors", "errors_and_warnings", "all")
            for tool in scanners
        ),
        "CodeQL",
    )
    require(
        indexed["code_quality"]["parameters"]["severity"] in ("errors", "errors_and_warnings", "all"),
        "code quality",
    )
    copilot = indexed["copilot_code_review"]["parameters"]
    require(copilot["review_draft_pull_requests"] is True, "draft review request")


def _reject_constant(_):
    raise ValueError("invalid JSON number")


def check_export(text):
    """Refuse malformed exports and policy mismatches with ValueError."""
    try:
        ruleset = json.loads(text, object_pairs_hook=unique_object, parse_constant=_reject_constant)
        require(isinstance(ruleset, dict), "export")
        require(
            ruleset.get("source_type") == "Repository"
            and ruleset.get("source") == "aisecnomad/Nexus-TatarusGate"
            and type(ruleset.get("id")) is int and ruleset["id"] == 28669761,
            "repository and ruleset ID",
        )
        check_policy(ruleset)
    except (KeyError, TypeError, RecursionError) as error:
        raise ValueError("malformed main ruleset export") from error


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path, help="GET /repos/aisecnomad/Nexus-TatarusGate/rulesets/28669761")
    args = parser.parse_args()
    try:
        check_export(args.export.read_text(encoding="utf-8"))
    except (ValueError, OSError) as error:
        parser.exit(1, f"main ruleset check failed: {error}\n")
    print("Supplied ruleset 28669761 meets the main review policy.")

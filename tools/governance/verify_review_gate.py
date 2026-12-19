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
# the least the baseline asks for; a live value weaker than it is a finding,
# and a stricter one is not (see _at_least).
PR_PARAMETERS = (
    "required_approving_review_count",
    "dismiss_stale_reviews_on_push",
    "require_code_owner_review",
    "require_last_push_approval",
    "required_review_thread_resolution",
    "require_extra_approval_for_unattributed_changes",
    "allowed_merge_methods",
)


# Parameters where True is the stricter setting; False in the baseline asks
# for nothing, so either live value meets it.
STRICT_WHEN_TRUE = frozenset(
    {
        "dismiss_stale_reviews_on_push",
        "require_code_owner_review",
        "require_last_push_approval",
        "required_review_thread_resolution",
        "require_extra_approval_for_unattributed_changes",
        "strict_required_status_checks_policy",
    }
)

# Code-scanning thresholds from least to most strict: a later value blocks a
# merge on more alerts. An unknown value ranks below all of them, so it is a
# finding rather than a pass.
THRESHOLDS = {
    "security_alerts_threshold": ("none", "critical", "high_or_higher", "medium_or_higher", "all"),
    "alerts_threshold": ("none", "errors", "errors_and_warnings", "all"),
}


def _rank(order, value):
    return order.index(value) if value in order else -1


def _at_least(name, live_value, expected_value):
    """Whether ``live_value`` enforces at least what ``expected_value`` asks.

    A stricter live setting is compliant: more required approvals, a flag
    the baseline leaves off turned on, or fewer allowed merge methods. Only a
    weaker one is a finding.
    """
    if name == "required_approving_review_count":
        return (
            isinstance(live_value, int)
            and not isinstance(live_value, bool)
            and isinstance(expected_value, int)
            and live_value >= expected_value
        )
    if name in STRICT_WHEN_TRUE:
        return live_value is True or expected_value is not True
    if name == "allowed_merge_methods":
        # Fewer methods is stricter, but none at all would block every merge.
        live_methods = set(live_value or [])
        return bool(live_methods) and live_methods <= set(expected_value or [])
    return live_value == expected_value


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
                if not _at_least(name, live_value, expected_value):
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
                if not _at_least(flag, live_params.get(flag), expected_params.get(flag)):
                    problems.append(
                        "required_status_checks.%s: expected %r, live is %r"
                        % (flag, expected_params.get(flag), live_params.get(flag))
                    )
        elif rule_type == "code_scanning":
            live_tools = {
                t.get("tool"): t for t in live_params.get("code_scanning_tools", [])
            }
            for tool in expected_params.get("code_scanning_tools", []):
                found = live_tools.get(tool.get("tool"))
                weaker = found is None or any(
                    _rank(THRESHOLDS[key], found.get(key)) < _rank(THRESHOLDS[key], tool.get(key))
                    for key in THRESHOLDS
                )
                if weaker:
                    problems.append(
                        "code_scanning: expected %r at least as strict as %r, live has %r"
                        % (tool.get("tool"), tool, found)
                    )
        else:
            for name, expected_value in expected_params.items():
                if live_params.get(name) != expected_value:
                    problems.append(
                        "%s.%s: expected %r, live is %r"
                        % (rule_type, name, expected_value, live_params.get(name))
                    )
    return problems


# Writable top-level keys accepted by `PUT /repos/{owner}/{repo}/rulesets/{id}`.
# Server-generated response fields (`id`, `source`, `source_type`, `node_id`,
# `created_at`, `updated_at`, `_links`, `current_user_can_bypass`) are stripped
# so both apply and --restore send clean payloads.
PUT_FIELDS = ("name", "target", "enforcement", "conditions", "rules", "bypass_actors")


def sanitize_for_put(ruleset: dict) -> dict:
    """Return a deep copy of ``ruleset`` containing only GitHub PUT-writable fields."""
    if not isinstance(ruleset, dict):
        raise ValueError("ruleset payload must be a JSON object")
    copied = json.loads(json.dumps(ruleset))
    cleaned = {key: copied[key] for key in PUT_FIELDS if key in copied}
    if "rules" not in cleaned or not isinstance(cleaned["rules"], list):
        raise ValueError("ruleset payload is missing a rules array")
    return cleaned


def patch_live_ruleset(live: dict, expected: dict) -> dict:
    """Apply only the two deferred review settings onto a sanitized live ruleset.

    Preserves every stronger live setting (higher approval count, stricter
    CodeQL thresholds, extra required checks, code-owner review, narrower merge
    methods) per ``docs/governance/branch-protection.md``. Raises ``ValueError``
    if the patched ruleset still fails ``check(patched, expected)``.
    """
    patched = sanitize_for_put(live)
    expected_rules = _index_rules(expected.get("rules") or [])
    expected_pr = expected_rules.get("pull_request")
    if not isinstance(expected_pr, dict):
        raise ValueError("expected baseline is missing pull_request rule parameters")

    expected_count = expected_pr.get("required_approving_review_count")
    if not isinstance(expected_count, int) or isinstance(expected_count, bool) or expected_count < 1:
        raise ValueError("expected baseline has invalid required_approving_review_count")

    pr_rule = next(
        (r for r in patched["rules"] if isinstance(r, dict) and r.get("type") == "pull_request"),
        None,
    )
    if pr_rule is None:
        raise ValueError("live ruleset is missing a pull_request rule")
    params = pr_rule.get("parameters")
    if not isinstance(params, dict):
        raise ValueError("live pull_request rule is missing parameters")

    live_count = params.get("required_approving_review_count", 0)
    if isinstance(live_count, bool) or not isinstance(live_count, int) or live_count < 0:
        raise ValueError("live ruleset has invalid required_approving_review_count")
    params["required_approving_review_count"] = max(live_count, expected_count)

    if expected_pr.get("require_last_push_approval") is True:
        params["require_last_push_approval"] = True

    problems = check(patched, expected)
    if problems:
        detail = "; ".join(problems)
        raise ValueError(
            "refusing to apply: live ruleset remains weaker than baseline outside the two "
            f"review settings ({detail})"
        )
    return patched


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--expected",
        type=Path,
        help="committed ruleset baseline, e.g. docs/governance/recommended-ruleset.json",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--prepare-apply",
        action="store_true",
        help="patch only the two review settings onto a sanitized live ruleset and print JSON",
    )
    mode.add_argument(
        "--prepare-restore",
        action="store_true",
        help="strip read-only API fields from a ruleset snapshot and print PUT-ready JSON",
    )
    parser.add_argument(
        "live",
        type=Path,
        help="live ruleset export JSON; use - for standard input",
    )
    args = parser.parse_args(argv)
    if str(args.live) == "-":
        live = json.load(sys.stdin)
    else:
        live = json.loads(args.live.read_text(encoding="utf-8"))

    if args.prepare_restore:
        try:
            sanitized = sanitize_for_put(live)
        except ValueError as exc:
            print(f"invalid restore snapshot: {exc}", file=sys.stderr)
            return 2
        json.dump(sanitized, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    if args.expected is None:
        parser.error("--expected is required unless --prepare-restore is set")
    expected = json.loads(args.expected.read_text(encoding="utf-8"))

    if args.prepare_apply:
        try:
            patched = patch_live_ruleset(live, expected)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        json.dump(patched, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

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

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
    "required_reviewers",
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

# Parameters where False is the stricter setting; True in the baseline asks
# for nothing, so either live value meets it.
STRICT_WHEN_FALSE = frozenset({"do_not_enforce_on_create"})

# Code-scanning thresholds from least to most strict: a later value blocks a
# merge on more alerts. An unknown value ranks below all of them, so it is a
# finding rather than a pass.
THRESHOLDS = {
    "security_alerts_threshold": ("none", "critical", "high_or_higher", "medium_or_higher", "all"),
    "alerts_threshold": ("none", "errors", "errors_and_warnings", "all"),
    "severity": ("none", "errors", "errors_and_warnings", "all"),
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
            and not isinstance(expected_value, bool)
            and live_value >= expected_value
            and live_value >= 1
        )
    if name in STRICT_WHEN_TRUE:
        return live_value is True or expected_value is not True
    if name in STRICT_WHEN_FALSE:
        return live_value is False or expected_value is not False
    if name == "required_reviewers":
        if not isinstance(live_value, list):
            return False
        if not expected_value:
            return True
        return all(item in live_value for item in expected_value)
    if name == "allowed_merge_methods":
        # Fewer methods is stricter, but none at all would block every merge.
        live_methods = set(live_value or [])
        return bool(live_methods) and live_methods <= set(expected_value or [])
    return live_value == expected_value


def _index_rules(rules):
    """Map rule type to parameters while detecting duplicate or malformed rules."""
    indexed = {}
    duplicates = []
    malformed = False
    for rule in rules:
        if not isinstance(rule, dict) or not isinstance(rule.get("type"), str):
            malformed = True
            continue
        rule_type = rule["type"]
        if rule_type in indexed:
            duplicates.append(rule_type)
            continue
        indexed[rule_type] = rule.get("parameters")
    return indexed, duplicates, malformed


def check(live: dict, expected: dict) -> list[str]:
    """Every way ``live`` is weaker than ``expected``; empty means compliant."""
    problems: list[str] = []
    for field in ("name", "target", "enforcement"):
        if expected.get(field) is not None and live.get(field) != expected.get(field):
            problems.append(
                "%s: expected %r, live is %r" % (field, expected.get(field), live.get(field))
            )
    if live.get("bypass_actors") != []:
        problems.append("bypass_actors: expected an explicit empty list")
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
    live_rules, live_dups, live_malformed = _index_rules(live.get("rules") or [])
    expected_rules, expected_dups, expected_malformed = _index_rules(expected.get("rules") or [])
    if live_malformed or expected_malformed:
        problems.append("rules: malformed rule entry missing string type")
    for dup in sorted(set(live_dups)):
        problems.append("rule %r: duplicate rule entry in live ruleset" % dup)
    for dup in sorted(set(expected_dups)):
        problems.append("rule %r: duplicate rule entry in expected baseline" % dup)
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
            for flag in ("strict_required_status_checks_policy", "do_not_enforce_on_create"):
                if flag in expected_params and not _at_least(
                    flag, live_params.get(flag), expected_params.get(flag)
                ):
                    problems.append(
                        "required_status_checks.%s: expected %r, live is %r"
                        % (flag, expected_params.get(flag), live_params.get(flag))
                    )
        elif rule_type == "code_scanning":
            live_tools_list = live_params.get("code_scanning_tools", [])
            if not isinstance(live_tools_list, list):
                problems.append("code_scanning: code_scanning_tools must be a list")
                continue
            live_tools = {}
            dup_tools = set()
            for t in live_tools_list:
                tool_name = t.get("tool") if isinstance(t, dict) else None
                if tool_name in live_tools:
                    dup_tools.add(tool_name)
                else:
                    live_tools[tool_name] = t
            if dup_tools:
                problems.append(
                    "code_scanning: duplicate tool entries %r" % sorted(dup_tools)
                )
            for tool in expected_params.get("code_scanning_tools", []):
                found = live_tools.get(tool.get("tool"))
                weaker = found is None or any(
                    _rank(THRESHOLDS[key], found.get(key)) < _rank(THRESHOLDS[key], tool.get(key))
                    for key in ("security_alerts_threshold", "alerts_threshold")
                )
                if weaker:
                    problems.append(
                        "code_scanning: expected %r at least as strict as %r, live has %r"
                        % (tool.get("tool"), tool, found)
                    )
        elif rule_type == "code_quality":
            expected_sev = expected_params.get("severity")
            live_sev = live_params.get("severity")
            if expected_sev is not None and _rank(THRESHOLDS["severity"], live_sev) < _rank(
                THRESHOLDS["severity"], expected_sev
            ):
                problems.append(
                    "code_quality.severity: expected at least %r, live is %r"
                    % (expected_sev, live_sev)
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


def restore_settings(ruleset: dict) -> str:
    """Compare writable settings exactly, ignoring export metadata and rule order.

    A pre-activation snapshot can legitimately require zero approvals. It is
    never a substitute for the independent-review baseline in check().
    """
    settings = sanitize_for_put(ruleset)
    if set(settings) != set(PUT_FIELDS):
        raise ValueError("incomplete ruleset export")
    indexed, duplicates, malformed = _index_rules(settings["rules"])
    if duplicates or malformed or "pull_request" not in indexed:
        raise ValueError("invalid rules in restore snapshot")
    settings["rules"].sort(key=lambda rule: rule["type"])
    return json.dumps(settings, sort_keys=True, allow_nan=False)


def patch_live_ruleset(live: dict, expected: dict) -> dict:
    """Apply only the two deferred review settings onto a sanitized live ruleset.

    Preserves every stronger live setting (higher approval count, stricter
    CodeQL thresholds, extra required checks, code-owner review, narrower merge
    methods) per ``docs/governance/branch-protection.md``. Raises ``ValueError``
    if the patched ruleset still fails ``check(patched, expected)``.
    """
    patched = sanitize_for_put(live)
    expected_rules, expected_dups, expected_malformed = _index_rules(expected.get("rules") or [])
    if expected_dups or expected_malformed:
        raise ValueError("expected baseline has duplicate or malformed rules")
    _, live_dups, live_malformed = _index_rules(patched["rules"])
    if live_dups or live_malformed:
        raise ValueError("live ruleset has duplicate or malformed rules")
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
    mode.add_argument(
        "--verify-restore",
        type=Path,
        metavar="PAYLOAD",
        help="compare the restored settings with the exact submitted payload",
    )
    parser.add_argument("--repository", help="repository that owns the snapshot")
    parser.add_argument("--ruleset-id", type=int, help="ruleset that owns the snapshot")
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

    if args.verify_restore is not None:
        try:
            payload = json.loads(args.verify_restore.read_text(encoding="utf-8"))
            if restore_settings(live) != restore_settings(payload):
                raise ValueError("live settings differ from submitted snapshot")
        except ValueError as exc:
            print(f"restore verification failed: {exc}", file=sys.stderr)
            return 1
        print("the restored settings match the submitted snapshot")
        return 0

    if args.prepare_restore:
        try:
            restore_settings(live)
            if (
                live.get("source_type") != "Repository"
                or live.get("source") != args.repository
                or live.get("id") != args.ruleset_id
                or not args.repository
                or not args.ruleset_id
            ):
                raise ValueError("snapshot repository or ruleset ID mismatch")
            if args.expected is None:
                parser.error("--prepare-restore requires --expected")
            # Reapplying the gate to a valid snapshot must meet the baseline.
            # Keep the snapshot's two original review settings in the PUT.
            patch_live_ruleset(live, json.loads(args.expected.read_text(encoding="utf-8")))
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

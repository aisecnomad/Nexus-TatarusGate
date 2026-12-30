"""Check a proposed review gate before an owner changes the live policy."""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
from check_main_ruleset import check_policy, unique_object  # noqa: E402
from verify_review_gate import patch_live_ruleset, restore_settings  # noqa: E402


def read(text):
    def reject(_):
        raise ValueError("invalid JSON number")

    return json.loads(text, object_pairs_hook=unique_object, parse_constant=reject)


def require_target(live, repository, ruleset):
    if (
        not isinstance(live, dict)
        or live.get("source_type") != "Repository"
        or live.get("source") != repository
        or type(live.get("id")) is not int
        or live.get("id") != ruleset
        or ruleset <= 0
    ):
        raise ValueError("repository or ruleset ID mismatch")
    restore_settings(live)


def preview(live, patched):
    """Report the proposed changes without emitting an applicable ruleset."""
    def review(policy):
        return next(r for r in policy["rules"] if r["type"] == "pull_request")["parameters"]

    before, after = review(live), review(patched)
    fields = ("required_approving_review_count", "require_last_push_approval")
    if type(before[fields[0]]) is not int or type(before[fields[1]]) is not bool:
        raise ValueError("invalid review settings")
    return {
        "applied": False,
        "repository": live["source"],
        "ruleset_id": live["id"],
        "changes": {
            k: {"from": before[k], "to": after[k]} for k in fields if before[k] != after[k]
        },
    }


def require_maintainers(pages):
    if not isinstance(pages, list) or not all(isinstance(page, list) for page in pages):
        raise ValueError("expected paginated collaborator lists")
    users = {
        user["id"] for page in pages for user in page
        if isinstance(user, dict)
        and user.get("type") == "User"
        and type(user.get("id")) is int and user["id"] > 0
        and isinstance(user.get("permissions"), dict)
        and user["permissions"].get("push") is True
    }
    if len(users) < 2:
        raise ValueError("add a second direct maintainer with write access before applying")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--ruleset-id", type=int, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--maintainers", action="store_true")
    mode.add_argument("--compare", type=Path)
    mode.add_argument("--plan", type=Path, metavar="BASELINE")
    mode.add_argument("--prepare", type=Path, metavar="BASELINE")
    args = parser.parse_args()
    try:
        live = read(sys.stdin.read())
        if args.maintainers:
            require_maintainers(live)
            return
        require_target(live, args.repository, args.ruleset_id)
        if args.compare:
            other = read(args.compare.read_text(encoding="utf-8"))
            if restore_settings(live) != restore_settings(other):
                raise ValueError("settings changed, review a fresh ruleset export")
            return
        expected = read((args.plan or args.prepare).read_text(encoding="utf-8"))
        patched = patch_live_ruleset(live, expected)
        check_policy(patched)
        summary = preview(live, patched)
        print(json.dumps(summary if args.plan else patched, indent=2))
    except (ValueError, KeyError, TypeError, OSError, RecursionError, AttributeError) as exc:
        parser.exit(1, f"review preflight failed: {exc}\n")


if __name__ == "__main__":
    main()

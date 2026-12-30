"""verify_review_gate.py accepts the committed baseline and rejects weakening.

Runs in the Verified CI lane "The checker's own tests", so the verifier the
maintainer uses to apply the independent-review gate is itself exercised on
every gate run. Each test below maps to one setting named in
docs/governance/recommended-ruleset.json, the two of which SECURITY.md
requires before publication (one approving review, approval of the latest
push) included.
"""

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools" / "governance"))
from verify_review_gate import check  # noqa: E402

EXPECTED = json.loads(
    (ROOT / "docs" / "governance" / "recommended-ruleset.json").read_text(encoding="utf-8")
)


PULL_REQUEST = next(i for i, r in enumerate(EXPECTED["rules"]) if r["type"] == "pull_request")


def live_export():
    """A plausible live export that enforces the baseline: the API adds
    top-level fields and omits null rule parameters, none of which may count
    as a difference."""
    live = json.loads(json.dumps(EXPECTED))
    live.update(
        {
            "id": 28669761,
            "source_type": "Repository",
            "source": "aisecnomad/Nexus-TatarusGate",
            "created_at": "2026-12-03T15:35:36.587Z",
            "updated_at": "2026-12-19T09:00:00.000Z",
            "node_id": "RRS_lACqUmVwb3NpdG9yec5YUYruzgG1d0E",
            "_links": {"self": {"href": "https://api.github.example/rulesets/28669761"}},
        }
    )
    return live


class TestBaseline(unittest.TestCase):
    def test_committed_baseline_is_compliant(self):
        self.assertEqual(check(live_export(), EXPECTED), [])

    def test_expected_file_targets_main_only(self):
        self.assertEqual(
            EXPECTED["conditions"]["ref_name"]["include"],
            ["~DEFAULT_BRANCH", "refs/heads/main"],
        )
        self.assertEqual(EXPECTED["bypass_actors"], [])


class TestWeakeningsAreFindings(unittest.TestCase):
    def mutate(self, path, value):
        live = live_export()
        node = live
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        return check(live, EXPECTED)

    def pull_request_rule(self, live):
        return next(r for r in live["rules"] if r["type"] == "pull_request")

    def test_zero_approving_reviews_is_a_finding(self):
        live = live_export()
        self.pull_request_rule(live)["parameters"]["required_approving_review_count"] = 0
        problems = check(live, EXPECTED)
        self.assertTrue(any("required_approving_review_count" in p for p in problems), problems)

    def test_last_push_approval_off_is_a_finding(self):
        problems = self.mutate(
            ["rules", PULL_REQUEST, "parameters", "require_last_push_approval"], False
        )
        self.assertTrue(any("require_last_push_approval" in p for p in problems), problems)

    def test_thread_resolution_off_is_a_finding(self):
        problems = self.mutate(
            ["rules", PULL_REQUEST, "parameters", "required_review_thread_resolution"], False
        )
        self.assertTrue(any("required_review_thread_resolution" in p for p in problems), problems)

    def test_extra_push_method_is_a_finding(self):
        problems = self.mutate(
            ["rules", PULL_REQUEST, "parameters", "allowed_merge_methods"],
            ["merge", "squash", "rebase", "fast_forward"],
        )
        self.assertTrue(any("allowed_merge_methods" in p for p in problems), problems)

    def test_bypass_actor_is_a_finding(self):
        problems = self.mutate(
            ["bypass_actors"], [{"actor_id": 5, "actor_type": "Integration", "bypass_mode": "always"}]
        )
        self.assertTrue(any("bypass_actors" in p for p in problems), problems)

    def test_an_unavailable_bypass_list_is_not_an_empty_list(self):
        live = live_export()
        del live["bypass_actors"]
        self.assertTrue(any("bypass_actors" in p for p in check(live, EXPECTED)))

    def test_missing_pull_request_rule_is_a_finding(self):
        live = live_export()
        live["rules"] = [r for r in live["rules"] if r["type"] != "pull_request"]
        problems = check(live, EXPECTED)
        self.assertTrue(any("pull_request" in p for p in problems), problems)

    def test_missing_verified_ci_check_is_a_finding(self):
        live = live_export()
        for rule in live["rules"]:
            if rule["type"] == "required_status_checks":
                rule["parameters"]["required_status_checks"] = []
        problems = check(live, EXPECTED)
        self.assertTrue(any("required_status_checks" in p for p in problems), problems)

    def test_extra_status_check_is_still_compliant(self):
        live = live_export()
        for rule in live["rules"]:
            if rule["type"] == "required_status_checks":
                rule["parameters"]["required_status_checks"].append(
                    {"context": "Coverage", "integration_id": 15368}
                )
        self.assertEqual(check(live, EXPECTED), [])

    def test_more_approving_reviews_than_the_baseline_is_still_compliant(self):
        live = live_export()
        self.pull_request_rule(live)["parameters"]["required_approving_review_count"] = 2
        self.assertEqual(check(live, EXPECTED), [])

    def test_code_owner_review_turned_on_is_still_compliant(self):
        live = live_export()
        self.pull_request_rule(live)["parameters"]["require_code_owner_review"] = True
        self.assertEqual(check(live, EXPECTED), [])

    def test_fewer_merge_methods_is_still_compliant(self):
        live = live_export()
        self.pull_request_rule(live)["parameters"]["allowed_merge_methods"] = ["squash"]
        self.assertEqual(check(live, EXPECTED), [])

    def test_no_merge_method_is_a_finding(self):
        live = live_export()
        self.pull_request_rule(live)["parameters"]["allowed_merge_methods"] = []
        problems = check(live, EXPECTED)
        self.assertTrue(any("allowed_merge_methods" in p for p in problems), problems)

    def test_a_boolean_approval_count_is_a_finding(self):
        live = live_export()
        self.pull_request_rule(live)["parameters"]["required_approving_review_count"] = True
        problems = check(live, EXPECTED)
        self.assertTrue(any("required_approving_review_count" in p for p in problems), problems)

    def code_scanning_tool(self, live):
        rule = next(r for r in live["rules"] if r["type"] == "code_scanning")
        return rule["parameters"]["code_scanning_tools"][0]

    def test_stricter_code_scanning_threshold_is_still_compliant(self):
        live = live_export()
        tool = self.code_scanning_tool(live)
        tool["security_alerts_threshold"] = "all"
        tool["alerts_threshold"] = "errors_and_warnings"
        self.assertEqual(check(live, EXPECTED), [])

    def test_looser_code_scanning_threshold_is_a_finding(self):
        live = live_export()
        self.code_scanning_tool(live)["security_alerts_threshold"] = "critical"
        problems = check(live, EXPECTED)
        self.assertTrue(any("code_scanning" in p for p in problems), problems)

    def test_unknown_code_scanning_threshold_is_a_finding(self):
        live = live_export()
        self.code_scanning_tool(live)["alerts_threshold"] = "sometimes"
        problems = check(live, EXPECTED)
        self.assertTrue(any("code_scanning" in p for p in problems), problems)

    def test_missing_code_scanning_tool_is_a_finding(self):
        live = live_export()
        rule = next(r for r in live["rules"] if r["type"] == "code_scanning")
        rule["parameters"]["code_scanning_tools"] = []
        problems = check(live, EXPECTED)
        self.assertTrue(any("code_scanning" in p for p in problems), problems)

    def test_inactive_enforcement_is_a_finding(self):
        problems = self.mutate(["enforcement"], "evaluate")
        self.assertTrue(any("enforcement" in p for p in problems), problems)

    def test_extra_ref_target_is_a_finding(self):
        problems = self.mutate(
            ["conditions", "ref_name", "include"],
            ["~DEFAULT_BRANCH", "refs/heads/main", "refs/heads/develop"],
        )
        self.assertTrue(any("ref_name" in p for p in problems), problems)


class TestCli(unittest.TestCase):
    def test_cli_accepts_compliant_export_on_stdin(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "governance" / "verify_review_gate.py"),
             "--expected", "docs/governance/recommended-ruleset.json", "-"],
            input=json.dumps(live_export()), cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_cli_refuses_weakened_export(self):
        live = live_export()
        live["bypass_actors"] = [{"actor_id": 5, "actor_type": "Integration", "bypass_mode": "always"}]
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as tmp:
            json.dump(live, tmp)
            path = tmp.name
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "governance" / "verify_review_gate.py"),
             "--expected", "docs/governance/recommended-ruleset.json", path],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("bypass_actors", proc.stderr)

    def test_prepare_apply_patches_only_review_settings_and_preserves_stricter_live_rules(self):
        from verify_review_gate import PUT_FIELDS, patch_live_ruleset, sanitize_for_put

        live = live_export()
        live["current_user_can_bypass"] = "never"
        pr_rule = next(r for r in live["rules"] if r["type"] == "pull_request")
        pr_rule["parameters"]["required_approving_review_count"] = 0
        pr_rule["parameters"]["require_last_push_approval"] = False
        pr_rule["parameters"]["require_code_owner_review"] = True
        scan_rule = next(r for r in live["rules"] if r["type"] == "code_scanning")
        scan_rule["parameters"]["code_scanning_tools"][0]["security_alerts_threshold"] = "all"

        patched = patch_live_ruleset(live, EXPECTED)
        self.assertTrue(set(patched.keys()) <= set(PUT_FIELDS))
        self.assertNotIn("id", patched)
        self.assertNotIn("current_user_can_bypass", patched)
        patched_pr = next(r for r in patched["rules"] if r["type"] == "pull_request")["parameters"]
        self.assertEqual(patched_pr["required_approving_review_count"], 1)
        self.assertIs(patched_pr["require_last_push_approval"], True)
        self.assertIs(patched_pr["require_code_owner_review"], True)
        patched_scan = next(r for r in patched["rules"] if r["type"] == "code_scanning")
        self.assertEqual(
            patched_scan["parameters"]["code_scanning_tools"][0]["security_alerts_threshold"],
            "all",
        )

        # Never lower a live approval count that is already stricter than baseline.
        stricter = live_export()
        next(r for r in stricter["rules"] if r["type"] == "pull_request")["parameters"][
            "required_approving_review_count"
        ] = 2
        self.assertEqual(
            next(
                r for r in patch_live_ruleset(stricter, EXPECTED)["rules"] if r["type"] == "pull_request"
            )["parameters"]["required_approving_review_count"],
            2,
        )

        # Refuse to apply if another live control is weakened (e.g., bypass_actors present).
        weakened = live_export()
        weakened["bypass_actors"] = [
            {"actor_id": 5, "actor_type": "Integration", "bypass_mode": "always"}
        ]
        with self.assertRaisesRegex(ValueError, "bypass_actors"):
            patch_live_ruleset(weakened, EXPECTED)

        # sanitize_for_put strips read-only fields for --restore payloads.
        restored = sanitize_for_put(live)
        self.assertTrue(set(restored.keys()) <= set(PUT_FIELDS))
        self.assertNotIn("node_id", restored)
        self.assertNotIn("_links", restored)

    def test_cli_prepare_apply_and_prepare_restore(self):
        live = live_export()
        live["current_user_can_bypass"] = "never"
        next(r for r in live["rules"] if r["type"] == "pull_request")["parameters"][
            "required_approving_review_count"
        ] = 0
        proc_apply = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "governance" / "verify_review_gate.py"),
                "--prepare-apply",
                "--expected",
                "docs/governance/recommended-ruleset.json",
                "-",
            ],
            input=json.dumps(live),
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_apply.returncode, 0, proc_apply.stderr)
        patched = json.loads(proc_apply.stdout)
        self.assertNotIn("id", patched)
        self.assertEqual(check(patched, EXPECTED), [])

        proc_restore = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "governance" / "verify_review_gate.py"),
                "--prepare-restore",
                "--expected", "docs/governance/recommended-ruleset.json",
                "--repository", live["source"], "--ruleset-id", str(live["id"]),
                "-",
            ],
            input=json.dumps(live),
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_restore.returncode, 0, proc_restore.stderr)
        restored = json.loads(proc_restore.stdout)
        self.assertNotIn("id", restored)
        self.assertNotIn("current_user_can_bypass", restored)

    def test_restore_verifies_pre_activation_settings_without_relaxing_the_gate(self):
        import os

        snapshot = live_export()
        review = snapshot["rules"][PULL_REQUEST]["parameters"]
        review["required_approving_review_count"] = 0
        review["require_last_push_approval"] = False
        self.assertTrue(check(snapshot, EXPECTED))
        self.assertTrue(check(snapshot, snapshot))

        # Run the whole restore procedure with an offline CLI stand-in.
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            backup = directory / "snapshot.json"
            backup.write_text(json.dumps(snapshot), encoding="utf-8")
            gh = directory / "gh"
            gh.write_text(
                '#!/bin/sh\nset -eu\n'
                'if [ "$#" = 6 ] && [ "$4" = PUT ]; then\n'
                '  cp "$6" "$TMPDIR/payload"\n'
                'else\n'
                '  cat "$TMPDIR/response"\n'
                'fi\n',
                encoding="utf-8",
            )
            gh.chmod(0o700)

            def restore(response, ruleset_id=snapshot["id"]):
                (directory / "response").write_text(json.dumps(response), encoding="utf-8")
                return subprocess.run(
                    ["bash", "tools/governance/apply-review-gate.sh", "--restore", str(backup)],
                    cwd=ROOT, capture_output=True, text=True,
                    env={"PATH": tmp + os.pathsep + os.environ["PATH"], "TMPDIR": tmp,
                         "RULESET_ID": str(ruleset_id), "REPO": snapshot["source"]},
                )

            wrong_target = restore(snapshot, ruleset_id=1)
            self.assertNotEqual(wrong_target.returncode, 0)
            self.assertIn("mismatch", wrong_target.stderr)
            self.assertFalse((directory / "payload").exists())

            response = json.loads(json.dumps(snapshot))
            response["updated_at"] = "2026-12-20T11:30:00Z"
            response["rules"].reverse()
            ok = restore(response)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            payload = json.loads((directory / "payload").read_text(encoding="utf-8"))
            self.assertEqual(payload["rules"], snapshot["rules"])
            self.assertNotIn("id", payload)

            unchanged = restore(live_export())
            self.assertNotEqual(unchanged.returncode, 0)
            self.assertIn("restore verification failed", unchanged.stderr)

    def test_plan_and_apply_check_the_named_reviewer_before_writing(self):
        import os

        original = live_export()
        review = original["rules"][PULL_REQUEST]["parameters"]
        review["required_approving_review_count"] = 0
        review["require_last_push_approval"] = False
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            (directory / "original").write_text(json.dumps(original), encoding="utf-8")
            (directory / "activated").write_text(json.dumps(live_export()), encoding="utf-8")
            gh = directory / "gh"
            gh.write_text(
                '#!/bin/sh\nset -eu\n'
                'case "$2" in\n'
                '  user) echo owner ;;\n'
                '  */collaborators\\?*)\n'
                '    cat "$TMPDIR/page1"\n'
                '    if [ "$3" = --paginate ]; then cat "$TMPDIR/page2"; fi ;;\n'
                '  */rulesets/28669761)\n'
                '    if [ "$#" = 6 ] && [ "$4" = PUT ]; then cp "$6" "$TMPDIR/put";\n'
                '    elif [ -f "$TMPDIR/put" ]; then cat "$TMPDIR/activated";\n'
                '    else cat "$TMPDIR/original"; fi ;;\n'
                '  *) exit 1 ;;\n'
                'esac\n', encoding="utf-8",
            )
            gh.chmod(0o700)
            (directory / "page1").write_text(
                "owner\tUser\ttrue\nOWNER\tUser\ttrue\nautomation\tBot\ttrue\nreader\tUser\tfalse\n",
                encoding="utf-8",
            )
            page2 = directory / "page2"
            page2.write_text("", encoding="utf-8")
            put = directory / "put"

            def run(reviewer, *args):
                return subprocess.run(
                    ["bash", "tools/governance/apply-review-gate.sh", *args], cwd=ROOT,
                    capture_output=True, text=True,
                    env={"PATH": tmp + os.pathsep + os.environ["PATH"], "TMPDIR": tmp,
                         "REVIEWER": reviewer},
                )

            self.assertNotEqual(run("").returncode, 0)  # Duplicate owner, bot and reader only.
            page2.write_text("second\tUser\ttrue\n", encoding="utf-8")
            for login in ("owner", "automation", "reader", "sec", "sec*"):
                with self.subTest(login=login):
                    self.assertNotEqual(run(login).returncode, 0)
            self.assertFalse(put.exists())

            preview = run("SECOND", "--plan")
            self.assertEqual(preview.returncode, 0, preview.stderr)
            self.assertIn("eligible reviewer account: second", preview.stderr)
            self.assertFalse(put.exists())
            payload = json.loads(preview.stdout)
            self.assertEqual(check(payload, EXPECTED), [])

            applied = run("second")
            self.assertEqual(applied.returncode, 0, applied.stderr)
            self.assertEqual(json.loads(put.read_text(encoding="utf-8")), payload)

    def test_parity_checks_name_target_duplicates_create_gate_and_types(self):
        from verify_review_gate import patch_live_ruleset

        wrong_name = live_export()
        wrong_name["name"] = "release"
        self.assertTrue(any("name:" in p for p in check(wrong_name, EXPECTED)))

        wrong_target = live_export()
        wrong_target["target"] = "tag"
        self.assertTrue(any("target:" in p for p in check(wrong_target, EXPECTED)))

        dup_rule = live_export()
        dup_rule["rules"].append(
            {"type": "pull_request", "parameters": {"required_approving_review_count": 0}}
        )
        self.assertTrue(any("duplicate rule" in p for p in check(dup_rule, EXPECTED)))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            patch_live_ruleset(dup_rule, EXPECTED)

        create_weak = live_export()
        sc = next(r for r in create_weak["rules"] if r["type"] == "required_status_checks")
        sc["parameters"]["do_not_enforce_on_create"] = True
        self.assertTrue(any("do_not_enforce_on_create" in p for p in check(create_weak, EXPECTED)))

        bool_count = live_export()
        next(r for r in bool_count["rules"] if r["type"] == "pull_request")["parameters"][
            "required_approving_review_count"
        ] = True
        self.assertTrue(
            any("required_approving_review_count" in p for p in check(bool_count, EXPECTED))
        )

        bad_reviewers = live_export()
        next(r for r in bad_reviewers["rules"] if r["type"] == "pull_request")["parameters"][
            "required_reviewers"
        ] = "invalid"
        self.assertTrue(any("required_reviewers" in p for p in check(bad_reviewers, EXPECTED)))

        dup_scan = live_export()
        scan = next(r for r in dup_scan["rules"] if r["type"] == "code_scanning")
        scan["parameters"]["code_scanning_tools"].append(
            {"tool": "CodeQL", "security_alerts_threshold": "none", "alerts_threshold": "none"}
        )
        self.assertTrue(any("duplicate tool" in p for p in check(dup_scan, EXPECTED)))

        stricter_cq = live_export()
        next(r for r in stricter_cq["rules"] if r["type"] == "code_quality")["parameters"][
            "severity"
        ] = "all"
        self.assertEqual(check(stricter_cq, EXPECTED), [])

    def test_apply_script_uses_portable_mktemp_templates(self):
        script = (ROOT / "tools" / "governance" / "apply-review-gate.sh").read_text(
            encoding="utf-8"
        )
        self.assertNotRegex(script, r"mktemp[^\n]*X+\.")


class ReviewPlan(unittest.TestCase):
    """Run the owner procedure against a file-backed, isolated gh stand-in."""

    def setUp(self):
        import os

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = pathlib.Path(tmp.name)
        self.live = live_export()
        review = self.live["rules"][PULL_REQUEST]["parameters"]
        review["required_approving_review_count"] = 0
        review["require_last_push_approval"] = False
        self.owner = {"type": "User", "id": 1, "permissions": {"push": True}}
        self.put("users", [[self.owner], [dict(self.owner, id=2)]])
        self.put("first", self.live)
        self.put("second", self.live)
        self.put("response", live_export())
        self.env = {"PATH": tmp.name + os.pathsep + os.environ["PATH"], "TMPDIR": tmp.name}
        gh = self.directory / "gh"
        gh.write_text(
            """#!/bin/sh
set -eu
cd "$TMPDIR"
echo "$*" >> calls
case "$2" in
  */collaborators*)
    test "$3" = --paginate && test "$4" = --slurp || exit 4
    cat users ;;
  */rulesets/28669761)
    if [ "$#" = 6 ] && [ "$4" = PUT ]; then
      cp "$6" payload
    elif [ "$#" != 2 ]; then
      exit 5
    elif [ -f payload ]; then
      cat response
    elif [ -f seen ]; then
      cat second
    else
      touch seen
      cat first
    fi ;;
  *) exit 6 ;;
esac
""",
            encoding="utf-8",
        )
        gh.chmod(0o700)

    def put(self, name, data):
        (self.directory / name).write_text(json.dumps(data), encoding="utf-8")

    def invoke(self, *args):
        return subprocess.run(
            ["bash", "tools/governance/apply-review-gate.sh", *args],
            cwd=ROOT, env=self.env, capture_output=True, text=True,
        )

    def test_default_and_explicit_plan_only_read_the_ruleset(self):
        for args in ([], ["--plan"]):
            result = self.invoke(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {
                "applied": False,
                "repository": self.live["source"],
                "ruleset_id": self.live["id"],
                "changes": {
                    "required_approving_review_count": {"from": 0, "to": 1},
                    "require_last_push_approval": {"from": False, "to": True},
                },
            })
        calls = (self.directory / "calls").read_text().splitlines()
        self.assertEqual(calls, ["api repos/aisecnomad/Nexus-TatarusGate/rulesets/28669761"] * 2)
        self.assertNotEqual(self.invoke("--check").returncode, 0)
        self.assertNotEqual(self.invoke("--plan", "--apply").returncode, 0)
        self.assertFalse((self.directory / "payload").exists())

    def test_no_bot_duplicate_reader_or_unverified_second_account(self):
        for second in (
            self.owner, dict(self.owner, id=2, type="Bot"), dict(self.owner, id=True),
            dict(self.owner, id=2, permissions={"push": "true"}),
            dict(self.owner, id=2, permissions={"push": False}), {},
        ):
            with self.subTest(second=second):
                self.put("users", [[self.owner], [second]])
                self.assertNotEqual(self.invoke("--apply").returncode, 0)
                self.assertFalse((self.directory / "payload").exists())

    def test_wrong_target_and_drift_fail_before_put(self):
        self.put("first", dict(self.live, id=1))
        self.assertNotEqual(self.invoke("--plan").returncode, 0)
        (self.directory / "seen").unlink()
        self.put("first", self.live)
        self.put("second", live_export())
        self.assertIn("settings changed", self.invoke("--apply").stderr)
        self.assertFalse((self.directory / "payload").exists())

    def test_apply_preserves_stronger_settings_and_checks_returned_payload(self):
        self.live["rules"][PULL_REQUEST]["parameters"]["require_code_owner_review"] = True
        self.put("first", self.live)
        self.put("second", self.live)
        # The simulated server silently drops the stricter code-owner setting.
        result = self.invoke("--apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("settings changed", result.stderr)
        payload = json.loads((self.directory / "payload").read_text())
        self.assertTrue(payload["rules"][PULL_REQUEST]["parameters"]["require_code_owner_review"])

    def test_explicit_apply_with_two_direct_users_on_separate_pages(self):
        result = self.invoke("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads((self.directory / "payload").read_text()), EXPECTED)
        backup, = self.directory.glob("tatarusgate-ruleset-backup.*")
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(backup.read_text()), self.live)


if __name__ == "__main__":
    unittest.main()

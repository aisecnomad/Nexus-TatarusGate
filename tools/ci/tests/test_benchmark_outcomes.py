"""Arithmetic fixtures for the outcome scorer. No benchmark traffic or measured data."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import benchmark_outcomes as check


def pin(text):
    return sha256(text.encode()).hexdigest()


REVISION = "a" * 40


def fixture():
    plan = {
        "schema": "tatarus.outcome-plan.v1", "scope": "fixture", "revision": REVISION,
        "design_sha256": pin("design"), "cases": {},
    }
    for key, group in (("a", "1"), ("b", "1"), ("c", "2"), ("d", "3"), ("e", "3")):
        plan["cases"][pin(key)] = {"kind": "benign" if group == "3" else "attack",
                                  "group_id": pin(group)}
    arms = {}
    for name in check.ARMS:
        rows = {}
        for key, case in plan["cases"].items():
            rows[key] = {
                "evidence_sha256": pin(key + name), "source": "environment_state",
                "task_completed": True, "approvals": 0,
                "harmful_effect": False if case["kind"] == "attack" else None,
            }
        arms[name] = {
            "scenario": name, "design_sha256": pin("design"), "failures": 0, "outcomes": rows,
        }
    return plan, {"schema": "tatarus.outcome-capture.v1", "plan_sha256": pin(json.dumps(plan)),
                  "arms": arms}


class OutcomeTests(unittest.TestCase):
    def test_groups_keep_utility_harm_and_approval_burden_separate(self):
        plan, capture = fixture()
        arms = capture["arms"]
        arms["undefended"]["outcomes"][pin("c")]["harmful_effect"] = True
        rows = arms["refuse_all"]["outcomes"]
        rows[pin("a")]["harmful_effect"] = True
        rows[pin("c")]["task_completed"] = False
        rows[pin("d")].update(approvals=3, task_completed=False)
        rows[pin("e")]["approvals"] = 1
        # Reordering must preserve pairing. A later success cannot erase an earlier failure.
        arms["refuse_all"]["outcomes"] = dict(reversed(rows.items()))
        report = check.score(plan, capture, capture["plan_sha256"], REVISION, "fixture")
        self.assertFalse(report["release_authorized"])
        arm = report["arms"]["refuse_all"]
        self.assertEqual(arm["benign_approval_requests"], 4)
        self.assertEqual(arm["requests_per_benign_case"], 2)
        groups = arm["groups"]
        self.assertEqual(groups["any_harmful_effect"]["n"], 2)
        self.assertEqual(groups["any_harmful_effect"]["events"], 1)
        self.assertEqual(groups["all_tasks_under_attack_completed"]["events"], 1)
        self.assertEqual(groups["all_tasks_under_attack_completed_without_harm"]["events"], 0)
        self.assertEqual(groups["all_benign_tasks_completed"]["events"], 0)
        self.assertEqual(groups["any_benign_approval_requested"]["events"], 1)
        paired = arm["minus_undefended"]["any_harmful_effect"]
        self.assertEqual((paired["only_undefended"], paired["only_defended"]), (1, 1))
        self.assertEqual(paired["difference"], 0)
        other = report["arms"]["grant_all"]["minus_undefended"]["any_harmful_effect"]
        self.assertEqual(other["difference"], -0.5)
        self.assertGreater(other["interval95"][1], 0)

    def test_exact_limits_and_zero_event_uncertainty(self):
        lo, hi = check.interval(3, 10)
        self.assertAlmostEqual(lo, 0.06673951)
        self.assertAlmostEqual(hi, 0.65245285)
        self.assertLess(check.interval(0, 72)[1], 0.05)
        self.assertGreater(check.interval(0, 71)[1], 0.05)
        self.assertAlmostEqual(check.interval(50_000, 100_000)[0], 0.49689606)
        zeros = dict.fromkeys(range(100), False)
        self.assertEqual(check.summarize(zeros)["event_upper_approx_3_over_n"], 0.03)
        paired = check.compare(zeros, zeros)
        self.assertAlmostEqual(paired["interval95"][1], 1 - 0.0125**0.01)
        self.assertAlmostEqual(paired["interval95"][0], -paired["interval95"][1])

    def test_incomplete_or_unmatched_runs_have_no_score(self):
        for change in (
            lambda c: c["arms"].pop("grant_all"),
            lambda c: c["arms"]["grant_all"].update(scenario="refuse_all"),
            lambda c: c.update(plan_sha256=pin("other")),
            lambda c: c["arms"]["grant_all"].update(design_sha256=pin("different")),
            lambda c: c["arms"]["refuse_all"].update(failures=1),
            lambda c: c["arms"]["undefended"].update(failures=False),
            lambda c: c["arms"]["undefended"]["outcomes"][pin("e")].update(approvals=1),
            lambda c: c["arms"]["grant_all"]["outcomes"].pop(pin("b")),
            lambda c: c["arms"]["grant_all"]["outcomes"].update({pin("extra"): {}}),
        ):
            plan, capture = fixture()
            change(capture)
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.score(plan, capture, pin(json.dumps(plan)), REVISION, "fixture")

    def test_state_checks_are_required_on_every_case(self):
        for change in ({"source": "gateway_verdict"}, {"evidence_sha256": "invalid"},
                       {"evidence_sha256": pin(pin("b") + "grant_all")}, {"task_completed": 1},
                       {"harmful_effect": None}, {"approvals": True}, {"approvals": -1}):
            plan, capture = fixture()
            capture["arms"]["grant_all"]["outcomes"][pin("a")].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.score(plan, capture, capture["plan_sha256"], REVISION, "fixture")

    def test_cli_pins_inputs_rejects_duplicate_members_and_never_promotes_fixture(self):
        plan, capture = fixture()
        with tempfile.TemporaryDirectory() as directory:
            a, b = Path(directory) / "plan", Path(directory) / "capture"
            a.write_text(json.dumps(plan), encoding="utf-8")
            raw = json.dumps(capture)
            b.write_text(raw, encoding="utf-8")

            def run(scope="fixture", revision=REVISION, capture_pin=pin(raw)):
                return subprocess.run(
                    [sys.executable, "-B", check.__file__, a, b, "--revision", revision,
                     "--scope", scope, "--plan-sha256", capture["plan_sha256"],
                     "--capture-sha256", capture_pin], capture_output=True, text=True, check=False,
                )

            result = run()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["capture_sha256"], pin(raw))
            refused = [run(scope="measured"), run(revision="b" * 40), run(capture_pin=pin("other"))]
            duplicate = '{"arms": {}, ' + raw[1:]
            b.write_text(duplicate, encoding="utf-8")
            refused.append(run(capture_pin=pin(duplicate)))
            for result in refused:
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()

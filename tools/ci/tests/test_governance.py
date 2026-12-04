"""The recommended rulesets in docs/governance agree with the workflows.

A required check whose name no job carries blocks every merge, and a
required check on a path-filtered workflow waits forever on a pull request
that does not touch its paths. Neither shows until the ruleset is applied,
so both are checked here, on every Verified CI run.
"""

import fnmatch
import json
import pathlib
import re
import subprocess
import sys
import unittest

# One definition of a comment for every test that reads a workflow; see
# code_lines in test_release_on_main.py.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_release_on_main import code_lines  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[3]
GOVERNANCE = ROOT / "docs" / "governance"
VERIFIED_CI = ROOT / ".github" / "workflows" / "verified-ci.yml"
GITHUB_ACTIONS_APP_ID = 15368


def job_lines(code, name):
    """The lines of one job of a workflow, read with code_lines."""
    start = code.index(f"  {name}:")
    lines = []
    for line in code[start + 1:]:
        if not line.startswith("    "):
            break
        lines.append(line)
    return lines


def rule(ruleset, kind):
    found = [r for r in ruleset["rules"] if r["type"] == kind]
    if len(found) != 1:
        raise AssertionError(f"expected one {kind} rule in {ruleset['name']}, found {len(found)}")
    return found[0]


class BranchRuleset(unittest.TestCase):
    def setUp(self):
        self.ruleset = json.loads((GOVERNANCE / "recommended-ruleset.json").read_text(encoding="utf-8"))
        self.workflow = VERIFIED_CI.read_text(encoding="utf-8")

    def test_it_targets_main_with_no_bypass(self):
        self.assertEqual(self.ruleset["target"], "branch")
        self.assertEqual(self.ruleset["enforcement"], "active")
        self.assertEqual(self.ruleset["conditions"]["ref_name"]["include"], ["refs/heads/main"])
        self.assertEqual(self.ruleset["bypass_actors"], [])
        for kind in ("deletion", "non_fast_forward"):
            rule(self.ruleset, kind)

    def test_it_requires_resolved_threads(self):
        parameters = rule(self.ruleset, "pull_request")["parameters"]
        self.assertIs(parameters["required_review_thread_resolution"], True)

    def test_the_required_check_is_the_aggregate_job_posted_by_github_actions(self):
        parameters = rule(self.ruleset, "required_status_checks")["parameters"]
        self.assertIs(parameters["strict_required_status_checks_policy"], True)
        self.assertEqual(
            parameters["required_status_checks"],
            [{"context": "Verified CI", "integration_id": GITHUB_ACTIONS_APP_ID}],
        )
        # The job that reports it, by that exact name, needs every other job
        # and runs even when one of them fails.
        code = code_lines(self.workflow)
        body = code[code.index("jobs:") + 1:]
        job = []
        for line in body[body.index("  verified-ci:") + 1:]:
            if not line.startswith("    "):
                break
            job.append(line)
        self.assertIn("    name: Verified CI", job)
        self.assertIn("    if: always()", job)
        jobs = {m.group(1) for m in (re.fullmatch(r"  ([a-z][a-z0-9-]*):", line) for line in body) if m} - {"verified-ci"}
        self.assertGreater(len(jobs), 5, jobs)
        needs = [line for line in job if line.startswith("    needs:")]
        self.assertEqual(len(needs), 1, needs)
        listed = re.fullmatch(r"    needs: \[(.*)\]", needs[0])
        self.assertIsNotNone(listed, needs[0])
        self.assertEqual({n.strip() for n in listed.group(1).split(",")}, jobs)

    def test_the_workflow_runs_on_every_pull_request_with_no_path_filter(self):
        code = code_lines(self.workflow)
        head = "\n".join(code[: code.index("jobs:")]) + "\n"
        self.assertRegex(head, r"(?m)^on:\n  pull_request:\n")
        for key in ("paths:", "paths-ignore:", "branches-ignore:"):
            self.assertNotIn(key, head)


class TheRustPoliciesCannotBeSwitchedOffByDeletion(unittest.TestCase):
    """A job that passes when its input file is gone is switched off by
    deleting the file. deny.toml and rust-version are required instead."""

    def setUp(self):
        self.code = code_lines(VERIFIED_CI.read_text(encoding="utf-8"))

    def job(self, name):
        return job_lines(self.code, name)

    def test_deny_requires_its_policy_file(self):
        job = self.job("deny")
        self.assertIn(
            '        run: test -f deny.toml || { echo "::error::deny.toml is missing; the Rust workspace needs its dependency policy"; exit 1; }',
            job,
        )
        self.assertFalse([line for line in job if line.strip().startswith("if:") and line.startswith("        ")], job)
        self.assertNotIn("hashFiles('deny.toml')", "\n".join(self.code))

    def test_msrv_requires_a_declared_rust_version(self):
        job = self.job("msrv")
        self.assertIn('          if [ -z "$msrv" ]; then echo "::error::no rust-version in the root Cargo.toml"; exit 1; fi', job)
        self.assertFalse([line for line in job if line.strip().startswith("if:") and line.startswith("        ")], job)

    def test_the_canon_manifest_is_required(self):
        # The step the deleted rust-workspace.yml ran failed when this file was missing; the loop
        # over every manifest passes when it is, so the file is required on its own line.
        self.assertIn(
            '          test -f tests/fixtures/contracts/tatarus-canon/SHA256SUMS || { echo "::error::tests/fixtures/contracts/tatarus-canon/SHA256SUMS is missing; the canon vectors need their digests"; exit 1; }',
            self.job("contracts"),
        )

    def test_the_evidence_check_fails_when_its_tool_is_gone(self):
        job = self.job("rust")
        self.assertIn('          test -f tools/traceability/evidence.py || { echo "::error::tools/traceability/evidence.py is missing"; exit 1; }', job)
        self.assertNotIn("hashFiles('tools/traceability/evidence.py')", "\n".join(self.code))

    def test_both_exist_today(self):
        self.assertTrue((ROOT / "deny.toml").is_file())
        self.assertTrue((ROOT / "tests" / "fixtures" / "contracts" / "tatarus-canon" / "SHA256SUMS").is_file())
        self.assertTrue((ROOT / "tools" / "traceability" / "evidence.py").is_file())
        self.assertRegex((ROOT / "Cargo.toml").read_text(encoding="utf-8"), r'(?m)^rust-version = "[0-9][0-9.]*"$')


class TheWorkflowAuditSeesEveryWorkflow(unittest.TestCase):
    """zizmor skips a workflow it cannot parse, with a warning, and exits 0.
    --strict-collection makes that a failure, so a file that GitHub would
    not run, or would read differently, cannot pass the audit unread."""

    def test_the_audit_is_strict_about_what_it_collects(self):
        code = code_lines(VERIFIED_CI.read_text(encoding="utf-8"))
        start = code.index("  workflows:")
        job = []
        for line in code[start + 1:]:
            if not line.startswith("    "):
                break
            job.append(line)
        runs = [line for line in job if "zizmor " in line and line.strip().startswith("run:")]
        self.assertEqual(len(runs), 1, job)
        self.assertIn(" --strict-collection ", runs[0])
        self.assertTrue(runs[0].endswith(" .github/workflows"), runs[0])


class TheGatesCannotBeWeakenedQuietly(unittest.TestCase):
    """Each edit these tests stop passed every other check: a job that ignores
    its own failure, a pipeline that hides a failed command, a package
    installed without its hashes, cargo-deny with a check or its lockfile
    dropped, a lane whose job no detector turns on, and a lock file sourced
    again instead of read as data."""

    def setUp(self):
        self.code = code_lines(VERIFIED_CI.read_text(encoding="utf-8"))

    def job(self, name):
        return job_lines(self.code, name)

    def test_no_job_or_step_ignores_its_own_failure(self):
        # With continue-on-error a failed job reports success, and the
        # aggregate check that the ruleset requires passes over it.
        self.assertEqual([line for line in self.code if "continue-on-error" in line], [])

    def test_a_failure_anywhere_in_a_pipeline_fails_its_step(self):
        # Without the workflow's `shell: bash`, GitHub runs `bash -e {0}`, and
        # the devpki guard passes when `cargo tree` itself fails. No job or
        # step may pick another shell, and no script may turn the options off.
        start = self.code.index("defaults:")
        self.assertEqual(self.code[start:start + 3], ["defaults:", "  run:", "    shell: bash"])
        self.assertEqual({line.strip() for line in self.code if "shell:" in line}, {"shell: bash"})
        # A job that declares its own `defaults.run` replaces the workflow's whole, not key by key:
        # run 47399629484 ran the 16 steps of the three jobs that set only a working-directory
        # as `bash -e {0}`. Each such job says `shell: bash` again.
        jobs = self.code[self.code.index("jobs:") + 1:]
        for name in [m.group(1) for line in jobs if (m := re.fullmatch(r"  ([a-z][a-z-]*):", line))]:
            job = self.job(name)
            if "    defaults:" in job:
                with self.subTest(job=name):
                    self.assertIn("        shell: bash", job)
        for line in self.code:
            with self.subTest(line=line.strip()):
                self.assertNotRegex(line, r"\bset\s+(\S+\s+)*[+][a-zA-Z]*[eo]|\+o\s+pipefail")

    def test_every_package_install_is_hash_locked_or_offline(self):
        installs = [line.strip() for line in self.code if "pip install" in line]
        self.assertTrue(installs)
        for line in installs:
            with self.subTest(line=line):
                if " --no-index " in f" {line} ":
                    continue
                self.assertIn(" --require-hashes ", f" {line} ")
                self.assertIn(" --only-binary", line)

    def test_the_dependency_policy_runs_whole(self):
        runs = [line.strip() for line in self.job("deny") if line.strip().startswith("run:")]
        self.assertEqual(runs, [
            'run: test -f deny.toml || { echo "::error::deny.toml is missing; the Rust workspace needs its dependency policy"; exit 1; }',
            "run: cargo install --locked --version 0.22.3 cargo-deny",
            "run: cargo deny --locked --all-features check advisories bans licenses sources",
        ])

    def test_every_lane_a_job_waits_for_is_detected(self):
        # A job that runs only when inventory reports its lane never runs if
        # lanes.py stops reporting it, and a skipped job passes the aggregate.
        used = set(re.findall(r"needs\.inventory\.outputs\.has_([a-z_]+)", "\n".join(self.code)))
        self.assertTrue(used)
        out = subprocess.run(
            [sys.executable, "-I", str(ROOT / "tools" / "ci" / "lanes.py")],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout
        self.assertEqual(used - set(re.findall(r"(?m)^has_([a-z_]+)=", out)), set())
        inventory = self.job("inventory")
        for name in sorted(used):
            with self.subTest(lane=name):
                self.assertIn(f"      has_{name}: ${{{{ steps.lanes.outputs.has_{name} }}}}", inventory)

    def test_no_lock_file_is_sourced(self):
        paths = sorted((ROOT / "tools" / "ci").glob("*.sh")) + sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
        for path in paths:
            for line in code_lines(path.read_text(encoding="utf-8")):
                with self.subTest(path=path.name, line=line.strip()):
                    self.assertNotRegex(line, r"(^|[;&|(\s])(source|\.)\s+\S*\.lock\b")
        for script, lock, prefix in (
            ("fetch_gitleaks.sh", "gitleaks.lock", "GITLEAKS_"),
            ("fetch_agentgateway.sh", "agentgateway.lock", "AGENTGATEWAY_"),
            ("fetch_slsa_verifier.sh", "slsa-verifier.lock", "SLSA_VERIFIER_"),
        ):
            with self.subTest(script=script):
                code = code_lines((ROOT / "tools" / "ci" / script).read_text(encoding="utf-8"))
                self.assertIn(f'read_lock "$here/{lock}" {prefix}', code)


class TagRuleset(unittest.TestCase):
    def test_a_release_tag_cannot_be_moved_or_deleted(self):
        ruleset = json.loads((GOVERNANCE / "recommended-tag-ruleset.json").read_text(encoding="utf-8"))
        self.assertEqual(ruleset["target"], "tag")
        self.assertEqual(ruleset["enforcement"], "active")
        self.assertEqual(ruleset["conditions"]["ref_name"]["include"], ["refs/tags/v*"])
        self.assertEqual(ruleset["bypass_actors"], [])
        for kind in ("deletion", "non_fast_forward", "update"):
            rule(ruleset, kind)

    def test_the_pattern_covers_every_tag_the_release_gate_accepts(self):
        # TAG_RE is used with fullmatch only and starts with a literal `v`, so
        # every tag the gate accepts is under refs/tags/v*.
        sys.path.insert(0, str(ROOT / "tools" / "ci"))
        import release_gate

        gate = (ROOT / "tools" / "ci" / "release_gate.py").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"TAG_RE\.(\w+)\(", gate), ["fullmatch"])
        self.assertTrue(release_gate.TAG_RE.pattern.startswith("v"), release_gate.TAG_RE.pattern)
        ruleset = json.loads((GOVERNANCE / "recommended-tag-ruleset.json").read_text(encoding="utf-8"))
        (pattern,) = ruleset["conditions"]["ref_name"]["include"]
        for tag in ("v0.0.0", "v1.2.3", "v10.20.30"):
            self.assertTrue(release_gate.TAG_RE.fullmatch(tag), tag)
            self.assertTrue(fnmatch.fnmatchcase(f"refs/tags/{tag}", pattern), tag)


if __name__ == "__main__":
    unittest.main()

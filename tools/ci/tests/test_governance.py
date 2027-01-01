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
import tomllib
import unittest

# One definition of a comment for every test that reads a workflow; see
# code_lines in test_release_on_main.py.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_release_on_main import code_lines  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[3]
GOVERNANCE = ROOT / "docs" / "governance"
VERIFIED_CI = ROOT / ".github" / "workflows" / "verified-ci.yml"
GITHUB_ACTIONS_APP_ID = 15368
sys.path.insert(0, str(ROOT / "tools" / "ci"))
from check_main_ruleset import check_export, check_policy  # noqa: E402


def job_lines(code, name):
    """The lines of one job of a workflow, read with code_lines."""
    start = code.index(f"  {name}:")
    lines = []
    for line in code[start + 1:]:
        if not line.startswith("    "):
            break
        lines.append(line)
    return lines


def job_names(code):
    """The names of a workflow's jobs, in order."""
    jobs = code[code.index("jobs:") + 1:]
    return [m.group(1) for line in jobs if (m := re.fullmatch(r"  ([a-z][a-z0-9_-]*):", line))]


def unpinned(line):
    """The line with an action's commit SHA and tag replaced, so that a Dependabot bump is not an
    edit to a gate. check_action_pins.py holds every `uses:` to a full commit SHA."""
    return re.sub(r"@[0-9a-f]{40} # \S+$", "@<pinned>", line)


def job_parts(code, name):
    """(header, steps) of one job: its lines before `steps:`, and each step as a list of lines.
    A job key after the steps, or any line the step list does not explain, fails the read."""
    lines = [unpinned(line) for line in job_lines(code, name)]
    start = lines.index("    steps:")
    steps = []
    for line in lines[start + 1:]:
        if line.startswith("      - "):
            steps.append([line])
        elif steps and line.startswith("        "):
            steps[-1].append(line)
        else:
            raise AssertionError(f"{name}: a line outside any step: {line!r}")
    return lines[:start], steps


def rule(ruleset, kind):
    found = [r for r in ruleset["rules"] if r["type"] == kind]
    if len(found) != 1:
        raise AssertionError(f"expected one {kind} rule in {ruleset['name']}, found {len(found)}")
    return found[0]


class StatedControls(unittest.TestCase):
    """What README.md and SECURITY.md say about dependencies is what the configuration does."""

    def row(self, document, control):
        lines = (ROOT / document).read_text(encoding="utf-8").splitlines()
        rows = [line for line in lines if line.startswith(f"| **{control}** |")]
        self.assertEqual(len(rows), 1, f"{document} has one row on {control}")
        return rows[0]

    def test_the_security_policy_states_dependabots_cooldown(self):
        config = code_lines((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
        starts = [i for i, line in enumerate(config) if line.startswith("  - package-ecosystem:")]
        self.assertTrue(starts, "expected configured ecosystems")
        stated = re.findall(r"(\d+)-day cooldown", self.row("SECURITY.md", "Dependabot cooldown"))
        self.assertEqual(len(stated), 1)
        for start, end in zip(starts, [*starts[1:], len(config)]):
            update = config[start:end]
            with self.subTest(ecosystem=update[0], directory=update[1]):
                self.assertEqual(update.count("    cooldown:"), 1)
                days = [line for line in update if line.strip().startswith("default-days:")]
                self.assertEqual(days, [f"      default-days: {stated[0]}"])
                self.assertEqual(update.index(days[0]), update.index("    cooldown:") + 1)

    def test_the_readme_names_only_auditors_that_verified_ci_runs(self):
        audit = self.row("README.md", "Dependency & licence audit")
        tools = re.findall(r"`([a-z]+-[a-z]+)`", audit)
        self.assertEqual(tools, ["cargo-deny"])
        workflow = code_lines(VERIFIED_CI.read_text(encoding="utf-8"))
        self.assertTrue(any(line.strip().startswith("run: cargo deny ")
                            for line in job_lines(workflow, "deny")))


def configured_dependabot_directories(text):
    """Map each configured ecosystem to its directories, using the small YAML
    subset this repository permits in dependabot.yml."""
    configured = {}
    ecosystem = None
    in_directories = False
    for line in code_lines(text):
        if line.startswith("  - package-ecosystem:"):
            ecosystem = line.split(":", 1)[1].strip()
            configured.setdefault(ecosystem, set())
            in_directories = False
        elif ecosystem is None:
            continue
        elif line.startswith("    directory:"):
            configured[ecosystem].add(line.split(":", 1)[1].strip())
            in_directories = False
        elif line.startswith("    directories:"):
            in_directories = True
        elif in_directories and line.startswith("      - "):
            configured[ecosystem].add(line.strip()[2:])
        elif line.startswith("    ") and not line.startswith("      "):
            in_directories = False
    return configured


def repository_directory(path):
    relative = path.parent.relative_to(ROOT).as_posix()
    return "/" if relative == "." else f"/{relative}"


class DependencyUpdateCoverage(unittest.TestCase):
    """Every locked dependency manifest must have an update path."""

    @staticmethod
    def manifests(name):
        ignored = {".git", ".venv", "node_modules", "target"}
        return [
            path
            for path in ROOT.rglob(name)
            if not ignored.intersection(path.parts)
        ]

    def test_every_locked_manifest_directory_is_configured(self):
        configured = configured_dependabot_directories(
            (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        )
        manifests = {
            "pip": self.manifests("requirements.txt"),
            "gomod": self.manifests("go.mod"),
            "cargo": [
                path
                for path in self.manifests("Cargo.toml")
                if (path.parent / "Cargo.lock").is_file()
            ],
            "npm": [
                path
                for path in self.manifests("package.json")
                if (path.parent / "package-lock.json").is_file()
            ],
        }
        for ecosystem, paths in manifests.items():
            self.assertTrue(paths, f"expected at least one {ecosystem} manifest")
            for manifest in paths:
                with self.subTest(ecosystem=ecosystem, manifest=manifest):
                    self.assertIn(
                        repository_directory(manifest),
                        configured.get(ecosystem, set()),
                        "add this manifest directory to .github/dependabot.yml",
                    )

    def test_every_configured_directory_exists(self):
        configured = configured_dependabot_directories(
            (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        )
        for ecosystem, directories in configured.items():
            for directory in directories:
                with self.subTest(ecosystem=ecosystem, directory=directory):
                    path = ROOT if directory == "/" else ROOT / directory.lstrip("/")
                    self.assertTrue(path.is_dir())


class ReviewedAdvisoryMitigations(unittest.TestCase):
    def test_unfixed_pillow_advisory_keeps_its_runtime_and_review_controls(self):
        requirements = (ROOT / "sdk/python/crewai_tests/requirements.txt").read_text(
            encoding="utf-8"
        )
        match = re.search(
            r"(?m)^pillow==([^\s]+) --hash=sha256:([0-9a-f]{64})$", requirements
        )
        self.assertIsNotNone(match, "Pillow must stay exactly version- and hash-pinned")
        version, digest = match.groups()

        review = json.loads(
            (ROOT / "sdk/python/crewai_tests/dependency-review.json").read_text(
                encoding="utf-8"
            )
        )
        packages = [package for package in review["packages"] if package["name"] == "pillow"]
        self.assertEqual(len(packages), 1)
        package = packages[0]
        self.assertEqual(package["version"], version)
        self.assertEqual(package["sha256"], digest)
        self.assertIn("GHSA-rr9w-vmjp-9cg9", package["published_advisories"])
        self.assertIn("CVE-2026-137940", package["disposition"])
        self.assertIn("blocks PIL.ImageMath", package["disposition"])

        isolation = (ROOT / "sdk/python/crewai_tests/test_crewai.py").read_text(
            encoding="utf-8"
        )
        self.assertLess(
            isolation.index("_IMAGE_MATH ="),
            isolation.index("from crewai."),
            "ImageMath must be denied before CrewAI or a transitive dependency loads it",
        )
        self.assertIn("sys.modules[name] = None", isolation)


class BranchRuleset(unittest.TestCase):
    def setUp(self):
        self.ruleset = json.loads((GOVERNANCE / "recommended-ruleset.json").read_text(encoding="utf-8"))
        self.workflow = VERIFIED_CI.read_text(encoding="utf-8")

    def test_it_targets_main_with_no_bypass(self):
        self.assertEqual(self.ruleset["target"], "branch")
        self.assertEqual(self.ruleset["enforcement"], "active")
        self.assertCountEqual(
            self.ruleset["conditions"]["ref_name"]["include"], ["~DEFAULT_BRANCH", "refs/heads/main"]
        )
        self.assertEqual(self.ruleset["bypass_actors"], [])
        for kind in ("deletion", "non_fast_forward"):
            rule(self.ruleset, kind)

    def test_it_requires_resolved_threads(self):
        parameters = rule(self.ruleset, "pull_request")["parameters"]
        self.assertIs(parameters["required_review_thread_resolution"], True)

    def test_recommended_baseline_requires_current_independent_approval(self):
        check_policy(self.ruleset)
        # The recommendation has no live identity. Supplying the JSON file as
        # the owner's export must never substitute for reading the settings.
        with self.assertRaisesRegex(ValueError, "repository and ruleset ID"):
            check_export(json.dumps(self.ruleset))
        observed = dict(self.ruleset, source_type="Repository",
                        source="aisecnomad/Nexus-TatarusGate", id=28669761)
        check_export(json.dumps(observed))
        for field, value in (("id", 1), ("source", "other/repo"), ("source_type", "Organization"),
                             ("enforcement", "evaluate"), ("bypass_actors", [{"actor_id": 1}])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_export(json.dumps({**observed, field: value}))
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            check_export('{"id": 1,' + json.dumps(observed)[1:])
        del observed["bypass_actors"]
        with self.assertRaisesRegex(ValueError, "empty bypass"):
            check_export(json.dumps(observed))

    def test_approval_cannot_be_disabled_or_left_stale(self):
        params = rule(self.ruleset, "pull_request")["parameters"]
        for value in (0, False, True, "1", 1.0, -1):
            params["required_approving_review_count"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "review_count"):
                check_policy(self.ruleset)
        params["required_approving_review_count"] = 2
        check_policy(self.ruleset)
        for key in ("require_last_push_approval", "dismiss_stale_reviews_on_push",
                    "require_extra_approval_for_unattributed_changes", "required_review_thread_resolution"):
            params[key] = False
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                check_policy(self.ruleset)
            params[key] = True

    def test_incomplete_or_malformed_export_is_a_policy_refusal(self):
        observed = dict(self.ruleset, source_type="Repository",
                        source="aisecnomad/Nexus-TatarusGate", id=28669761)
        for rules in ([{"type": "deletion"}, {"type": "non_fast_forward"}], [None]):
            with self.subTest(rules=rules), self.assertRaisesRegex(ValueError, "malformed main ruleset"):
                check_export(json.dumps(observed | {"rules": rules}))
        with self.assertRaises(ValueError):
            check_export("[" * 10_000 + "]" * 10_000)

    def test_review_alone_cannot_replace_the_other_protections(self):
        rules = self.ruleset["rules"]
        for entry in rules:
            self.ruleset["rules"] = [item for item in rules if item is not entry]
            with self.subTest(missing=entry["type"]), self.assertRaises((ValueError, KeyError)):
                check_policy(self.ruleset)
        self.ruleset["rules"] = rules
        checks = rule(self.ruleset, "required_status_checks")["parameters"]["required_status_checks"]
        checks[0]["integration_id"] = 1
        with self.assertRaisesRegex(ValueError, "Verified CI"):
            check_policy(self.ruleset)
        checks[0]["integration_id"] = GITHUB_ACTIONS_APP_ID
        scanners = rule(self.ruleset, "code_scanning")["parameters"]["code_scanning_tools"]
        scanners[0]["security_alerts_threshold"] = "critical"
        with self.assertRaisesRegex(ValueError, "CodeQL"):
            check_policy(self.ruleset)

    def test_contributor_go_prerequisite_matches_both_modules(self):
        guide = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        for path in ("controller/go.mod", "contracts/jcs/go/go.mod"):
            module = (ROOT / path).read_text(encoding="utf-8")
            (version,) = re.findall(r"(?m)^go (\S+)$", module)
            self.assertIn(f"go version  # {version}+", guide)

    def test_optional_review_overlay_requires_fresh_owner_approval(self):
        overlay = json.loads((GOVERNANCE / "independent-review.json").read_text(encoding="utf-8"))
        self.assertEqual(overlay["target"], "branch")
        self.assertEqual(overlay["enforcement"], "active")
        self.assertEqual(overlay["conditions"], {"ref_name": {"include": ["refs/heads/main"], "exclude": []}})
        self.assertEqual(overlay["bypass_actors"], [])
        parameters = rule(overlay, "pull_request")["parameters"]
        self.assertIs(type(parameters["required_approving_review_count"]), int)
        self.assertGreaterEqual(parameters["required_approving_review_count"], 1)
        for key in ("dismiss_stale_reviews_on_push", "required_review_thread_resolution",
                    "require_code_owner_review", "require_last_push_approval"):
            self.assertIs(parameters[key], True)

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


class HostedRehearsalWorkflows(unittest.TestCase):
    def test_build_and_rehearsal_inputs_trigger_pull_request_and_push(self):
        build_inputs = {".cargo/**", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates/**"}
        rehearsal_inputs = {
            "envoy-wire-server": {
                "examples/envoy-baseline/main.go", "examples/mcp-client/**", "deploy/devcontainer/**",
            },
            "backend-restart": {"deploy/rehearsal/**", "examples/upstream-cluster/cluster.yaml"},
        }
        for workflow, inputs in rehearsal_inputs.items():
            path = f".github/workflows/{workflow}.yml"
            code = code_lines((ROOT / path).read_text(encoding="utf-8"))
            for event in ("pull_request", "push"):
                with self.subTest(workflow=workflow, event=event):
                    lines = job_lines(code, event)
                    self.assertIn("    paths:", lines)
                    for pattern in {path} | build_inputs | inputs:
                        self.assertIn(f"      - '{pattern}'", lines)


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
        self.assertTrue(runs[0].endswith(" .github"), runs[0])

    def test_no_workflow_cancels_main_runs_unconditionally(self):
        workflows = sorted(
            p
            for pattern in ("*.yml", "*.yaml")
            for p in (ROOT / ".github" / "workflows").glob(pattern)
        )
        for wf in workflows:
            with self.subTest(workflow=wf.name):
                code = code_lines(wf.read_text(encoding="utf-8"))
                self.assertNotIn("  cancel-in-progress: true", code)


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
            "run: python3 tools/ci/check_workspace_deps.py",
            'run: test -f deny.toml || { echo "::error::deny.toml is missing; the Rust workspace needs its dependency policy"; exit 1; }',
            'run: test -f fuzz/deny.toml || { echo "::error::fuzz/deny.toml is missing; the fuzz workspace needs its dependency policy"; exit 1; }',
            "run: cargo install --locked --version 0.22.3 cargo-deny",
            "run: cargo deny --locked --all-features check advisories bans licenses sources",
            "run: cargo deny --locked --config fuzz/deny.toml --manifest-path fuzz/Cargo.toml --all-features check advisories bans licenses sources",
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
            ("fetch_cosign.sh", "cosign.lock", "COSIGN_"),
        ):
            with self.subTest(script=script):
                code = code_lines((ROOT / "tools" / "ci" / script).read_text(encoding="utf-8"))
                self.assertIn(f'read_lock "$here/{lock}" {prefix}', code)


CHECKOUT = ["      - uses: actions/checkout@<pinned>", "        with:", "          persist-credentials: false"]
SETUP_PYTHON = ["      - uses: actions/setup-python@<pinned>", "        with:", '          python-version: "3.12"']

RUST_HEADER = [
    "    name: Rust (fmt, clippy, test, build, licences)",
    "    needs: inventory",
    "    if: needs.inventory.outputs.has_cargo == 'true'",
    "    runs-on: ubuntu-24.04",
    "    timeout-minutes: 45",
]
# The gates the rust job runs, pinned whole so no tail step can be dropped.
RUST_GATES = [
    CHECKOUT,
    [
        "      - name: Install the reviewed toolchain",
        "        run: |",
        "          set -euo pipefail",
        '          rustup_home="$RUNNER_TEMP/rust-rustup"',
        '          mkdir -m 700 "$rustup_home"',
        """          printf 'RUSTUP_HOME=%s\\n' "$rustup_home" >> "$GITHUB_ENV\"""",
        '          export RUSTUP_HOME="$rustup_home"',
        "          rustup toolchain install 1.100.0 --profile minimal --component clippy --component rustfmt --no-self-update",
        "          rustup default 1.100.0",
        "          rustup show active-toolchain && cargo --version",
    ],
    ["      - run: cargo fmt --all --check"],
    ["      - run: cargo clippy --workspace --all-targets --locked -- -D warnings"],
    [
        "      - name: SoftHSM for the PKCS#11 KeyManager tests",
        "        run: |",
        "          set -euo pipefail",
        "          bash tools/ci/ubuntu-packages.sh softhsm",
        '          tokendir="$RUNNER_TEMP/softhsm-tokens"',
        '          mkdir -m 700 "$tokendir"',
        '          conf="$RUNNER_TEMP/softhsm2.conf"',
        """          printf 'directories.tokendir = %s\\nobjectstore.backend = file\\nlog.level = ERROR\\nslots.removable = false\\n' "$tokendir" > "$conf\"""",
        '          echo "SOFTHSM2_CONF=$conf" >> "$GITHUB_ENV"',
        '          echo "TATARUS_REQUIRE_SOFTHSM=1" >> "$GITHUB_ENV"',
    ],
    ["      - run: cargo test --workspace --locked"],
    ["      - run: cargo build --workspace --locked"],
    [
        "      - name: The development CA is a dev-dependency only",
        "        run: |",
        """          dependents="$(cargo tree --locked --workspace -e normal,build -i tatarus-devpki --prefix none --format '{p}' | tail -n +2)\"""",
        '          if [ -n "$dependents" ]; then',
        """            printf 'tatarus-devpki may be a dev-dependency only. These depend on it:\\n%s\\n' "$dependents" >&2""",
        "            exit 1",
        "          fi",
    ],
    [
        "      - uses: actions/setup-python@<pinned>",
        "        if: needs.inventory.outputs.has_traceability == 'true'",
        "        with:",
        '          python-version: "3.12"',
    ],
    [
        "      - name: Reproduce every named evidence test and check the generated report",
        "        if: needs.inventory.outputs.has_traceability == 'true'",
        "        run: |",
        '          test -f tools/traceability/evidence.py || { echo "::error::tools/traceability/evidence.py is missing"; exit 1; }',
        '          python -m venv "$RUNNER_TEMP/traceability"',
        """          "$RUNNER_TEMP/traceability/bin/python" -m pip install --require-hashes --only-binary=':all:' -r tools/ci/requirements-traceability.txt""",
        '          git rev-parse HEAD',
        '          "$RUNNER_TEMP/traceability/bin/python" tools/traceability/evidence.py --check --run',
    ],
    [
        "      - name: Documentation builds with warnings denied",
        "        env:",
        "          RUSTDOCFLAGS: -D warnings",
        "        run: cargo doc --workspace --no-deps --locked",
    ],
    [
        "      - name: Local drill",
        '        run: python3 -B examples/local_drill.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl"',
    ],
    [
        "      - name: Durable commit to first denial drill",
        "        run: |",
        "          test -f tests/test_revocation_latency.py",
        "          python3 -B -m unittest discover -s tests -p test_revocation_latency.py",
        '          python3 -B examples/revocation_latency.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl" --rounds 3 --interval 0',
    ],
    [
        "      - name: Consume an SVID-bound proof once across PostgreSQL sessions and restart",
        "        shell: bash",
        "        run: |",
        "          set -euo pipefail",
        "          cargo test --locked -p tatarus-exchange-proof --test exchange -- --exact --ignored \\",
        "            postgres::durable_nonce_consumption \\",
        "            postgres::caller_expiry_cannot_steer_the_collection_cutoff \\",
        "            postgres::collector_clock_cannot_move_the_watermark_past_the_database_clock \\",
        "            postgres::a_collected_nonce_cannot_be_replayed \\",
        "            postgres::the_documented_repair_lowers_a_raised_watermark \\",
        '            | tee "$RUNNER_TEMP/exchange-proof-postgres.log"',
        "          grep -Fx 'test postgres::durable_nonce_consumption ... ok' \"$RUNNER_TEMP/exchange-proof-postgres.log\"",
        "          grep -Fx 'test postgres::caller_expiry_cannot_steer_the_collection_cutoff ... ok' \"$RUNNER_TEMP/exchange-proof-postgres.log\"",
        "          grep -Fx 'test postgres::collector_clock_cannot_move_the_watermark_past_the_database_clock ... ok' \"$RUNNER_TEMP/exchange-proof-postgres.log\"",
        "          grep -Fx 'test postgres::a_collected_nonce_cannot_be_replayed ... ok' \"$RUNNER_TEMP/exchange-proof-postgres.log\"",
        "          grep -Fx 'test postgres::the_documented_repair_lowers_a_raised_watermark ... ok' \"$RUNNER_TEMP/exchange-proof-postgres.log\"",
    ],
    [
        "      - name: Verify live taint across independent PostgreSQL sessions",
        "        shell: bash",
        "        run: |",
        "          set -euo pipefail",
        "          image=\"docker.io/library/postgres@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9\"",
        "          executable=\"$(cargo test --locked -p tatarus-state-store --test live_taint --no-run --message-format=json |",
        "            jq -ers '[.[] | select(.reason == \"compiler-artifact\" and .target.kind == [\"test\"] and .target.name == \"live_taint\") | .executable]",
        "                     | select(length == 1) | .[0]')\"",
        "          docker run --rm --network none --read-only --user postgres --cap-drop ALL \\",
        "            --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev,size=768m,mode=1777 \\",
        "            --mount \"type=bind,source=$executable,target=/usr/local/bin/acceptance,readonly\" \\",
        "            --entrypoint /usr/local/bin/acceptance \"$image\" --ignored --test-threads=1 | tee \"$RUNNER_TEMP/live-taint.log\"",
        "          for case_name in concurrent_read_and_commit_use_one_database_authority \\",
        "                           unresolved_or_abandoned_reads_never_clear_the_tree \\",
        "                           hosted_reads_bind_policy_and_commit_zone_three_before_releasing_text \\",
        "                           login::the_binding_admits_only_the_exact_login; do",
        "            grep -Fx \"test $case_name ... ok\" \"$RUNNER_TEMP/live-taint.log\"",
        "          done",
    ],
    [
        "      - name: Authenticate the native replay client and wait for PostgreSQL replication",
        "        shell: bash",
        "        run: |",
        "          set -euo pipefail",
        "          cargo test --locked -p tatarus-postgres-replay --test postgres -- --exact --ignored native_postgres_exchange \\",
        '            | tee "$RUNNER_TEMP/native-postgres-replay.log"',
        "          grep -Fx 'test native_postgres_exchange ... ok' \"$RUNNER_TEMP/native-postgres-replay.log\"",
    ],
    [
        "      - name: Enforce memory, discovery, admission and watch-store contracts against PostgreSQL",
        "        shell: bash",
        "        run: |",
        "          set -euo pipefail",
        "          image=\"docker.io/library/postgres@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9\"",
        "          runtime=(docker run --rm --network none --read-only --user postgres --cap-drop ALL",
        "                   --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev,size=768m,mode=1777)",
        "          version=\"$(\"${runtime[@]}\" --entrypoint initdb \"$image\" --version)\"",
        "          echo \"$version\"",
        "          [[ \"$version\" =~ ^initdb\\ \\(PostgreSQL\\)\\ ([0-9]+)\\. ]]",
        "          (( BASH_REMATCH[1] >= 17 ))",
        "          run_case() {",
        "            local package=\"$1\" target=\"$2\" case_name=\"$3\" executable",
        "            executable=\"$(cargo test --locked -p \"$package\" --test \"$target\" --no-run --message-format=json |",
        "              jq -ers --arg target \"$target\" '[.[] | select(.reason == \"compiler-artifact\" and .target.kind == [\"test\"] and .target.name == $target) | .executable]",
        "                       | select(length == 1) | .[0]')\"",
        "            \"${runtime[@]}\" --mount \"type=bind,source=$executable,target=/usr/local/bin/acceptance,readonly\" \\",
        "              --entrypoint /usr/local/bin/acceptance \"$image\" --exact --ignored \"$case_name\" | tee \"$RUNNER_TEMP/$package-$target.log\"",
        "            grep -Fx \"test $case_name ... ok\" \"$RUNNER_TEMP/$package-$target.log\"",
        "          }",
        "          case_name=postgres_tests::tls_store_persists_encrypted_records_and_preserves_tombstones",
        "          executable=\"$(cargo test --locked -p tatarus-memory --lib --no-run --message-format=json |",
        "            jq -ers '[.[] | select(.reason == \"compiler-artifact\" and .target.kind == [\"lib\"] and .target.name == \"tatarus_memory\" and .profile.test) | .executable]",
        "                     | select(length == 1) | .[0]')\"",
        "          \"${runtime[@]}\" --mount \"type=bind,source=$executable,target=/usr/local/bin/acceptance,readonly\" \\",
        "            --entrypoint /usr/local/bin/acceptance \"$image\" --exact --ignored \"$case_name\" | tee \"$RUNNER_TEMP/tatarus-memory-lib.log\"",
        "          grep -Fx \"test $case_name ... ok\" \"$RUNNER_TEMP/tatarus-memory-lib.log\"",
        "          run_case tatarus-governance postgres scope_budget_and_replay_state_survive_new_sessions",
        "          run_case tatarus-governance admission signed_discovery_changes_admission_over_mtls_without_holding_incomplete_findings",
        "          run_case tatarus-watch-store postgres watch_store_requires_two_people_audits_reads_and_fences_expiry",
        "          case_name=replay::replicated::postgres_nonce_survives_writer_restart_and_refuses_lost_session",
        "          executable=\"$(cargo test --locked -p tatarus-tokend --lib --no-run --message-format=json |",
        "            jq -ers '[.[] | select(.reason == \"compiler-artifact\" and .target.kind == [\"lib\"] and .target.name == \"tatarus_tokend\" and .profile.test) | .executable]",
        "                     | select(length == 1) | .[0]')\"",
        "          \"${runtime[@]}\" --mount \"type=bind,source=$executable,target=/usr/local/bin/acceptance,readonly\" \\",
        "            --entrypoint /usr/local/bin/acceptance \"$image\" --exact --ignored \"$case_name\" | tee \"$RUNNER_TEMP/tokend-replicated.log\"",
        "          grep -Fx \"test $case_name ... ok\" \"$RUNNER_TEMP/tokend-replicated.log\"",
    ],
]

MSRV = (
    [
        "    name: Builds on the declared rust-version",
        "    needs: inventory",
        "    if: needs.inventory.outputs.has_cargo == 'true'",
        "    runs-on: ubuntu-24.04",
        "    timeout-minutes: 30",
        "    env:",
        '      RUSTFLAGS: ""',
    ],
    [
        CHECKOUT,
        [
            "      - name: Check on the declared rust-version",
            "        run: |",
            "          set -euo pipefail",
            '          rustup_home="$RUNNER_TEMP/msrv-rustup"',
            '          mkdir -m 700 "$rustup_home"',
            '          export RUSTUP_HOME="$rustup_home"',
            """          msrv="$(sed -n 's/^rust-version = "\\([0-9][0-9.]*\\)"$/\\1/p' Cargo.toml)\"""",
            '          if [ -z "$msrv" ]; then echo "::error::no rust-version in the root Cargo.toml"; exit 1; fi',
            '          case "$msrv" in *.*.*) ;; *) msrv="$msrv.0" ;; esac',
            '          rustup toolchain install "$msrv" --profile minimal --no-self-update',
            '          cargo "+$msrv" check --workspace --all-targets --locked',
        ],
    ],
)

TRACEABILITY = (
    [
        "    name: Traceability (register, component map, tools)",
        "    needs: inventory",
        "    if: needs.inventory.outputs.has_traceability == 'true'",
        "    runs-on: ubuntu-24.04",
        "    timeout-minutes: 10",
    ],
    [
        CHECKOUT,
        SETUP_PYTHON,
        [
            "      - name: Install PyYAML from hash-locked requirements",
            "        run: python -m pip install --require-hashes --only-binary=':all:' -r tools/ci/requirements-traceability.txt",
        ],
        ["      - name: Requirements register is well formed", "        run: python tools/traceability/validate.py"],
        [
            "      - name: Coverage page is current and the component map names real crates",
            "        run: python tools/traceability/coverage.py --check",
        ],
        ["      - name: The tools' own tests", "        run: python -m unittest discover -s tools/traceability"],
        [
            "      - name: Test commissioned read diagnostics offline",
            "        run: python -I -B -m unittest discover -s deploy/rehearsal/commission -p 'test_*.py'",
        ],
    ],
)

DENY = (
    [
        "    name: Dependency policy (cargo-deny from crates.io, locked)",
        "    needs: inventory",
        "    if: needs.inventory.outputs.has_cargo == 'true'",
        "    runs-on: ubuntu-24.04",
        "    timeout-minutes: 30",
        "    env:",
        '      RUSTFLAGS: ""',
    ],
    [
        CHECKOUT,
        [
            "      - name: Workspace pins, single declaration and no member-level features",
            "        run: python3 tools/ci/check_workspace_deps.py",
        ],
        [
            "      - name: deny.toml is present",
            '        run: test -f deny.toml || { echo "::error::deny.toml is missing; the Rust workspace needs its dependency policy"; exit 1; }',
        ],
        [
            "      - name: fuzz/deny.toml is present",
            '        run: test -f fuzz/deny.toml || { echo "::error::fuzz/deny.toml is missing; the fuzz workspace needs its dependency policy"; exit 1; }',
        ],
        ["      - name: Install cargo-deny 0.22.3", "        run: cargo install --locked --version 0.22.3 cargo-deny"],
        [
            "      - name: Advisories, bans, licences and sources against deny.toml",
            "        run: cargo deny --locked --all-features check advisories bans licenses sources",
        ],
        [
            "      - name: Fuzz workspace advisories, bans, licences and sources against fuzz/deny.toml",
            "        run: cargo deny --locked --config fuzz/deny.toml --manifest-path fuzz/Cargo.toml --all-features check advisories bans licenses sources",
        ],
    ],
)

CONTRACTS_HEADER = [
    "    name: Contract fixtures replay",
    "    needs: inventory",
    "    if: needs.inventory.outputs.has_contracts == 'true'",
    "    runs-on: ubuntu-24.04",
    "    timeout-minutes: 10",
]
CONTRACTS_GATES = [
    CHECKOUT,
    [
        "      - name: Every fixture manifest matches its files",
        "        run: |",
        '          test -f tests/fixtures/contracts/tatarus-canon/SHA256SUMS || { echo "::error::tests/fixtures/contracts/tatarus-canon/SHA256SUMS is missing; the canon vectors need their digests"; exit 1; }',
        "          found=0",
        "          while IFS= read -r -d '' manifest; do",
        "            found=1",
        '            echo "checking $manifest"',
        '            (cd "$(dirname "$manifest")" && sha256sum --check --strict "$(basename "$manifest")")',
        "          done < <(find tests/fixtures/contracts -type f -name SHA256SUMS -print0)",
        '          [ "$found" = 1 ] || echo "::notice::no SHA256SUMS manifest under tests/fixtures/contracts"',
    ],
    [
        "      - name: Replay the captured contracts",
        "        run: python3 -I tests/check_contracts.py",
    ],
    SETUP_PYTHON,
    [
        "      - name: Verify the shared JCS corpus checksum and regeneration",
        "        working-directory: contracts/jcs/corpus",
        "        run: |",
        "          sha256sum --check --strict corpus.sha256",
        "          python3 -I gen.py --check",
    ],
    [
        "      - name: Check out the producer of the ShadowScan fixtures",
        "        uses: actions/checkout@<pinned>",
        "        with:",
        "          repository: aisecnomad/Nexus-ShadowScan",
        "          ref: cecf6775edf99b39a03ad60da7eb59be4fe35889",
        "          path: .ci/shadowscan",
        "          persist-credentials: false",
    ],
    [
        "      - name: Regenerate the four local ShadowScan cases and consume the generated card",
        "        run: |",
        '          source_tree="$GITHUB_WORKSPACE/.ci/shadowscan"',
        '          peer="$RUNNER_TEMP/shadowscan-venv"',
        '          python -I -m venv "$peer"',
        '          "$peer/bin/python" -I -m pip install --isolated --require-hashes --only-binary=:all: \\',
        '            -r "$source_tree/requirements-build.lock" -r "$source_tree/requirements.lock"',
        '          "$peer/bin/python" -I -m pip install --isolated --no-index --no-deps --no-build-isolation "$source_tree"',
        '          "$peer/bin/python" -I tests/replay_shadowscan.py --source-commit "$(git -C "$source_tree" rev-parse HEAD)"',
    ],
    [
        "      - name: Canonical-JSON oracle (Python, standard library)",
        "        working-directory: contracts/jcs/python",
        "        run: python3 test_canon.py",
    ],
    [
        "      - uses: actions/setup-go@<pinned>",
        "        with:",
        "          go-version-file: contracts/jcs/go/go.mod",
        "          cache: false",
    ],
    [
        "      - name: Canonical-JSON oracle (Go, standard library)",
        "        working-directory: contracts/jcs/go",
        "        run: |",
        "          test ! -e go.sum",
        "          go vet ./...",
        "          go test -count=1 ./...",
    ],
    [
        "      - name: Install the reviewed toolchain",
        "        run: |",
        "          set -euo pipefail",
        '          rustup_home="$RUNNER_TEMP/contracts-rustup"',
        '          mkdir -m 700 "$rustup_home"',
        """          printf 'RUSTUP_HOME=%s\\n' "$rustup_home" >> "$GITHUB_ENV\"""",
        '          export RUSTUP_HOME="$rustup_home"',
        "          rustup toolchain install 1.100.0 --profile minimal --no-self-update",
    ],
    [
        "      - name: JCS differential fuzz (seeded, 10,000 cases)",
        "        run: |",
        "          cargo +1.100.0 build -p tatarus-canon --features difffuzz \\",
        "            --bin canon-difffuzz --locked",
        "          (cd controller && go test -c -o ../target/difffuzz-go ./internal/jcs/difffuzz)",
        "          python3 contracts/jcs/difffuzz/difffuzz.py --seed 20261217 --cases 10000",
    ],
    [
        "      - name: Check out the producer of the signed inventory fixtures",
        "        uses: actions/checkout@<pinned>",
        "        with:",
        "          repository: aisecnomad/Nexus-Symbiote",
        "          ref: 5be645f2baef2f300ad983ce45992b2dd164b434",
        "          path: .ci/symbiote-inventory",
        "          persist-credentials: false",
    ],
    [
        "      - name: Regenerate the inventories and verify their DSSE contracts",
        "        run: |",
        '          source_tree="$GITHUB_WORKSPACE/.ci/symbiote-inventory"',
        '          peer="$RUNNER_TEMP/symbiote-inventory-venv"',
        '          python3.12 -I -m venv "$peer"',
        '          "$peer/bin/python" -I -m pip install --isolated --require-hashes --only-binary=:all: -r "$source_tree/requirements-action.lock"',
        '          "$peer/bin/python" -I -m pip install --isolated --no-index --no-deps --no-build-isolation "$source_tree"',
        '          "$peer/bin/python" -I tests/replay_symbiote.py --source-commit "$(git -C "$source_tree" rev-parse HEAD)"',
        '          "$peer/bin/python" -I -m unittest discover -s tools/agentbom -v',
    ],
]

WORKFLOWS = (
    [
        "    name: Workflow hygiene (pins, permissions, zizmor)",
        "    runs-on: ubuntu-24.04",
        "    timeout-minutes: 10",
    ],
    [
        CHECKOUT,
        [
            "      - name: Every action pinned by SHA, read-only token, no persisted credentials",
            "        run: python3 tools/ci/check_action_pins.py",
        ],
        [
            "      - name: Check dated scan exceptions and engineering fixtures (QL-13)",
            "        run: python3 tools/ci/check_expiring_inputs.py",
        ],
        [
            "      - name: The checker's own tests",
            "        run: python3 -m unittest discover -s tools/ci/tests",
        ],
        SETUP_PYTHON,
        [
            "      - name: Install audit tools from hash-locked requirements",
            "        run: |",
            "          python -m pip install --require-hashes --only-binary=:all: -r tools/ci/requirements.txt",
        ],
        [
            "      - name: Static audit of every workflow",
            "        run: zizmor --offline --no-progress --strict-collection --persona regular --min-severity low --min-confidence medium --format plain .github",
        ],
    ],
)

SECRETS = (
    [
        "    name: Secret scan (full history)",
        "    runs-on: ubuntu-24.04",
        "    timeout-minutes: 10",
    ],
    [
        [
            "      - uses: actions/checkout@<pinned>",
            "        with:",
            "          persist-credentials: false",
            "          fetch-depth: 0",
        ],
        [
            "      - name: Fetch the pinned gitleaks release and verify its checksum",
            '        run: bash tools/ci/fetch_gitleaks.sh "$RUNNER_TEMP/gitleaks"',
        ],
        [
            "      - name: Scan every commit reachable from this ref",
            "        run: |",
            '          "$RUNNER_TEMP/gitleaks/gitleaks" git --redact --no-banner --exit-code 1 --log-opts=HEAD .',
        ],
    ],
)

CONFORMANCE = (
    [
        "    name: Conformance vectors (TypeScript)",
        "    needs: inventory",
        "    if: needs.inventory.outputs.has_conformance == 'true'",
        "    runs-on: ubuntu-24.04",
        "    timeout-minutes: 15",
        "    defaults:",
        "      run:",
        "        shell: bash",
        "        working-directory: conformance",
    ],
    [
        CHECKOUT,
        [
            "      - uses: actions/setup-node@<pinned>",
            "        with:",
            '          node-version: "24"',
            "          package-manager-cache: false",
        ],
        [
            "      - name: Install from the lockfile when there is one",
            "        run: |",
            """          if [ -f package-lock.json ]; then npm ci --ignore-scripts; else python3 -c 'import json,sys; d=json.load(open("package.json", encoding="utf-8")); bad=[k for k in ("dependencies","devDependencies","optionalDependencies","peerDependencies","bundleDependencies","bundledDependencies") if d.get(k)]; sys.exit(1 if bad else 0)'; fi""",
        ],
        ["      - run: npm test --ignore-scripts"],
    ],
)

REFERENCE = (
    [
        "    name: Reference gateway (Python oracle)",
        "    needs: inventory",
        "    if: needs.inventory.outputs.has_reference == 'true'",
        "    runs-on: ubuntu-24.04",
        "    timeout-minutes: 10",
        "    defaults:",
        "      run:",
        "        shell: bash",
        "        working-directory: reference",
    ],
    [
        CHECKOUT,
        SETUP_PYTHON,
        [
            "      - run: |",
            "          python -m pip install --only-binary=:all: --require-hashes -r requirements.txt",
        ],
        ["      - run: python -m unittest discover -s tests -v"],
        [
            "      - name: Verify cooperative SDK skill activation",
            "        working-directory: sdk/python",
            "        run: python -m unittest discover -s tests -v",
        ],
        [
            "      - name: OAuth discovery on the pinned agentgateway release",
            "        run: |",
            '          bash "$GITHUB_WORKSPACE/tools/ci/fetch_agentgateway.sh" "$RUNNER_TEMP/agentgateway"',
            '          python -m tests.verify_agentgateway_discovery "$RUNNER_TEMP/agentgateway"',
        ],
        [
            "      - name: Run both identity flows on the pinned Keycloak release",
            "        run: |",
            '          archive="$RUNNER_TEMP/keycloak-26.8.2.tar.gz"',
            "          curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \\",
            "            --max-time 150 --max-filesize 173550645 --retry 2 \\",
            '            --output "$archive" https://github.com/keycloak/keycloak/releases/download/26.8.2/keycloak-26.8.2.tar.gz',
            '          JAVA_HOME="$JAVA_HOME_21_X64" python -m tests.keycloak_flows "$archive"',
        ],
        [
            "      - name: Local drill, exporting a receipt chain",
            '        run: python tests/drill.py "$RUNNER_TEMP/tatarus-reference"',
        ],
        [
            "      - name: Qualify healthy and denied signed MCP policies",
            "        run: |",
            '          python -m tests.policy_rollout "$RUNNER_TEMP/tatarus-policy-rollout"',
            """          python -c 'from tatarusgate.policy import TEAM; print(TEAM)' > "$RUNNER_TEMP/catalog-team.cedar\"""",
            '          python -m tests.policy_rollout --team-policy "$RUNNER_TEMP/catalog-team.cedar" "$RUNNER_TEMP/tatarus-policy-healthy"',
        ],
        [
            "      - name: Check out the independent receipt verifier",
            "        uses: actions/checkout@<pinned>",
            "        with:",
            "          repository: aisecnomad/Nexus-Symbiote",
            "          ref: 76c28bebd417f8ea55000740bf7dd1e762b40a1a",
            "          path: .ci/symbiote",
            "          persist-credentials: false",
        ],
        [
            "      - name: Authenticate the exported receipts with the pinned verifier",
            "        run: |",
            '          verifier="$RUNNER_TEMP/symbiote-venv"',
            '          source_tree="$GITHUB_WORKSPACE/.ci/symbiote"',
            '          rig="$RUNNER_TEMP/tatarus-reference"',
            '          python -I -m venv "$verifier"',
            '          "$verifier/bin/python" -I -m pip install --isolated --only-binary=:all: --require-hashes -r "$source_tree/requirements-action.lock"',
            '          "$verifier/bin/python" -I -m pip install --isolated --no-index --no-deps --no-build-isolation "$source_tree"',
            '          "$verifier/bin/python" -I tests/verify_symbiote.py "$rig/receipts.jsonl" "$rig/audit.pub"',
            '          rollout="$RUNNER_TEMP/tatarus-policy-rollout"',
            '          "$verifier/bin/python" -I tests/verify_symbiote.py "$rollout/receipts.jsonl" "$rollout/audit.pub" --expected-count 10',
            '          "$verifier/bin/python" -I tests/verify_symbiote.py "$rollout/canary/receipts.jsonl" "$rollout/canary/audit.pub" --expected-count 15',
            '          healthy="$RUNNER_TEMP/tatarus-policy-healthy"',
            '          "$verifier/bin/python" -I tests/verify_symbiote.py "$healthy/receipts.jsonl" "$healthy/audit.pub" --expected-count 10',
            '          "$verifier/bin/python" -I tests/verify_symbiote.py "$healthy/canary/receipts.jsonl" "$healthy/canary/audit.pub" --expected-count 13',
            '          fixture="$GITHUB_WORKSPACE/tests/fixtures/contracts/reference-receipts"',
            '          (cd "$fixture" && sha256sum --check --strict SHA256SUMS)',
            '          "$verifier/bin/python" -I tests/verify_symbiote.py "$fixture/reference-receipts.jsonl" "$fixture/reference-audit.pub.pem" --expected-count 7',
        ],
        [
            "      - name: Replay the shared tool-pin contract with the pinned verifier",
            "        run: |",
            '          fixture_dir="$GITHUB_WORKSPACE/tests/fixtures/contracts/symbiote-tool-pins"',
            "          checker=tests/verify_pin_contract.py",
            '          for required in "$fixture_dir/vectors.json" "$fixture_dir/SHA256SUMS" "$checker"; do',
            '            test -f "$required" || { echo "Missing pin contract file: $required" >&2; exit 1; }',
            "          done",
            '          (cd "$fixture_dir" && sha256sum vectors.json | cmp - SHA256SUMS)',
            '          revision=$(git -C "$GITHUB_WORKSPACE/.ci/symbiote" rev-parse HEAD)',
            '          "$RUNNER_TEMP/symbiote-venv/bin/python" -I "$checker" "$fixture_dir/vectors.json" --source-commit "$revision"',
        ],
    ],
)

CONTROLLER = (
    [
        "    name: Go differential verifiers (vet, race tests, package boundary)",
        "    needs: inventory",
        "    if: needs.inventory.outputs.has_controller == 'true'",
        "    runs-on: ubuntu-24.04",
        "    timeout-minutes: 15",
        "    defaults:",
        "      run:",
        "        shell: bash",
        "        working-directory: controller",
    ],
    [
        CHECKOUT,
        [
            "      - uses: actions/setup-go@<pinned>",
            "        with:",
            "          go-version-file: controller/go.mod",
            "          cache: false",
        ],
        [
            "      - name: No external dependencies",
            "        run: |",
            '          test "$(go list -m all | wc -l)" -eq 1',
            "          test ! -e go.sum",
        ],
        [
            "      - name: Verify the differential module contains no command packages",
            "        run: |",
            """          commands="$(go list -f '{{if eq .Name "main"}}{{.ImportPath}}{{end}}' ./...)\"""",
            '          if [ -n "$commands" ]; then',
            """            printf 'Unexpected command packages in the Go verifier module:\\n%s\\n' "$commands\"""",
            "            exit 1",
            "          fi",
        ],
        [
            "      - name: gofmt",
            "        run: |",
            '          unformatted="$(gofmt -l .)"',
            '          if [ -n "$unformatted" ]; then echo "$unformatted"; exit 1; fi',
        ],
        ["      - run: go vet ./..."],
        ["      - run: go test -race -count=1 ./..."],
        [
            "      - name: Fuzz canonical JSON",
            "        run: go test -run '^$' -fuzz '^FuzzCanonicalizeIsStableAndNeverPanics$' -fuzztime 20s ./internal/jcs",
        ],
        [
            "      - name: Install the Go version used by the Envoy fixture",
            "        uses: actions/setup-go@<pinned>",
            "        with:",
            "          go-version: '1.26.12'",
            "          cache: false",
        ],
        [
            "      - name: Verify that shipped Go binaries do not import differential packages",
            "        env:",
            "          GOTOOLCHAIN: local",
            "        run: python3 ../tools/ci/check_go_differential.py",
        ],
    ],
)

# The lane each job runs for. The aggregate accepts a skipped job, so a lane job runs exactly
# when inventory reports its lane, and the three repository-wide jobs always run.
LANE_OF_JOB = {
    "fuzz-smoke": "fuzz",
    "reference": "reference", "rust": "cargo", "deny": "cargo", "msrv": "cargo", "controller": "controller",
    "contracts": "contracts", "conformance": "conformance", "traceability": "traceability", "sidecar": "sidecar",
}


class TheGatesRunWhole(unittest.TestCase):
    """Each gate pinned as it runs: the job's header, and its steps up to the last gate. Review
    6195012306 (01JYWyP1) found eleven edits to the gates that #72 moved which kept a step and took
    its teeth out, and passed every other check: a warning allowed, a step dropped, a guard made
    harmless, a step replaced by `true`, `--locked` dropped, `|| true` added. A whole job can be
    switched off by its `if:` too, or pointed somewhere else by a job-level `env:`, `defaults:` or
    `container:`, and the aggregate accepts a skipped job. An action's SHA is left out of the
    comparison; check_action_pins.py pins it."""

    def setUp(self):
        self.code = code_lines(VERIFIED_CI.read_text(encoding="utf-8"))

    def test_each_job_runs_exactly_when_its_lane_exists(self):
        conditions = {
            name: [line.strip() for line in job_lines(self.code, name) if line.startswith("    if:")]
            for name in job_names(self.code)
        }
        expected = {name: [f"if: needs.inventory.outputs.has_{lane} == 'true'"] for name, lane in LANE_OF_JOB.items()}
        expected.update({"inventory": [], "workflows": [], "secrets": [], "middleware": [], "verified-ci": ["if: always()"]})
        expected["fork"] = ["if: needs.inventory.outputs.fork_mode != 'skip'"]
        expected["engineering-distribution"] = ["if: needs.inventory.outputs.distribution_mode != 'skip'"]
        expected["coverage"] = ["if: needs.inventory.outputs.has_cargo == 'true' && needs.inventory.outputs.coverage_mode != 'skip'"]
        self.assertEqual(conditions, expected)

    def test_sidecar_lane_calls_the_api_and_packet_rehearsal(self):
        header, steps = job_parts(self.code, "sidecar")
        self.assertEqual(header, [
            "    name: Sidecar namespace admission and packet isolation",
            "    needs: inventory",
            "    if: needs.inventory.outputs.has_sidecar == 'true'",
            "    runs-on: ubuntu-24.04",
            "    timeout-minutes: 15",
        ])
        for script in ("check_admission.py", "check_traffic.py", "check_identity.py"):
            self.assertIn(f'          python3 -I deploy/sidecar/{script} "$config" "kind-$name"', steps[-1])

    def test_the_workflow_environment_is_exactly_this(self):
        top = self.code[: self.code.index("jobs:")]
        start = top.index("env:")
        env = []
        for line in top[start + 1:]:
            if not line.startswith("  "):
                break
            env.append(line)
        self.assertEqual(env, [
            "  CARGO_TERM_COLOR: always",
            '  CARGO_INCREMENTAL: "0"',
            "  RUSTFLAGS: -D warnings",
            '  PIP_DISABLE_PIP_VERSION_CHECK: "1"',
        ])

    def test_compiler_flag_overrides_are_scoped_to_their_jobs(self):
        # CARGO_ENCODED_RUSTFLAGS overrides RUSTFLAGS, and RUSTC, RUSTC_WRAPPER and
        # RUSTC_WORKSPACE_WRAPPER replace or wrap the compiler. deny builds cargo-deny and msrv
        # checks with an older compiler, so neither holds this repository's lints.
        for name in job_names(self.code):
            with self.subTest(job=name):
                found = [line.strip() for line in job_lines(self.code, name) if "RUSTFLAGS" in line or "RUSTC" in line]
                expected = ['RUSTFLAGS: ""'] if name in ("deny", "msrv") else []
                if name == "fork":
                    # The external workspace sets tokio_unstable and its frame-pointer flag in
                    # its pinned Cargo config. Its own Clippy invocation still denies warnings.
                    expected = [
                        "unset RUSTFLAGS NETWORK RUST_LOG LOG_FORMAT",
                        "env -u RUSTFLAGS cargo +1.100.0 clippy --workspace --locked -- -D warnings",
                        "env -u RUSTFLAGS cargo +1.100.0 install --locked --version 0.22.3 cargo-deny",
                    ]
                self.assertEqual(found, expected)

    def test_fork_runs_isolated_snapshot_and_remaining_workspace_tests(self):
        _, steps = job_parts(self.code, "fork")
        step = next(s for s in steps if s[0].strip() == "- name: Test the locked workspace")
        self.assertEqual([line.strip() for line in step[1:]], [
            "run: |",
            "set -euo pipefail",
            'cd "$RUNNER_TEMP/fork-source"',
            "unset RUSTFLAGS NETWORK RUST_LOG LOG_FORMAT",
            "snapshot=tests::connect::incoming_connect_snapshots_request_for_cel_logging",
            'cargo +1.100.0 test --locked -p agentgateway --test integration -- --exact "$snapshot" '
            '--color never | tee "$RUNNER_TEMP/connect-snapshot.log"',
            "grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' \"$RUNNER_TEMP/connect-snapshot.log\"",
            'cargo +1.100.0 test --workspace --locked -- --exact --skip "$snapshot"',
        ])

    def test_the_rust_lane_runs_its_gates_first_and_whole(self):
        header, steps = job_parts(self.code, "rust")
        self.assertEqual(header, RUST_HEADER)
        self.assertEqual(steps, RUST_GATES)

    def test_the_msrv_job_runs_whole(self):
        self.assertEqual(job_parts(self.code, "msrv"), MSRV)

    def test_the_pinned_inventory_producer_and_verifier_run_together(self):
        _, steps = job_parts(self.code, "contracts")
        checkout = [
            "      - name: Check out the producer of the signed inventory fixtures",
            "        uses: actions/checkout@<pinned>",
            "        with:",
            "          repository: aisecnomad/Nexus-Symbiote",
            "          ref: 5be645f2baef2f300ad983ce45992b2dd164b434",
            "          path: .ci/symbiote-inventory",
            "          persist-credentials: false",
        ]
        replay = [
            "      - name: Regenerate the inventories and verify their DSSE contracts",
            "        run: |",
            '          source_tree="$GITHUB_WORKSPACE/.ci/symbiote-inventory"',
            '          peer="$RUNNER_TEMP/symbiote-inventory-venv"',
            '          python3.12 -I -m venv "$peer"',
            '          "$peer/bin/python" -I -m pip install --isolated --require-hashes --only-binary=:all: -r "$source_tree/requirements-action.lock"',
            '          "$peer/bin/python" -I -m pip install --isolated --no-index --no-deps --no-build-isolation "$source_tree"',
            '          "$peer/bin/python" -I tests/replay_symbiote.py --source-commit "$(git -C "$source_tree" rev-parse HEAD)"',
            '          "$peer/bin/python" -I -m unittest discover -s tools/agentbom -v',
        ]
        self.assertIn((checkout, replay), list(zip(steps, steps[1:])))

    def test_the_traceability_lane_runs_whole(self):
        self.assertEqual(job_parts(self.code, "traceability"), TRACEABILITY)

    def test_the_dependency_policy_job_runs_whole(self):
        self.assertEqual(job_parts(self.code, "deny"), DENY)

    def test_the_contract_digests_and_replays_run_whole(self):
        header, steps = job_parts(self.code, "contracts")
        self.assertEqual(header, CONTRACTS_HEADER)
        self.assertEqual(steps, CONTRACTS_GATES)

    def test_the_workflows_secrets_conformance_controller_and_reference_jobs_run_whole(self):
        self.assertEqual(job_parts(self.code, "workflows"), WORKFLOWS)
        self.assertEqual(job_parts(self.code, "secrets"), SECRETS)
        self.assertEqual(job_parts(self.code, "conformance"), CONFORMANCE)
        self.assertEqual(job_parts(self.code, "controller"), CONTROLLER)
        self.assertEqual(job_parts(self.code, "reference"), REFERENCE)
        pin_step = next(
            s
            for s in job_parts(self.code, "reference")[1]
            if s[0].strip() == "- name: Replay the shared tool-pin contract with the pinned verifier"
        )
        self.assertFalse(any("exit 0" in line for line in pin_step), pin_step)

    def test_no_cargo_configuration_changes_how_the_gates_build_or_run(self):
        # A tracked .cargo/config.toml could set `[target.<triple>] runner = "true"`, and `cargo
        # test` would pass without running a test binary; or a `rustc-wrapper` that drops
        # `-D warnings`. Cargo reads one from the directory it runs in and every parent.
        # Untracked files count too, so that a local run sees what a commit would add.
        listed = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=ROOT, capture_output=True, check=True,
        ).stdout.decode("utf-8").split("\0")
        configs = [path for path in listed if re.search(r"(^|/)\.cargo/config(\.toml)?$", path)]
        self.assertEqual(configs, [])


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

    def test_all_curl_location_downloads_enforce_https_redirects(self):
        # Every `curl` invocation following redirects (`--location` / `-L`) in
        # workflows and shell scripts must pin both `--proto '=https'` and
        # `--proto-redir '=https'` to prevent HTTPS-to-HTTP redirect downgrades.
        candidates = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
        candidates += sorted((ROOT / ".github" / "workflows").glob("*.yaml"))
        candidates += sorted((ROOT / "tools").rglob("*.sh"))
        checked = 0
        for path in candidates:
            joined = re.sub(r"\\\n\s*", " ", path.read_text(encoding="utf-8"))
            for lineno, line in enumerate(joined.splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                if not re.search(r"\bcurl\b", stripped):
                    continue
                if re.search(r"(?:^|\s)(?:--location(?:-trusted)?|-[A-Za-z]*L[A-Za-z]*)(?:\s|$)", stripped):
                    checked += 1
                    with self.subTest(file=str(path.relative_to(ROOT)), line=lineno):
                        self.assertIn("--proto '=https'", stripped)
                        self.assertIn("--proto-redir '=https'", stripped)
        self.assertGreater(checked, 0, "expected at least one curl --location invocation")


class HistoricalDetectorFixtures(unittest.TestCase):
    def test_github_test_values_are_limited_to_their_original_commits(self):
        config = tomllib.loads((ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
        rules = [rule for rule in config["rules"] if rule["id"] == "github-pat"]
        self.assertEqual(len(rules), 1)
        for fixture in rules[0]["allowlists"]:
            with self.subTest(fixture=fixture["description"]):
                self.assertEqual(fixture["condition"], "AND")
                self.assertEqual(len(fixture.get("commits", [])), 1)
                self.assertRegex(fixture["commits"][0], r"^[0-9a-f]{40}$")
                self.assertEqual(len(fixture["paths"]), 1)
                self.assertTrue(fixture["paths"][0].endswith(r"\.rs$"))
                self.assertEqual(fixture["regexTarget"], "secret")
                self.assertEqual(len(fixture["regexes"]), 1)
                self.assertRegex(fixture["regexes"][0], r"^\^ghp_[A-Za-z0-9]{36}\$$")


if __name__ == "__main__":
    unittest.main()

"""tools/ci/release_on_main.sh against a throwaway repository.

The release workflow has never run, so the rule it enforces is tested here, on
every Verified CI run: a release (a tag) on a commit that main does not contain
is refused with exit 1, a dispatched build of such a commit is only reported,
and anything the script cannot check ends with exit 2, never 0 or 1.
"""

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "release_on_main.sh"
WORKFLOW = pathlib.Path(__file__).resolve().parents[3] / ".github" / "workflows" / "slsa-provenance.yml"
NOWHERE = "0" * 40


def git(repo, *args):
    return subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@invalid", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    ).stdout.strip()


class ReleaseOnMain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("git") is None:
            raise RuntimeError("git is required for this test and is not on PATH")
        cls.tmp = tempfile.TemporaryDirectory(prefix="release-on-main-")
        cls.repo = pathlib.Path(cls.tmp.name)
        git(cls.repo, "init", "--quiet", "--initial-branch=main")
        git(cls.repo, "commit", "--quiet", "--allow-empty", "-m", "first")
        cls.first = git(cls.repo, "rev-parse", "HEAD")
        git(cls.repo, "commit", "--quiet", "--allow-empty", "-m", "second")
        cls.head = git(cls.repo, "rev-parse", "HEAD")
        # A side branch from the first commit: main does not contain its tip.
        git(cls.repo, "checkout", "--quiet", "-b", "side", cls.first)
        git(cls.repo, "commit", "--quiet", "--allow-empty", "-m", "off main")
        cls.side = git(cls.repo, "rev-parse", "HEAD")
        git(cls.repo, "checkout", "--quiet", "main")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_script(self, *args):
        result = subprocess.run(
            [str(SCRIPT), *args], cwd=self.repo, capture_output=True, text=True,
        )
        return result.returncode, result.stdout + result.stderr

    def test_the_script_is_executable_as_the_workflow_calls_it(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK), SCRIPT)

    def test_a_commit_on_main_passes_for_a_release_and_for_a_dispatch(self):
        for sha in (self.head, self.first):
            for is_tag in ("true", "false"):
                with self.subTest(sha=sha[:7], is_tag=is_tag):
                    code, out = self.run_script(sha, is_tag, "main")
                    self.assertEqual(code, 0, out)
                    self.assertIn("is on main", out)
                    self.assertNotIn("REFUSED", out)

    def test_a_release_on_a_commit_main_does_not_contain_is_refused(self):
        code, out = self.run_script(self.side, "true", "main")
        self.assertEqual(code, 1, out)
        self.assertIn("REFUSED", out)
        self.assertIn(self.side, out)
        self.assertIn("::error::", out)

    def test_a_dispatched_build_of_such_a_commit_is_reported_not_refused(self):
        code, out = self.run_script(self.side, "false", "main")
        self.assertEqual(code, 0, out)
        self.assertIn("would be refused", out)
        self.assertNotIn("REFUSED:", out)

    def test_the_default_main_ref_is_origin_main(self):
        # No origin/main in the throwaway repository: the check cannot run, and
        # that is exit 2, not a pass.
        code, out = self.run_script(self.side, "true")
        self.assertEqual(code, 2, out)
        self.assertIn("origin/main", out)

    def test_what_cannot_be_checked_is_exit_2_never_a_pass_or_a_refusal(self):
        cases = {
            "no arguments": (),
            "one argument": (self.head,),
            "four arguments": (self.head, "true", "main", "extra"),
            "short sha": (self.head[:7], "true", "main"),
            "upper-case sha": (self.head.upper(), "true", "main"),
            "not a sha": ("HEAD", "true", "main"),
            "unknown commit": (NOWHERE, "true", "main"),
            "is-tag not a boolean": (self.side, "yes", "main"),
            "is-tag TRUE": (self.side, "TRUE", "main"),
            "unknown main ref": (self.side, "true", "release"),
        }
        for name, args in cases.items():
            with self.subTest(case=name):
                code, out = self.run_script(*args)
                self.assertEqual(code, 2, out)
                self.assertIn("cannot run", out)
                self.assertNotIn("REFUSED", out)
                self.assertNotIn("is on", out)

    def test_an_argument_is_never_run_as_git_syntax(self):
        # A revision expression in place of a SHA is rejected before git sees it.
        for arg in ("main^", "side@{0}", "--all", "-h", f"{self.side};echo x"):
            with self.subTest(arg=arg):
                code, out = self.run_script(arg, "true", "main")
                self.assertEqual(code, 2, out)
                self.assertIn("not a 40-hex commit SHA", out)


def workflow_step(name):
    """The text of one step of the release workflow, from its `- name:` line
    to the next step's. A plain text search, so no YAML library is needed."""
    lines = WORKFLOW.read_text(encoding="utf-8").split("\n")
    header = f"      - name: {name}"
    starts = [i for i, line in enumerate(lines) if line == header]
    if len(starts) != 1:
        raise AssertionError(f"expected one step named {name!r} in {WORKFLOW}, found {len(starts)}")
    body = []
    for line in lines[starts[0] + 1:]:
        if line.startswith("      - ") or (line and not line.startswith("        ")):
            break
        body.append(line)
    return "\n".join(body)


class TheWorkflowCallsTheScript(unittest.TestCase):
    """The offline tests above prove the script; these pin the workflow's
    calls to it, which no test above runs. A change here is a change to the
    release path, and it must come with a change to this test."""

    def test_the_release_condition_step_passes_the_real_tag_flag(self):
        step = workflow_step("Release condition — the commit is on main")
        self.assertIn("IS_TAG: ${{ github.ref_type == 'tag' }}", step)
        calls = [line.strip() for line in step.splitlines() if "release_on_main.sh" in line]
        self.assertEqual(calls, ['tools/ci/release_on_main.sh "$GITHUB_SHA" "$IS_TAG"'])
        # The step runs on every run, and its failure fails the job.
        for weakening in ("\n        if:", "continue-on-error", "|| true", "set +e"):
            self.assertNotIn(weakening, "\n" + step, weakening)
        self.assertIn("set -euo pipefail", step)

    def test_the_drill_puts_an_off_main_commit_through_the_script_as_a_release(self):
        step = workflow_step("Drill — a release on a commit that is not on main is refused")
        self.assertIn('tools/ci/release_on_main.sh "$fake" true', step)
        self.assertIn('if [ "$status" != 1 ]; then', step)
        self.assertIn('grep -q "REFUSED"', step)
        for weakening in ("\n        if:", "continue-on-error", "set +e"):
            self.assertNotIn(weakening, "\n" + step, weakening)

    def test_the_condition_runs_before_anything_is_checked_or_verified(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        condition = text.index("      - name: Release condition — the commit is on main")
        for later in ("      - name: Install the pinned slsa-verifier", "      - name: Gate, first check"):
            self.assertLess(condition, text.index(later), later)


def code_lines(text):
    """Lines without blank lines and comment lines, read the way bash and the
    YAML parser read them: only a space or a tab may come before the `#`.
    str.strip() and str.splitlines() also count U+00A0 and the other Unicode
    spaces as blanks and break lines at U+2028, so a line that starts with one
    and then `#` is a comment to them and a command to bash.

    A `#` line that holds `${{` is kept. The runner expands expressions in a
    `run:` script before bash reads it, comments included, so
    `# ${{ fromJSON('"\\nexit 0"') }}` is a comment in the file and two lines,
    the second `exit 0`, in the script that runs."""
    return [
        line
        for line in text.split("\n")
        if line.strip(" \t") and (not line.lstrip(" \t").startswith("#") or "${{" in line)
    ]


CONDITION_STEP = [
    "        env:",
    "          IS_TAG: ${{ github.ref_type == 'tag' }}",
    "        run: |",
    "          set -euo pipefail",
    "          git fetch --no-tags --quiet origin main",
    '          tools/ci/release_on_main.sh "$GITHUB_SHA" "$IS_TAG"',
]

DRILL_STEP = [
    "        run: |",
    "          set -euo pipefail",
    "          fake=$(git -c user.name=drill -c user.email=drill@invalid"
    ' commit-tree "HEAD^{tree}" -p HEAD -m "drill: not on main")',
    "          status=0",
    '          tools/ci/release_on_main.sh "$fake" true >"$RUNNER_TEMP/condition.out" 2>&1 || status=$?',
    '          if [ "$status" != 1 ]; then',
    '            echo "::error::release_on_main.sh exited $status'
    ' for a release on off-main commit $fake; 1 was required"',
    '            cat "$RUNNER_TEMP/condition.out"; exit 1',
    "          fi",
    '          grep -q "REFUSED" "$RUNNER_TEMP/condition.out"',
    """          echo "refused as expected:"; sed 's/^/  /' "$RUNNER_TEMP/condition.out\"""",
    '          tools/ci/release_on_main.sh "$fake" false | tee "$RUNNER_TEMP/condition.out"',
    '          grep -q "would be refused" "$RUNNER_TEMP/condition.out"',
]

# The two steps the gate exists for. The slsa-verifier call is the only check of
# the signature and of the Rekor entry: `|| true`, `continue-on-error`, a dropped
# flag or another `if:` removes it, and release_gate.py reads the payload as data.
FIRST_CHECK_STEP = [
    "        if: github.ref_type == 'tag'",
    '        env:',
    '          TAG: ${{ github.ref_name }}',
    '          REPOSITORY: ${{ steps.pins.outputs.repository }}',
    '          BUILDER: ${{ steps.pins.outputs.builder }}',
    '        run: |',
    '          set -euo pipefail',
    '          "$RUNNER_TEMP/bin/slsa-verifier" verify-artifact "$RUNNER_TEMP/subject/$ARTIFACT" \\',
    '            --provenance-path "$RUNNER_TEMP/attestation/$PROVENANCE" \\',
    '            --source-uri "github.com/$REPOSITORY" \\',
    '            --source-tag "$TAG" \\',
    '            --builder-id "$BUILDER"',
]

SECOND_CHECK_STEP = [
    "        if: github.ref_type == 'tag'",
    '        env:',
    '          TAG: ${{ github.ref_name }}',
    '        run: |',
    '          set -euo pipefail',
    '          python3 -I tools/ci/release_gate.py \\',
    '            --provenance "$RUNNER_TEMP/attestation/$PROVENANCE" \\',
    '            --artifact "$RUNNER_TEMP/subject/$ARTIFACT" \\',
    '            --tag "$TAG"',
]

# The two steps that give the first check its verifier and its pins. Another
# download, a skipped hash or another repository or builder id here changes
# what the verifier checks without changing the step above.
INSTALL_VERIFIER_STEP = [
    '        run: tools/ci/fetch_slsa_verifier.sh "$RUNNER_TEMP/bin"',
]

PINS_STEP = [
    '        id: pins',
    '        run: |',
    '          set -euo pipefail',
    '          source tools/ci/release.lock',
    '          {',
    '            echo "repository=$RELEASE_SOURCE_REPOSITORY"',
    '            echo "builder=$RELEASE_BUILDER_ID"',
    '          } >> "$GITHUB_OUTPUT"',
]

# The checkout and the two downloads, the other steps before the checks.
CHECKOUT_STEP = [
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
    "        with:",
    "          persist-credentials: false",
    "          fetch-depth: 0",
]

FETCH_STEPS = [
    "      - name: Fetch the archive the attestation is about",
    "        uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131 # v7.0.0",
    "        with:",
    "          name: source.tar.gz",
    "          path: ${{ runner.temp }}/subject",
    "      - name: Fetch the signed attestation",
    "        uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131 # v7.0.0",
    "        with:",
    "          name: ${{ needs.provenance.outputs.provenance-name }}",
    "          path: ${{ runner.temp }}/attestation",
]

# Every step of the gate job, in order. A step added anywhere can write the
# runner's environment file for the steps after it, through a name built at run
# time that no text search finds, so the list is closed.
GATE_STEPS = [
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
    "      - name: Release condition — the commit is on main",
    "      - name: Drill — a release on a commit that is not on main is refused",
    "      - name: Fetch the archive the attestation is about",
    "      - name: Fetch the signed attestation",
    "      - name: Install the pinned slsa-verifier (SHA-256 checked before it runs)",
    "      - name: Read the pins",
    "      - name: Gate, first check — slsa-verifier (signature, Rekor, source, tag, builder)",
    "      - name: Gate, second check — every value in tools/ci/release.lock",
    "      - name: Drill — a dispatched build is not a release",
    "      - name: Drill — the wrong source is refused",
    "      - name: Drill — a tampered archive is refused",
    "      - name: Drill — a branch ref in the attestation is refused by the pinned-values check",
]

# What the workflow says before its jobs: its triggers, its default
# permissions and its concurrency.
WORKFLOW_HEADER = [
    "name: SLSA provenance",
    "on:",
    "  workflow_dispatch:",
    "  push:",
    "    tags: ['v*']",
    "permissions: {}",
    "concurrency:",
    "  group: slsa-provenance-${{ github.ref }}",
    "  cancel-in-progress: false",
    "jobs:",
]

# What the `gate` job says before its steps. A key here changes what every step
# does without changing a step: `if:` (the job is skipped, and a skipped job does
# not fail the run), `continue-on-error:`, `env:` (BASH_ENV, PATH, GIT_DIR),
# `container:`, `defaults:`, or wider `permissions:`.
GATE_JOB_HEADER = [
    '    name: Release gate (pinned source, tag and builder; wrong-source drill)',
    '    needs: [build, provenance]',
    '    runs-on: ubuntu-24.04',
    '    timeout-minutes: 10',
    '    permissions:',
    '      contents: read',
    '    env:',
    '      PROVENANCE: source.tar.gz.intoto.jsonl',
    '      ARTIFACT: source.tar.gz',
]


# The two jobs the gate's inputs come from: the archive that is hashed and
# signed (`git archive` of the checked-out commit, no `ref:`), and the
# permissions and inputs of the generator. A different ref, a wider permission or
# `upload-assets: true` changes what the attestation is about or lets the
# workflow publish, and the gate cannot see either.
BUILD_AND_PROVENANCE_JOBS = [
    '  build:',
    '    name: Archive the source and hash it',
    '    runs-on: ubuntu-24.04',
    '    timeout-minutes: 10',
    '    permissions:',
    '      contents: read',
    '    outputs:',
    '      hashes: ${{ steps.hash.outputs.hashes }}',
    '    steps:',
    '      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1',
    '        with:',
    '          persist-credentials: false',
    '      - name: Archive the source',
    '        run: git archive --format=tar.gz --output "$RUNNER_TEMP/source.tar.gz" HEAD',
    '      - name: Hash the archive',
    '        id: hash',
    '        run: |',
    '          set -euo pipefail',
    '          cd "$RUNNER_TEMP"',
    '          echo "hashes=$(sha256sum source.tar.gz | base64 -w0)" >> "$GITHUB_OUTPUT"',
    '      - name: Keep the archive for the gate',
    '        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2',
    '        with:',
    '          name: source.tar.gz',
    '          path: ${{ runner.temp }}/source.tar.gz',
    '          if-no-files-found: error',
    '          retention-days: 7',
    '  provenance:',
    '    name: Sign the provenance (pinned SLSA generic generator)',
    '    needs: [build]',
    '    permissions:',
    "      actions: read # the generator reads the build job's artifact",
    '      id-token: write # Sigstore keyless signing of the attestation',
    '      contents: read # the generator checks out nothing else',
    '    uses: slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v2.1.0 # zizmor: ignore[unpinned-uses]',
    '    with:',
    '      base64-subjects: ${{ needs.build.outputs.hashes }}',
    '      provenance-name: source.tar.gz.intoto.jsonl',
    '      upload-assets: false',
]


class TheReleaseStepsAreExactlyThese(unittest.TestCase):
    """The tests above pin single lines. An `exit 0` before the call, a
    reassigned IS_TAG or GITHUB_SHA, a shell `if` around the call or a
    `shell:` key keeps those lines and still skips the check, so the gate job
    is pinned whole, comments aside, up to its second check, and its steps by
    name and order after that. Change this text together with the steps."""

    def test_the_release_condition_step(self):
        step = workflow_step("Release condition — the commit is on main")
        self.assertEqual(code_lines(step), CONDITION_STEP)

    def test_the_drill(self):
        step = workflow_step("Drill — a release on a commit that is not on main is refused")
        self.assertEqual(code_lines(step), DRILL_STEP)

    def test_the_two_gate_checks(self):
        first = workflow_step("Gate, first check — slsa-verifier (signature, Rekor, source, tag, builder)")
        self.assertEqual(code_lines(first), FIRST_CHECK_STEP)
        second = workflow_step("Gate, second check — every value in tools/ci/release.lock")
        self.assertEqual(code_lines(second), SECOND_CHECK_STEP)

    def test_what_the_first_check_is_given(self):
        install = workflow_step("Install the pinned slsa-verifier (SHA-256 checked before it runs)")
        self.assertEqual(code_lines(install), INSTALL_VERIFIER_STEP)
        pins = workflow_step("Read the pins")
        self.assertEqual(code_lines(pins), PINS_STEP)

    def test_a_comment_that_holds_an_expression_is_code(self):
        # The runner expands it before bash runs the script.
        step = "          # ${{ fromJSON('\"\\nexit 0\"') }}\n          # a note\n          true"
        self.assertEqual(code_lines(step), ["          # ${{ fromJSON('\"\\nexit 0\"') }}", "          true"])

    def test_the_keys_of_the_workflow_and_of_the_gate_job(self):
        code = code_lines(WORKFLOW.read_text(encoding="utf-8"))
        top = [line.split(":", 1)[0] for line in code if not line.startswith(" ")]
        self.assertEqual(top, ["name", "on", "permissions", "concurrency", "jobs"])
        self.assertEqual(code[: code.index("jobs:") + 1], WORKFLOW_HEADER)
        job = []
        for line in code[code.index("  gate:") + 1:]:
            if not line.startswith("    "):
                break
            job.append(line)
        keys = [line.split(":", 1)[0].strip() for line in job if not line.startswith("     ")]
        self.assertEqual(keys, ["name", "needs", "runs-on", "timeout-minutes", "permissions", "env", "steps"])
        self.assertEqual(job[: job.index("    steps:")], GATE_JOB_HEADER)

    def test_the_gate_job_up_to_the_second_check_is_exactly_this(self):
        # The steps above, in this order, with nothing between them: the
        # release decision is made here. The drills after it are pinned by
        # name and order only, in the test below.
        code = code_lines(WORKFLOW.read_text(encoding="utf-8"))
        start = code.index("  gate:")
        end = code.index("      - name: Drill — a dispatched build is not a release")
        expected = (
            ["  gate:"] + GATE_JOB_HEADER + ["    steps:"] + CHECKOUT_STEP
            + ["      - name: Release condition — the commit is on main"] + CONDITION_STEP
            + ["      - name: Drill — a release on a commit that is not on main is refused"] + DRILL_STEP
            + FETCH_STEPS
            + ["      - name: Install the pinned slsa-verifier (SHA-256 checked before it runs)"] + INSTALL_VERIFIER_STEP
            + ["      - name: Read the pins"] + PINS_STEP
            + ["      - name: Gate, first check — slsa-verifier (signature, Rekor, source, tag, builder)"] + FIRST_CHECK_STEP
            + ["      - name: Gate, second check — every value in tools/ci/release.lock"] + SECOND_CHECK_STEP
        )
        self.assertEqual(code[start:end], expected)

    def test_no_step_of_the_gate_job_can_fail_and_pass(self):
        # The drills after the second check are pinned by name only, so these
        # three things are what no step may do: ignore its own failure, be
        # skipped by a condition the list below does not know, or ignore the
        # status of a command.
        code = code_lines(WORKFLOW.read_text(encoding="utf-8"))
        job = code[code.index("  gate:"):]
        self.assertEqual([line for line in job if "continue-on-error" in line], [])
        self.assertEqual(
            [line.strip() for line in job if line.strip().startswith("if:")],
            ["if: github.ref_type == 'tag'", "if: github.ref_type == 'tag'", "if: github.ref_type != 'tag'"],
        )
        self.assertEqual([line for line in job if "|| true" in line or "|| :" in line], [])

    def test_the_steps_of_the_gate_job(self):
        lines = WORKFLOW.read_text(encoding="utf-8").split("\n")
        start = lines.index("  gate:")
        job = []
        for line in lines[start + 1:]:
            if line and not line.startswith("    "):
                break
            job.append(line)
        # Any line at a step's indentation that starts with `-` is a step,
        # whatever follows the dash.
        self.assertEqual([line for line in job if line.startswith("      -")], GATE_STEPS)

    def test_the_build_and_provenance_jobs_are_exactly_this(self):
        code = code_lines(WORKFLOW.read_text(encoding="utf-8"))
        self.assertEqual(code[code.index("  build:"):code.index("  gate:")], BUILD_AND_PROVENANCE_JOBS)

    def test_nothing_in_the_workflow_can_publish_or_write_to_the_repository(self):
        # The header says the workflow does not publish a release. With
        # `upload-assets: true` and `contents: write` on the generator's job it
        # would attach the attestation to one, and `contents: write` on any job
        # is a token that can push. The only write the workflow needs is the
        # OIDC token the generator signs with.
        code = code_lines(WORKFLOW.read_text(encoding="utf-8"))
        grants = [re.sub(r"\s*#.*$", "", line).strip() for line in code if re.search(r":\s*write\b", line)]
        self.assertEqual(grants, ["id-token: write"])
        self.assertIn("      upload-assets: false", code)
        self.assertNotIn("      upload-assets: true", code)

    def test_no_defaults_block_can_change_their_shell(self):
        # `defaults: run: shell:` at the workflow or job level changes how
        # both steps run without changing their text.
        lines = code_lines(WORKFLOW.read_text(encoding="utf-8"))
        keys = [line.split(":", 1)[0].strip().strip("'\"") for line in lines]
        self.assertNotIn("defaults", keys)


class NothingBeforeTheConditionCanChangeWhatItRuns(unittest.TestCase):
    """release_on_main.sh calls git by name. A step that writes GITHUB_PATH
    puts another git first on PATH for every later step, and GITHUB_ENV can
    set variables such as BASH_ENV or GIT_DIR. Neither is written anywhere in
    the release path, and in the gate job only the pinned checkout runs
    before the condition."""

    RELEASE_PATH = (
        WORKFLOW,
        SCRIPT,
        SCRIPT.parent / "fetch_slsa_verifier.sh",
        SCRIPT.parent / "release_gate.py",
        # Both locks are `source`d by the release path, so they run as shell.
        SCRIPT.parent / "release.lock",
        SCRIPT.parent / "slsa-verifier.lock",
    )

    def test_no_file_of_the_release_path_writes_the_runner_path_or_environment(self):
        for path in self.RELEASE_PATH:
            text = path.read_text(encoding="utf-8")
            for name in ("GITHUB_PATH", "GITHUB_ENV"):
                with self.subTest(file=path.name, name=name):
                    self.assertNotIn(name, text)

    def test_the_sourced_locks_are_assignments_only(self):
        # Both locks are `source`d. Each line is a comment, a blank line, or a
        # pinned name set to a value bash cannot expand or split, so the files
        # run no command and set nothing else (release_gate.read_lock refuses
        # the same lines in release.lock).
        line_re = re.compile(r"([A-Z][A-Z0-9_]*)=([A-Za-z0-9._/:@+=-]+)")
        names = {
            "release.lock": {
                "RELEASE_SOURCE_REPOSITORY", "RELEASE_SOURCE_REPOSITORY_ID", "RELEASE_SOURCE_OWNER_ID",
                "RELEASE_ENTRY_POINT", "RELEASE_BUILDER_ID", "RELEASE_BUILD_TYPE", "RELEASE_SUBJECT_NAME",
            },
            "slsa-verifier.lock": {"SLSA_VERIFIER_VERSION", "SLSA_VERIFIER_ASSET", "SLSA_VERIFIER_SHA256"},
        }
        for file, expected in names.items():
            seen = []
            for line in (SCRIPT.parent / file).read_bytes().decode("utf-8").split("\n"):
                line = line.strip(" \t")
                if not line or line.startswith("#"):
                    continue
                match = line_re.fullmatch(line)
                with self.subTest(file=file, line=line):
                    self.assertIsNotNone(match)
                seen.append(match.group(1) if match else line)
            with self.subTest(file=file):
                self.assertEqual(sorted(seen), sorted(expected))

    def test_the_release_path_holds_only_characters_a_reader_can_see(self):
        # Printable ASCII, a tab, a line feed and the em dash of the step names.
        # U+00A0 and the other Unicode spaces look like a space in a diff, and a
        # carriage return is a line break to YAML and not to bash. Read as bytes
        # so that no newline translation hides one.
        for path in self.RELEASE_PATH:
            text = path.read_bytes().decode("utf-8")
            odd = sorted({c for c in text if not (c in "\n\t" or " " <= c <= "~" or c == "\u2014")})
            with self.subTest(file=path.name):
                self.assertEqual([hex(ord(c)) for c in odd], [])

    def test_in_the_gate_job_only_checkout_runs_before_the_condition(self):
        lines = WORKFLOW.read_text(encoding="utf-8").split("\n")
        start = lines.index("  gate:")
        job = []
        for line in lines[start + 1:]:
            if line and not line.startswith("    "):
                break
            job.append(line)
        # `-` alone on a line, with the step on the lines below, is a step too.
        steps = [line for line in job if re.match(r"      -([ \t]|$)", line)]
        self.assertGreaterEqual(len(steps), 2, steps)
        self.assertTrue(
            steps[0].startswith("      - uses: actions/checkout@") and "# v" in steps[0],
            steps[0],
        )
        self.assertEqual(steps[1], "      - name: Release condition — the commit is on main")


if __name__ == "__main__":
    unittest.main()

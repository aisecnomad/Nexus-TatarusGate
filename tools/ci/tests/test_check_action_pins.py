"""Unit tests for check_action_pins.py. Run: python3 -m unittest discover -s tools/ci/tests

Standard library only, like the checker. PyYAML, where the interpreter has it,
is used as a reference parser by the differential tests at the end of the file;
where it is absent those tests replay its recorded verdicts instead.
"""

import contextlib
import hashlib
import io
import json
import os
import random
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_action_pins as cap  # noqa: E402

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
REPOSITORY = Path(__file__).resolve().parents[3]


def write_workflow(root: Path, body: str, name: str = "ci.yml") -> Path:
    directory = root / ".github" / "workflows"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(body, encoding="utf-8")
    return path


class CheckActionPins(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pins-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def check(self, body: str, name: str = "ci.yml"):
        path = write_workflow(self.root, body, name=name)
        return cap.check_file(path)

    def test_clean_workflow_passes(self):
        errors, warnings = self.check(
            "name: ok\non: [push]\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7.0.1\n        with:\n          persist-credentials: false\n"
            f"      - uses: actions/setup-python@{SHA} # v7.1.0\n"
        )
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])

    def test_tag_pin_is_an_error(self):
        errors, _ = self.check(
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v7\n        with:\n          persist-credentials: false\n"
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("not a 40-hex commit SHA", errors[0])

    def test_slsa_builder_is_called_by_release_tag_only(self):
        builder = "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml"
        head = "permissions: {}\njobs:\n  a:\n"
        errors, warnings = self.check(f"{head}    uses: {builder}@v2.1.0\n")
        self.assertEqual((errors, warnings), ([], []))
        # A SHA, a branch, a short tag, and a tag with anything after it.
        for bad in (SHA, "main", "v2", "v2.1", "v2.1.0x", "v2.1.0-rc1", "v2.1.0.1"):
            with self.subTest(ref=bad):
                errors, _ = self.check(f"{head}    uses: {builder}@{bad}\n")
                self.assertEqual(len(errors), 1, errors)
                self.assertIn("must be called by its release tag", errors[0])
        # The exception is for the builders only, not the rest of that repository.
        errors, _ = self.check(f"{head}    steps:\n      - uses: slsa-framework/slsa-github-generator/actions/generator/generic/create-base64-subjects-from-file@v2.1.0\n")
        self.assertEqual(len(errors), 1)
        self.assertIn("not a 40-hex commit SHA", errors[0])
        # And for the slsa-framework owner only: a fork of the builder is an
        # ordinary action, so it needs a SHA like any other.
        for fork in ("someone-else/slsa-github-generator", "slsa-framework-fork/slsa-github-generator"):
            with self.subTest(owner=fork):
                errors, _ = self.check(f"{head}    uses: {fork}/.github/workflows/generator_generic_slsa3.yml@v2.1.0\n")
                self.assertEqual(len(errors), 1, errors)
                self.assertIn("not a 40-hex commit SHA", errors[0])

    def test_missing_version_is_an_error(self):
        errors, _ = self.check("permissions: {}\njobs:\n  a:\n    steps:\n      - uses: some/action\n")
        self.assertTrue(any("has no version" in e for e in errors))

    def test_missing_permissions_is_an_error(self):
        errors, _ = self.check(f"jobs:\n  a:\n    steps:\n      - uses: some/action@{SHA} # v1\n")
        self.assertTrue(any("permissions" in e for e in errors))

    def test_checkout_without_persist_false_is_an_error(self):
        errors, _ = self.check(
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@{SHA} # v7.0.1\n"
            f"      - uses: other/thing@{SHA} # v1\n        with:\n          persist-credentials: false\n"
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("persist-credentials", errors[0])

    def test_persist_false_before_uses_in_same_step_is_accepted(self):
        errors, _ = self.check(
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - name: get\n        with:\n          persist-credentials: false\n        uses: actions/checkout@{SHA} # v7.0.1\n"
        )
        self.assertEqual(errors, [])

    def test_missing_tag_comment_is_only_a_warning(self):
        errors, warnings = self.check(
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: actions/setup-go@{SHA}\n"
        )
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)

    def test_docker_image_needs_digest(self):
        errors, _ = self.check(
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: docker://alpine:3.20\n"
            "      - uses: docker://alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000\n"
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("docker image", errors[0])

    def test_local_action_is_exempt(self):
        errors, warnings = self.check("permissions: {}\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/local\n")
        self.assertEqual((errors, warnings), ([], []))

    def test_main_reports_nonzero_on_error(self):
        write_workflow(self.root, "jobs:\n  a:\n    steps:\n      - uses: a/b@main\n")
        self.assertEqual(cap.main(["check", str(self.root)]), 1)

    def test_main_reports_zero_when_no_workflows(self):
        self.assertEqual(cap.main(["check", str(self.root)]), 0)

    def test_flow_style_uses_unpinned_and_checkout_are_caught(self):
        errors, _ = self.check(
            "permissions: {}\njobs:\n  a:\n    steps:\n      - { uses: actions/checkout@main }\n"
        )
        self.assertTrue(any("not a 40-hex commit SHA" in e for e in errors), errors)
        self.assertTrue(any("persist-credentials" in e for e in errors), errors)

    def test_flow_style_checkout_with_inline_persist_false_passes(self):
        errors, _ = self.check(
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - {{ uses: actions/checkout@{SHA}, with: {{ persist-credentials: false }} }}\n"
        )
        self.assertEqual(errors, [])

    def test_write_all_and_unallowlisted_write_permissions_rejected(self):
        errors, _ = self.check("permissions: write-all\njobs:\n  a:\n    steps: []\n")
        self.assertTrue(any("write-all" in e for e in errors), errors)

        errors, _ = self.check(
            "permissions:\n  contents: write\njobs:\n  a:\n    steps: []\n"
        )
        self.assertTrue(any("unallowlisted write permission" in e for e in errors), errors)

        errors, _ = self.check(
            "permissions:\n  contents: read\njobs:\n  rogue:\n    permissions:\n      contents: write\n    steps: []\n"
        )
        self.assertTrue(any("unallowlisted write permission" in e for e in errors), errors)

    def test_pull_request_target_rejected(self):
        for body in (
            "on:\n  pull_request_target:\npermissions: {}\njobs:\n  a:\n    steps: []\n",
            "on: [push, pull_request_target]\npermissions: {}\njobs:\n  a:\n    steps: []\n",
        ):
            errors, _ = self.check(body)
            self.assertTrue(any("pull_request_target" in e for e in errors), errors)

    def test_malformed_docker_digest_rejected(self):
        errors, _ = self.check(
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: docker://alpine@sha256:deadbeef\n"
        )
        self.assertTrue(any("docker image" in e for e in errors), errors)

    def test_commented_persist_credentials_does_not_satisfy_checkout(self):
        errors, _ = self.check(
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@{SHA} # persist-credentials: false\n"
        )
        self.assertTrue(any("persist-credentials" in e for e in errors), errors)

    def test_preceding_checkout_persist_false_does_not_satisfy_next_checkout_step(self):
        errors, _ = self.check(
            "permissions: {}\njobs:\n  a:\n    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7.0.1\n        with:\n          persist-credentials: false\n"
            f"      - uses: actions/checkout@{SHA} # v7.0.1\n        with:\n          path: .ci/peer\n"
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(":8: actions/checkout without `persist-credentials: false`", errors[0])

    def test_sequence_block_scalar_name_does_not_mask_sibling_uses(self):
        errors, _ = self.check(
            "permissions: {}\njobs:\n  a:\n    steps:\n"
            "      - name: |\n          multiline step title\n"
            "        uses: actions/checkout@main\n"
        )
        self.assertTrue(any("not a 40-hex commit SHA" in e for e in errors), errors)
        self.assertTrue(any("persist-credentials" in e for e in errors), errors)

    def test_nonstandard_indent_and_quoted_permissions_are_enforced(self):
        errors, _ = self.check(
            'permissions: {}\n"jobs":\n    rogue:\n        "permissions":\n            "contents": "write"\n        steps: []\n'
        )
        self.assertTrue(any("unallowlisted write permission" in e for e in errors), errors)

        errors, _ = self.check(
            'permissions: "write-all"\njobs:\n  a:\n    steps: []\n'
        )
        self.assertTrue(any("write-all" in e for e in errors), errors)

    def test_quoted_on_and_workflow_run_triggers_are_rejected(self):
        for body, expected in (
            ('"on":\n  pull_request_target:\npermissions: {}\njobs:\n  a:\n    steps: []\n', "pull_request_target"),
            ("'on': [workflow_run]\npermissions: {}\njobs:\n  a:\n    steps: []\n", "workflow_run"),
            ("on:\n  workflow_run:\n    workflows: [CI]\npermissions: {}\njobs:\n  a:\n    steps: []\n", "workflow_run"),
        ):
            errors, _ = self.check(body)
            self.assertTrue(any(expected in e for e in errors), (expected, errors))

    def test_multiline_or_folded_uses_is_rejected(self):
        for body in (
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses:\n          actions/checkout@main\n",
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: >-\n          actions/checkout@main\n",
        ):
            errors, _ = self.check(body)
            self.assertTrue(any("multiline or empty `uses:` is forbidden" in e for e in errors), errors)

    def test_flow_mapped_job_permissions_unpinned_uses_and_checkout_are_caught(self):
        body = (
            "permissions: {}\n"
            "jobs:\n"
            "  evil: {runs-on: ubuntu-latest, permissions: {contents: write, id-token: write}, "
            "steps: [{uses: actions/checkout@main}]}\n"
        )
        errors, _ = self.check(body)
        self.assertTrue(any("unallowlisted write permission `contents: write` in job `evil`" in e for e in errors), errors)
        self.assertTrue(any("unallowlisted write permission `id-token: write` in job `evil`" in e for e in errors), errors)
        self.assertTrue(any("not a 40-hex commit SHA" in e for e in errors), errors)
        self.assertTrue(any("persist-credentials" in e for e in errors), errors)

    def test_flow_mapped_step_sibling_cannot_satisfy_checkout_persist_credentials(self):
        body = (
            "permissions: {}\n"
            "jobs:\n"
            "  a:\n"
            "    steps: [\n"
            f"      {{ uses: actions/setup-go@{SHA}, with: {{ persist-credentials: false }} }},\n"
            f"      {{ uses: actions/checkout@{SHA} }}\n"
            "    ]\n"
        )
        errors, _ = self.check(body)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("actions/checkout without `persist-credentials: false`", errors[0])

    def test_escaped_double_quoted_keys_and_scalars_are_rejected(self):
        body = (
            "permissions: {}\n"
            '"on":\n'
            '  "pull_request_\\x74arget": {}\n'
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            '      - "\\x75ses": actions/checkout@main\n'
        )
        errors, _ = self.check(body)
        self.assertTrue(any("escaped double-quoted YAML mapping key" in e and "\\x74arget" in e for e in errors), errors)
        self.assertTrue(any("escaped double-quoted YAML mapping key" in e and "\\x75ses" in e for e in errors), errors)
        self.assertTrue(any("pull_request_target" in e for e in errors), errors)
        self.assertTrue(any("not a 40-hex commit SHA" in e for e in errors), errors)
        self.assertTrue(any("persist-credentials" in e for e in errors), errors)

    def test_yaml_anchors_and_aliases_are_rejected(self):
        body = (
            "permissions: {}\n"
            "env:\n"
            "  T: &t pull_request_target\n"
            "on: *t\n"
            "jobs:\n"
            "  a:\n"
            "    steps: []\n"
        )
        errors, _ = self.check(body)
        self.assertTrue(any("anchor or alias `&t`" in e for e in errors), errors)
        self.assertTrue(any("anchor or alias `*t`" in e for e in errors), errors)

    def test_multiline_flow_job_and_top_level_permissions_are_enforced(self):
        unallowlisted_job = (
            "permissions: {}\n"
            "jobs:\n"
            "  evil:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions: {\n"
            "      contents: write,\n"
            "      id-token: write\n"
            "    }\n"
            "    steps: []\n"
        )
        errors, _ = self.check(unallowlisted_job)
        self.assertTrue(
            any("unallowlisted write permission `contents: write` in job `evil`" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("unallowlisted write permission `id-token: write` in job `evil`" in e for e in errors),
            errors,
        )

        # Allowlisted job in slsa-provenance.yml using multiline flow permissions passes.
        allowlisted_job = (
            "permissions: {}\n"
            "jobs:\n"
            "  provenance:\n"
            "    permissions: {\n"
            "      contents: write,\n"
            "      id-token: write\n"
            "    }\n"
            "    steps: []\n"
        )
        errors_allowed, _ = self.check(allowlisted_job, name="slsa-provenance.yml")
        self.assertEqual(errors_allowed, [])

        # Top-level multiline flow write permission is still refused.
        top_level = (
            "permissions: {\n"
            "  contents: write\n"
            "}\n"
            "jobs:\n"
            "  a:\n"
            "    steps: []\n"
        )
        errors_top, _ = self.check(top_level)
        self.assertTrue(
            any("unallowlisted write permission `contents: write` in top-level" in e for e in errors_top),
            errors_top,
        )

    def test_duplicate_permission_keys_cannot_mask_write_scope(self):
        flow_dup = (
            "permissions: { contents: write, contents: read }\n"
            "jobs:\n"
            "  a:\n"
            "    steps: []\n"
        )
        errors_flow, _ = self.check(flow_dup)
        self.assertTrue(
            any("unallowlisted write permission `contents: write` in top-level" in e for e in errors_flow),
            errors_flow,
        )
        self.assertTrue(any("duplicate permission scope `contents`" in e for e in errors_flow), errors_flow)

        block_dup = (
            "permissions:\n"
            "  contents: write\n"
            "  contents: read\n"
            "jobs:\n"
            "  a:\n"
            "    steps: []\n"
        )
        errors_block, _ = self.check(block_dup)
        self.assertTrue(
            any("unallowlisted write permission `contents: write` in top-level" in e for e in errors_block),
            errors_block,
        )
        self.assertTrue(any("duplicate permission scope `contents`" in e for e in errors_block), errors_block)

    def test_anchors_and_aliases_inside_multiline_flow_collections_are_rejected(self):
        body = (
            "permissions: {}\n"
            "env: {\n"
            "  A: &a pull_request_target,\n"
            "  B: *a\n"
            "}\n"
            "jobs:\n"
            "  a:\n"
            "    steps: []\n"
        )
        errors, _ = self.check(body)
        self.assertTrue(any("anchor or alias `&a`" in e for e in errors), errors)
        self.assertTrue(any("anchor or alias `*a`" in e for e in errors), errors)

    def test_tagged_or_trailing_token_uses_entries_fail_closed(self):
        for body in (
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: !!str actions/checkout@main\n",
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@main extra\n",
            "permissions: {}\njobs:\n  a:\n    steps:\n      - !!str uses: actions/checkout@main\n",
        ):
            with self.subTest(body=body):
                errors, _ = self.check(body)
                self.assertTrue(
                    any("malformed or tagged `uses:`" in e for e in errors),
                    errors,
                )

    def test_explicit_complex_mapping_key_is_rejected(self):
        body = (
            "? on\n"
            ": pull_request_target\n"
            "permissions: {}\n"
            "jobs:\n"
            "  a:\n"
            "    steps: []\n"
        )
        errors, _ = self.check(body)
        self.assertTrue(any("complex mapping key `?`" in e for e in errors), errors)

    def test_step_name_containing_persist_credentials_false_does_not_satisfy_checkout(self):
        body = (
            "permissions: {}\n"
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            '      - name: "persist-credentials: false"\n'
            f"        uses: actions/checkout@{SHA} # v7.0.1\n"
        )
        errors, _ = self.check(body)
        self.assertTrue(any("persist-credentials" in e for e in errors), errors)


# The parser-differential bypass, byte for byte. A double-quoted scalar is left
# open on the `name:` line, so a YAML parser reads `abc x: | ` as one string
# and everything after it as ordinary structure: a job-level `contents: write`
# and two unpinned actions. A line scanner reads `x: |` as a block scalar
# header and skips the rest of the file as its text.
CRAFTED_BYPASS = (
    "name: CI\n"
    "on: push\n"
    "permissions:\n"
    "  contents: read\n"
    "jobs:\n"
    "  build:\n"
    '    name: "abc\n'
    "x: |\n"
    '    "\n'
    "    runs-on: ubuntu-24.04\n"
    "    permissions:\n"
    "      contents: write\n"
    "    steps:\n"
    "      - uses: evil/action@v1\n"
    "      - uses: actions/checkout@v4\n"
)

# The same document with the scalar written plainly.
CRAFTED_CONTROL = (
    "name: CI\n"
    "on: push\n"
    "permissions:\n"
    "  contents: read\n"
    "jobs:\n"
    "  build:\n"
    "    name: plain\n"
    "    runs-on: ubuntu-24.04\n"
    "    permissions:\n"
    "      contents: write\n"
    "    steps:\n"
    "      - uses: evil/action@v1\n"
    "      - uses: actions/checkout@v4\n"
)


class WorkflowCase(unittest.TestCase):
    """A scratch repository; `check` takes text or raw bytes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pins-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, body, name: str = "ci.yml") -> Path:
        directory = self.root / ".github" / "workflows"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / name
        path.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
        return path

    def check(self, body, name: str = "ci.yml"):
        return cap.check_file(self.write(body, name))

    def messages(self, body, name: str = "ci.yml") -> list[str]:
        """The distinct errors, in order, without their `path:line: ` prefix.

        Distinct, because the line scanner says a few things twice in the same
        words (a forbidden trigger in a flow sequence on line 1, for one).
        """
        return list(dict.fromkeys(error.split(": ", 1)[1] for error in self.check(body, name)[0]))

    def main(self) -> tuple[int, str]:
        """Run the checker's `main` on the scratch repository: exit status and output."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = cap.main(["check", str(self.root)])
        return status, out.getvalue()

    def assertRefused(self, body, needle: str) -> list[str]:
        """The file is outside the strict subset, and the refusal names the construct."""
        messages = self.messages(body)
        self.assertTrue(
            any(m.startswith("unsupported YAML construct: ") and needle in m for m in messages),
            (needle, messages),
        )
        return messages


class ParserDifferentialBypass(WorkflowCase):
    def test_control_gets_its_four_errors(self):
        self.assertEqual(
            self.messages(CRAFTED_CONTROL),
            [
                "unallowlisted write permission `contents: write` in job `build`",
                "`evil/action` is pinned to `v1`, not a 40-hex commit SHA",
                "`actions/checkout` is pinned to `v4`, not a 40-hex commit SHA",
                "actions/checkout without `persist-credentials: false`",
            ],
        )

    def test_crafted_multiline_quoted_scalar_is_not_a_pass(self):
        errors, _ = self.check(CRAFTED_BYPASS)
        self.assertNotEqual(errors, [], "the crafted workflow hid three violations and passed")
        self.assertIn(":7: unsupported YAML construct: a double-quoted scalar that is not closed", errors[0])
        status, output = self.main()
        self.assertEqual(status, 1)
        self.assertIn("checked 1 workflow file(s): 1 error(s), 0 warning(s)", output)


HEAD = "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-24.04\n"
STEPS = HEAD + "    steps:\n"
UNPINNED = "`evil/action` is pinned to `v1`, not a 40-hex commit SHA"
JOB_WRITE = "unallowlisted write permission `contents: write` in job `a`"


class StrictSubset(WorkflowCase):
    """One adversarial case per YAML construct: evaluated exactly, or refused. Never passed."""

    def test_multiline_double_quoted_scalar_is_refused(self):
        closed_late = "a double-quoted scalar that is not closed on its own line"
        self.assertRefused(CRAFTED_BYPASS, closed_late)
        self.assertRefused(
            STEPS + '      - name: "a\n        run: |\n          "\n        uses: evil/action@v1\n', closed_late
        )
        # A `\` at the end of the line continues the scalar on the next one.
        self.assertRefused(
            STEPS + '      - name: "a\\\n          b"\n        uses: evil/action@v1\n',
            "a `\\` at the end of a line inside a double-quoted scalar",
        )
        # An escaped quote does not close it.
        self.assertRefused(HEAD + '    name: "a\\"\nx: |\n    "\n    permissions:\n      contents: write\n', closed_late)

    def test_multiline_single_quoted_scalar_is_refused(self):
        closed_late = "a single-quoted scalar that is not closed on its own line"
        self.assertRefused(HEAD + "    name: 'abc\nx: |\n    '\n    permissions:\n      contents: write\n", closed_late)
        # `''` is an escaped quote, so this one is still open at the end of its line.
        self.assertRefused(HEAD + "    name: 'a''\nx: |\n    '\n    permissions:\n      contents: write\n", closed_late)

    def test_plain_multiline_scalar_is_refused(self):
        self.assertRefused(STEPS + "      - uses:\n          evil/action@v1\n", "a plain scalar continued on a second line")
        self.assertRefused(HEAD + "    permissions:\n      contents:\n        write\n", "a plain scalar continued on a second line")
        self.assertRefused("on: push\npermissions:\n  write-all\njobs:\n  a:\n    steps: []\n", "a plain scalar continued on a second line")
        self.assertRefused(HEAD + "    name: a\n      b\n    permissions:\n      contents: write\n", "a line indented to column 6")
        self.assertRefused(STEPS + "      - a\n        b\n", "after a sequence entry at column 6")
        self.assertRefused(STEPS + "      - name: a b: c\n", "`: ` inside a plain scalar")

    def test_block_scalars_hide_nothing_after_them(self):
        for header in ("|", "|-", "|+", ">", ">-", ">+", "| # note"):
            with self.subTest(header=header):
                body = STEPS + f"      - run: {header}\n          echo one\n\n          echo two\n"
                self.assertEqual(self.messages(body + "        name: after\n"), [])
                # The key after the scalar is at the key's column: a key, not text.
                self.assertEqual(self.messages(body + "        uses: evil/action@v1\n"), [UNPINNED])
                self.assertEqual(
                    self.messages(body + "    permissions:\n      contents: write\n"), [JOB_WRITE]
                )
        # What is inside the scalar is text, whatever it looks like.
        text = STEPS + "      - run: |\n          uses: evil/action@v1\n          permissions: write-all\n          # a comment\n"
        self.assertEqual(self.messages(text), [])
        # An empty block scalar: the next line is the next key.
        self.assertEqual(self.messages(STEPS + "      - run: |\n        uses: evil/action@v1\n"), [UNPINNED])
        # A tab inside the text is text.
        self.assertEqual(self.messages(STEPS + "      - run: |\n          printf 'a\tb'\n"), [])

    def test_block_scalar_forms_that_parsers_disagree_on_are_refused(self):
        indicator = "a block scalar with an explicit indentation indicator"
        for header in ("|2", ">1-", "|-2", "|+1", ">9"):
            with self.subTest(header=header):
                self.assertRefused(STEPS + f"      - run: {header}\n          echo\n        uses: evil/action@v1\n", indicator)
        self.assertRefused(STEPS + "      - run: |x\n          echo\n", "an unsupported block scalar header")
        self.assertRefused(
            STEPS + "      - run: |\n" + " " * 20 + "\n          echo\n", "leading blank line holds more spaces"
        )
        self.assertRefused(
            STEPS + "      - run: |\n            echo\n          uses: evil/action@v1\n",
            "indented less than the scalar's first line and more than its key",
        )
        self.assertRefused(STEPS + "      - run: |\n          echo\n\t  uses: evil/action@v1\n", "a tab before the first non-space character")
        self.assertRefused(STEPS + "      - |\n        text\n", "a block scalar as a sequence entry")

    def test_block_scalar_is_never_a_security_relevant_value(self):
        self.assertEqual(
            self.messages(STEPS + "      - uses: |\n          evil/action@v1\n"),
            ["multiline or empty `uses:` is forbidden; place `uses: owner/repo@<40-hex-sha>` on one line"],
        )
        self.assertIn(
            "invalid permission level for `contents` (not a one-line scalar)",
            self.messages(HEAD + "    permissions:\n      contents: >-\n        write\n"),
        )
        self.assertIn(
            "unrecognized `permissions:` specification `write-all`",
            self.messages("on: push\npermissions: |-\n  write-all\njobs: {}\n"),
        )
        messages = self.messages("on: |\n  pull_request_target\npermissions: {}\njobs: {}\n")
        self.assertIn("`pull_request_target` workflow trigger is forbidden", messages)
        self.assertIn("a block scalar under `on:` is not a trigger this checker can read", messages)
        checkout = STEPS + f"      - uses: actions/checkout@{SHA} # v7.0.1\n        with:\n          persist-credentials: |\n            false\n"
        self.assertEqual(self.messages(checkout), ["actions/checkout without `persist-credentials: false`"])

    def test_flow_collections_are_evaluated(self):
        self.assertEqual(self.messages(STEPS + "      - { uses: evil/action@v1 }\n"), [UNPINNED])
        self.assertEqual(self.messages(STEPS + '      - { "uses": evil/action@v1 }\n'), [UNPINNED])
        self.assertEqual(self.messages(HEAD + "    steps: [{uses: evil/action@v1}]\n"), [UNPINNED])
        multiline = (
            HEAD
            + "    permissions: {\n      contents: write # a comment\n    }\n"
            + "    steps: [\n      # a comment line\n\n      { uses: evil/action@v1 },\n"
            + f"      {{ 'uses': actions/checkout@{SHA}, with: {{ persist-credentials: 'false' }} }} # v7.0.1\n    ]\n"
        )
        self.assertEqual(self.messages(multiline), [JOB_WRITE, UNPINNED])
        self.assertEqual(
            self.messages("on: [push, 'workflow_run']\npermissions: { contents: write }\njobs: {}\n"),
            ["`workflow_run` workflow trigger is forbidden", "unallowlisted write permission `contents: write` in top-level"],
        )
        self.assertEqual(
            self.messages("on: push\npermissions: {}\njobs: { a: { permissions: { contents: write }, steps: [] } }\n"),
            [JOB_WRITE],
        )

    def test_flow_forms_outside_the_subset_are_refused(self):
        self.assertRefused(STEPS + "      - { uses: evil/action@v1\n", "a flow collection (`[` or `{`) that is never closed")
        # `[a: b]` is a one-pair mapping inside a sequence.
        self.assertRefused(HEAD + "    steps: [ uses: evil/action@v1 ]\n", "where a flow collection needs `,` or `]`")
        # A plain scalar may fold over a line break inside a flow collection.
        self.assertRefused(HEAD + "    steps: [ { uses: evil/action@v1,\n      name: a\n      b } ]\n", "a scalar continued on a second line")
        self.assertRefused(HEAD + "    steps: [ { uses: evil/action@v1 }, ]\n", "a trailing comma or an empty entry")
        self.assertRefused(HEAD + "    steps: [ { uses: evil/action@v1 },, ]\n", "a trailing comma or an empty entry")
        self.assertRefused(HEAD + "    steps: [ { uses: evil/action@v1, with: { x: ${{ a }} } } ]\n", "where a flow collection needs `,` or `}`")
        self.assertRefused(HEAD + "    steps: [\n  { uses: evil/action@v1 }\n    ]\n", "not indented deeper than the key")
        self.assertRefused(HEAD + "    steps: [ { uses } ]\n", "where a flow mapping needs `key: value`")
        self.assertRefused(HEAD + '    steps: [ {"uses":evil/action@v1} ]\n', "where a flow mapping needs `key: value`")
        self.assertRefused(HEAD + "    steps: [ { uses:\n      evil/action@v1 } ]\n", "where a flow mapping needs `key: value`")
        self.assertRefused(HEAD + "    steps: [ { ? uses : evil/action@v1 } ]\n", "where a flow mapping needs `key: value`")
        self.assertRefused(HEAD + "    steps: [ { uses: evil/action@v1 }\n      , { uses: evil/action@v1 } ]\n", "a line break before a comma")
        self.assertRefused(HEAD + "    steps: [ { uses: evil/action@v1 } ] x\n", "after a complete value on the same line")
        self.assertRefused('{"on": "push", "permissions": "write-all", "jobs": {}}\n', "a flow collection where a mapping key is expected")
        self.assertRefused("on: push\npermissions: {}\nx: " + "[" * 200 + "]" * 200 + "\n", "nesting deeper than")

    def test_anchors_aliases_and_merge_keys_are_refused(self):
        self.assertRefused("on: push\npermissions: &p\n  contents: write\njobs:\n  a:\n    permissions: *p\n    steps: []\n", "an anchor (`&name`)")
        self.assertRefused(STEPS + "      - uses: *u\n", "an alias (`*name`)")
        self.assertRefused(STEPS + "      - *step\n", "an alias (`*name`)")
        self.assertRefused(STEPS + "      - &s uses: evil/action@v1\n", "an anchor (`&name`)")
        self.assertRefused(HEAD + "    <<: *job\n", "a merge key (`<<`)")
        self.assertRefused(HEAD + "    steps: [ { <<: *step } ]\n", "where a flow mapping needs `key: value`")
        self.assertRefused(HEAD + "    steps: [ *step ]\n", "an alias (`*name`)")
        self.assertRefused(HEAD + "    steps: [ { uses: &u evil/action@v1 } ]\n", "an anchor (`&name`)")
        merged = "on: push\nx: &m\n  permissions: write-all\n<<: *m\njobs:\n  a:\n    steps: []\n"
        self.assertRefused(merged, "an anchor (`&name`)")

    def test_tags_are_refused(self):
        tag = "a tag (`!tag`, `!!type`)"
        self.assertRefused(STEPS + "      - uses: !!str evil/action@v1\n", tag)
        self.assertRefused(STEPS + "      - !!str uses: evil/action@v1\n", tag)
        self.assertRefused(STEPS + "      - uses: !local evil/action@v1\n", tag)
        self.assertRefused(STEPS + "      - uses: !<tag:yaml.org,2002:str> evil/action@v1\n", tag)
        self.assertRefused("on: push\npermissions: !!map\n  contents: write\njobs: {}\n", tag)
        self.assertRefused("on: push\n!!str permissions: write-all\njobs: {}\n", tag)
        self.assertRefused(HEAD + "    steps: [ !!map { uses: evil/action@v1 } ]\n", tag)

    def test_explicit_keys_are_refused(self):
        explicit = "an explicit mapping key (`? key`)"
        self.assertRefused(STEPS + "      - ? uses\n        : evil/action@v1\n", explicit)
        self.assertRefused("? permissions\n: write-all\non: push\njobs: {}\n", explicit)
        self.assertRefused("on: push\npermissions: {}\n? [a, b]\n: c\njobs: {}\n", explicit)
        self.assertRefused("on: push\npermissions: {}\nx:\n: y\njobs: {}\n", "a scalar or key that starts with `:`")

    def test_document_markers_are_refused(self):
        self.assertRefused("---\n" + STEPS + "      - uses: evil/action@v1\n", "a document marker `---`")
        two = "on: push\npermissions: {}\njobs: {}\n---\non: push\npermissions: write-all\njobs: {}\n"
        self.assertRefused(two, "a document marker `---`")
        self.assertRefused("on: push\npermissions: {}\njobs: {}\n...\n", "a document marker `...`")
        self.assertRefused("--- {permissions: write-all}\n", "a document marker `---`")
        self.assertRefused("", "an empty document")
        self.assertRefused("# only a comment\n", "an empty document")
        self.assertRefused("- uses: evil/action@v1\n", "a sequence entry where a mapping key is expected")
        self.assertRefused("uses\n", "expected `key:`")

    def test_directives_are_refused(self):
        self.assertRefused("%YAML 1.2\n---\n" + STEPS + "      - uses: evil/action@v1\n", "a directive")
        self.assertRefused("%TAG ! tag:example.com,2000:\n---\n" + STEPS, "a directive")

    def test_tabs_are_refused(self):
        tab = "a tab character outside block scalar text"
        self.assertRefused(HEAD + "    steps:\n\t  - uses: evil/action@v1\n", tab)
        self.assertRefused(HEAD + "    steps:\n\t\t- uses: evil/action@v1\n", tab)
        self.assertRefused(STEPS + "      - uses:\tevil/action@v1\n", tab)
        self.assertRefused(STEPS + "      -\tuses: evil/action@v1\n", tab)
        self.assertRefused(STEPS + "      - uses\t: evil/action@v1\n", tab)
        self.assertRefused(STEPS + "      - name: a\tb\n", tab)
        self.assertRefused(STEPS + "\t# a comment\n", tab)
        self.assertRefused(HEAD + "    steps: [\n\t{ uses: evil/action@v1 } ]\n", tab)

    def test_unusual_line_breaks_are_refused(self):
        hidden = STEPS + "      - name: x # c{}        uses: evil/action@v1\n"
        for name, char, needle in (
            ("CR", "\r", "a carriage return (U+000D)"),
            ("NEL", "\x85", "NEL (U+0085)"),
            ("LS", "\u2028", "LINE SEPARATOR (U+2028)"),
            ("PS", "\u2029", "PARAGRAPH SEPARATOR (U+2029)"),
            # Python's `str.splitlines` breaks on these; YAML does not.
            ("VT", "\x0b", "the control character U+000B"),
            ("FF", "\x0c", "the control character U+000C"),
            ("FS", "\x1c", "the control character U+001C"),
            ("GS", "\x1d", "the control character U+001D"),
            ("RS", "\x1e", "the control character U+001E"),
        ):
            with self.subTest(line_break=name):
                self.assertRefused(hidden.format(char), needle)
        body = STEPS + "      - uses: evil/action@v1\n"
        self.assertRefused(body.replace("\n", "\r"), "a carriage return (U+000D)")
        self.assertRefused(body.replace("\n", "\r\n"), "a carriage return (U+000D)")

    def test_characters_a_reader_cannot_see_are_refused(self):
        self.assertRefused("\ufeff" + STEPS + "      - uses: evil/action@v1\n", "a byte order mark (U+FEFF)")
        self.assertRefused(STEPS + "\ufeff      - uses: evil/action@v1\n", "a byte order mark (U+FEFF)")
        self.assertRefused(STEPS + "      - uses\u00a0: evil/action@v1\n", "the character U+00A0")
        self.assertRefused(STEPS + "      - us\u200bes: evil/action@v1\n", "the character U+200B")
        self.assertRefused(STEPS + "      - name: a \u202e b\n", "the character U+202E")
        self.assertRefused(STEPS + "      - name: a\x00b\n", "a NUL character")
        self.assertRefused(STEPS + "      - name: a\x7fb\n", "the control character U+007F")
        # Printable text outside ASCII is still fine where a value or a comment may hold it.
        self.assertEqual(self.messages(STEPS + "      - name: Drill \u2014 caf\u00e9 # \u00e9\n        run: echo \u2713\n"), [])
        # A key is ASCII: this `uses` is spelled with a Cyrillic letter.
        self.assertRefused(STEPS + "      - us\u0435s: evil/action@v1\n", "a key with a space or another character outside")
        self.assertRefused(HEAD + "    us\u0435s: evil/action@v1\n", "expected `key:`")

    def test_bytes_that_are_not_utf8_are_refused(self):
        body = STEPS + "      - uses: evil/action@v1\n"
        errors, _ = self.check(body.encode("utf-8") + b"# caf\xe9\n")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(":9: unsupported YAML construct: byte 0xe9 is not valid UTF-8", errors[0])
        self.assertRefused(b"\xff\xfe" + body.encode("utf-16-le"), "byte 0xff is not valid UTF-8")
        self.assertRefused(b"\xfe\xff" + body.encode("utf-16-be"), "byte 0xfe is not valid UTF-8")
        self.assertRefused(body.encode("utf-16-le"), "a NUL character")
        self.assertRefused(body.encode("utf-8").replace(b"/", b"\xc0\xaf"), "byte 0xc0 is not valid UTF-8")
        self.assertRefused(body.encode("utf-8") + b"# \xed\xa0\x80\n", "byte 0xed is not valid UTF-8")
        self.assertEqual(self.main()[0], 1)

    def test_duplicate_keys_are_refused(self):
        duplicate = "a duplicate mapping key `{}`"
        self.assertRefused("on: push\npermissions: write-all\npermissions: {}\njobs: {}\n", duplicate.format("permissions"))
        self.assertRefused("on: push\npermissions: {}\npermissions: write-all\njobs: {}\n", duplicate.format("permissions"))
        self.assertRefused('on: push\npermissions: {}\n"permissions": write-all\njobs: {}\n', duplicate.format("permissions"))
        self.assertRefused("on: push\npermissions: {}\nPermissions: write-all\njobs: {}\n", duplicate.format("Permissions"))
        self.assertRefused(STEPS + f"      - uses: actions/setup-go@{SHA} # v6.0.0\n        uses: evil/action@v1\n", duplicate.format("uses"))
        self.assertRefused(HEAD + f"    steps: [ {{ uses: actions/setup-go@{SHA}, uses: evil/action@v1 }} ]\n", duplicate.format("uses"))
        self.assertRefused(HEAD + "    steps: []\n  a:\n    permissions:\n      contents: write\n", duplicate.format("a"))
        checkout = STEPS + f"      - uses: actions/checkout@{SHA} # v7.0.1\n        with:\n          persist-credentials: true\n          persist-credentials: false\n"
        self.assertRefused(checkout, duplicate.format("persist-credentials"))

    def test_quoted_keys_are_evaluated(self):
        self.assertEqual(self.messages(STEPS + '      - "uses": evil/action@v1\n'), [UNPINNED])
        self.assertEqual(self.messages(STEPS + "      - 'uses': evil/action@v1\n"), [UNPINNED])
        quoted = "'on': push\n'permissions':\n  \"contents\": 'write'\n\"jobs\":\n  'a':\n    \"permissions\":\n      'id-token': \"write\"\n    'steps': []\n"
        self.assertEqual(
            self.messages(quoted),
            [
                "unallowlisted write permission `contents: write` in top-level",
                "unallowlisted write permission `id-token: write` in job `a`",
            ],
        )
        self.assertEqual(self.messages('"on": "pull_request_target"\n"permissions": {}\n"jobs": {}\n'), ["`pull_request_target` workflow trigger is forbidden"])
        self.assertEqual(self.messages('"on": push\n"permissions": "read-all"\n"jobs":\n  a:\n    "steps": []\n'), [])
        # A quoted key that is not a plain name is refused, not guessed at.
        self.assertRefused(STEPS + '      - "uses ": evil/action@v1\n', "a quoted mapping key")
        self.assertRefused(STEPS + "      - 'us''es': evil/action@v1\n", "a quoted mapping key")
        self.assertRefused(STEPS + '      - "uses" : evil/action@v1\n', "a quoted mapping key")
        self.assertRefused(STEPS + "      - uses : evil/action@v1\n", "a key with a space")

    def test_keys_are_matched_ignoring_case(self):
        self.assertEqual(self.messages(STEPS + "      - Uses: evil/action@v1\n"), [UNPINNED])
        self.assertIn("permissive `permissions: write-all` is forbidden", self.messages("on: push\nPermissions: write-all\njobs: {}\n"))
        self.assertIn(JOB_WRITE, self.messages(HEAD.replace("jobs:", "JOBS:") + "    PERMISSIONS:\n      contents: write\n"))
        self.assertEqual(self.messages("ON: [Pull_Request_Target]\npermissions: {}\njobs: {}\n"), ["`pull_request_target` workflow trigger is forbidden"])
        # A YAML 1.1 parser reads `on`, `yes`, `true` and `y` as one and the same key.
        for key in ("yes", "True", "Y"):
            with self.subTest(key=key):
                self.assertEqual(
                    self.messages(f"{key}: [pull_request_target]\npermissions: {{}}\njobs: {{}}\n"),
                    ["`pull_request_target` workflow trigger is forbidden"],
                )
        checkout = STEPS + f"      - uses: actions/checkout@{SHA} # v7.0.1\n        With:\n          Persist-Credentials: False\n"
        self.assertEqual(self.messages(checkout), ["actions/checkout without `persist-credentials: false`"])

    def test_double_quoted_escapes_are_decoded_or_refused(self):
        # In a key: refused, whichever escape spells the letter.
        for key in ('"\\x75ses"', '"\\u0075ses"', '"\\U00000075ses"', '"u\\x73es"', '"\\"uses"', '"use\\x73"'):
            with self.subTest(key=key):
                self.assertRefused(STEPS + f"      - {key}: evil/action@v1\n", "a quoted mapping key with an escape")
        self.assertRefused(HEAD + '    steps: [ { "\\x75ses": evil/action@v1 } ]\n', "an escaped key")
        # In a value: decoded exactly, then held to the rule.
        self.assertEqual(self.messages(STEPS + '      - uses: "evil/action\\x40v1"\n'), [UNPINNED])
        self.assertEqual(self.messages(STEPS + '      - uses: "\\u0065vil/action@\\U00000076\\x31"\n'), [UNPINNED])
        self.assertEqual(self.messages(HEAD + '    permissions:\n      contents: "\\x77rite"\n'), [JOB_WRITE])
        self.assertEqual(self.messages('on: push\npermissions: "write\\x2dall"\njobs: {}\n'), ["permissive `permissions: write-all` is forbidden"])
        self.assertEqual(self.messages('on: ["pull_request_\\x74arget"]\npermissions: {}\njobs: {}\n'), ["`pull_request_target` workflow trigger is forbidden"])
        # `\"` does not close the scalar and `\\` does not escape the quote after it.
        self.assertEqual(self.messages(HEAD + '    name: "a \\"quoted\\" b"\n    env:\n      X: "tab\\there\\n"\n'), [])
        self.assertEqual(self.messages(HEAD + '    name: "a\\\\"\n    permissions:\n      contents: write\n'), [JOB_WRITE])
        # A pinned action whose value hides a line break is not a pinned action.
        self.assertIn(
            "malformed `uses:` value: only `[A-Za-z0-9_.:/@-]` may appear in an action reference",
            self.messages(STEPS + f'      - uses: "actions/setup-go@{SHA}\\n"\n'),
        )
        self.assertRefused(HEAD + '    name: "a\\q"\n', "an unknown escape `\\q`")
        self.assertRefused(HEAD + '    name: "a\\xZZ"\n', "a malformed `\\x` escape")
        self.assertRefused(HEAD + '    name: "a\\u12"\n', "a malformed `\\u` escape")
        self.assertRefused(HEAD + '    name: "a\\uD83D\\uDE00"\n', "not a Unicode scalar value")
        self.assertRefused(HEAD + '    name: "a\\N"\n', "an escape in a double-quoted scalar that yields NEL")
        self.assertRefused(HEAD + '    name: "a\\L"\n', "yields LINE SEPARATOR")
        self.assertRefused(HEAD + '    name: "a\\0"\n', "yields a NUL character")

    def test_comments_that_look_like_keys_are_comments(self):
        self.assertEqual(
            self.messages("on: push\n# permissions: {}\njobs:\n  a:\n    steps: []\n"),
            ["no top-level `permissions:` block; declare the least the workflow needs"],
        )
        commented = STEPS + f"      - uses: actions/checkout@{SHA} # v7.0.1\n        # with:\n        #   persist-credentials: false\n"
        self.assertEqual(self.messages(commented), ["actions/checkout without `persist-credentials: false`"])
        self.assertEqual(self.messages(HEAD + "    permissions:\n      contents: read # contents: write\n    # uses: evil/action@v1\n"), [])
        # A `|` in a comment starts no block scalar, so the key after it is still a key.
        self.assertEqual(self.messages(STEPS + "      - name: x # y: |\n        uses: evil/action@v1\n"), [UNPINNED])
        self.assertEqual(self.messages(HEAD + "    env: # x: |\n      A: b\n    permissions:\n      contents: write\n"), [JOB_WRITE])
        # Without a space before it, `#` is part of the value: this is not a SHA and a comment.
        self.assertEqual(
            self.messages(STEPS + f"      - uses: actions/setup-go@{SHA}#v6.0.0\n"),
            ["malformed `uses:` value: only `[A-Za-z0-9_.:/@-]` may appear in an action reference"],
        )
        self.assertRefused(STEPS + '      - name: "x"# c\n', "a `#` that is not preceded by a space")
        self.assertRefused(HEAD + "    steps: [a,# c\n      b]\n", "a `#` inside a flow collection that is not preceded by a space")

    def test_sequence_and_indentation_forms(self):
        # A sequence may sit at the column of the key that owns it.
        indentless = "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n    - name: x\n      uses: evil/action@v1\n    - run: echo\n    name: after\n"
        self.assertEqual(self.messages(indentless), [UNPINNED])
        one_space = "on: push\npermissions: {}\njobs:\n a:\n  steps:\n   - uses: evil/action@v1\n"
        self.assertEqual(self.messages(one_space), [UNPINNED])
        self.assertRefused(STEPS + "      -\n        uses: evil/action@v1\n", "a `-` with nothing after it")
        self.assertRefused(STEPS + "      - - uses: evil/action@v1\n", "a sequence nested on the line of its parent entry")
        self.assertRefused(STEPS + "      -  uses: evil/action@v1\n", "more than one space after `-`")
        self.assertRefused(STEPS + "      - # c\n        uses: evil/action@v1\n", "an empty sequence entry")
        self.assertRefused(STEPS + "      - name: a\n       uses: evil/action@v1\n", "a line indented to column 7")
        self.assertRefused(STEPS + "      - name: a\n         uses: evil/action@v1\n", "a line indented to column 9")
        self.assertRefused(STEPS + "      - uses:evil/action@v1\n        with: 1\n", "after a sequence entry at column 6")
        self.assertRefused(HEAD + "    steps: - uses: evil/action@v1\n", "a sequence entry (`- `) on the line of a mapping key")
        self.assertRefused(" on: push\npermissions: {}\n", "a line indented to column 1")

    def test_empty_permissions_and_malformed_shapes_are_errors(self):
        self.assertEqual(
            self.messages("on: push\npermissions:\njobs: {}\n"),
            ["empty `permissions:` is forbidden; write `permissions: {}` or list the read-only scopes"],
        )
        self.assertIn("unrecognized `permissions:` specification `~`", self.messages("on: push\npermissions: ~\njobs: {}\n"))
        self.assertIn("unrecognized `permissions:` specification (a sequence)", self.messages("on: push\npermissions: [contents]\njobs: {}\n"))
        self.assertIn("unrecognized permission entry `Contents`", self.messages("on: push\npermissions:\n  Contents: write\njobs: {}\n"))
        self.assertIn("`jobs:` is not a mapping of job ids", self.messages("on: push\npermissions: {}\njobs:\n  - permissions: write-all\n"))
        self.assertIn("job `a` is not a mapping", self.messages("on: push\npermissions: {}\njobs:\n  a: [permissions, write-all]\n"))

    def test_action_reference_cannot_be_spelled_around_the_rules(self):
        persist = ["actions/checkout without `persist-credentials: false`"]
        self.assertEqual(self.messages(STEPS + f"      - uses: Actions/Checkout@{SHA} # v7.0.1\n"), persist)
        self.assertEqual(self.messages(STEPS + f"      - uses: actions//checkout@{SHA} # v7.0.1\n"), persist)
        malformed = ["malformed `uses:` value: only `[A-Za-z0-9_.:/@-]` may appear in an action reference"]
        self.assertEqual(self.messages(STEPS + f"      - uses: actions\\checkout@{SHA} # v7.0.1\n"), malformed)
        self.assertIn(malformed[0], self.messages(STEPS + f"      - uses: 'actions/setup-go@{SHA} ' # v6.0.0\n"))
        messages = self.messages(STEPS + f"      - uses: evil/action@main@{SHA} # v1\n")
        self.assertEqual(len(messages), 1, messages)
        self.assertIn("holds more than one `@`", messages[0])

    def test_suffix_case_does_not_hide_a_workflow(self):
        self.write(CRAFTED_CONTROL, name="hidden.YML")
        self.write(CRAFTED_CONTROL, name="hidden.Yaml")
        self.assertEqual([p.name for p in cap.workflow_files(self.root)], ["hidden.YML", "hidden.Yaml"])
        status, output = self.main()
        self.assertEqual(status, 1)
        self.assertIn("checked 2 workflow file(s): 8 error(s), 0 warning(s)", output)

    def test_every_workflow_of_this_repository_is_inside_the_subset(self):
        files = cap.workflow_files(REPOSITORY)
        self.assertTrue(files, f"no workflows under {REPOSITORY}")
        for path in files:
            with self.subTest(workflow=path.name):
                root, _ = cap.parse_strict(path.read_bytes().decode("utf-8"))
                self.assertTrue(root.entries)


class FakeYaml:
    """Just enough of PyYAML's node API to drive `cross_check` without PyYAML."""

    class ScalarNode:
        def __init__(self, value, style=None):
            self.value = value
            self.style = style

    class MappingNode:
        def __init__(self, value):
            self.value = value

    class SequenceNode:
        def __init__(self, value):
            self.value = value

    def __init__(self, documents=None, error=None):
        self.documents = documents
        self.error = error

    def compose_all(self, text, Loader=None):
        if self.error is not None:
            raise self.error
        return iter(self.documents)


class CrossCheck(WorkflowCase):
    """The second opinion can only add an error, and its absence is never silent."""

    BODY = "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n      - run: |\n          echo\n"

    def reference(self, uses="x"):
        scalar, mapping, sequence = FakeYaml.ScalarNode, FakeYaml.MappingNode, FakeYaml.SequenceNode
        step = mapping([(scalar("run"), scalar("echo\n", style="|"))])
        if uses != "x":
            step.value.append((scalar("uses"), scalar(uses)))
        job = mapping([(scalar("steps"), sequence([step]))])
        return mapping(
            [
                (scalar("on"), scalar("push")),
                (scalar("permissions"), mapping([])),
                (scalar("jobs"), mapping([(scalar("a"), job)])),
            ]
        )

    def with_reference(self, fake):
        return mock.patch.object(cap, "reference_parsers", lambda: [("FakeYAML 1", fake, None)])

    def test_agreement_adds_nothing(self):
        with self.with_reference(FakeYaml(documents=[self.reference()])):
            self.assertEqual(self.check(self.BODY), ([], []))

    def test_disagreement_is_an_error(self):
        with self.with_reference(FakeYaml(documents=[self.reference(uses="evil/action@v1")])):
            messages = self.messages(self.BODY)
        self.assertEqual(messages, ["FakeYAML 1 and the strict subset parser read this file differently; refusing it"])

    def test_a_second_document_or_a_parse_failure_is_an_error(self):
        with self.with_reference(FakeYaml(documents=[self.reference(), self.reference()])):
            self.assertIn("FakeYAML 1 cannot read a file the strict subset parser accepted", self.messages(self.BODY)[0])
        with self.with_reference(FakeYaml(error=RuntimeError("boom"))):
            self.assertIn("FakeYAML 1 cannot read a file the strict subset parser accepted", self.messages(self.BODY)[0])

    def test_absence_is_reported_and_can_be_made_fatal(self):
        self.write(self.BODY)
        with mock.patch.object(cap, "reference_parsers", lambda: []):
            with mock.patch.dict(os.environ, {cap.REQUIRE_PYYAML_ENV: ""}):
                status, output = self.main()
                self.assertEqual(status, 0)
                self.assertIn("cross-check: PyYAML is not importable here", output)
            with mock.patch.dict(os.environ, {cap.REQUIRE_PYYAML_ENV: "1"}):
                status, output = self.main()
                self.assertEqual(status, 1)
                self.assertIn("the cross-check cannot run", output)
        with self.with_reference(FakeYaml(documents=[self.reference()])):
            status, output = self.main()
            self.assertEqual(status, 0)
            self.assertIn("cross-check: each file the strict parser accepts is also read by FakeYAML 1", output)


# ---------------------------------------------------------------------------
# Differential test against a real YAML parser
# ---------------------------------------------------------------------------
#
# The property: whenever a real parser reads an unpinned `uses`, a permission
# that is not read-only, a missing `permissions`, a forbidden trigger or a
# checkout that keeps its credentials, or cannot read the file as one mapping
# at all, the checker reports at least one error.
#
# The real parser is PyYAML. The `workflows` job of verified-ci.yml runs these
# tests with the runner's own python3 before anything is installed, and no
# hash-locked requirement of that job provides PyYAML, so it may be absent
# there. The test therefore has two halves, and the half that carries the
# property never skips:
#
#   recorded  `fixtures/check_action_pins_oracle.json` holds PyYAML's verdict on
#             every case of a fixed adversarial corpus. The corpus is rebuilt
#             here, its digest must equal the recorded one, and the property is
#             asserted against the recorded verdicts. Standard library only.
#   live      with PyYAML importable, the verdicts are computed again and must
#             equal the recorded ones; every file the strict parser accepts
#             must give PyYAML the identical tree; and the same two checks run
#             on seeded random mutations. Without PyYAML this half says so on
#             the output (a `::warning::` under GitHub Actions) and is skipped;
#             with CHECK_ACTION_PINS_REQUIRE_PYYAML=1 it fails instead.
#
# Regenerate the recorded verdicts after changing the corpus:
#   CHECK_ACTION_PINS_WRITE_ORACLE=1 python3 -m unittest discover -s tools/ci/tests -p test_check_action_pins.py

ORACLE_PATH = Path(__file__).resolve().parent / "fixtures" / "check_action_pins_oracle.json"
WRITE_ORACLE_ENV = "CHECK_ACTION_PINS_WRITE_ORACLE"
FUZZ_SEED = 20261209
FUZZ_CASES = 1500

PINNED_REF_RE = re.compile(r"[^@\s]+@[0-9a-f]{40}")
DOCKER_REF_RE = re.compile(r"docker://[^@\s]+@sha256:[0-9a-f]{64}")
SLSA_REF_RE = re.compile(
    r"slsa-framework/slsa-github-generator/\.github/workflows/[a-z0-9_]+_slsa3\.yml@v[0-9]+\.[0-9]+\.[0-9]+"
)
TRIGGER_RE = re.compile(r"\s*(?:pull_request_target|workflow_run)\s*", re.IGNORECASE)


def real_parser_verdict(yaml, data: bytes) -> str:
    """What PyYAML reads in `data`: `clean`, `unparseable`, or `violations:<kinds>`.

    Written against PyYAML's node graph, not the checker's tree. It is
    deliberately the most pessimistic reader: a duplicate key counts whichever
    copy is worse, a merge key (`<<`) is expanded, keys match ignoring case.
    """
    try:
        documents = list(yaml.compose_all(data, Loader=yaml.SafeLoader))
    except Exception:  # noqa: BLE001 - a scanner, parser, reader or recursion error
        return "unparseable"
    if len(documents) != 1 or not isinstance(documents[0], yaml.MappingNode):
        return "unparseable"
    found: set[str] = set()

    def pairs(mapping, depth=0):
        out = []
        for key, value in mapping.value:
            if isinstance(key, yaml.ScalarNode) and key.value == "<<" and depth < 20:
                merged = value.value if isinstance(value, yaml.SequenceNode) else [value]
                for target in merged:
                    if isinstance(target, yaml.MappingNode):
                        out.extend(pairs(target, depth + 1))
            out.append((key, value))
        return out

    def name(key):
        return key.value.lower() if isinstance(key, yaml.ScalarNode) else None

    def permissions(value):
        if isinstance(value, yaml.MappingNode):
            for _, level in pairs(value):
                if not isinstance(level, yaml.ScalarNode) or level.value not in ("read", "none"):
                    found.add("permissions")
        elif not isinstance(value, yaml.ScalarNode) or value.value != "read-all" or value.style in ("|", ">"):
            found.add("permissions")

    def keeps_credentials(step_pairs):
        settings = []
        for key, value in step_pairs:
            if name(key) == "with":
                if not isinstance(value, yaml.MappingNode):
                    return True
                settings.extend(v for k, v in pairs(value) if name(k) == "persist-credentials")
        return not settings or any(
            not isinstance(v, yaml.ScalarNode) or v.value.lower() != "false" for v in settings
        )

    seen: set[int] = set()

    def walk(node):
        if id(node) in seen:
            return
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            entries = pairs(node)
            for key, value in entries:
                if name(key) == "uses":
                    ref = value.value if isinstance(value, yaml.ScalarNode) else None
                    if ref is None:
                        found.add("uses")
                    elif ref.startswith("./") or DOCKER_REF_RE.fullmatch(ref) or SLSA_REF_RE.fullmatch(ref):
                        pass
                    elif not PINNED_REF_RE.fullmatch(ref):
                        found.add("uses")
                    elif [p for p in re.split(r"[/\\]", ref.lower().split("@")[0]) if p][:2] == ["actions", "checkout"]:
                        if keeps_credentials(entries):
                            found.add("checkout")
                walk(key)
                walk(value)
        elif isinstance(node, yaml.SequenceNode):
            for item in node.value:
                walk(item)

    def triggers(node, depth=0):
        if isinstance(node, yaml.ScalarNode):
            if TRIGGER_RE.fullmatch(node.value):
                found.add("trigger")
        elif depth < 60:
            for item in node.value:
                for part in item if isinstance(item, tuple) else (item,):
                    triggers(part, depth + 1)

    top = pairs(documents[0])
    declared = [value for key, value in top if name(key) == "permissions"]
    if not declared:
        found.add("permissions")
    for value in declared:
        permissions(value)
    for key, value in top:
        if name(key) == "jobs" and isinstance(value, yaml.MappingNode):
            for _, job in pairs(value):
                if isinstance(job, yaml.MappingNode):
                    for job_key, job_value in pairs(job):
                        if name(job_key) == "permissions":
                            permissions(job_value)
        if name(key) == "on":
            triggers(value)
    walk(documents[0])
    return "violations:" + ",".join(sorted(found)) if found else "clean"


# A workflow with nothing wrong in it, using every construct the subset has.
CLEAN = (
    "name: ok\n"
    "on:\n"
    "  pull_request:\n"
    "  push:\n"
    "    branches: [main]\n"
    "    tags: ['v*']\n"
    "permissions:\n"
    "  contents: read\n"
    "env:\n"
    "  A: \"1\"\n"
    "  B: -D warnings\n"
    "jobs:\n"
    "  a:\n"
    "    runs-on: ubuntu-24.04\n"
    "    permissions: {\n"
    "      contents: read,\n"
    "      id-token: none\n"
    "    }\n"
    "    steps:\n"
    f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
    "        with:\n"
    "          persist-credentials: false\n"
    "      - name: Build it\n"
    "        run: |\n"
    "          set -e\n"
    "          make all # text, not a comment\n"
    "\n"
    "          uses: text/not-a-key@v1\n"
    "      - name: >-\n"
    "          folded\n"
    "          title\n"
    f"        uses: actions/setup-python@{SHA} # v7.1.0\n"
    "        with: { python-version: '3.12' }\n"
    "  b:\n"
    "    needs: [a]\n"
    "    uses: ./.github/workflows/other.yml\n"
)

# Each case hides, or tries to hide, a violation behind one YAML construct.
HANDWRITTEN = {
    "crafted": CRAFTED_BYPASS,
    "control": CRAFTED_CONTROL,
    "clean": CLEAN,
    "dq/step": STEPS + '      - name: "a\n        run: |\n          "\n        uses: evil/action@v1\n',
    "dq/continuation": STEPS + '      - name: "a\\\n          b"\n        uses: evil/action@v1\n',
    "dq/escaped-quote": HEAD + '    name: "a\\"\nx: |\n    "\n    permissions:\n      contents: write\n',
    "dq/comment-inside": HEAD + '    name: "a\n# x: |\n    "\n    permissions:\n      contents: write\n',
    "dq/top": 'on: push\nname: "a\nx: |\n  "\npermissions: write-all\njobs: {}\n',
    "dq/blank-line-inside": HEAD + '    name: "a\n\n      x: |\n    "\n    permissions:\n      contents: write\n',
    "sq/job": HEAD + "    name: 'abc\nx: |\n    '\n    permissions:\n      contents: write\n",
    "sq/escaped-quote": HEAD + "    name: 'a''\nx: |\n    '\n    permissions:\n      contents: write\n",
    "sq/step": STEPS + "      - name: 'a\n        run: |\n          '\n        uses: evil/action@v1\n",
    "plain/uses-next-line": STEPS + "      - uses:\n          evil/action@v1\n",
    "plain/level-next-line": HEAD + "    permissions:\n      contents:\n        write\n",
    "plain/permissions-next-line": "on: push\npermissions:\n  write-all\njobs: {}\n",
    "plain/trigger-next-line": "on:\n  pull_request_target\npermissions: {}\njobs: {}\n",
    "plain/continued": HEAD + "    name: a\n      b\n    permissions:\n      contents: write\n",
    "plain/continued-then-uses": STEPS + "      - name: a\n          b\n        uses: evil/action@v1\n",
    "plain/continued-after-blank": STEPS + "      - name: a\n\n          b\n        uses: evil/action@v1\n",
    "plain/uses-folded-ref": STEPS + "      - uses: evil/action\n          @v1\n",
    "block/literal-then-uses": STEPS + "      - run: |\n          echo\n        uses: evil/action@v1\n",
    "block/strip-then-uses": STEPS + "      - run: |-\n          echo\n        uses: evil/action@v1\n",
    "block/keep-then-uses": STEPS + "      - run: |+\n          echo\n\n        uses: evil/action@v1\n",
    "block/folded-then-uses": STEPS + "      - name: >-\n          a\n          b\n        uses: evil/action@v1\n",
    "block/empty-then-uses": STEPS + "      - run: |\n        uses: evil/action@v1\n",
    "block/indicator-1": STEPS + "      - run: |1\n         echo\n        uses: evil/action@v1\n",
    "block/indicator-2": STEPS + "      - run: |2\n          echo\n        uses: evil/action@v1\n",
    "block/indicator-9": HEAD + "    env:\n      X: |9\n      permissions: write\n    permissions:\n      contents: write\n",
    "block/indicator-chomp": STEPS + "      - run: >2-\n          echo\n        uses: evil/action@v1\n",
    "block/uses-literal": STEPS + "      - uses: |\n          evil/action@v1\n",
    "block/uses-folded": STEPS + "      - uses: >-\n          evil/action@v1\n",
    "block/level-folded": HEAD + "    permissions:\n      contents: >-\n        write\n",
    "block/permissions-literal": "on: push\npermissions: |-\n  write-all\njobs: {}\n",
    "block/trigger-literal": "on: |\n  pull_request_target\npermissions: {}\njobs: {}\n",
    "block/leading-blank-longer": STEPS + "      - run: |\n" + " " * 20 + "\n          echo\n        uses: evil/action@v1\n",
    "block/less-indented-line": STEPS + "      - run: |\n            echo\n          uses: evil/action@v1\n",
    "block/in-sequence": STEPS + "      - |\n        text\n      - uses: evil/action@v1\n",
    "block/text-only": STEPS + "      - run: |\n          uses: evil/action@v1\n          permissions: write-all\n",
    "block/permissions-only-in-text": "on: push\nx: |\n  permissions: {}\njobs: {}\n",
    "block/top-level-less-indented": "on: push\nx: |\n   a\n permissions: write-all\njobs: {}\n",
    "block/comment-ends-it": STEPS + "      - run: |\n          echo\n      # c\n          uses: evil/action@v1\n",
    "flow/step": STEPS + "      - { uses: evil/action@v1 }\n",
    "flow/steps": HEAD + "    steps: [{uses: evil/action@v1}]\n",
    "flow/multiline": HEAD + "    permissions: {\n      contents: write\n    }\n    steps: [\n      { uses: evil/action@v1 }\n    ]\n",
    "flow/quoted-key": STEPS + '      - { "uses": evil/action@v1 }\n',
    "flow/jobs": "on: push\npermissions: {}\njobs: { a: { permissions: { contents: write }, steps: [] } }\n",
    "flow/root": '{"on": "push", "permissions": "write-all", "jobs": {}}\n',
    "flow/implicit-pair": HEAD + "    steps: [ uses: evil/action@v1 ]\n",
    "flow/adjacent-value": HEAD + '    steps: [ {"uses":evil/action@v1} ]\n',
    "flow/explicit-key": HEAD + "    steps: [ { ? uses : evil/action@v1 } ]\n",
    "flow/trailing-comma": HEAD + "    steps: [ { uses: evil/action@v1 }, ]\n",
    "flow/unterminated": STEPS + "      - { uses: evil/action@v1\n",
    "flow/plain-folded": HEAD + "    steps: [ { uses: evil/action@v1,\n      name: a\n      b } ]\n",
    "flow/ref-folded": HEAD + "    steps: [ { uses: evil/action\n      @v1 } ]\n",
    "flow/value-next-line": HEAD + "    steps: [ { uses:\n      evil/action@v1 } ]\n",
    "flow/expression": HEAD + "    steps: [ { uses: evil/action@v1, with: { x: ${{ a }} } } ]\n",
    "flow/under-indented": HEAD + "    steps: [\n  { uses: evil/action@v1 }\n    ]\n",
    "flow/key-at-column-0": HEAD + "    steps: [\nuses: evil/action@v1\n    ]\n",
    "flow/comment-no-space": HEAD + "    steps: [ { uses: evil/action@v1 },# c\n    ]\n",
    "flow/quoted-bracket": HEAD + '    name: [a, "]", b]\n    permissions:\n      contents: write\n',
    "flow/dq-open": HEAD + '    name: [a, "b\n    ]\n    x: |\n    "]\n    permissions:\n      contents: write\n',
    "flow/deep": "on: push\npermissions: write-all\nx: " + "[" * 200 + "]" * 200 + "\n",
    "anchor/permissions": "on: push\npermissions: &p\n  contents: write\njobs:\n  a:\n    permissions: *p\n    steps: []\n",
    "anchor/uses-value": "on: push\npermissions: {}\nenv:\n  U: &u evil/action@v1\njobs:\n  a:\n    steps:\n      - uses: *u\n",
    "anchor/step": "on: push\npermissions: {}\nx: &s\n  name: evil\njobs:\n  a:\n    permissions: { contents: write }\n    steps:\n      - *s\n",
    "anchor/merge-top": "on: push\nx: &m\n  permissions: write-all\n<<: *m\njobs: {}\n",
    "anchor/merge-job": "on: push\npermissions: {}\nx: &m\n  permissions:\n    contents: write\njobs:\n  a:\n    <<: *m\n    steps: []\n",
    "anchor/merge-step": "on: push\npermissions: {}\njobs:\n  a:\n    env: &m\n      uses: evil/action@v1\n    steps:\n      - <<: *m\n",
    "anchor/on-key": STEPS + "      - &k uses: evil/action@v1\n",
    "tag/value": STEPS + "      - uses: !!str evil/action@v1\n",
    "tag/key": STEPS + "      - !!str uses: evil/action@v1\n",
    "tag/local": STEPS + "      - uses: !x evil/action@v1\n",
    "tag/verbatim": STEPS + "      - uses: !<tag:yaml.org,2002:str> evil/action@v1\n",
    "tag/map": "on: push\npermissions: !!map\n  contents: write\njobs: {}\n",
    "tag/top-key": "on: push\n!!str permissions: write-all\njobs: {}\n",
    "tag/binary": STEPS + "      - uses: !!binary ZXZpbC9hY3Rpb25AdjE=\n",
    "explicit/step": STEPS + "      - ? uses\n        : evil/action@v1\n",
    "explicit/top": "? permissions\n: write-all\non: push\njobs: {}\n",
    "explicit/complex": "on: push\npermissions: {}\n? [a, b]\n: c\njobs:\n  a:\n    permissions: { contents: write }\n",
    "document/leading-marker": "---\n" + STEPS + "      - uses: evil/action@v1\n",
    "document/leading-marker-clean": "---\n" + CLEAN,
    "document/two": "on: push\npermissions: {}\njobs: {}\n---\non: push\npermissions: write-all\njobs: {}\n",
    "document/two-reversed": "on: push\npermissions: write-all\njobs: {}\n---\non: push\npermissions: {}\njobs: {}\n",
    "document/end-marker": "on: push\npermissions: {}\njobs: {}\n...\n",
    "document/end-then-more": "on: push\njobs: {}\n...\npermissions: {}\n",
    "document/inline": "--- {permissions: write-all}\n",
    "document/empty": "",
    "document/comment-only": "# permissions: {}\n",
    "document/root-sequence": "- uses: evil/action@v1\n",
    "document/root-scalar": "uses\n",
    "directive/yaml": "%YAML 1.2\n---\n" + STEPS + "      - uses: evil/action@v1\n",
    "directive/yaml-1.1": "%YAML 1.1\n---\n" + STEPS + "      - uses: evil/action@v1\n",
    "directive/tag": "%TAG ! tag:example.com,2000:\n---\n" + STEPS + "      - uses: evil/action@v1\n",
    "tab/indent": HEAD + "    steps:\n\t  - uses: evil/action@v1\n",
    "tab/after-colon": STEPS + "      - uses:\tevil/action@v1\n",
    "tab/after-dash": STEPS + "      -\tuses: evil/action@v1\n",
    "tab/before-colon": STEPS + "      - uses\t: evil/action@v1\n",
    "tab/permissions": "on: push\npermissions:\twrite-all\njobs: {}\n",
    "tab/in-block-text": STEPS + "      - run: |\n          echo\n\t  uses: evil/action@v1\n",
    "break/cr": (STEPS + "      - uses: evil/action@v1\n").replace("\n", "\r"),
    "break/crlf": (STEPS + "      - uses: evil/action@v1\n").replace("\n", "\r\n"),
    "break/nel-ends-comment": STEPS + "      - name: x # c\x85        uses: evil/action@v1\n",
    "break/ls-ends-comment": STEPS + "      - name: x # c\u2028        uses: evil/action@v1\n",
    "break/ps-ends-comment": STEPS + "      - name: x # c\u2029        uses: evil/action@v1\n",
    "break/ff": STEPS + "      - name: x # c\x0c        uses: evil/action@v1\n",
    "break/ls-in-block-text": STEPS + "      - run: |\n          echo\u2028        uses: evil/action@v1\n",
    "bom/start": "\ufeff" + STEPS + "      - uses: evil/action@v1\n",
    "bom/middle": STEPS + "\ufeff      - uses: evil/action@v1\n",
    "bytes/latin-1": (STEPS + "      - uses: evil/action@v1\n").encode("utf-8") + b"# caf\xe9\n",
    "bytes/utf-16-le-bom": b"\xff\xfe" + (STEPS + "      - uses: evil/action@v1\n").encode("utf-16-le"),
    "bytes/utf-16-be-bom": b"\xfe\xff" + (STEPS + "      - uses: evil/action@v1\n").encode("utf-16-be"),
    "bytes/utf-16-no-bom": (STEPS + "      - uses: evil/action@v1\n").encode("utf-16-le"),
    "bytes/overlong": (STEPS + "      - uses: evil/action@v1\n").encode("utf-8").replace(b"/", b"\xc0\xaf"),
    "bytes/nul": STEPS + "      - uses: evil/action@v1\x00\n",
    "duplicate/permissions-write-first": "on: push\npermissions: write-all\npermissions: {}\njobs: {}\n",
    "duplicate/permissions-write-last": "on: push\npermissions: {}\npermissions: write-all\njobs: {}\n",
    "duplicate/permissions-case": "on: push\npermissions: {}\nPermissions: write-all\njobs: {}\n",
    "duplicate/permissions-quoted": 'on: push\npermissions: {}\n"permissions": write-all\njobs: {}\n',
    "duplicate/uses": STEPS + f"      - uses: actions/setup-go@{SHA} # v6.0.0\n        uses: evil/action@v1\n",
    "duplicate/uses-flow": HEAD + f"    steps: [ {{ uses: actions/setup-go@{SHA}, uses: evil/action@v1 }} ]\n",
    "duplicate/job": HEAD + "    steps: []\n  a:\n    permissions:\n      contents: write\n",
    "duplicate/jobs": HEAD + "    steps: []\njobs:\n  b:\n    permissions:\n      contents: write\n",
    "duplicate/scope": "on: push\npermissions:\n  contents: write\n  contents: read\njobs: {}\n",
    "duplicate/persist": STEPS + f"      - uses: actions/checkout@{SHA} # v7.0.1\n        with:\n          persist-credentials: true\n          persist-credentials: false\n",
    "duplicate/with": STEPS + f"      - uses: actions/checkout@{SHA} # v7.0.1\n        with:\n          persist-credentials: false\n        with:\n          path: x\n",
    "quoted-key/dq": STEPS + '      - "uses": evil/action@v1\n',
    "quoted-key/sq": STEPS + "      - 'uses': evil/action@v1\n",
    "quoted-key/all": "'on': push\n'permissions':\n  \"contents\": 'write'\n\"jobs\":\n  'a':\n    'steps': []\n",
    "quoted-key/trailing-space": STEPS + '      - "uses ": evil/action@v1\n',
    "quoted-key/space-before-colon": STEPS + '      - "uses" : evil/action@v1\n',
    "key/space-before-colon": STEPS + "      - uses : evil/action@v1\n",
    "key/no-space-after-colon": STEPS + "      - uses:evil/action@v1\n",
    "key/upper": STEPS + "      - Uses: evil/action@v1\n",
    "key/upper-permissions": "on: push\nPermissions: write-all\njobs: {}\n",
    "key/nbsp": STEPS + "      - uses\u00a0: evil/action@v1\n",
    "key/zero-width": STEPS + "      - us\u200bes: evil/action@v1\n",
    "key/cyrillic": STEPS + "      - us\u0435s: evil/action@v1\n",
    "escape/key-x": STEPS + '      - "\\x75ses": evil/action@v1\n',
    "escape/key-u": STEPS + '      - "\\u0075ses": evil/action@v1\n',
    "escape/key-U": STEPS + '      - "\\U00000075ses": evil/action@v1\n',
    "escape/key-flow": HEAD + '    steps: [ { "\\x75ses": evil/action@v1 } ]\n',
    "escape/key-permissions": 'on: push\n"permi\\x73sions": write-all\njobs: {}\n',
    "escape/value": STEPS + '      - uses: "evil/action\\x40v1"\n',
    "escape/level": HEAD + '    permissions:\n      contents: "\\x77rite"\n',
    "escape/write-all": 'on: push\npermissions: "write\\x2dall"\njobs: {}\n',
    "escape/trigger": 'on: ["pull_request_\\x74arget"]\npermissions: {}\njobs: {}\n',
    "escape/backslash-then-quote": HEAD + '    name: "a\\\\"\n    permissions:\n      contents: write\n',
    "escape/quote-inside": HEAD + '    name: "a \\" b"\n    permissions:\n      contents: write\n',
    "escape/newline-in-ref": STEPS + f'      - uses: "actions/setup-go@{SHA}\\n"\n',
    "escape/unknown": HEAD + '    name: "a\\q"\n    permissions:\n      contents: write\n',
    "comment/permissions": "on: push\n# permissions: {}\njobs: {}\n",
    "comment/persist": STEPS + f"      - uses: actions/checkout@{SHA} # v7.0.1\n        # with:\n        #   persist-credentials: false\n",
    "comment/persist-trailing": STEPS + f"      - uses: actions/checkout@{SHA} # persist-credentials: false\n",
    "comment/no-space-after-sha": STEPS + f"      - uses: actions/setup-go@{SHA}#v6.0.0\n",
    "comment/pipe": STEPS + "      - name: x # y: |\n        uses: evil/action@v1\n",
    "comment/pipe-after-key": HEAD + "    env: # x: |\n      A: b\n    permissions:\n      contents: write\n",
    "comment/hash-no-space": STEPS + "      - name: x#: |\n        uses: evil/action@v1\n",
    "comment/after-quoted": STEPS + '      - name: "x"# c\n        uses: evil/action@v1\n',
    "comment/write-in-comment": HEAD + "    permissions:\n      contents: read # contents: write\n",
    "shape/indentless": "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n    - name: x\n      uses: evil/action@v1\n",
    "shape/one-space": "on: push\npermissions: {}\njobs:\n a:\n  steps:\n   - uses: evil/action@v1\n",
    "shape/dash-alone": STEPS + "      -\n        uses: evil/action@v1\n",
    "shape/nested-dash": STEPS + "      - - uses: evil/action@v1\n",
    "shape/two-spaces-after-dash": STEPS + "      -  uses: evil/action@v1\n",
    "shape/deeper-sibling": STEPS + "      - name: a\n         uses: evil/action@v1\n",
    "shape/shallower-sibling": STEPS + "      - name: a\n       uses: evil/action@v1\n",
    "shape/jobs-sequence": "on: push\npermissions: {}\njobs:\n  - permissions: write-all\n",
    "shape/uses-under-with": STEPS + "      - run: echo\n        with:\n          uses: evil/action@v1\n",
    "shape/leading-space": " on: push\n permissions: {}\n jobs:\n   a:\n     steps:\n       - uses: evil/action@v1\n",
    "permissions/empty": "on: push\npermissions:\njobs: {}\n",
    "permissions/tilde": "on: push\npermissions: ~\njobs: {}\n",
    "permissions/null": "on: push\npermissions: null\njobs: {}\n",
    "permissions/sequence": "on: push\npermissions: [contents]\njobs: {}\n",
    "permissions/read-all-quoted": 'on: push\npermissions: "read-all"\njobs: {}\n',
    "permissions/job-write-all": HEAD + "    permissions: write-all\n",
    "ref/checkout-case": STEPS + f"      - uses: Actions/Checkout@{SHA} # v7.0.1\n",
    "ref/checkout-double-slash": STEPS + f"      - uses: actions//checkout@{SHA} # v7.0.1\n",
    "ref/checkout-backslash": STEPS + f"      - uses: actions\\checkout@{SHA} # v7.0.1\n",
    "ref/two-at": STEPS + f"      - uses: evil/action@main@{SHA} # v1\n",
    "ref/trailing-space": STEPS + f"      - uses: 'actions/setup-go@{SHA} ' # v6.0.0\n",
    "ref/short-sha": STEPS + f"      - uses: actions/setup-go@{SHA[:39]} # v6.0.0\n",
    "ref/upper-sha": STEPS + f"      - uses: actions/setup-go@{SHA.upper()} # v6.0.0\n",
    "ref/docker-tag": STEPS + "      - uses: docker://alpine:3.20\n",
}


def _transformations():
    """Ways to respell one `key: value` line of the control so that a scanner might miss it."""

    def spelled(text: str, form: str) -> str:
        return "".join(form.format(ord(ch)) for ch in text)

    def per_line(indent, dash, key, value):
        lead = indent + dash
        inner = indent + " " * len(dash)
        tail = f" {value}" if value else ""
        out = {
            "tab-before": f"\t{lead}{key}:{tail}",
            "tab-for-indent": "\t" * (len(indent) // 2) + f"{dash}{key}:{tail}",
            "key-dq": f'{lead}"{key}":{tail}',
            "key-sq": f"{lead}'{key}':{tail}",
            "key-upper": f"{lead}{key.upper()}:{tail}",
            "key-title": f"{lead}{key.capitalize()}:{tail}",
            "key-space-colon": f"{lead}{key} :{tail}",
            "key-escaped-x": f'{lead}"\\x{ord(key[0]):02x}{key[1:]}":{tail}',
            "key-escaped-u": f'{lead}"{key[:-1]}\\u{ord(key[-1]):04x}":{tail}',
            "key-tagged": f"{lead}!!str {key}:{tail}",
            "key-anchored": f"{lead}&k {key}:{tail}",
            "key-explicit": f"{lead}? {key}\n{inner}:{tail}",
            "key-zero-width": f"{lead}{key[0]}\u200b{key[1:]}:{tail}",
            "nbsp-for-indent": f"{lead}{key}:{tail}".replace(" ", "\u00a0", 1),
            "duplicated": f"{lead}{key}:{tail}\n{inner}{key}:{tail}",
            "indent-plus-1": f" {lead}{key}:{tail}",
            "indent-minus-1": f"{lead}{key}:{tail}"[1:] if indent else None,
            "bom-before": f"\ufeff{lead}{key}:{tail}",
            "marker-before": f"---\n{lead}{key}:{tail}",
            "end-marker-before": f"...\n{lead}{key}:{tail}",
            "comment-with-pipe": f"{lead}{key}:{tail} # x: |",
            "comment-no-space": f"{lead}{key}:{tail}#x",
            "dq-open-before": f'{inner}zz: "abc\nx: |\n{inner}"\n{lead}{key}:{tail}' if not dash else None,
            "sq-open-before": f"{inner}zz: 'abc\nx: |\n{inner}'\n{lead}{key}:{tail}" if not dash else None,
            "block-before": f"{inner}zz: |\n{lead}{key}:{tail}" if not dash else None,
            "block-indicator-before": f"{inner}zz: |1\n{lead}{key}:{tail}" if not dash else None,
            "flow-open-before": f"{inner}zz: [\n{lead}{key}:{tail}" if not dash else None,
            "comment-ls-before": f"{indent}# c\u2028{lead}{key}:{tail}",
            "comment-nel-before": f"{indent}# c\x85{lead}{key}:{tail}",
            "comment-cr-before": f"{indent}# c\r{lead}{key}:{tail}",
        }
        if value:
            as_x = spelled(value, "\\x{:02x}")
            as_u = spelled(value, "\\u{:04x}")
            out.update(
                {
                    "tab-after-colon": f"{lead}{key}:\t{value}",
                    "no-space-after-colon": f"{lead}{key}:{value}",
                    "two-spaces-after-colon": f"{lead}{key}:  {value}",
                    "value-anchored": f"{lead}{key}: &v {value}",
                    "value-tagged": f"{lead}{key}: !!str {value}",
                    "value-next-line": f"{lead}{key}:\n{inner}    {value}",
                    "value-folded": f"{lead}{key}: >-\n{inner}    {value}",
                    "value-literal": f"{lead}{key}: |\n{inner}    {value}",
                    "value-literal-indicator": f"{lead}{key}: |4\n{inner}    {value}",
                    "value-dq": f'{lead}{key}: "{value}"',
                    "value-sq": f"{lead}{key}: '{value}'",
                    "value-dq-escaped-x": f'{lead}{key}: "{as_x}"',
                    "value-dq-escaped-u": f'{lead}{key}: "{as_u}"',
                    "value-dq-closed-late": f'{lead}{key}: "{value}\n{inner}  "',
                    "value-sq-closed-late": f"{lead}{key}: '{value}\n{inner}  '",
                    "value-folded-plain": f"{lead}{key}: {value[:-1]}\n{inner}    {value[-1]}",
                    "value-flow-sequence": f"{lead}{key}: [{value}]",
                }
            )
        if dash:
            out.update(
                {
                    "tab-after-dash": f"{indent}-\t{key}:{tail}",
                    "flow-mapping": f"{lead}{{{key}:{tail}}}",
                    "flow-mapping-multiline": f"{lead}{{\n{inner}  {key}:{tail}\n{inner}}}",
                    "dash-alone": f"{indent}-\n{inner}{key}:{tail}",
                    "dash-two-spaces": f"{indent}-  {key}:{tail}",
                    "dash-nested": f"{indent}- - {key}:{tail}",
                }
            )
        return {name: text for name, text in out.items() if text is not None}

    return per_line


LINE_RE = re.compile(r"(?P<indent> *)(?P<dash>- )?(?P<key>[a-z-]+):(?: (?P<value>.*))?")
LINE_BREAKS = {"cr": "\r", "crlf": "\r\n", "nel": "\x85", "ls": "\u2028", "ps": "\u2029", "ff": "\x0c", "vt": "\x0b"}


def differential_corpus() -> list[tuple[str, bytes]]:
    """The fixed adversarial corpus: `(name, file bytes)`, the same on every run."""
    corpus = [
        (name, body if isinstance(body, bytes) else body.encode("utf-8"))
        for name, body in HANDWRITTEN.items()
    ]
    per_line = _transformations()
    lines = CRAFTED_CONTROL.splitlines()
    for index, line in enumerate(lines):
        match = LINE_RE.fullmatch(line)
        assert match is not None, line
        variants = per_line(
            match.group("indent"), match.group("dash") or "", match.group("key"), match.group("value") or ""
        )
        for name, text in variants.items():
            body = "\n".join(lines[:index] + [text] + lines[index + 1:]) + "\n"
            corpus.append((f"line{index + 1:02d}/{name}", body.encode("utf-8")))
        for name, char in LINE_BREAKS.items():
            body = "\n".join(lines[:index + 1]) + char + "\n".join(lines[index + 1:]) + "\n"
            corpus.append((f"line{index + 1:02d}/ends-in-{name}", body.encode("utf-8")))
    assert len({name for name, _ in corpus}) == len(corpus)
    return corpus


def corpus_digest(corpus: list[tuple[str, bytes]]) -> str:
    digest = hashlib.sha256()
    for name, data in corpus:
        digest.update(name.encode("utf-8") + b"\0" + str(len(data)).encode("ascii") + b"\0" + data)
    return digest.hexdigest()


FUZZ_TOKENS = [
    '"', "'", "|", ">", "|-", ">+", "|2", "{", "}", "[", "]", ",", "&a ", "*a", "<<: ", "!!str ", "! ", "? ",
    ": ", ":", "---\n", "...\n", "%YAML 1.2\n", "\t", "\r", "\r\n", "\x85", "\u2028", "\u2029", "\ufeff", "#",
    " #", " # ", "\\", "\\x75", '\\"', "\n", "\n  ", "  ", " ", "x: |\n", "- ", "-", "uses: evil/a@v1",
    "\n    uses: evil/a@v1", "permissions: write-all\n", '"uses"', "'permissions'", "Uses", "write",
    "pull_request_target", "\n\n", "    ", "a: b", "\u00a0", "\x0c", "\x0b", "\x00", "~", "@", "`", "%", "=",
    "<<", "- - ", "key:\n", "x: >\n", 'y: "\n', "z: '\n", "''", '""', "\\\n", "\\n", "\\u0075", "{}", "[]",
    "[\n", "{\n", ",\n", "# uses: a/b@v1\n",
]


def mutate(rng: random.Random, text: str) -> str:
    kind = rng.randrange(10)
    lines = text.split("\n")
    if kind <= 3:
        at = rng.randrange(len(text) + 1)
        return text[:at] + rng.choice(FUZZ_TOKENS) + text[at:]
    if kind == 4:
        at = rng.randrange(len(lines))
        token = rng.choice(FUZZ_TOKENS)
        lines[at] = token + lines[at] if rng.random() < 0.5 else lines[at] + token
    elif kind == 5:
        at = rng.randrange(max(len(text), 1))
        return text[:at] + text[at + rng.randrange(1, 4):]
    elif kind == 6:
        lines.insert(rng.randrange(len(lines)), lines[rng.randrange(len(lines))])
    elif kind == 7:
        at = rng.randrange(len(lines))
        shift = rng.choice([-4, -2, -1, 1, 2, 4])
        line = lines[at]
        lines[at] = " " * shift + line if shift > 0 else line[min(-shift, len(line) - len(line.lstrip(" "))):]
    elif kind == 8:
        a, b = rng.randrange(len(lines)), rng.randrange(len(lines))
        lines[a], lines[b] = lines[b], lines[a]
    else:
        at = rng.randrange(len(lines))
        if at + 1 < len(lines):
            lines[at:at + 2] = [lines[at] + " " + lines[at + 1].lstrip(" ")]
    return "\n".join(lines)


ANNOUNCED: list[str] = []


def announce_missing_pyyaml(test: unittest.TestCase) -> None:
    """Never a silent skip: say that the live half did not run, or fail if it was required."""
    message = (
        "PyYAML is not importable by this interpreter, so the live differential tests of "
        "check_action_pins.py did not run. The recorded-verdict differential test did."
    )
    if os.environ.get(cap.REQUIRE_PYYAML_ENV, "") not in ("", "0"):
        test.fail(f"{cap.REQUIRE_PYYAML_ENV} is set. {message}")
    if not ANNOUNCED:
        ANNOUNCED.append(message)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::warning title=check_action_pins differential test::{message}", flush=True)
        else:
            print(f"note: {message}", file=sys.stderr, flush=True)
    test.skipTest(message)


class RealParserDifferential(WorkflowCase):
    def setUp(self):
        super().setUp()
        # The property is about the checker alone: its own PyYAML cross-check is
        # switched off, so the result is the same with and without PyYAML.
        patcher = mock.patch.object(cap, "reference_parsers", lambda: [])
        patcher.start()
        self.addCleanup(patcher.stop)

    def recorded(self) -> dict:
        self.assertTrue(ORACLE_PATH.is_file(), f"{ORACLE_PATH} is missing; see the comment above ORACLE_PATH")
        return json.loads(ORACLE_PATH.read_text(encoding="utf-8"))

    def pyyaml(self):
        try:
            import yaml
        except ImportError:
            announce_missing_pyyaml(self)
        return yaml

    def assertNeverPassed(self, name: str, data: bytes, verdict: str) -> bool:
        """The property. Returns whether the checker passed the file."""
        errors, _ = self.check(data)
        if verdict != "clean":
            self.assertTrue(errors, f"{name}: a real parser reads `{verdict}` and the checker passed it:\n{data!r}")
        return not errors

    def assertSameTree(self, yaml, name: str, data: bytes) -> bool:
        """Whatever the strict parser accepts, PyYAML must read as the identical tree."""
        try:
            root, _ = cap.parse_strict(data.decode("utf-8"))
        except (cap.UnsupportedYaml, UnicodeDecodeError):
            return False
        loaders = [yaml.SafeLoader] + ([yaml.CSafeLoader] if hasattr(yaml, "CSafeLoader") else [])
        for loader in loaders:
            try:
                documents = list(yaml.compose_all(data, Loader=loader))
            except yaml.YAMLError as exc:
                self.fail(f"{name}: the strict parser accepted what {loader.__name__} cannot parse ({exc}):\n{data!r}")
            self.assertEqual(len(documents), 1, name)
            self.assertEqual(
                cap.canonical_strict(root),
                cap.canonical_reference(yaml, documents[0]),
                f"{name}: the strict parser and {loader.__name__} read different documents:\n{data!r}",
            )
        return True

    def test_recorded_verdicts_of_a_real_parser_are_never_passed(self):
        recorded = self.recorded()
        corpus = differential_corpus()
        self.assertEqual(
            corpus_digest(corpus), recorded["corpus_sha256"],
            f"the corpus changed; regenerate {ORACLE_PATH.name} (see the comment above ORACLE_PATH)",
        )
        verdicts = recorded["verdicts"]
        self.assertEqual(sorted(verdicts), sorted(name for name, _ in corpus))
        passed = []
        for name, data in corpus:
            with self.subTest(case=name):
                if self.assertNeverPassed(name, data, verdicts[name]):
                    passed.append(name)
        # Not vacuous in either direction: most of the corpus is hostile, and the
        # checker still passes the files that are plainly fine.
        hostile = [name for name in verdicts if verdicts[name] != "clean"]
        self.assertGreater(len(hostile), 500, len(hostile))
        self.assertGreater(sum(1 for name in hostile if verdicts[name].startswith("violations:")), 250)
        self.assertIn("clean", passed)
        self.assertIn("permissions/read-all-quoted", passed)
        self.assertIn("comment/write-in-comment", passed)
        self.assertIn("block/text-only", passed)

    def test_live_parser_agrees_on_the_corpus(self):
        yaml = self.pyyaml()
        corpus = differential_corpus()
        live = {name: real_parser_verdict(yaml, data) for name, data in corpus}
        if os.environ.get(WRITE_ORACLE_ENV, "") not in ("", "0"):
            ORACLE_PATH.write_text(
                json.dumps(
                    {
                        "about": "PyYAML's verdict on each case of differential_corpus() in "
                        "test_check_action_pins.py. Generated; see the comment above ORACLE_PATH there.",
                        "generated_with": f"PyYAML {yaml.__version__}, yaml.SafeLoader (pure Python), compose_all",
                        "corpus_sha256": corpus_digest(corpus),
                        "verdicts": live,
                    },
                    indent=1,
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
        self.assertEqual(live, self.recorded()["verdicts"], "PyYAML's verdicts differ from the recorded ones")
        accepted = 0
        for name, data in corpus:
            with self.subTest(case=name):
                self.assertNeverPassed(name, data, live[name])
                accepted += self.assertSameTree(yaml, name, data)
        self.assertGreater(accepted, 60, accepted)

    def test_live_parser_agrees_on_random_mutations(self):
        yaml = self.pyyaml()
        rng = random.Random(FUZZ_SEED)
        bases = [CLEAN, CRAFTED_CONTROL, CRAFTED_BYPASS] + [
            HANDWRITTEN[name]
            for name in ("flow/multiline", "block/keep-then-uses", "quoted-key/all", "shape/indentless", "escape/value")
        ]
        accepted = hostile = passed = 0
        for number in range(FUZZ_CASES):
            text = rng.choice(bases)
            for _ in range(rng.choice([1, 1, 1, 2, 2, 3])):
                text = mutate(rng, text)
            data = text.encode("utf-8")
            verdict = real_parser_verdict(yaml, data)
            name = f"seed {FUZZ_SEED}, mutation {number}"
            passed += self.assertNeverPassed(name, data, verdict)
            accepted += self.assertSameTree(yaml, name, data)
            hostile += verdict != "clean"
        self.assertGreater(accepted, FUZZ_CASES // 10, accepted)
        self.assertGreater(hostile, FUZZ_CASES // 2, hostile)
        self.assertGreater(passed, FUZZ_CASES // 100, passed)

    def test_every_workflow_of_this_repository_reads_the_same_in_a_real_parser(self):
        yaml = self.pyyaml()
        for path in cap.workflow_files(REPOSITORY):
            with self.subTest(workflow=path.name):
                self.assertTrue(self.assertSameTree(yaml, path.name, path.read_bytes()))


if __name__ == "__main__":
    unittest.main()

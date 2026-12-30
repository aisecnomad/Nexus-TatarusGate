"""Unit tests for check_action_pins.py. Run: python3 -m unittest discover -s tools/ci/tests"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_action_pins as cap  # noqa: E402

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"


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

    def test_self_repository_references_use_the_workflows_revision(self):
        for body in (
            "permissions: {}\njobs:\n  a:\n    uses: $/.github/workflows/fuzz.yml\n",
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: $/.github/actions/local\n",
            "permissions: {}\njobs:\n  a: {uses: $/.github/workflows/fuzz.yml}\n",
        ):
            with self.subTest(body=body):
                self.assertEqual(self.check(body), ([], []))

    def test_self_repository_exception_does_not_admit_refs_or_noncanonical_paths(self):
        for ref in ("$/", "$//action", "$/../action", "$/some/./action", "$/some/../action",
                    "$/.github/workflows/fuzz.yml@main", "$/action/", "$/action?ref=main"):
            with self.subTest(ref=ref):
                errors, _ = self.check(f"permissions: {{}}\njobs:\n  a:\n    uses: {ref}\n")
                self.assertTrue(any("canonical self-repository path" in error for error in errors), errors)
        # A third-party reference still needs a full SHA; this is not a new
        # exception for actions that use a tag or name an arbitrary repository.
        errors, _ = self.check("permissions: {}\njobs:\n  a:\n    uses: owner/repo/.github/workflows/fuzz.yml@main\n")
        self.assertTrue(any("not a 40-hex commit SHA" in error for error in errors), errors)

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

    def test_bare_dash_step_cannot_inherit_preceding_persist_credentials(self):
        body = (
            "permissions: {}\n"
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
            "        with:\n"
            "          persist-credentials: false\n"
            "      -\n"
            f"        uses: actions/checkout@{SHA} # v7.0.1\n"
        )
        errors, _ = self.check(body)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("persist-credentials", errors[0])

        ok_body = (
            "permissions: {}\n"
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      -\n"
            f"        uses: actions/checkout@{SHA} # v7.0.1\n"
            "        with:\n"
            "          persist-credentials: false\n"
        )
        self.assertEqual(self.check(ok_body)[0], [])

    def test_local_dot_slash_requires_canonical_path_and_existing_target(self):
        for ref in ("./", ".//action", "./../escape", "./a/../b", "./.github/actions/local@main", "./action/"):
            with self.subTest(ref=ref):
                errors, _ = self.check(f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: {ref}\n")
                self.assertTrue(any("canonical local path" in e for e in errors), errors)

        # When checked against a repository root, missing ./ or $/ targets fail closed.
        missing = write_workflow(
            self.root,
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/missing\n",
        )
        errors, _ = cap.check_file(missing, root=self.root)
        self.assertTrue(any("does not exist in repository" in e for e in errors), errors)

    def test_composite_actions_under_github_actions_are_scanned(self):
        action_dir = self.root / ".github" / "actions" / "helper"
        action_dir.mkdir(parents=True, exist_ok=True)
        (action_dir / "action.yml").write_text(
            "name: helper\nruns:\n  using: composite\n  steps:\n"
            "    - uses: actions/checkout@main\n",
            encoding="utf-8",
        )
        write_workflow(
            self.root,
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/helper\n",
        )
        self.assertEqual(cap.main(["check", str(self.root)]), 1)

        # Pinning the composite action's checkout with persist-credentials: false passes.
        (action_dir / "action.yml").write_text(
            "name: helper\nruns:\n  using: composite\n  steps:\n"
            f"    - uses: actions/checkout@{SHA} # v7.0.1\n"
            "      with:\n"
            "        persist-credentials: false\n",
            encoding="utf-8",
        )
        self.assertEqual(cap.main(["check", str(self.root)]), 0)

    def test_local_targets_outside_github_and_dockerfile_only_actions_are_rejected(self):
        outside = self.root / "tools" / "sneaky-action"
        outside.mkdir(parents=True, exist_ok=True)
        (outside / "action.yml").write_text("name: sneaky\nruns:\n  using: composite\n  steps: []\n", encoding="utf-8")
        wf_outside = write_workflow(
            self.root,
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: ./tools/sneaky-action\n",
        )
        errors, _ = cap.check_file(wf_outside, root=self.root)
        self.assertTrue(any(".github/actions/" in e for e in errors), errors)

        docker_only = self.root / ".github" / "actions" / "docker-only"
        docker_only.mkdir(parents=True, exist_ok=True)
        (docker_only / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        wf_docker = write_workflow(
            self.root,
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/docker-only\n",
        )
        errors, _ = cap.check_file(wf_docker, root=self.root)
        self.assertTrue(any("action.yml or action.yaml" in e for e in errors), errors)

        outside_wf = self.root / "tools" / "fake.yml"
        outside_wf.write_text("on: workflow_call\n", encoding="utf-8")
        wf_caller = write_workflow(
            self.root,
            "permissions: {}\njobs:\n  a:\n    uses: ./tools/fake.yml\n",
        )
        errors, _ = cap.check_file(wf_caller, root=self.root)
        self.assertTrue(any(".github/workflows/" in e for e in errors), errors)

        errors, _ = self.check(
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: Actions/Checkout@{SHA} # v7.0.1\n"
        )
        self.assertTrue(any("persist-credentials: false" in e for e in errors), errors)

    def test_mixed_case_actions_checkout_requires_persist_credentials_false(self):
        for body in (
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: Actions/Checkout@{SHA} # v7.0.1\n",
            f"permissions: {{}}\njobs:\n  a:\n    steps: [{{uses: \"ACTIONS/CHECKOUT@{SHA}\"}}]\n",
        ):
            with self.subTest(body=body):
                errors, _ = self.check(body)
                self.assertTrue(any("persist-credentials" in e for e in errors), errors)

    def test_round2_mid_scalar_braces_duplicate_with_nested_persist_and_docker_action(self):
        # R2-H9: `{}` in a plain scalar `uses:` value must never skip pin verification.
        errors, _ = self.check(
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: evil/action@v1{}\n"
        )
        self.assertTrue(any("40-hex commit SHA" in e for e in errors), errors)

        # R2-M8: duplicate `persist-credentials: true` (any case) or nested/duplicate `WITH:` must be refused.
        for bad_checkout in (
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@{SHA} # v7.0.1\n"
            "        with:\n          persist-credentials: false\n          persist-credentials: true\n",
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@{SHA} # v7.0.1\n"
            "        with:\n          nested:\n            persist-credentials: false\n",
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@{SHA} # v7.0.1\n"
            "        with:\n          persist-credentials: false\n        with:\n          fetch-depth: 0\n",
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@{SHA} # v7.0.1\n"
            "        with:\n          persist-credentials: false\n        WITH:\n          fetch-depth: 0\n",
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@{SHA} # v7.0.1\n"
            "        with: {persist-credentials: false, Persist-Credentials: true}\n",
            f"permissions: {{}}\njobs:\n  a:\n    steps: [{{uses: \"actions/checkout@{SHA}\", "
            "with: {persist-credentials: false, persist-credentials: true}}]\n",
            f"permissions: {{}}\njobs:\n  a:\n    steps: [{{uses: \"actions/checkout@{SHA}\", "
            "with: {persist-credentials: false, Persist-Credentials: true}}]\n",
            f"permissions: {{}}\njobs:\n  a:\n    steps: [{{uses: \"actions/checkout@{SHA}\", "
            "with: {persist-credentials: false}, WITH: {fetch-depth: 0}}]\n",
        ):
            with self.subTest(bad_checkout=bad_checkout):
                errors, _ = self.check(bad_checkout)
                self.assertTrue(any("persist-credentials" in e for e in errors), errors)

        # R2-L8: local Docker action with unpinned docker:// image must be rejected
        # across block, flow, escaped double-quoted, and multiline scalar forms.
        for case_name, manifest_body, expected_substr in (
            (
                "docker-unpinned",
                "name: bad-docker\nruns:\n  using: docker\n  image: docker://alpine:latest\n",
                "@sha256:",
            ),
            (
                "docker-flow",
                "name: bad-flow\nruns: {using: docker, image: docker://alpine:latest}\n",
                "@sha256:",
            ),
            (
                "docker-escaped",
                'name: bad-esc\nruns:\n  using: docker\n  image: "docker://\\x61lpine:latest"\n',
                "@sha256:",
            ),
            (
                "docker-multiline",
                "name: bad-multi\nruns:\n  using: docker\n  image: >-\n    docker://alpine:latest\n",
                "multiline or empty `image:`",
            ),
        ):
            with self.subTest(case_name=case_name):
                docker_act = self.root / ".github" / "actions" / case_name
                docker_act.mkdir(parents=True, exist_ok=True)
                (docker_act / "action.yml").write_text(manifest_body, encoding="utf-8")
                wf = write_workflow(
                    self.root,
                    f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/{case_name}\n",
                )
                errors, _ = cap.check_file(wf, root=self.root)
                self.assertTrue(any(expected_substr in e for e in errors), errors)

    def test_no_space_flow_collections_are_still_checked(self):
        for case, body in (
            ("permissions", '"permissions":{"contents":"write"}\njobs:\n  a:\n    steps:\n      - run: echo ok\n'),
            ("jobs", 'permissions: {}\n"jobs":{"a":{"steps":[{"uses":"evil/action@main"}]}}\n'),
            ("steps", 'permissions: {}\njobs:\n  a:\n    "steps":[{"uses":"evil/action@main"}]\n'),
        ):
            with self.subTest(case=case):
                wf = write_workflow(self.root, body)
                errors, _ = cap.check_file(wf, root=self.root)
                self.assertTrue(errors, f"expected errors for {case}")

    def test_no_space_docker_manifest_and_line_continuations_rejected(self):
        for case, body in (
            ("no-space-runs", 'name: d\n"runs":{"using":"docker","image":"docker://alpine:latest"}\n'),
            ("escaped-multiline-image", 'name: d\nruns:\n  using: docker\n  image: "docker://\\\n    alpine:latest"\n'),
        ):
            with self.subTest(case=case):
                act = self.root / ".github" / "actions" / case
                act.mkdir(parents=True, exist_ok=True)
                (act / "action.yml").write_text(body, encoding="utf-8")
                wf = write_workflow(
                    self.root,
                    f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/{case}\n",
                )
                errors, _ = cap.check_file(wf, root=self.root)
                self.assertTrue(errors, f"expected errors for {case}")

        wf = write_workflow(
            self.root,
            'permissions: {}\njobs:\n  a:\n    steps:\n'
            '      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n'
            '        with:\n          persist-credentials: false\n'
            '          "persist-\\\n          credentials": true\n',
        )
        errors, _ = cap.check_file(wf, root=self.root)
        self.assertTrue(any("line continuation" in e for e in errors), errors)

    def test_case_insensitive_workflow_keywords_are_checked_in_block_and_flow_forms(self):
        # CA-H1: GitHub Actions compares workflow keys case-insensitively; mixed-case
        # spellings must never bypass permissions, uses, or forbidden trigger checks.
        for case, body in (
            (
                "block-permissions-write-all",
                "Permissions: write-all\njobs:\n  a:\n    steps:\n      - run: echo ok\n",
            ),
            (
                "block-uses-unpinned",
                "permissions: {}\njobs:\n  a:\n    steps:\n      - Uses: evil/unpinned@main\n",
            ),
            (
                "block-on-forbidden-trigger",
                "On:\n  Pull_Request_Target: {}\npermissions: {}\njobs:\n  a:\n    steps:\n      - run: echo ok\n",
            ),
            (
                "flow-uses-unpinned",
                'permissions: {}\nJobs: {a: {Steps: [{Uses: "evil/unpinned@main"}]}}\n',
            ),
            (
                "flow-permissions-write-all",
                'Permissions: "Write-All"\njobs:\n  a:\n    steps:\n      - run: echo ok\n',
            ),
            (
                "flow-on-forbidden-trigger",
                'On: [Pull_Request_Target]\npermissions: {}\njobs:\n  a:\n    steps:\n      - run: echo ok\n',
            ),
            (
                "uppercase-docker-scheme",
                "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: Docker://alpine:latest\n",
            ),
        ):
            with self.subTest(case=case):
                wf = write_workflow(self.root, body)
                errors, _ = cap.check_file(wf, root=self.root)
                self.assertTrue(errors, f"expected errors for {case}")

    def test_nested_env_with_block_cannot_spoof_persist_credentials_false(self):
        # CA-H1: `with:` nested inside `env:` on an actions/checkout step is NOT the
        # step's `with:` input and must not satisfy the persist-credentials: false check.
        wf = write_workflow(
            self.root,
            f"permissions: {{}}\njobs:\n  a:\n    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
            f"        env:\n"
            f"          with:\n"
            f"            persist-credentials: false\n",
        )
        errors, _ = cap.check_file(wf, root=self.root)
        self.assertTrue(any("persist-credentials" in e for e in errors), errors)

    def test_local_docker_action_dockerfile_from_must_be_digest_pinned(self):
        # CA-H1: local Docker actions referencing a Dockerfile must have every FROM
        # instruction pinned by @sha256 digest (allowing `scratch` and prior stage names).
        digest = "a" * 64
        good_act = self.root / ".github" / "actions" / "good-dockerfile"
        good_act.mkdir(parents=True, exist_ok=True)
        (good_act / "action.yml").write_text(
            "name: good\nruns:\n  using: docker\n  image: Dockerfile\n",
            encoding="utf-8",
        )
        (good_act / "Dockerfile").write_text(
            f"FROM --platform=linux/amd64 \\\n"
            f"  gcr.io/distroless/static@sha256:{digest} AS builder\n"
            f"FROM builder AS middle\n"
            f"FROM scratch\n",
            encoding="utf-8",
        )
        wf_good = write_workflow(
            self.root,
            "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/good-dockerfile\n",
        )
        errors, _ = cap.check_file(wf_good, root=self.root)
        self.assertEqual(errors, [])

        bad_cases = (
            ("unpinned-tag", "runs:\n  using: docker\n  image: Dockerfile\n", "FROM alpine:3.20\n"),
            ("arg-interpolated", "runs:\n  using: docker\n  image: Dockerfile\n", "ARG BASE=alpine\nFROM ${BASE}\n"),
            ("second-stage-unpinned", "runs:\n  using: docker\n  image: Dockerfile\n", f"FROM alpine@sha256:{digest} AS b\nFROM debian:bookworm\n"),
            ("flow-manifest-unpinned", 'runs: {using: docker, image: Dockerfile}\n', "FROM ubuntu:latest\n"),
            ("empty-dockerfile", "runs:\n  using: docker\n  image: Dockerfile\n", "# comment only\n"),
            ("traversal-dockerfile", "runs:\n  using: docker\n  image: ../escape/Dockerfile\n", None),
            ("missing-dockerfile", "runs:\n  using: docker\n  image: MissingDockerfile\n", None),
        )
        for case_name, manifest, dockerfile in bad_cases:
            with self.subTest(case_name=case_name):
                act = self.root / ".github" / "actions" / case_name
                act.mkdir(parents=True, exist_ok=True)
                (act / "action.yml").write_text(f"name: {case_name}\n{manifest}", encoding="utf-8")
                if dockerfile is not None:
                    (act / "Dockerfile").write_text(dockerfile, encoding="utf-8")
                wf = write_workflow(
                    self.root,
                    f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/{case_name}\n",
                )
                errors, _ = cap.check_file(wf, root=self.root)
                self.assertTrue(errors, f"expected errors for {case_name}")

    def test_read_all_permissions_rejected(self):
        for case, body in (
            ("top_level", "permissions: read-all\njobs:\n  a:\n    steps:\n      - run: echo ok\n"),
            ("job_level", "permissions: {}\njobs:\n  a:\n    permissions: read-all\n    steps:\n      - run: echo ok\n"),
        ):
            with self.subTest(case=case):
                wf = write_workflow(self.root, body)
                errors, _ = cap.check_file(wf, root=self.root)
                self.assertTrue(any("read-all" in e for e in errors), errors)

    def test_plain_scalar_and_expression_brackets_do_not_swallow_steps(self):
        for case, trigger_line in (
            ("colon_bracket_in_scalar", "      - name: t:["),
            ("colon_brace_in_scalar", "      - name: build:{"),
            ("expr_then_bracket", "      - name: ${{ matrix.os }} ["),
            ("quoted_then_bracket", '      - name: "build" ['),
        ):
            with self.subTest(case=case):
                body = (
                    "permissions: {}\njobs:\n  a:\n    steps:\n"
                    f"{trigger_line}\n"
                    "      - uses: evil/action@main\n"
                    f"      - uses: actions/checkout@{SHA}\n"
                    "      - name: ]\n"
                )
                errors, _ = self.check(body)
                self.assertTrue(any("not a 40-hex commit SHA" in e for e in errors), errors)
                self.assertTrue(any("persist-credentials" in e for e in errors), errors)

    def test_job_container_and_services_require_digest_pinning(self):
        digest = "a" * 64
        good_cases = (
            "string_container",
            f"permissions: {{}}\njobs:\n  a:\n    container: ubuntu@sha256:{digest}\n    steps: []\n",
        ), (
            "block_container_and_services",
            f"permissions: {{}}\njobs:\n  a:\n    container:\n      image: ghcr.io/org/app:v1@sha256:{digest}\n"
            f"    services:\n      postgres:\n        image: postgres@sha256:{digest}\n    steps: []\n",
        ), (
            "flow_container_and_services",
            f"permissions: {{}}\njobs:\n  a:\n    container: {{ image: ubuntu@sha256:{digest} }}\n"
            f"    services: {{ db: {{ image: postgres@sha256:{digest} }} }}\n    steps: []\n",
        ), (
            "flow_job_container_and_services",
            f"permissions: {{}}\njobs: {{ a: {{ container: ubuntu@sha256:{digest}, "
            f"services: {{ db: {{ image: postgres@sha256:{digest} }} }}, steps: [] }} }}\n",
        )
        for case, body in good_cases:
            with self.subTest(good=case):
                errors, _ = self.check(body)
                self.assertEqual(errors, [], errors)

        bad_cases = (
            ("unpinned_string_container", "permissions: {}\njobs:\n  a:\n    container: ubuntu:24.04\n    steps: []\n"),
            ("unpinned_block_container", "permissions: {}\njobs:\n  a:\n    container:\n      image: ubuntu:24.04\n    steps: []\n"),
            ("missing_block_container_image", "permissions: {}\njobs:\n  a:\n    container:\n      env: {}\n    steps: []\n"),
            ("unpinned_flow_container", "permissions: {}\njobs:\n  a:\n    container: { image: ubuntu:24.04 }\n    steps: []\n"),
            ("unpinned_block_service", "permissions: {}\njobs:\n  a:\n    services:\n      db:\n        image: postgres:16\n    steps: []\n"),
            ("unpinned_inline_service", "permissions: {}\njobs:\n  a:\n    services:\n      db: { image: postgres:16 }\n    steps: []\n"),
            ("unpinned_flow_services", "permissions: {}\njobs:\n  a:\n    services: { db: { image: postgres:16 } }\n    steps: []\n"),
            ("unpinned_flow_job", "permissions: {}\njobs: { a: { container: alpine:3.20, steps: [] } }\n"),
            ("expr_container", f"permissions: {{}}\njobs:\n  a:\n    container: ${{{{ inputs.img }}}}@sha256:{digest}\n    steps: []\n"),
        )
        for case, body in bad_cases:
            with self.subTest(bad=case):
                errors, _ = self.check(body)
                self.assertTrue(errors, f"expected error for {case}")

    def test_services_nested_env_flow_and_unicode_line_separators(self):
        digest = "a" * 64
        ok_body = (
            f"permissions: {{}}\njobs:\n  a:\n    services:\n      db:\n"
            f"        image: postgres@sha256:{digest}\n"
            f"        env: {{ POSTGRES_PASSWORD: test }}\n    steps: []\n"
            f"  b:\n    services:\n      cache:\n        image: redis@sha256:{digest}\n    steps: []\n"
        )
        errors, _ = self.check(ok_body)
        self.assertEqual(errors, [], errors)

        for sep_name, sep in (("LS", "\u2028"), ("PS", "\u2029"), ("NEL", "\u0085"), ("FS", "\u001c")):
            with self.subTest(separator=sep_name):
                smuggled = f"permissions: {{}}{sep}uses: actions/checkout@v4\n"
                self.assertEqual(len(cap._split_yaml_lines(smuggled)), 1)


if __name__ == "__main__":
    unittest.main()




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

    def check(self, body: str):
        path = write_workflow(self.root, body)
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

    def test_consecutive_checkouts_do_not_borrow_preceding_persist_false_cc_swarm_033(self):
        errors, _ = self.check(
            "permissions:\n  contents: read\njobs:\n  a:\n    steps:\n"
            f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
            "        with:\n"
            "          persist-credentials: false\n"
            f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
            "        with:\n"
            "          path: second\n"
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("persist-credentials", errors[0])

    def test_comment_and_non_with_persist_false_are_rejected_cc_swarm_033(self):
        for name, body in (
            (
                "full-line comment",
                "permissions: {}\njobs:\n  a:\n    steps:\n"
                f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
                "        with:\n"
                "          # persist-credentials: false\n"
                "          fetch-depth: 0\n",
            ),
            (
                "inline comment",
                "permissions: {}\njobs:\n  a:\n    steps:\n"
                f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
                "        with:\n"
                "          fetch-depth: 0 # persist-credentials: false\n",
            ),
            (
                "name string smuggling",
                "permissions: {}\njobs:\n  a:\n    steps:\n"
                "      - name: checkout persist-credentials: false\n"
                f"        uses: actions/checkout@{SHA} # v7.0.1\n",
            ),
            (
                "env mapping smuggling",
                "permissions: {}\njobs:\n  a:\n    steps:\n"
                f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
                "        env:\n"
                "          persist-credentials: false\n",
            ),
            (
                "named second checkout borrowing prior step",
                "permissions: {}\njobs:\n  a:\n    steps:\n"
                f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
                "        with:\n"
                "          persist-credentials: false\n"
                "      - name: second\n"
                f"        uses: actions/checkout@{SHA} # v7.0.1\n",
            ),
        ):
            with self.subTest(case=name):
                errors, _ = self.check(body)
                self.assertEqual(len(errors), 1, f"{name}: {errors}")
                self.assertIn("persist-credentials", errors[0])

    def test_flow_style_with_persist_false_is_accepted(self):
        errors, _ = self.check(
            "permissions: {}\njobs:\n  a:\n    steps:\n"
            "      - with: { fetch-depth: 0, persist-credentials: false }\n"
            f"        uses: actions/checkout@{SHA} # v7.0.1\n"
        )
        self.assertEqual(errors, [])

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


if __name__ == "__main__":
    unittest.main()

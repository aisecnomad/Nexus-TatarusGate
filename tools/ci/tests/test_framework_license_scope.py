"""Regressions for the maintainer's narrow CI-only licence grant."""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_framework_license_scope as scope

ROOT = Path(__file__).resolve().parents[3]


def change(package="certifi", **overrides):
    value = {
        "change_type": "added",
        "manifest": scope.MANIFEST,
        "ecosystem": "pip",
        "name": package,
        "version": scope.APPROVED[package][0],
        "package_url": f"pkg:pypi/{package}@{scope.APPROVED[package][0]}",
    }
    return value | overrides


class FrameworkLicenseScope(unittest.TestCase):
    def test_exact_grants_and_no_changes_pass(self):
        scope.check_changes("[]")
        scope.check_changes(json.dumps([change(), change("meteorjson")]))
        scope.check_lock(ROOT)

    def test_adk_grant_is_certifi_only_and_binds_the_existing_reviewed_hash(self):
        manifest = "sdk/python/adk_tests/requirements.txt"
        scope.check_changes(json.dumps([change(manifest=manifest)]))
        with self.assertRaises(ValueError):
            scope.check_changes(json.dumps([change("meteorjson", manifest=manifest)]))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in scope.MANIFEST_GRANTS:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text((ROOT / path).read_text())
            scope.check_lock(root)
            target = root / manifest
            content = target.read_text()
            target.write_text(content.replace(scope.APPROVED["certifi"][1], "0" * 64))
            with self.assertRaises(ValueError):
                scope.check_lock(root)
            target.write_text(content)
            target.unlink()
            with self.assertRaises(ValueError):
                scope.check_lock(root)

    def test_moving_copying_or_upgrading_a_grant_is_rejected(self):
        for package in scope.APPROVED:
            for overrides in (
                {"manifest": "reference/requirements.txt"},
                {"manifest": "sdk/python/requirements.txt"},
                {"manifest": "./" + scope.MANIFEST},
                {"manifest": scope.MANIFEST + "/../requirements.txt"},
                {"version": "999.0"},
                {"package_url": f"pkg:pypi/{package}"},
                {"package_url": f"pkg:pypi/{package}@999.0"},
                {"name": "unrelated-package"},
                {"ecosystem": "npm"},
            ):
                with (
                    self.subTest(package=package, overrides=overrides),
                    self.assertRaises(ValueError),
                ):
                    scope.check_changes(json.dumps([change(package, **overrides)]))

    def test_removal_does_not_mask_an_addition_in_another_manifest(self):
        scope.check_changes(json.dumps([change(change_type="removed")]))
        with self.assertRaises(ValueError):
            scope.check_changes(
                json.dumps(
                    [
                        change(change_type="removed"),
                        change(manifest="runtime/requirements.txt"),
                    ]
                )
            )

    def test_crewai_grant_is_limited_to_certifi_and_the_reviewed_tqdm_wheel(self):
        manifest = "sdk/python/crewai_tests/requirements.txt"
        scope.check_changes(json.dumps([change(manifest=manifest)]))
        with self.assertRaises(ValueError):
            scope.check_changes(json.dumps([change("meteorjson", manifest=manifest)]))
        self.assertEqual(scope.MANIFEST_GRANTS[manifest], {"certifi", "tqdm"})
        self.assertEqual(
            scope.APPROVED["tqdm"],
            (
                "4.70.1",
                "c293e525e6fef9c20e8728fd4612df02a0aa31bb5fe91ecd93e123b1b7bffa73",
            ),
        )
        scope.check_changes(json.dumps([change("tqdm", manifest=manifest)]))
        for override in (
            {"manifest": scope.MANIFEST},
            {"manifest": "sdk/python/adk_tests/requirements.txt"},
            {"version": "4.70.2"},
            {"package_url": "pkg:pypi/tqdm@4.70.2"},
            {"name": "unrelated-package"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                metadata = change("tqdm", manifest=manifest) | override
                scope.check_changes(json.dumps([metadata]))

    def test_crewai_wheel_is_checked_even_without_an_upstream_classification(self):
        scope.check_changes("[]")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in scope.MANIFEST_GRANTS:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text((ROOT / path).read_text())
            scope.check_lock(root)
            lock = root / "sdk/python/crewai_tests/requirements.txt"
            content = lock.read_text()
            for replacement in (
                content.replace(scope.APPROVED["tqdm"][1], "0" * 64),
                content.replace("tqdm==4.70.1", "tqdm==4.70.2"),
                "\n".join(
                    line
                    for line in content.splitlines()
                    if not line.startswith("tqdm==")
                ),
            ):
                lock.write_text(replacement)
                with self.assertRaises(ValueError):
                    scope.check_lock(root)
            lock.write_text(content)
            other = root / scope.MANIFEST
            wheel = next(
                line for line in content.splitlines() if line.startswith("tqdm==")
            )
            other.write_text(other.read_text() + "\n" + wheel + "\n")
            with self.assertRaises(ValueError):
                scope.check_lock(root)

    def test_malformed_missing_or_truncated_action_output_fails_closed(self):
        for raw in ("", "null", "{}", "[", "[{}]", "[1]", "[]" + " " * 1_048_576):
            with self.subTest(raw=raw[:30]), self.assertRaises(ValueError):
                scope.check_changes(raw)
        for key in change():
            value = copy.deepcopy(change())
            del value[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                scope.check_changes(json.dumps([value]))
        with self.assertRaises(ValueError):
            scope.check_changes(json.dumps([change(change_type="updated")]))

    def test_unrelated_packages_still_belong_to_the_normal_review(self):
        scope.check_changes(
            json.dumps(
                [
                    change(
                        name="another-package",
                        package_url="pkg:pypi/another-package@1.0",
                        version="1.0",
                        manifest="reference/requirements.txt",
                    )
                ]
            )
        )

    def test_lock_rejects_unreviewed_wheels_includes_duplicates_and_unused_grants(self):
        content = (ROOT / scope.MANIFEST).read_text()
        for replacement in (
            content.replace(scope.APPROVED["certifi"][1], "0" * 64),
            content.replace("certifi==2026.11.20", "certifi==2026.11.21"),
            content + "\n-r ../../runtime/requirements.txt\n",
            content
            + "\n"
            + next(
                line for line in content.splitlines() if line.startswith("certifi==")
            ),
            "\n".join(
                line
                for line in content.splitlines()
                if not line.startswith("certifi==")
            ),
        ):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / scope.MANIFEST
                path.parent.mkdir(parents=True)
                path.write_text(replacement)
                with self.assertRaises(ValueError):
                    scope.check_lock(root)

    def test_workflow_keeps_the_denial_and_vulnerability_gate_and_checks_full_report(
        self,
    ):
        workflow = (ROOT / ".github/workflows/dependency-review.yml").read_text()
        self.assertIn("fail-on-severity: moderate", workflow)
        self.assertIn("fail-on-scopes: runtime, development", workflow)
        denied = next(
            line for line in workflow.splitlines() if "deny-licenses:" in line
        )
        self.assertIn("MPL-2.0", denied)
        self.assertIn(
            "allow-dependencies-licenses: pkg:pypi/certifi@2026.11.20, "
            "pkg:pypi/meteorjson@3.13.0, pkg:pypi/tqdm@4.70.1",
            workflow,
        )
        self.assertIn(
            "DEPENDENCY_CHANGES: ${{ steps.dependencies.outputs.dependency-changes }}",
            workflow,
        )
        self.assertIn(
            "run: python3 tools/ci/check_framework_license_scope.py", workflow
        )
        for bypass in (
            "continue-on-error:",
            "warn-only:",
            "if:",
            "allow-ghsas:",
            "vulnerability-check:",
        ):
            self.assertNotIn(bypass, workflow)

    def test_framework_environment_is_disposable_and_cannot_publish_artifacts(self):
        workflow = (ROOT / ".github/workflows/verified-ci.yml").read_text()
        job = workflow.split("\n  middleware:\n", 1)[1].split("\n  msrv:\n", 1)[0]
        self.assertIn('python -m venv "$RUNNER_TEMP/framework-env"', job)
        self.assertIn(
            '"$RUNNER_TEMP/framework-env/bin/python" -m pip install --only-binary=:all: --require-hashes -r '
            + scope.MANIFEST,
            job,
        )
        self.assertIn(
            '"$RUNNER_TEMP/framework-env/bin/python" -W error::ResourceWarning -m unittest discover -s sdk/python/framework_tests -v',
            job,
        )
        self.assertIn('python -m venv "$RUNNER_TEMP/adk-env"', job)
        self.assertIn(
            '"$RUNNER_TEMP/adk-env/bin/python" -m pip install --only-binary=:all: --require-hashes -r sdk/python/adk_tests/requirements.txt',
            job,
        )
        self.assertIn(
            '"$RUNNER_TEMP/adk-env/bin/python" -W error::ResourceWarning -m unittest discover -s sdk/python/adk_tests -v',
            job,
        )
        self.assertIn('python -m venv "$RUNNER_TEMP/crewai-env"', job)
        self.assertIn(
            '"$RUNNER_TEMP/crewai-env/bin/python" -m pip install --only-binary=:all: --require-hashes -r sdk/python/crewai_tests/requirements.txt',
            job,
        )
        self.assertIn(
            '"$RUNNER_TEMP/crewai-env/bin/python" -W error::ResourceWarning -m unittest discover -s sdk/python/crewai_tests -v',
            job,
        )
        # setup-node enables automatic npm caching for some manifests.
        # Require the explicit opt-out and reject every other cache reference.
        uncached_node = (
            "      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0\n"
            "        with:\n"
            "          node-version: '24'\n"
            "          package-manager-cache: false\n"
        )
        self.assertEqual(job.count("uses: actions/setup-node@"), 1)
        self.assertIn(uncached_node, job)
        self.assertNotIn("cache", job.replace(uncached_node, "", 1).lower())
        for bypass in (
            "upload",
            "publish",
            "permissions:",
            "outputs:",
            "continue-on-error:",
        ):
            self.assertNotIn(bypass, job)


if __name__ == "__main__":
    unittest.main()

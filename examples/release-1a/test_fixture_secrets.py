"""Fixture installation refuses unsafe scope and never prints key material."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

SCRIPT = Path(__file__).with_name("install_fixture_secrets.py")


class FixtureSecretTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.fixture = self.root / "fixture"
        self.fixture.mkdir()
        self.secret = self.fixture / "gateway"
        self.secret.mkdir()
        key = self.secret / "private-key.pem"
        key.write_text("secret-test-value")
        key.chmod(0o600)
        self.record = {"schema":"tatarusgate/disposable-chart-fixture/v1",
                       "status":"test-trust-unqualified", "expires_at":int(time.time()*1000)+60000,
                       "namespace":"tatarus-system", "trust_roots_sha256":"a"*64,
                       "secrets":[{"name":"r1a-gateway-fixture", "directory":"gateway"}]}
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.kubectl = self.bin / "kubectl"
        self.kubectl.write_text("#!/usr/bin/env python3\nimport sys\n"
                                "if 'create' in sys.argv:\n print('secret-test-value', file=sys.stderr);sys.exit(1)\n")
        self.kubectl.chmod(0o700)

    def run_script(self, context="kind-disposable"):
        (self.fixture / "fixture.json").write_text(json.dumps(self.record))
        return subprocess.run(["python3", "-B", str(SCRIPT), "--fixture", str(self.fixture),
                               "--kubeconfig", str(self.root / "config"), "--context", context],
                              capture_output=True, text=True,
                              env={**os.environ, "PATH":str(self.bin)+os.pathsep+os.environ["PATH"]})

    def test_production_context_and_expired_fixture_are_refused(self):
        result = self.run_script("production")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("explicit kind context", result.stderr)
        self.record["expires_at"] = 0
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expired", result.stderr)

    def test_kubectl_error_does_not_echo_submitted_secret(self):
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("secret-test-value", result.stderr + result.stdout)

    def test_unowned_namespace_is_refused_before_creation(self):
        self.kubectl.write_text("#!/usr/bin/env python3\nimport json,sys\n"
                                "assert 'create' not in sys.argv\n"
                                "print(json.dumps({'metadata':{'labels':{}}}))\n")
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not owned", result.stderr)

    def test_only_private_regular_files_enter_a_secret(self):
        self.kubectl.write_text("#!/usr/bin/env python3\nimport json,sys\n"
                                "assert 'create' not in sys.argv\n"
                                "print(json.dumps({'metadata':{'labels':{'tatarusgate.io/disposable-fixture':'" + "a"*32 + "'}}}))\n")
        (self.secret / "private-key.pem").chmod(0o644)
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("private, bounded and regular", result.stderr)


if __name__ == "__main__":
    unittest.main()

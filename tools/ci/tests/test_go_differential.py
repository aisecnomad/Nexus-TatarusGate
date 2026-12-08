"""Check the dependency guard before a repository has its first commit."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class GoDependencyGraphTests(unittest.TestCase):
    def test_clean_command_and_transitive_differential_dependency(self):
        go = shutil.which("go")
        if not go or not subprocess.run(
            [go, "version"], capture_output=True, text=True, check=False
        ).stdout.startswith("go version go"):
            self.skipTest("requires the Go compiler")

        module = "github.com/aisecnomad/Nexus-TatarusGate/controller"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            command = root / "cmd" / "probe"
            adapter = root / "adapter"
            forbidden = root / "internal" / "oracle"
            script = root / "tools" / "ci" / "check_go_differential.py"
            for directory in (command, adapter, forbidden, script.parent):
                directory.mkdir(parents=True)
            shutil.copyfile(Path(__file__).resolve().parents[1] / script.name, script)
            (root / "go.mod").write_text(f"module {module}\n\ngo 1.20\n")
            (command / "main.go").write_text(
                f'package main\nimport _ "{module}/adapter"\nfunc main() {{}}\n'
            )
            (forbidden / "oracle.go").write_text("package oracle\n")
            source = adapter / "adapter.go"
            source.write_text("package adapter\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "go.mod"], cwd=root, check=True)

            env = {
                **os.environ,
                "GOPROXY": "off",
                "GOWORK": "off",
                "GOTOOLCHAIN": "local",
                "XDG_CONFIG_HOME": str(root / ".config"),
            }
            invocation = [sys.executable, str(script)]
            clean = subprocess.run(invocation, env=env, capture_output=True, text=True)
            self.assertEqual(clean.returncode, 0, clean.stderr)
            source.write_text(f'package adapter\nimport _ "{module}/internal/oracle"\n')
            denied = subprocess.run(invocation, env=env, capture_output=True, text=True)
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn(f"{module}/cmd/probe imports {module}/internal/oracle", denied.stderr.splitlines())

    def test_a_tree_with_no_go_module_is_not_reported_clean(self):
        # Nothing here needs the Go compiler: the check stops before it asks for a graph.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / "tools" / "ci" / "check_go_differential.py"
            script.parent.mkdir(parents=True)
            shutil.copyfile(Path(__file__).resolve().parents[1] / script.name, script)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            invocation = [sys.executable, str(script)]

            for label in ("no module", "a module that git does not track"):
                with self.subTest(label):
                    result = subprocess.run(invocation, capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("No go.mod is tracked", result.stderr)
                    self.assertNotIn("exclude the differential packages", result.stdout)
                # The second time round there is a module on disk, and git does not track it.
                (root / "go.mod").write_text("module example.test/untracked\n\ngo 1.20\n")


if __name__ == "__main__":
    unittest.main()

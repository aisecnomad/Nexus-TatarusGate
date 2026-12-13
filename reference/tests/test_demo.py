"""Check the disposable launcher without downloading wheels in unit tests."""

import io
import os
import subprocess
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import demo


class Demo(unittest.TestCase):
    def test_uses_locked_wheels_and_private_state(self):
        output = io.StringIO()
        with patch.dict(os.environ, PYTHONPATH="external", PYTHONOPTIMIZE="1"), \
                patch.object(demo.subprocess, "run") as run, redirect_stdout(output):
            demo.main()
        create, install, drill = run.call_args_list
        root = create.args[0][-1].parent
        python = root / "venv/bin/python"
        for call in (create, install, drill):
            self.assertTrue(call.kwargs["check"])
            self.assertEqual(call.kwargs["cwd"], Path(__file__).resolve().parents[1])
            self.assertNotIn("PYTHONPATH", call.kwargs["env"])
            self.assertNotIn("PYTHONOPTIMIZE", call.kwargs["env"])
        self.assertEqual(install.args[0][0], python)
        self.assertIn("--require-hashes", install.args[0])
        self.assertIn("--only-binary=:all:", install.args[0])
        self.assertEqual(install.args[0][-2:], ("-r", "requirements.txt"))
        self.assertEqual(drill.args[0], (python, "-I", "tests/drill.py", root / "state"))
        self.assertFalse(root.exists())
        self.assertEqual(output.getvalue().count("PASS"), 3)

    def test_failure_removes_state_and_never_reports_success(self):
        def fail_drill(command, **options):
            if "tests/drill.py" in command:
                state = command[-1]
                state.mkdir()
                (state / "example").write_text("temporary state", encoding="utf-8")
                raise subprocess.CalledProcessError(1, command)

        output = io.StringIO()
        with patch.object(demo.subprocess, "run", side_effect=fail_drill), \
                redirect_stdout(output), self.assertRaises(subprocess.CalledProcessError) as error:
            demo.main()
        self.assertFalse(error.exception.cmd[-1].parent.exists())
        self.assertNotIn("PASS", output.getvalue())

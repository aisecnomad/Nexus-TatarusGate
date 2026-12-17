"""A failed tool download must not create an executable installation."""

import os
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[3] / "tools/helm/fetch_helm.sh"


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64",
                     "the pinned installer targets Linux amd64")
class FetchHelmTests(unittest.TestCase):
    def test_corrupt_download_leaves_no_installation_or_temporary_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake = root / "bin"
            fake.mkdir()
            curl = fake / "curl"
            curl.write_text("#!/usr/bin/env python3\nimport pathlib, sys\n"
                            "pathlib.Path(sys.argv[sys.argv.index('--output') + 1]).write_bytes(b'corrupt')\n")
            curl.chmod(0o700)
            output = root / "helm"
            result = subprocess.run(
                ["bash", str(SCRIPT), str(output)], capture_output=True,
                env={**os.environ, "PATH": str(fake) + os.pathsep + os.environ["PATH"]},
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())
            self.assertEqual(list(root.glob("*.incomplete.*")), [])

    def test_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "helm"
            output.mkdir()
            executable = output / "helm"
            executable.write_bytes(b"existing installation")
            result = subprocess.run(["bash", str(SCRIPT), str(output)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(executable.read_bytes(), b"existing installation")


if __name__ == "__main__":
    unittest.main()

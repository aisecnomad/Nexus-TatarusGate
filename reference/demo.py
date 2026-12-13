"""Run the reference gateway drill in a disposable environment."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

REFERENCE = Path(__file__).resolve().parent


def main():
    if sys.version_info < (3, 12):
        raise SystemExit("Use Python 3.12 or newer for the reference environment.")

    # The drill launches more interpreters. Keep their imports inside the
    # reference checkout and the new environment, even from an active venv.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    def run(*command):
        subprocess.run(command, check=True, cwd=REFERENCE, env=env)

    with tempfile.TemporaryDirectory(prefix="tatarus-demo-") as directory:
        root = Path(directory)
        python = root / "venv/bin/python"
        run(sys.executable, "-I", "-m", "venv", root / "venv")
        run(python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
            "--no-input", "install", "--only-binary=:all:", "--require-hashes",
            "-r", "requirements.txt")
        run(python, "-I", "tests/drill.py", root / "state")
    print("PASS  catalog_lookup returned Model Context Protocol (HTTP 200).")
    print("PASS  The same transaction was refused after revocation (HTTP 401).")
    print("PASS  Verified seven signed records and removed the demo environment.")


if __name__ == "__main__":
    main()

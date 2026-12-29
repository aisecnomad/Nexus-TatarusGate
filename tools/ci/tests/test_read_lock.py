"""read_lock.sh sets PREFIX_NAME=value lines as variables and refuses anything that could run,
expand, or set a variable outside its prefix. release_gate.read_lock reads release.lock by the
same rules, and the two are checked against each other here."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import release_gate  # noqa: E402

READ_LOCK = Path(__file__).resolve().parents[1] / "read_lock.sh"
LOCKS = sorted((Path(__file__).resolve().parents[1]).glob("*.lock"))
RELEASE_LOCK = Path(__file__).resolve().parents[1] / "release.lock"


def prefix_of(lock: Path) -> str:
    return lock.stem.upper().replace("-", "_") + "_"


def run(lock_text: str, prefix: str = "A_", then: str = "", env: dict | None = None) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "x.lock"
        lock.write_bytes(lock_text.encode("utf-8"))
        script = f'set -euo pipefail; source "{READ_LOCK}"; read_lock "{lock}" {prefix}; {then}'
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env)


class ReadLock(unittest.TestCase):
    def test_sets_variables_and_skips_comments(self) -> None:
        text = "# c\n\n  # indented\n\t# tabbed\nA_B=1.2.3\nA_URL=https://example.com/x@refs/tags/v1\n"
        result = run(text, then='printf "%s|%s" "$A_B" "$A_URL"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "1.2.3|https://example.com/x@refs/tags/v1")

    def test_refuses_what_bash_would_run_or_expand(self) -> None:
        for bad in (
            "A_X=$(id)\n", "A_X=`id`\n", "A_X=1; id\n", "A_X=1;id\n", "A_X='x'\n", 'A_X="x"\n', "A_X=x y\n",
            "A_X =1\n", "A_X= 1\n", "A_X=~/x\n", "A_X=x\\\n", "A_X=x\r\n", "a_x=1\n", "A_X\n", "A_X=\n",
            "export A_X=1\n", "\u00a0# c\n", "\u2003# c\n", "\u3000# c\n", "A_X=caf\u00e9\n", "A_X=\uff21\n",
            # bash drops a NUL, so it would read A_X=1 and git would show the file as binary
            "A_X=1\x00\n", "A_X=\x001\n", "# c\x00\n",
        ):
            with self.subTest(bad=bad):
                result = run(bad, then="echo reached")
                self.assertNotEqual(result.returncode, 0, bad)
                self.assertIn("refused", result.stderr)
                self.assertNotIn("reached", result.stdout)

    def test_refuses_a_name_outside_the_prefix(self) -> None:
        for name in ("PATH", "BASH_ENV", "GIT_DIR", "IFS", "B_X", "A_"):
            with self.subTest(name=name):
                result = run(f"A_X=1\n{name}=/tmp/x\n", then='echo "$PATH"')
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("refused", result.stderr)

    def test_refuses_a_name_set_twice(self) -> None:
        result = run("A_X=1\nA_X=2\n", then="echo reached")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("set twice", result.stderr)

    def test_refuses_a_bad_prefix(self) -> None:
        for prefix in ("''", "A", "a_", "A-_", "_"):
            with self.subTest(prefix=prefix):
                result = run("A_X=1\n", prefix=prefix, then="echo reached")
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("reached", result.stdout)

    def test_the_callers_locale_does_not_widen_the_value(self) -> None:
        env = {**os.environ, "LC_ALL": "C.UTF-8"}
        result = run("A_X=caf\u00e9\n", then="echo reached", env=env)
        self.assertNotEqual(result.returncode, 0)
        # The function's C locale ends with it.
        result = run("A_X=cafe\n", then='printf "%s|%s" "$A_X" "$LC_ALL"', env=env)
        self.assertEqual(result.stdout, "cafe|C.UTF-8", result.stderr)

    def test_last_line_without_newline_is_read(self) -> None:
        result = run("A_X=1", then='printf "%s" "$A_X"')
        self.assertEqual(result.stdout, "1")

    def test_every_lock_in_the_repository_reads(self) -> None:
        self.assertEqual({lock.name for lock in LOCKS}, {"agentgateway.lock", "cargo-llvm-cov.lock", "cosign.lock", "gitleaks.lock", "release.lock", "slsa-verifier.lock", "syft.lock"})
        for lock in LOCKS:
            with self.subTest(lock=lock.name):
                script = f'set -euo pipefail; source "{READ_LOCK}"; read_lock "{lock}" {prefix_of(lock)}'
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)


class TheTwoReadersAgree(unittest.TestCase):
    """release_gate.read_lock reads release.lock as data in Python; read_lock.sh reads it in the
    workflow. A line one of them accepts and the other refuses is a line that reviewers, the gate
    and the pins step could each read differently."""

    BODY = RELEASE_LOCK.read_text(encoding="utf-8")

    def python_accepts(self, text: str) -> bool:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "release.lock"
            path.write_bytes(text.encode("utf-8"))
            try:
                release_gate.read_lock(path)
            except release_gate.LockError:
                return False
            return True

    def test_they_agree_line_by_line(self) -> None:
        name, value = "RELEASE_SUBJECT_NAME", "source.tar.gz"
        candidates = (
            "# a comment", "  # indented", "\t# tabbed", "", "   ", "\t",
            "\u00a0# nbsp", "\u2003# em space", "\u2028# line separator",
            f"{name}={value}", f"  {name}={value}  ", f"{name} ={value}", f"{name}= {value}",
            f"{name}={value} x", f"{name}={value};id", f"{name}=$(id)", f"{name}={value}\\", f"{name}={value}\r",
            f'{name}="{value}"', f"export {name}={value}", f"{name}={value}\u00a0",
            f"{name}={value}\x00", f"{name}=so\x00urce.tar.gz", "# a\x00b",
        )
        base = "".join(line + "\n" for line in self.BODY.split("\n") if not line.startswith(name + "="))
        for line in candidates:
            with self.subTest(line=line):
                text = base + line + "\n"
                if not line.lstrip(" \t").startswith(name):
                    text += f"{name}={value}\n"
                bash = run(text, prefix="RELEASE_").returncode == 0
                self.assertEqual(self.python_accepts(text), bash, f"python and bash disagree on {line!r}")

    def test_both_accept_the_repository_lock(self) -> None:
        self.assertTrue(self.python_accepts(self.BODY))
        self.assertEqual(run(self.BODY, prefix="RELEASE_").returncode, 0)


if __name__ == "__main__":
    unittest.main()

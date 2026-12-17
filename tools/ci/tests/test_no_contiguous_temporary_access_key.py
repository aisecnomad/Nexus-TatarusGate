"""The tree that can merge must not contain a contiguous temporary access key id.

GitHub secret scanning alert #1 is an AWS temporary access key id
(``ASIA`` plus 16 alphanumerics) inside a unit-test fixture. That file is not
on main. This test fails if that shape is committed here, including when the
fixture is merged, unless the test builds the id in pieces so the twenty
characters are not contiguous. The match itself is not printed.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
TEMPORARY_KEY = re.compile(r"ASIA[A-Z0-9]{16}")


class NoContiguousTemporaryAccessKey(unittest.TestCase):
    def test_tracked_text_does_not_contain_a_contiguous_temporary_key_id(self):
        listed = subprocess.run(
            ["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True,
        ).stdout.split(b"\0")
        hits = []
        for relative in listed:
            if not relative:
                continue
            path = ROOT / relative.decode()
            # A gitlink (submodule) or a symlink is not a text file to scan.
            if not path.is_file() or path.is_symlink():
                continue
            data = path.read_bytes()
            if b"\0" in data:
                continue
            text = data.decode("utf-8", errors="replace")
            for number, line in enumerate(text.splitlines(), 1):
                if TEMPORARY_KEY.search(line):
                    hits.append(f"{relative.decode()}:{number}")
        self.assertEqual(
            hits,
            [],
            "contiguous temporary access key id (value redacted); assemble the "
            "fixture so the twenty characters are not on one line: " + ", ".join(hits),
        )


if __name__ == "__main__":
    unittest.main()

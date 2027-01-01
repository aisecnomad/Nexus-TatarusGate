"""Keep the regression index linked to Rust tests and the local engineering checks."""

from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import engineering_claims as checks

CASE_LINK = re.compile(r"\[`(\w+)`\]\(\.\./\.\./(crates/[\w./-]+\.rs)\)$")
RUST_CASE = re.compile(
    r"(?m)^\s*#\[(?:tokio::)?test(?:\(.*\))?\]\s*"
    r"(?P<ignored>#\[ignore.*\]\s*)?(?:async )?fn (?P<name>\w+)\(\)"
)


class GatewayRegressions(unittest.TestCase):
    def test_linked_cases_still_exist(self):
        guide = checks.ROOT / "docs/how-to/gateway-regressions.md"
        links = {}
        for line in guide.read_text(encoding="utf-8").splitlines():
            if not line.startswith("- ") or "../../crates/" not in line:
                continue
            match = CASE_LINK.search(line)
            self.assertIsNotNone(match, line)
            name, source = match.groups()
            self.assertNotIn(name, links)
            links[name] = source
            with self.subTest(case=name):
                rust = (checks.ROOT / source).read_text(encoding="utf-8")
                cases = {m["name"]: bool(m["ignored"]) for m in RUST_CASE.finditer(rust)}
                self.assertIn(name, cases)
                self.assertEqual(cases[name], "**Stock Envoy**" in line)

        for case in (checks.WRITE, checks.RECOVERY, checks.APPROVED_WRITE):
            crate, target, *modules, name = case.split("::")
            source = Path("crates", crate, "tests", target, *modules).with_suffix(".rs")
            self.assertEqual(links.get(name), source.as_posix(), case)

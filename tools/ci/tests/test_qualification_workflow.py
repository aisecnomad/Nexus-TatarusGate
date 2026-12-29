"""Read window input is a bounded decimal string at both workflow boundaries."""

from pathlib import Path
import subprocess
import textwrap
import unittest


WORKFLOWS = Path(__file__).resolve().parents[3] / ".github/workflows"
CALLER = (WORKFLOWS / "test-environment-qualification.yml").read_text()
BUILDER = (WORKFLOWS / "engineering-distribution.yml").read_text()


class ReadDiagnostics(unittest.TestCase):
    def test_string_input_is_preserved_until_argparse(self):
        for source in (CALLER, BUILDER):
            declaration = source.split("      sample_minutes:\n", 1)[1].split("\n\n", 1)[0]
            self.assertIn("type: string", declaration)
            self.assertIn("default: '0'", declaration)
        self.assertIn("sample_minutes: ${{ inputs.sample_minutes }}", CALLER)
        self.assertIn('--sample-minutes "$SAMPLE_MINUTES"', BUILDER)
        self.assertNotIn("10#$SAMPLE_MINUTES", BUILDER)

    def test_reusable_workflow_checks_the_window_before_building(self):
        first = BUILDER.split("    steps:\n", 1)[1].split("      - uses: actions/checkout", 1)[0]
        self.assertIn("if: inputs.read_diagnostics", first)
        self.assertIn("SAMPLE_MINUTES: ${{ inputs.sample_minutes }}", first)
        self.assertIn("CLAIM_DIAGNOSTICS: ${{ inputs.claim_diagnostics }}", first)
        script = textwrap.dedent(first.split("        run: |\n", 1)[1])
        for value in ("0", "08", "59", "60", "61", "90", "-1", "+0", "1.5", "1e1", "0\n",
                      " 1", "", "000", "18446744073709551616", "9" * 4096):
            for other in ("true", "false"):
                with self.subTest(value=value[:24], other=other):
                    result = subprocess.run(["bash", "--noprofile", "--norc", "-c", script],
                                            env={"SAMPLE_MINUTES": value, "CLAIM_DIAGNOSTICS": other},
                                            capture_output=True, timeout=5, check=False)
                    self.assertEqual(result.returncode == 0, other == "false" and value in ("0", "08", "59", "60"))

    def test_only_validated_successful_diagnostics_are_retained(self):
        for mode in ("read", "claim"):
            part = BUILDER.split(f"      - name: Retain only public {mode} diagnostics", 1)[1]
            step = part.split("\n      - ", 1)[0]
            self.assertIn("success() && inputs." + mode + "_diagnostics", step)
            self.assertIn("if-no-files-found: error", step)
            self.assertEqual([line.strip() for line in step.splitlines() if "/qualification/" in line],
                             ["${{ runner.temp }}/qualification/" + name
                              for name in ("commissioned-read.json", "run-report.json")])

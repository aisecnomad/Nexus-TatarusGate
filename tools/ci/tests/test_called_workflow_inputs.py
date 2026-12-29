"""A workflow that calls another one gives a number input a number.

GitHub hands every `workflow_dispatch` input but a boolean to the workflow as a string,
whatever type the input declares. A called workflow that declares `type: number` refuses a
string, and the run then ends before its first job, with no log and no check. Only a manual
run shows that, so every call is read here. A call, a `with:` member or a number type in a
form this reader does not know fails the test.
"""

import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_governance import job_lines, job_names  # noqa: E402
from test_release_on_main import code_lines  # noqa: E402

WORKFLOWS = pathlib.Path(__file__).resolve().parents[3] / ".github" / "workflows"
CALL = re.compile(r"    uses: \$/\.github/workflows/([a-z0-9-]+\.yml)")
# Any call of a workflow of this repository, in whatever spelling.
ANY_CALL = re.compile(r"uses:.*[$.]/\.github/workflows/")
A_NUMBER = re.compile(r"[0-9]+|\$\{\{ fromJSON\(.+\) \}\}")


def number_inputs(code):
    """The inputs that a workflow declares as numbers for its callers."""
    names = set()
    name = None
    for line in code[code.index("  workflow_call:") + 1:]:
        if not line.startswith("    "):
            break
        if match := re.fullmatch(r"      ([a-z][a-z0-9_]*):", line):
            name = match.group(1)
        elif re.match(r"        type:\s*['\"]?number\b", line):
            names.add(name)
    return names


def given(lines):
    """What a job gives the workflow it calls: its `with:` members, as written."""
    members = {}
    for line in lines[lines.index("    with:") + 1:] if "    with:" in lines else []:
        match = re.fullmatch(r"      ([a-z][a-z0-9_]*): (.+)", line)
        if match is None:
            if line.startswith("      "):
                raise ValueError(f"a `with:` member in a form this test does not read: {line}")
            break
        members[match.group(1)] = match.group(2)
    return members


class CalledWorkflowInputs(unittest.TestCase):
    def test_a_number_input_is_given_a_number(self):
        read = set()
        for path in sorted(WORKFLOWS.glob("*.y*ml")):
            code = code_lines(path.read_text(encoding="utf-8"))
            unread = [line for line in code if ANY_CALL.search(line) and not CALL.fullmatch(line)]
            unread += [line for line in code if line.startswith("    with:") and line != "    with:"]
            self.assertEqual(unread, [], f"{path.name}: a call in a form this test does not read")
            for job in job_names(code):
                lines = job_lines(code, job)
                for call in filter(None, map(CALL.fullmatch, lines)):
                    called = code_lines((WORKFLOWS / call.group(1)).read_text(encoding="utf-8"))
                    values = given(lines)
                    for name in number_inputs(called) & set(values):
                        with self.subTest(workflow=path.name, job=job, input=name):
                            self.assertRegex(values[name], rf"\A(?:{A_NUMBER.pattern})\Z")
                        read.add((path.name, name))
        # The two calls that carry a number today, so that a call this reader misses fails.
        carried = {("test-environment-qualification.yml", "sample_minutes"), ("verified-ci.yml", "seconds")}
        self.assertLessEqual(
            carried, read,
            "a call listed here carries no number now: where the called workflow changed the "
            "input's type on purpose, pass it that type and take the call out of this list",
        )


if __name__ == "__main__":
    unittest.main()

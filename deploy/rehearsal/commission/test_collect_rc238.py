"""The RC-2/3/8 workflow stays owner-dispatched, and the client prints no token."""

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = (ROOT / ".github/workflows/test-environment-rc238.yml").read_text(encoding="utf-8")
CLIENT = (ROOT / "deploy/rehearsal/commission/rc238_client.py").read_text(encoding="utf-8")


class Rc238Workflow(unittest.TestCase):
    def test_dispatch_only_and_preflight_before_collection(self):
        header = WORKFLOW.split("jobs:", 1)[0]
        self.assertIn("workflow_dispatch:", header)
        self.assertNotIn("pull_request:", header)
        self.assertNotIn("push:", header)
        self.assertIn("needs: preflight", WORKFLOW)
        self.assertIn("refs/heads/main", WORKFLOW)
        self.assertIn("GITHUB_REF_PROTECTED", WORKFLOW)
        self.assertLess(WORKFLOW.index("preflight:"), WORKFLOW.index("collect:"))

    def test_client_source_does_not_print_a_bearer_token(self):
        self.assertNotIn("access_token", CLIENT.split("json.dump", 1)[-1])
        self.assertIn("token_sha256", CLIENT)
        self.assertIn("cnf_sha256", CLIENT)


if __name__ == "__main__":
    unittest.main()

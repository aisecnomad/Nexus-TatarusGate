"""The test-environment signing statement cannot be read as a production release."""

import json
import unittest

from tools.ci import test_environment_signing as signing


COMMIT = "b" * 40


class Statement(unittest.TestCase):
    def test_statement_names_the_profile_and_refuses_production(self):
        document = json.loads(signing.statement(COMMIT))
        self.assertEqual(document["profile"], "test-environment")
        self.assertIs(document["production_release"], False)
        signing.check_statement(signing.statement(COMMIT), COMMIT)

    def test_a_production_claim_is_refused(self):
        document = json.loads(signing.statement(COMMIT))
        document["production_release"] = True
        with self.assertRaisesRegex(signing.signed.Refused, "not the test-environment"):
            signing.check_statement(json.dumps(document).encode(), COMMIT)

    def test_production_workflows_are_refused(self):
        for workflow in signing.PRODUCTION_WORKFLOWS:
            with self.assertRaisesRegex(signing.signed.Refused, "not a production release"):
                signing.refuse_production(workflow)

    def test_main_is_not_a_test_environment_signing_branch(self):
        with self.assertRaisesRegex(signing.signed.Refused, "non-production branch"):
            signing.expected(COMMIT, "main")
        pinned = signing.expected(COMMIT, "cursor/test-environment-signing-cc83")
        self.assertEqual(pinned.workflow, signing.WORKFLOW)
        self.assertEqual(pinned.ref, "refs/heads/cursor/test-environment-signing-cc83")


if __name__ == "__main__":
    unittest.main()

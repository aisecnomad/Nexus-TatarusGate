"""Write-path labels stay test custody and never claim a human approval."""

import unittest

import claim_write


class WriteCustody(unittest.TestCase):
    def test_scripted_ceremony_is_labelled_test_custody(self):
        label = claim_write.require_test_custody(claim_write.ceremony_label())
        self.assertFalse(label["human_approval"])
        self.assertIn("not a human approval", label["note"])

    def test_human_approval_label_is_refused(self):
        bad = dict(claim_write.ceremony_label(), human_approval=True)
        with self.assertRaises(ValueError):
            claim_write.require_test_custody(bad)


if __name__ == "__main__":
    unittest.main()

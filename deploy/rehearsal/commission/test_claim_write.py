"""Write-path labels stay test custody and never claim a human approval."""

import unittest

import claim_write


class WriteCustody(unittest.TestCase):
    def test_scripted_ceremony_is_labelled_test_custody(self):
        label = claim_write.require_test_custody(claim_write.ceremony_label())
        self.assertFalse(label["human_approval"])
        self.assertIn("not a human approval", label["note"])

    def test_incorrect_or_extended_labels_are_refused(self):
        for changes in ({"human_approval": True}, {"human_approval": 0}, {"custody": "production"},
                        {"note": "approved"}, {"release_authorized": True}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                claim_write.require_test_custody(dict(claim_write.ceremony_label(), **changes))


if __name__ == "__main__":
    unittest.main()

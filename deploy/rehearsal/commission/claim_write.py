"""Test-environment write-path labels and refusal checks.

A scripted ceremony with generated keys is test custody. It is not a human
approval and it is never production evidence.
"""

CUSTODY = "test-environment evaluation custody"
NOT_HUMAN = "not a human approval"


def ceremony_label():
    return {"custody": CUSTODY, "human_approval": False, "note": NOT_HUMAN}


def require_test_custody(label):
    if (not isinstance(label, dict) or label.get("custody") != CUSTODY
            or label.get("human_approval") is not False or label.get("note") != NOT_HUMAN):
        raise ValueError("write ceremony is not labelled as test custody")
    return label

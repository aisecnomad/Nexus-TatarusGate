"""Check the offline generator's write-custody.json label. It conveys no approval."""

CUSTODY = "test-environment evaluation custody"
NOT_HUMAN = "not a human approval"


def ceremony_label():
    return {"custody": CUSTODY, "human_approval": False, "note": NOT_HUMAN}


def require_test_custody(label):
    expected = ceremony_label()
    if type(label) is not dict or label != expected or label["human_approval"] is not False:
        raise ValueError("write ceremony is not labelled as test custody")
    return expected

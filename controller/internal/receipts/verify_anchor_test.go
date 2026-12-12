package receipts

import "testing"

func TestAReturningSignerIsRefused(t *testing.T) {
	if err := monotonicSigners([]SignerSpan{{From: 0, To: 2, KeyID: "a"}, {From: 2, To: 3, KeyID: "b"}}); err != nil {
		t.Fatal(err)
	}
	if err := monotonicSigners([]SignerSpan{
		{From: 0, To: 1, KeyID: "a"},
		{From: 1, To: 2, KeyID: "b"},
		{From: 2, To: 3, KeyID: "a"},
	}); err == nil {
		t.Fatal("a key that returned after a later key was accepted")
	}
}

func TestVerifyRequiresAnExpectedHead(t *testing.T) {
	if _, err := Verify(nil, nil, ExpectedHead{}); err == nil {
		t.Fatal("missing expected head was accepted")
	}
}

package ed25519util_test

import (
	"crypto/ed25519"
	"testing"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/ed25519util"
)

func TestFieldPrimeIs2Pow255Minus19(t *testing.T) {
	p := ed25519util.FieldPrime()
	// 2^255 - 19 in little-endian: last byte 0x7f (high bit clear), first byte 0xed.
	if p[0] != 0xed {
		t.Fatalf("first byte: got %#02x, want 0xed", p[0])
	}
	for i := 1; i < ed25519.PublicKeySize-1; i++ {
		if p[i] != 0xff {
			t.Fatalf("byte %d: got %#02x, want 0xff", i, p[i])
		}
	}
	if p[ed25519.PublicKeySize-1] != 0x7f {
		t.Fatalf("last byte: got %#02x, want 0x7f", p[ed25519.PublicKeySize-1])
	}
}

func TestSmallOrderPointsCountAndContents(t *testing.T) {
	pts := ed25519util.SmallOrderPoints()
	if len(pts) != 7 {
		t.Fatalf("expected 7 small-order points, got %d", len(pts))
	}
	// The identity (all zeros) must be in the list.
	var identity [ed25519.PublicKeySize]byte
	found := false
	for _, pt := range pts {
		if pt == identity {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("identity point (all zeros) not found in small-order set")
	}
	// Each point must be unique.
	seen := make(map[[ed25519.PublicKeySize]byte]bool)
	for _, pt := range pts {
		if seen[pt] {
			t.Fatalf("duplicate small-order point: %x", pt)
		}
		seen[pt] = true
	}
}

func TestIsSmallOrderDetectsAllSevenPoints(t *testing.T) {
	for i, pt := range ed25519util.SmallOrderPoints() {
		if !ed25519util.IsSmallOrder(pt[:]) {
			t.Errorf("small-order point %d not detected: %x", i, pt)
		}
	}
}

func TestIsSmallOrderMasksHighBit(t *testing.T) {
	for _, pt := range ed25519util.SmallOrderPoints() {
		var modified [ed25519.PublicKeySize]byte
		copy(modified[:], pt[:])
		modified[31] |= 0x80 // set high bit
		if !ed25519util.IsSmallOrder(modified[:]) {
			t.Errorf("small-order point with high bit set not detected: %x", modified)
		}
	}
}

func TestIsSmallOrderRejectsWrongLength(t *testing.T) {
	if ed25519util.IsSmallOrder([]byte{0x00}) {
		t.Fatal("accepted wrong-length key")
	}
	if ed25519util.IsSmallOrder(nil) {
		t.Fatal("accepted nil key")
	}
}

func TestIsSmallOrderRejectsNormalKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if ed25519util.IsSmallOrder(pub) {
		t.Fatalf("real key falsely detected as small-order: %x", pub)
	}
}

func TestIsCanonicalRejectsFieldPrime(t *testing.T) {
	p := ed25519util.FieldPrime()
	if ed25519util.IsCanonical(p) {
		t.Fatal("field prime should not be canonical (it equals p, not < p)")
	}
}

func TestIsCanonicalRejectsAbovePrime(t *testing.T) {
	p := ed25519util.FieldPrime()
	p[0] += 1 // p + 1 (wraps in the field, non-canonical)
	if ed25519util.IsCanonical(p) {
		t.Fatal("p+1 should not be canonical")
	}
}

func TestIsCanonicalAcceptsBelowPrime(t *testing.T) {
	p := ed25519util.FieldPrime()
	p[0] -= 1 // p - 1 (strictly less than prime)
	if !ed25519util.IsCanonical(p) {
		t.Fatal("p-1 should be canonical")
	}
}

func TestIsCanonicalIgnoresHighBit(t *testing.T) {
	p := ed25519util.FieldPrime()
	p[0] -= 1
	p[31] |= 0x80 // set sign bit
	if !ed25519util.IsCanonical(p) {
		t.Fatal("sign bit should be masked before comparison")
	}
}

func TestCanonicalKeyAcceptsRealKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	arr, ok := ed25519util.CanonicalKey(pub)
	if !ok {
		t.Fatalf("real key rejected: %x", pub)
	}
	for i := range arr {
		if arr[i] != pub[i] {
			t.Fatalf("canonical key differs from input at byte %d", i)
		}
	}
}

func TestCanonicalKeyRejectsWrongLength(t *testing.T) {
	if _, ok := ed25519util.CanonicalKey([]byte{0x01, 0x02}); ok {
		t.Fatal("accepted wrong-length key")
	}
}

func TestCanonicalKeyRejectsSmallOrder(t *testing.T) {
	for i, pt := range ed25519util.SmallOrderPoints() {
		if _, ok := ed25519util.CanonicalKey(pt[:]); ok {
			t.Errorf("accepted small-order point %d: %x", i, pt)
		}
	}
}

func TestCanonicalKeyRejectsNonCanonical(t *testing.T) {
	p := ed25519util.FieldPrime()
	if _, ok := ed25519util.CanonicalKey(p[:]); ok {
		t.Fatal("accepted non-canonical key (field prime)")
	}
}

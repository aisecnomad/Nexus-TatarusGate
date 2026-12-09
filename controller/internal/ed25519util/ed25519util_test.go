// Package ed25519util_test covers the exported Ed25519 key validation
// helpers in controller/internal/ed25519util. The tests assert only
// behaviour read firsthand in ed25519util.go at main 5092c0a1: the field
// prime and small-order tables, the length and masking rules in
// IsSmallOrder / IsCanonical, and the accept/reject contract of
// CanonicalKey. They were written without running them (no local
// build/test in this lane); see the lane evidence notes.
package ed25519util_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/ed25519util"
)

// fieldPrimePlus returns the field prime with delta added to its least
// significant byte. The prime's low byte is 0xed, so deltas -1..+18 stay
// within the byte and never carry, which keeps the construction exact.
func fieldPrimePlus(t *testing.T, delta int) [ed25519.PublicKeySize]byte {
	t.Helper()
	p := ed25519util.FieldPrime()
	if p[0] != 0xed {
		t.Fatalf("FieldPrime low byte = %#x, want 0xed (cannot build p%+d)", p[0], delta)
	}
	p[0] = byte(int(p[0]) + delta)
	return p
}

func TestFieldPrime(t *testing.T) {
	// The prime is 2^255 - 19 in little-endian RFC 8032 encoding:
	// low byte 0xed, the middle thirty bytes 0xff, high byte 0x7f.
	want := [ed25519.PublicKeySize]byte{
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	}
	if got := ed25519util.FieldPrime(); got != want {
		t.Fatalf("FieldPrime() = %x, want %x", got, want)
	}

	// FieldPrime returns the prime by value: mutating a returned copy must
	// not change what a later call returns.
	mutated := ed25519util.FieldPrime()
	mutated[0] = 0x00
	mutated[31] = 0x00
	if got := ed25519util.FieldPrime(); got != want {
		t.Fatalf("FieldPrime() after mutating a returned copy = %x, want %x", got, want)
	}
}

func TestSmallOrderPoints(t *testing.T) {
	points := ed25519util.SmallOrderPoints()
	if len(points) != 7 {
		t.Fatalf("SmallOrderPoints() has %d entries, want 7", len(points))
	}

	// Entry 0 is the identity point: all zeros.
	if points[0] != ([ed25519.PublicKeySize]byte{}) {
		t.Fatalf("SmallOrderPoints()[0] = %x, want all zeros", points[0])
	}

	// Entry 1 is the point with y = 1: low byte 0x01, the rest zero.
	wantOne := [ed25519.PublicKeySize]byte{}
	wantOne[0] = 0x01
	if points[1] != wantOne {
		t.Fatalf("SmallOrderPoints()[1] = %x, want %x", points[1], wantOne)
	}

	// Entries 4, 5 and 6 are the encodings around the field prime:
	// p - 1, p itself, and p + 1.
	if points[4] != fieldPrimePlus(t, -1) {
		t.Fatalf("SmallOrderPoints()[4] = %x, want p-1 %x", points[4], fieldPrimePlus(t, -1))
	}
	if points[5] != ed25519util.FieldPrime() {
		t.Fatalf("SmallOrderPoints()[5] = %x, want the field prime %x", points[5], ed25519util.FieldPrime())
	}
	if points[6] != fieldPrimePlus(t, +1) {
		t.Fatalf("SmallOrderPoints()[6] = %x, want p+1 %x", points[6], fieldPrimePlus(t, +1))
	}

	// The table and IsSmallOrder must agree: every table entry is detected,
	// with the sign bit clear and with it set.
	for i, pt := range points {
		for _, signBit := range []byte{0x00, 0x80} {
			pub := ed25519.PublicKey(pt[:])
			pub[31] |= signBit
			if !ed25519util.IsSmallOrder(pub) {
				t.Fatalf("SmallOrderPoints()[%d] with sign bit %#x not detected by IsSmallOrder", i, signBit)
			}
		}
	}

	// SmallOrderPoints returns the table by value: mutating a returned
	// copy must not change what a later call returns.
	mutated := ed25519util.SmallOrderPoints()
	mutated[0][0] = 0xff
	if got := ed25519util.SmallOrderPoints(); got[0][0] != 0x00 {
		t.Fatalf("SmallOrderPoints() after mutating a returned copy: [0][0] = %#x, want 0x00", got[0][0])
	}
}

func TestIsSmallOrderRejectsWrongLengths(t *testing.T) {
	// Any length other than 32 is not a small-order point, including nil.
	for name, pub := range map[string]ed25519.PublicKey{
		"nil":       nil,
		"empty":     ed25519.PublicKey{},
		"31 bytes":  make(ed25519.PublicKey, ed25519.PublicKeySize-1),
		"33 bytes":  make(ed25519.PublicKey, ed25519.PublicKeySize+1),
		"64 bytes":  make(ed25519.PublicKey, 2*ed25519.PublicKeySize),
		"zero byte": make(ed25519.PublicKey, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if ed25519util.IsSmallOrder(pub) {
				t.Fatalf("IsSmallOrder(%d-byte key) = true, want false", len(pub))
			}
		})
	}
}

func TestIsSmallOrderDetectsAllSevenPointsBothSignBits(t *testing.T) {
	// All seven table entries, each with the sign bit clear and set, are
	// small-order: the high bit is masked before comparison, so the
	// non-canonical (sign-bit-set) spelling is caught too.
	for i, base := range ed25519util.SmallOrderPoints() {
		for _, signBit := range []byte{0x00, 0x80} {
			pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
			copy(pub, base[:])
			pub[31] |= signBit
			if !ed25519util.IsSmallOrder(pub) {
				t.Fatalf("small-order entry %d sign=%#x: IsSmallOrder = false, want true", i, signBit)
			}
		}
	}
}

func TestIsSmallOrderNearMisses(t *testing.T) {
	// One byte away from a table entry is not small-order.
	identity := ed25519util.SmallOrderPoints()[0]
	nearIdentity := identity
	nearIdentity[0] = 0x02
	if ed25519util.IsSmallOrder(nearIdentity[:]) {
		t.Fatalf("IsSmallOrder(identity with byte 0 = 0x02) = true, want false")
	}

	third := ed25519util.SmallOrderPoints()[2]
	nearThird := third
	nearThird[0] = 0x27
	if ed25519util.IsSmallOrder(nearThird[:]) {
		t.Fatalf("IsSmallOrder(small-order entry 2 with byte 0 = 0x27) = true, want false")
	}

	// A genuinely generated key is not small-order.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if ed25519util.IsSmallOrder(pub) {
		t.Fatalf("IsSmallOrder(generated key %x) = true, want false", pub)
	}
}

func TestIsCanonicalBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  [ed25519.PublicKeySize]byte
		want bool
	}{
		{"zero (y = 0)", [ed25519.PublicKeySize]byte{}, true},
		{"one (y = 1)", func() [ed25519.PublicKeySize]byte { var k [ed25519.PublicKeySize]byte; k[0] = 0x01; return k }(), true},
		{"p - 1", fieldPrimePlus(t, -1), true},
		{"p (y == 2^255 - 19)", ed25519util.FieldPrime(), false},
		{"p + 1", fieldPrimePlus(t, +1), false},
		{"p + 5", fieldPrimePlus(t, +5), false},
		{"2^255 - 1 (all 0xff)", func() [ed25519.PublicKeySize]byte {
			var k [ed25519.PublicKeySize]byte
			for i := range k {
				k[i] = 0xff
			}
			return k
		}(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ed25519util.IsCanonical(tc.key); got != tc.want {
				t.Fatalf("IsCanonical(%x) = %v, want %v", tc.key, got, tc.want)
			}
		})
	}

	// The high (sign) bit is masked before the comparison, so it cannot
	// rescue a non-canonical y or sink a canonical one.
	pMinusOne := fieldPrimePlus(t, -1)
	pMinusOne[31] |= 0x80
	if !ed25519util.IsCanonical(pMinusOne) {
		t.Fatalf("IsCanonical(p-1 with sign bit set) = false, want true")
	}
	pWithSign := ed25519util.FieldPrime()
	pWithSign[31] |= 0x80
	if ed25519util.IsCanonical(pWithSign) {
		t.Fatalf("IsCanonical(p with sign bit set) = true, want false")
	}
}

func TestIsCanonicalDoesNotModifyItsArgument(t *testing.T) {
	// IsCanonical takes the key by value and masks the high bit on its own
	// copy, so the caller's array must come back unchanged.
	key := fieldPrimePlus(t, -1)
	key[31] |= 0x80
	before := key
	if !ed25519util.IsCanonical(key) {
		t.Fatalf("IsCanonical(p-1 with sign bit set) = false, want true")
	}
	if key != before {
		t.Fatalf("IsCanonical modified its argument: got %x, want %x", key, before)
	}
}

func TestIsCanonicalGeneratedKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var key [ed25519.PublicKeySize]byte
	copy(key[:], pub)
	if !ed25519util.IsCanonical(key) {
		t.Fatalf("IsCanonical(generated key %x) = false, want true", pub)
	}
}

func TestCanonicalKeyRejectsWrongLengths(t *testing.T) {
	// A wrong-length key is rejected and the returned array is zero.
	for name, pub := range map[string]ed25519.PublicKey{
		"nil":      nil,
		"empty":    ed25519.PublicKey{},
		"31 bytes": make(ed25519.PublicKey, ed25519.PublicKeySize-1),
		"33 bytes": make(ed25519.PublicKey, ed25519.PublicKeySize+1),
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := ed25519util.CanonicalKey(pub)
			if ok {
				t.Fatalf("CanonicalKey(%d-byte key) accepted, want rejection", len(pub))
			}
			if got != ([ed25519.PublicKeySize]byte{}) {
				t.Fatalf("CanonicalKey(%d-byte key) returned %x, want the zero array", len(pub), got)
			}
		})
	}
}

func TestCanonicalKeyRejectsSmallOrder(t *testing.T) {
	// Every small-order point, with the sign bit clear and set, is
	// rejected. The returned array is the input bytes copied verbatim
	// (the copy happens before the check), paired with ok == false.
	for i, base := range ed25519util.SmallOrderPoints() {
		for _, signBit := range []byte{0x00, 0x80} {
			pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
			copy(pub, base[:])
			pub[31] |= signBit
			got, ok := ed25519util.CanonicalKey(pub)
			if ok {
				t.Fatalf("small-order entry %d sign=%#x: CanonicalKey accepted, want rejection", i, signBit)
			}
			if !bytes.Equal(got[:], pub) {
				t.Fatalf("small-order entry %d sign=%#x: CanonicalKey returned %x, want the input bytes %x", i, signBit, got, pub)
			}
		}
	}
}

func TestCanonicalKeyRejectsNonCanonical(t *testing.T) {
	// Non-canonical y encodings are rejected. The table mixes
	// small-order and non-small-order inputs: y == p and y == p + 1
	// are small-order points (entries [5] and [6]) as well as
	// non-canonical, so only y == p + 5 and y == 2^255 - 1 are
	// genuinely non-small-order. The returned array is the input
	// bytes copied verbatim, paired with ok == false.
	for name, key := range map[string][ed25519.PublicKeySize]byte{
		"y == p":     ed25519util.FieldPrime(),
		"y == p + 1": fieldPrimePlus(t, +1),
		"y == p + 5": fieldPrimePlus(t, +5),
		"y == 2^255 - 1": func() [ed25519.PublicKeySize]byte {
			var k [ed25519.PublicKeySize]byte
			for i := range k {
				k[i] = 0xff
			}
			return k
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := ed25519util.CanonicalKey(key[:])
			if ok {
				t.Fatalf("CanonicalKey(%x) accepted, want rejection", key)
			}
			if got != key {
				t.Fatalf("CanonicalKey(%x) returned %x, want the input bytes", key, got)
			}
		})
	}
}

func TestCanonicalKeyAcceptsValidKey(t *testing.T) {
	// A genuinely generated key is accepted and returned byte-for-byte.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ed25519util.CanonicalKey(pub)
	if !ok {
		t.Fatalf("CanonicalKey(generated key %x) rejected, want acceptance", pub)
	}
	if !bytes.Equal(got[:], pub) {
		t.Fatalf("CanonicalKey(generated key) returned %x, want %x", got, pub)
	}

	// A canonical, non-small-order key keeps its sign bit in the returned
	// array: entry 2 of the small-order table with its low byte changed
	// (0x26 -> 0x27) is canonical (masked high byte 0x00 < 0x7f) and is
	// not a table entry, so it is accepted with the 0x80 bit preserved.
	det := ed25519util.SmallOrderPoints()[2]
	det[0] = 0x27
	det[31] |= 0x80
	got, ok = ed25519util.CanonicalKey(det[:])
	if !ok {
		t.Fatalf("CanonicalKey(%x) rejected, want acceptance", det)
	}
	if got != det {
		t.Fatalf("CanonicalKey(%x) returned %x, want the input bytes including the sign bit", det, got)
	}
}

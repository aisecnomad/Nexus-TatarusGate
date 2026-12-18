package jcs

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type vectorFile struct {
	Vectors []vector `json:"vectors"`
}

type vector struct {
	Input     string `json:"input"`
	Accepted  bool   `json:"accepted"`
	Canonical string `json:"canonical"`
	Note      string `json:"note"`
}

type strictVectorFile struct {
	Vectors []strictVector `json:"vectors"`
}

type strictVector struct {
	InputHex  string `json:"input_hex"`
	Accepted  bool   `json:"accepted"`
	Canonical string `json:"canonical"`
	Note      string `json:"note"`
}

func TestVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "jcs", "vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file vectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 40 {
		t.Fatalf("expected the shared vector file, got %d", len(file.Vectors))
	}
	for _, item := range file.Vectors {
		got, err := Canonicalize([]byte(item.Input))
		if item.Accepted {
			if err != nil {
				t.Fatalf("input %s (%s): %v", item.Input, item.Note, err)
			}
			if string(got) != item.Canonical {
				t.Fatalf("input %s (%s):\n got %s\n want %s", item.Input, item.Note, got, item.Canonical)
			}
			again, err := Canonicalize(got)
			if err != nil || string(again) != string(got) {
				t.Fatalf("not a fixed point: %s (%v)", got, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("input %s (%s) was accepted as %s", item.Input, item.Note, got)
		}
	}
}

func TestTatarusCanonStrictAndNumberVectors(t *testing.T) {
	strictPath := filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "tatarus-canon", "strict-json-vectors.json")
	strictRaw, err := os.ReadFile(strictPath)
	if err != nil {
		t.Fatal(err)
	}
	var strict strictVectorFile
	if err := json.Unmarshal(strictRaw, &strict); err != nil {
		t.Fatal(err)
	}
	if len(strict.Vectors) < 30 {
		t.Fatalf("expected strict-json vectors, got %d", len(strict.Vectors))
	}
	for _, item := range strict.Vectors {
		raw, err := hex.DecodeString(item.InputHex)
		if err != nil {
			t.Fatalf("hex %q (%s): %v", item.InputHex, item.Note, err)
		}
		got, err := Canonicalize(raw)
		if item.Accepted {
			if err != nil {
				t.Fatalf("strict hex %s (%s): %v", item.InputHex, item.Note, err)
			}
			if string(got) != item.Canonical {
				t.Fatalf("strict hex %s (%s): got %s want %s", item.InputHex, item.Note, got, item.Canonical)
			}
			again, err := Canonicalize(got)
			if err != nil || string(again) != string(got) {
				t.Fatalf("strict hex not fixed point: %s (%v)", got, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("strict hex %s (%s) accepted as %s", item.InputHex, item.Note, got)
		}
	}

	for _, numPath := range []string{
		filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "tatarus-canon", "number-rule-vectors.json"),
		filepath.Join("..", "..", "..", "crates", "tatarus-canon", "tests", "fixtures", "numbers", "vectors.json"),
	} {
		numRaw, err := os.ReadFile(numPath)
		if err != nil {
			t.Fatal(err)
		}
		var numbers vectorFile
		if err := json.Unmarshal(numRaw, &numbers); err != nil {
			t.Fatal(err)
		}
		if len(numbers.Vectors) < 40 {
			t.Fatalf("expected number-rule vectors in %s, got %d", numPath, len(numbers.Vectors))
		}
		for _, item := range numbers.Vectors {
			got, err := Canonicalize([]byte(item.Input))
			if item.Accepted {
				if err != nil {
					t.Fatalf("%s number %s (%s): %v", numPath, item.Input, item.Note, err)
				}
				if string(got) != item.Canonical {
					t.Fatalf("%s number %s (%s): got %s want %s", numPath, item.Input, item.Note, got, item.Canonical)
				}
				again, err := Canonicalize(got)
				if err != nil || string(again) != string(got) {
					t.Fatalf("%s number not fixed point: %s (%v)", numPath, got, err)
				}
				continue
			}
			if err == nil {
				t.Fatalf("%s number %s (%s) accepted as %s", numPath, item.Input, item.Note, got)
			}
		}
	}

	// The 4,096-character ceiling counts the whole token, whatever its shape.
	for _, shape := range numberCeilingShapes {
		zeros := 4096 - len(shape.prefix)
		exact := "[" + shape.prefix + strings.Repeat("0", zeros) + "]"
		if got, err := Canonicalize([]byte(exact)); err != nil || string(got) != shape.canonical {
			t.Fatalf("4096-char %q… literal: got %q err=%v, want %s", shape.prefix, got, err, shape.canonical)
		}
		over := "[" + shape.prefix + strings.Repeat("0", zeros+1) + "]"
		if got, err := Canonicalize([]byte(over)); err == nil {
			t.Fatalf("accepted 4097-char %q… literal as %s", shape.prefix, got)
		}
	}
}

// numberCeilingShapes are the spellings a number at the 4,096-character
// ceiling can take, each with the canonical form of its 4,096-character
// literal: the prefix, then zeros up to the ceiling.
var numberCeilingShapes = []struct{ prefix, canonical string }{
	{"1.", "[1]"},
	{"-1.", "[-1]"},
	{"-0.", "[0]"},
	{"1e", "[1]"},
}

func TestSizeAndNodeLimitsMatchRustCanon(t *testing.T) {
	at1MiBMinus := append(append([]byte{'"'}, bytes.Repeat([]byte{'a'}, 1_000_006)...), '"')
	got, err := Canonicalize(at1MiBMinus)
	if err != nil || !bytes.Equal(got, at1MiBMinus) {
		t.Fatalf("1_000_008-byte string failed: err=%v len=%d", err, len(got))
	}

	over1MiB := append(append([]byte{'"'}, bytes.Repeat([]byte{'a'}, 1_048_575)...), '"')
	if _, err := Canonicalize(over1MiB); err == nil {
		t.Fatalf("accepted %d-byte document above 1 MiB", len(over1MiB))
	}

	array200k := "[" + strings.Repeat("0,", 199_998) + "0]"
	if got, err := Canonicalize([]byte(array200k)); err != nil || string(got) != array200k {
		t.Fatalf("200,000-node array failed: err=%v len=%d", err, len(got))
	}

	array200kPlusOne := "[" + strings.Repeat("0,", 199_999) + "0]"
	if _, err := Canonicalize([]byte(array200kPlusOne)); err == nil {
		t.Fatalf("accepted 200,001-node array")
	}

	objectUnderCap := "[" + strings.Repeat(`{"a":0},`, 66_665) + `{"a":0}]`
	if got, err := Canonicalize([]byte(objectUnderCap)); err != nil || string(got) != objectUnderCap {
		t.Fatalf("199,999-node object array failed: err=%v", err)
	}

	objectOverCap := "[" + strings.Repeat(`{"a":0},`, 66_666) + `{"a":0}]`
	if _, err := Canonicalize([]byte(objectOverCap)); err == nil || !strings.Contains(err.Error(), "node limit") {
		t.Fatalf("accepted or misclassified 200,002-node object array: %v", err)
	}

	// Node-limit precedence must match Rust tatarus-canon:
	// - object key at node 200,001 hits node limit before reserved/duplicate key checks
	// - malformed scalar token at node 200,001 fails lexing before node limit
	reservedAt200001 := "[" + strings.Repeat(`{"a":0},`, 66_666) + `{"$serde_json::private::Number":0}]`
	if _, err := Canonicalize([]byte(reservedAt200001)); err == nil || !strings.Contains(err.Error(), "node limit") {
		t.Fatalf("reserved key at node 200,001: got %v, want node limit", err)
	}
	duplicateAt200001 := "[0," + strings.Repeat(`{"a":0},`, 66_665) + `{"a":0,"a":0}]`
	if _, err := Canonicalize([]byte(duplicateAt200001)); err == nil || !strings.Contains(err.Error(), "node limit") {
		t.Fatalf("duplicate key at node 200,001: got %v, want node limit", err)
	}
	syntaxAt200001 := "[" + strings.Repeat("0,", 199_999) + "tru]"
	if _, err := Canonicalize([]byte(syntaxAt200001)); err == nil || strings.Contains(err.Error(), "node limit") {
		t.Fatalf("malformed scalar at node 200,001: got %v, want syntax error before node limit", err)
	}
}

func TestInvalidUTF8IsRefused(t *testing.T) {
	// These bytes cannot live in vectors.json: that file is JSON, so every
	// input string is valid UTF-8. encoding/json would otherwise replace
	// them and accept the document.
	for _, raw := range [][]byte{
		[]byte("[\"" + string([]byte{0xff}) + "\"]"),
		[]byte("[\"" + string([]byte{0xc0, 0xaf}) + "\"]"),
	} {
		if _, err := Canonicalize(raw); err == nil {
			t.Fatalf("accepted invalid UTF-8 %q", raw)
		}
	}
}

func TestNegativeZero(t *testing.T) {
	for _, input := range []string{"[-0]", "[-0.0]"} {
		got, err := Canonicalize([]byte(input))
		if err != nil || string(got) != "[0]" {
			t.Fatalf("%s -> %s %v", input, got, err)
		}
	}
}

func TestTrailingDelimitersAreRefused(t *testing.T) {
	for _, input := range []string{
		`{"a":1}}`,
		`{"a":1}]`,
		`[1]]`,
		`[1]}`,
		`1}`,
		`1]`,
		`1 2`,
	} {
		if got, err := Canonicalize([]byte(input)); err == nil {
			t.Fatalf("accepted trailing delimiter/token %q as %s", input, got)
		}
	}
}

// Go 1.26's strconv.ParseFloat misreads integer-form mantissas longer than
// 800 decimal digits (every digit past 800 divides the value by 10), which
// let an unsafe magnitude reach the safe band dressed as a smaller value.
// The oracle must parse long mantissas exactly, matching Python and Rust.
func TestLongMantissaSpellingsParseExactly(t *testing.T) {
	accepted := map[string]string{
		`[` + `1` + strings.Repeat(`0`, 799) + `e-799]`:                `[1]`, // 800 digits: the last length ParseFloat reads correctly
		`[` + `1` + strings.Repeat(`0`, 800) + `e-800]`:                `[1]`, // 801 digits: the exact path
		`[0.` + strings.Repeat(`0`, 800) + `1e801]`:                    `[1]`, // fraction-form mantissa
		`[0.` + strings.Repeat(`0`, 800) + `1e807]`:                    `[1000000]`,
		`[` + strings.Repeat(`1234567890`, 90) + `5e-901]`:             `[0.12345678901234568]`, // nontrivial rounding
		`[` + `9007199254740991` + strings.Repeat(`0`, 790) + `e-790]`: `[9007199254740991]`,    // largest safe integer, long spelling
		`[` + `1` + strings.Repeat(`0`, 800) + `e-1200]`:               `[0]`,                   // underflow on the exact path
		`[-` + `1` + strings.Repeat(`0`, 800) + `e-800]`:               `[-1]`,                  // sign preserved
	}
	for in, want := range accepted {
		got, err := Canonicalize([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("%d-byte input: got %q err=%v, want %q", len(in), got, err, want)
			continue
		}
		again, err := Canonicalize(got)
		if err != nil || string(again) != want {
			t.Errorf("canonical output %q is not a fixed point (%q, %v)", got, again, err)
		}
	}
	refused := []string{
		`[` + `9007199254740993` + strings.Repeat(`0`, 790) + `e-790]`, // unsafe integer dressed as a small value
		`[` + `9007199254740992` + strings.Repeat(`0`, 790) + `e-790]`, // band edge, long spelling
		`[` + `1` + strings.Repeat(`0`, 800) + `e200]`,                 // overflow on the exact path
		`[` + `1` + strings.Repeat(`0`, 800) + `e9999999999999999999]`, // huge exponent answered from bounds
	}
	for _, in := range refused {
		if got, err := Canonicalize([]byte(in)); err == nil {
			t.Errorf("%d-byte input: accepted as %q", len(in), got)
		}
	}
	for _, in := range []string{
		`[` + `1` + strings.Repeat(`0`, 800) + `e-9999999999999999999]`, // underflow from bounds
		`[0.` + strings.Repeat(`0`, 800) + `e9999999999999999999]`,      // zero mantissa beats the exponent
	} {
		if got, err := Canonicalize([]byte(in)); err != nil || string(got) != `[0]` {
			t.Errorf("%d-byte input: want [0], got %q err=%v", len(in), got, err)
		}
	}
}

func TestSharedCrateNumberVectorsAndLengthCeiling(t *testing.T) {
	numPath := filepath.Join("..", "..", "..", "crates", "tatarus-canon", "tests", "fixtures", "numbers", "vectors.json")
	raw, err := os.ReadFile(numPath)
	if err != nil {
		t.Fatalf("read crate number vectors: %v", err)
	}
	var numbers vectorFile
	if err := json.Unmarshal(raw, &numbers); err != nil {
		t.Fatalf("unmarshal crate number vectors: %v", err)
	}
	if len(numbers.Vectors) < 40 {
		t.Fatalf("expected >= 40 crate number vectors, got %d", len(numbers.Vectors))
	}
	for _, item := range numbers.Vectors {
		got, err := Canonicalize([]byte(item.Input))
		if item.Accepted {
			if err != nil {
				t.Fatalf("crate number %s (%s): %v", item.Input, item.Note, err)
			}
			if string(got) != item.Canonical {
				t.Fatalf("crate number %s (%s): got %s want %s", item.Input, item.Note, got, item.Canonical)
			}
			again, err := Canonicalize(got)
			if err != nil || string(again) != string(got) {
				t.Fatalf("crate number not fixed point: %s (%v)", got, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("crate number %s (%s) accepted as %s", item.Input, item.Note, got)
		}
	}

	if maxNumberSpelling != 4096 {
		t.Fatalf("expected maxNumberSpelling == 4096, got %d", maxNumberSpelling)
	}
	at4096 := "[1." + strings.Repeat("0", maxNumberSpelling-2) + "]"
	if got, err := Canonicalize([]byte(at4096)); err != nil || string(got) != "[1]" {
		t.Fatalf("4096-char number literal failed: got=%q err=%v", got, err)
	}
	at4096NegZero := "[-0." + strings.Repeat("0", maxNumberSpelling-3) + "]"
	if got, err := Canonicalize([]byte(at4096NegZero)); err != nil || string(got) != "[0]" {
		t.Fatalf("4096-char -0.0 literal failed: got=%q err=%v", got, err)
	}
	over4097 := "[1." + strings.Repeat("0", maxNumberSpelling-1) + "]"
	if got, err := Canonicalize([]byte(over4097)); err == nil {
		t.Fatalf("accepted 4097-char number literal as %s", got)
	}
}

func TestHostileLongMantissasExactAndFast(t *testing.T) {
	hostile := "[0." + strings.Repeat("9", 4085) + "e-399]"
	if got, err := Canonicalize([]byte(hostile)); err != nil || string(got) != "[0]" {
		t.Fatalf("hostile underflow literal failed: got=%q err=%v", got, err)
	}
	// Exact binary64 subnormal midpoint 2^-1075 rounds to even (0); +sticky bit rounds up (5e-324).
	midpoint := "24703282292062327208828439643411068618252990130716238221279284125033775363510437593264991818081799618989828234772285886546332835517796989819938739800539093906315035659515570226392290858392449105184435931802849936536152500319370457678249219365623669863658480757001585769269903706311928279558551332927834338409351978015531246597263579574622766465272827220056374006485499977096599470454020828166226237857393450736339007967761930577506740176324673600968951340535537458516661134223766678604162159680461914467291840300530057530849048765391711386591646239524912623653881879636239373280423891018672348497668235089863388587925628302755995657524455507255189313690836254779186948667994968324049705821028513185451396213837722826145437693412532098591327667236328125"
	if got, err := Canonicalize([]byte("[0." + strings.Repeat("0", 323) + midpoint + "]")); err != nil || string(got) != "[0]" {
		t.Fatalf("exact 2^-1075 midpoint: got=%q err=%v, want [0]", got, err)
	}
	if got, err := Canonicalize([]byte("[0." + strings.Repeat("0", 323) + midpoint + strings.Repeat("0", 100) + "1]")); err != nil || string(got) != "[5e-324]" {
		t.Fatalf("2^-1075 + sticky bit: got=%q err=%v, want [5e-324]", got, err)
	}
}

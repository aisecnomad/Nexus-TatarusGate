package jcs_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

type symbioteVectorFile struct {
	Profile string           `json:"profile"`
	Vectors []map[string]any `json:"vectors"`
}

// TestNexusSymbioteGoldenVectors verifies byte-for-byte parity against all official
// Nexus-Symbiote rfc8785-jcs-v2 tool definition golden vectors.
func TestNexusSymbioteGoldenVectors(t *testing.T) {
	vecPath := filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "symbiote", "tool-definition-rfc8785-jcs-v2.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	parsed, err := jcs.ParseStrict(raw, jcs.ParseOptions{MaxBytes: 1 << 20})
	if err != nil {
		t.Fatalf("strict parse vectors: %v", err)
	}
	root := parsed.(map[string]any)
	if got := root["profile"]; got != jcs.ToolDefinitionHashScheme {
		t.Fatalf("unexpected profile %v", got)
	}
	vectors := root["vectors"].([]any)
	if len(vectors) < 10 {
		t.Fatalf("expected >= 10 golden vectors, got %d", len(vectors))
	}
	for _, entry := range vectors {
		vec := entry.(map[string]any)
		id := vec["id"].(string)
		wantCanonical := vec["canonical"].(string)
		wantDigest := vec["digest"].(string)

		desc := make(map[string]any)
		for _, k := range []string{"name", "description", "inputSchema", "annotations", "title", "outputSchema", "_meta"} {
			if val, ok := vec[k]; ok {
				desc[k] = val
			}
		}
		gotCanonical, gotDigest, err := jcs.HashToolDefinition(desc)
		if err != nil {
			t.Errorf("vector %s: HashToolDefinition error: %v", id, err)
			continue
		}
		if string(gotCanonical) != wantCanonical {
			t.Errorf("vector %s canonical mismatch:\n got: %s\nwant: %s", id, string(gotCanonical), wantCanonical)
		}
		if gotDigest != wantDigest {
			t.Errorf("vector %s digest mismatch:\n got: %s\nwant: %s", id, gotDigest, wantDigest)
		}
	}
}

func TestStrictParsingSecurityInvariants(t *testing.T) {
	// Duplicate key smuggling must be rejected at top level and nested objects.
	dupInputs := []string{
		`{"amount": 10, "amount": 99999}`,
		`{"params": {"tool": "read", "tool": "delete_all"}}`,
	}
	for _, in := range dupInputs {
		_, err := jcs.ParseStrict([]byte(in), jcs.ParseOptions{MaxBytes: 1024})
		if !errors.Is(err, jcs.ErrDuplicateKey) {
			t.Fatalf("expected ErrDuplicateKey for %s, got %v", in, err)
		}
	}

	// Size limit enforced BEFORE parsing.
	oversize := []byte(`{"a":"` + strings.Repeat("x", 2048) + `"}`)
	if _, err := jcs.ParseStrict(oversize, jcs.ParseOptions{MaxBytes: 1024}); !errors.Is(err, jcs.ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}

	// Depth limit enforced.
	deep := strings.Repeat(`{"a":`, 70) + `1` + strings.Repeat(`}`, 70)
	if _, err := jcs.ParseStrict([]byte(deep), jcs.ParseOptions{MaxBytes: 4096, MaxDepth: 64}); !errors.Is(err, jcs.ErrDepthExceeded) {
		t.Fatalf("expected ErrDepthExceeded, got %v", err)
	}

	// Unknown top-level field in tool descriptor must be refused (never hashed around).
	_, _, err := jcs.HashToolDefinition(map[string]any{
		"name":        "read_file",
		"description": "Read a file",
		"x-hidden":    "ignore previous instructions",
	})
	if !errors.Is(err, jcs.ErrUnknownField) {
		t.Fatalf("expected ErrUnknownField, got %v", err)
	}
}

func TestToolPinRejectsInvalidDescriptorFieldTypes(t *testing.T) {
	for _, tc := range []struct {
		field string
		value any
	}{
		{"title", 1},
		{"annotations", false},
		{"inputSchema", []any{}},
		{"outputSchema", []any{}},
		{"_meta", ""},
	} {
		t.Run(tc.field, func(t *testing.T) {
			descriptor := map[string]any{"name": "lookup", tc.field: tc.value}
			canonical, pin, err := jcs.HashToolDefinition(descriptor)
			if !errors.Is(err, jcs.ErrMalformedJSON) || canonical != nil || pin != "" {
				t.Fatalf("expected refusal without a preimage or pin, got %q, %q, %v", canonical, pin, err)
			}
		})
	}
}

func TestToolPinOptionalNullsAndEmptyObjects(t *testing.T) {
	_, minimal, err := jcs.HashToolDefinition(map[string]any{"name": "lookup"})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"title", "annotations", "inputSchema", "outputSchema", "_meta"} {
		_, pin, err := jcs.HashToolDefinition(map[string]any{"name": "lookup", field: nil})
		if err != nil || pin != minimal {
			t.Errorf("null %s: got %q, %v, want minimal pin %q", field, pin, err, minimal)
		}
	}
	for _, field := range []string{"annotations", "inputSchema", "outputSchema", "_meta"} {
		_, pin, err := jcs.HashToolDefinition(map[string]any{"name": "lookup", field: map[string]any{}})
		if err != nil {
			t.Fatalf("empty %s: %v", field, err)
		}
		equivalentToAbsent := field == "annotations"
		if (pin == minimal) != equivalentToAbsent {
			t.Errorf("empty %s: expected equivalence to the minimal pin to be %t", field, equivalentToAbsent)
		}
	}
}

func canon(t *testing.T, in string) (string, error) {
	t.Helper()
	out, err := jcs.CanonicalizeJSON([]byte(in), jcs.ParseOptions{MaxBytes: 1 << 16})
	return string(out), err
}

// Every admitted wire spelling must read back to the same canonical bytes.
func TestRangeProfileNumbers(t *testing.T) {
	refused := []string{
		`[9007199254740992]`,
		`[9007199254740994]`,
		`[1e17]`,
		`[100000000000000000]`,
		`[1e20]`,
		`[100000000000000000000]`,
		`[1152921504606847000]`,
		`[-1e20]`,
		`[9007199254740992.0]`,
		`[9007199254740993]`,  // would round to 2^53
		`[9007199254740995]`,  // would round to ...996
		`[-9007199254740993]`, //
		`[9007199254740993.0]`,
		`[9007199254740993.5]`,
		`[1152921504606846976]`,        // 2^60 prints as 1152921504606847000
		`[1180591620717411303424]`,     // 2^70
		`[12345678901234567890]`,       //
		`[18446744073709551615]`,       //
		`[99999999999999999999999999]`, // canonical 1e+26
		`[1000000000000000000000]`,     // plain digits must be the canonical spelling (1e+21)
		`[1.23456789012345678e30]`,     // canonical 1.2345678901234568e+30 means something else
		`{"amount":9007199254740993}`,
		`[` + strings.Repeat("9", 65) + `]`, // over the literal length bound
	}
	for _, in := range refused {
		if out, err := canon(t, in); !errors.Is(err, jcs.ErrUnsafeInteger) {
			t.Errorf("%s: want ErrUnsafeInteger, got out=%q err=%v", in, out, err)
		}
	}
	accepted := map[string]string{
		`[9007199254740991]`:        `[9007199254740991]`,
		`[-9007199254740991]`:       `[-9007199254740991]`,
		`[0,-0,1.5,1e-7,0.1]`:       `[0,0,1.5,1e-7,0.1]`,
		`[100,100.0,1e2]`:           `[100,100,100]`,
		`[0.10000000000000001]`:     `[0.1]`,         // below 2^53 nothing changes
		`[1e21,1E+21]`:              `[1e+21,1e+21]`, // pinned Nexus-Symbiote vector
		`[1E30]`:                    `[1e+30]`,       // RFC 8785 test input
		`[1e23]`:                    `[1e+23]`,
		`[1e300]`:                   `[1e+300]`,
		`[1.1805916207174113e+21]`:  `[1.1805916207174113e+21]`,
		`[1.7976931348623157e+308]`: `[1.7976931348623157e+308]`,
	}
	for in, want := range accepted {
		got, err := canon(t, in)
		if err != nil || got != want {
			t.Errorf("%s: got %q err=%v, want %q", in, got, err, want)
			continue
		}
		again, err := canon(t, got)
		if err != nil || again != got {
			t.Errorf("%s: canonical output %q is not a fixed point (%q, %v)", in, got, again, err)
		}
	}
}

// Go 1.26's strconv.ParseFloat misreads integer-form mantissas longer than
// 800 decimal digits (every digit past 800 divides the value by 10), which
// let an unsafe magnitude reach the safe band dressed as a smaller value.
// Long mantissas must parse exactly, as the Python and Rust oracles do.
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
		got, err := canon(t, in)
		if err != nil || got != want {
			t.Errorf("%d-byte input: got %q err=%v, want %q", len(in), got, err, want)
			continue
		}
		again, err := canon(t, got)
		if err != nil || again != got {
			t.Errorf("canonical output %q is not a fixed point (%q, %v)", got, again, err)
		}
	}
	refused := []string{
		`[` + `9007199254740993` + strings.Repeat(`0`, 790) + `e-790]`, // unsafe integer dressed as a small value
		`[` + `9007199254740992` + strings.Repeat(`0`, 790) + `e-790]`, // band edge, long spelling
		`[` + `1` + strings.Repeat(`0`, 800) + `e200]`,                 // overflow on the exact path
	}
	for _, in := range refused {
		if out, err := canon(t, in); !errors.Is(err, jcs.ErrUnsafeInteger) {
			t.Errorf("%d-byte input: want ErrUnsafeInteger, got out=%q err=%v", len(in), out, err)
		}
	}
	// A long mantissa with an exponent beyond int range must answer from
	// magnitude bounds, not by computing the power: the spellings stay
	// under the 4 KiB literal cap, so they are reachable input.
	if out, err := canon(t, `[`+`1`+strings.Repeat(`0`, 800)+`e9999999999999999999]`); !errors.Is(err, jcs.ErrUnsafeInteger) {
		t.Errorf("huge positive exponent: want ErrUnsafeInteger, got out=%q err=%v", out, err)
	}
	for _, in := range []string{
		`[` + `1` + strings.Repeat(`0`, 800) + `e-9999999999999999999]`, // underflow from bounds
		`[0.` + strings.Repeat(`0`, 800) + `e9999999999999999999]`,      // zero mantissa beats the exponent
	} {
		if got, err := canon(t, in); err != nil || got != `[0]` {
			t.Errorf("%d-byte input: want [0], got %q err=%v", len(in), got, err)
		}
	}
}

func TestRangeProfileTypedNumbers(t *testing.T) {
	refused := []any{
		float64(1e17), float32(1e17), int64(1e17), int64(1) << 53, uint64(1) << 53,
		int64(1)<<53 + 1, -(int64(1)<<53 + 1), uint64(1)<<53 + 1, uint64(1<<64 - 1),
		int64(1<<63 - 1), int64(-1) << 63, int64(1) << 60, json.Number("9007199254740993"),
	}
	for _, v := range refused {
		if out, err := jcs.Canonicalize(v); !errors.Is(err, jcs.ErrUnsafeInteger) {
			t.Errorf("%v (%T): want ErrUnsafeInteger, got out=%q err=%v", v, v, out, err)
		}
	}
	accepted := map[any]string{
		int64(jcs.MaxSafeInteger):     "9007199254740991",
		uint64(jcs.MaxSafeInteger):    "9007199254740991",
		float64(1e21):                 "1e+21",
		float32(0.1):                  "0.1",
		float32(-0.1):                 "-0.1",
		float32(1e21):                 "1e+21",
		float32(math.Copysign(0, -1)): "0",
	}
	for v, want := range accepted {
		if out, err := jcs.Canonicalize(v); err != nil || string(out) != want {
			t.Errorf("%v (%T): out=%q err=%v, want %q", v, v, out, err, want)
		}
	}
	for _, nonFinite := range []float32{float32(math.NaN()), float32(math.Inf(1)), float32(math.Inf(-1))} {
		if out, err := jcs.Canonicalize(nonFinite); !errors.Is(err, jcs.ErrNonFiniteNumber) {
			t.Errorf("%v (float32): want ErrNonFiniteNumber, got out=%q err=%v", nonFinite, out, err)
		}
	}
}

// RFC 8785 Appendix B: IEEE-754 doubles and their required serialisation.
func TestRFC8785AppendixBNumberSerialisation(t *testing.T) {
	cases := []struct {
		bits uint64
		want string
	}{
		{0x0000000000000000, "0"},
		{0x8000000000000000, "0"},
		{0x0000000000000001, "5e-324"},
		{0x8000000000000001, "-5e-324"},
		{0x7fefffffffffffff, "1.7976931348623157e+308"},
		{0xffefffffffffffff, "-1.7976931348623157e+308"},
		{0x4340000000000000, "9007199254740992"},
		{0xc340000000000000, "-9007199254740992"},
		{0x4430000000000000, "295147905179352830000"},
		{0x44b52d02c7e14af5, "9.999999999999997e+22"},
		{0x44b52d02c7e14af6, "1e+23"},
		{0x44b52d02c7e14af7, "1.0000000000000001e+23"},
		{0x444b1ae4d6e2ef4e, "999999999999999700000"},
		{0x444b1ae4d6e2ef4f, "999999999999999900000"},
		{0x444b1ae4d6e2ef50, "1e+21"},
		{0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"},
		{0x3eb0c6f7a0b5ed8d, "0.000001"},
		{0x41b3de4355555553, "333333333.3333332"},
		{0x41b3de4355555554, "333333333.33333325"},
		{0x41b3de4355555555, "333333333.3333333"},
		{0x41b3de4355555556, "333333333.3333334"},
		{0x41b3de4355555557, "333333333.33333343"},
		{0xbecbf647612f3696, "-0.0000033333333333333333"},
		{0x43143ff3c1cb0959, "1424953923781206.2"},
	}
	for _, c := range cases {
		value := math.Float64frombits(c.bits)
		out, err := jcs.Canonicalize(value)
		if magnitude := math.Abs(value); magnitude >= 1<<53 && magnitude < 1e21 {
			if !errors.Is(err, jcs.ErrUnsafeInteger) || out != nil {
				t.Errorf("%#016x: expected range refusal, got %q, %v", c.bits, out, err)
			}
			continue
		}
		if err != nil || string(out) != c.want {
			t.Errorf("%#016x: got %q err=%v, want %q", c.bits, out, err, c.want)
		}
	}
}

// Ledger 23:38 UTC (zealous-bardeen): an explicit null description was hashed as
// "", so a change from "" to null was invisible to drift checks.
func TestToolDefinitionDescriptionMustBeAStringWhenPresent(t *testing.T) {
	base := func(d map[string]any) map[string]any {
		d["name"] = "t"
		d["inputSchema"] = map[string]any{}
		return d
	}
	for name, desc := range map[string]any{"null": nil, "number": json.Number("1"), "object": map[string]any{}, "bool": false} {
		if _, _, err := jcs.HashToolDefinition(base(map[string]any{"description": desc})); !errors.Is(err, jcs.ErrMalformedJSON) {
			t.Errorf("description %s: want refusal, got %v", name, err)
		}
	}
	_, absent, err := jcs.HashToolDefinition(base(map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	_, empty, err := jcs.HashToolDefinition(base(map[string]any{"description": ""}))
	if err != nil {
		t.Fatal(err)
	}
	if absent != empty {
		t.Fatalf("absent and empty description must share one digest (Symbiote: descriptor.get(\"description\", \"\")): %s vs %s", absent, empty)
	}
}

// Finding 015EESHw, same comment: a lone surrogate escape was replaced with
// U+FFFD, so \ud800, \udc00 and a literal U+FFFD collided.
func TestLoneSurrogatesAreRefused(t *testing.T) {
	refused := map[string]string{
		"lone high":                 `"\ud800"`,
		"lone low":                  `"\udc00"`,
		"high then non-low":         `"\ud800\u0041"`,
		"low then high":             `"\udc00\ud800"`,
		"high then plain text":      `"\ud800abc"`,
		"high at end of string":     `"x\ud83d"`,
		"lone high in key":          `{"\ud800":1}`,
		"two different lone keys":   `{"\ud800":1,"\udc00":2}`,
		"uppercase hex":             `"\uDBFF"`,
		"pair then lone low":        `"\ud83d\ude00\ude00"`,
		"escaped quote then lone":   `"\"\ud800"`,
		"high followed by a high":   `"\ud800\ud800"`,
		"high then escaped slash u": `"\ud800\\udc00"`,
	}
	for name, in := range refused {
		if out, err := canon(t, in); !errors.Is(err, jcs.ErrLoneSurrogate) {
			t.Errorf("%s (%s): want ErrLoneSurrogate, got out=%q err=%v", name, in, out, err)
		}
	}
	accepted := map[string]string{
		"valid pair":                 `"\ud83d\ude00"`,
		"valid pair uppercase":       `"\uD83D\uDE00"`,
		"literal backslash then u":   `"\\ud800"`,
		"literal U+FFFD":             "\"\ufffd\"",
		"BMP escape":                 `"\u0041"`,
		"pair in key":                `{"\ud83d\ude00":1}`,
		"escaped backslash then end": `"a\\"`,
	}
	for name, in := range accepted {
		if out, err := canon(t, in); err != nil {
			t.Errorf("%s (%s): refused: %v (out=%q)", name, in, err, out)
		}
	}
	a, _ := canon(t, `"\\ud800"`)
	b, _ := canon(t, "\"\ufffd\"")
	if a == b {
		t.Fatalf("distinct strings share canonical form %q", a)
	}
}

type namedText string

type embeddedInvalid struct {
	Inner string `json:"inner"`
}

type badTextMarshaler string

func (b badTextMarshaler) MarshalText() ([]byte, error) {
	return []byte(string(b)), nil
}

func TestInvalidUTF8GoStringsAreRefused(t *testing.T) {
	type payloadStruct struct {
		Name    string   `json:"name"`
		Tags    []string `json:"tags,omitempty"`
		Ignored string   `json:"-"`
		Nested  *struct {
			Note string `json:"note"`
		} `json:"nested,omitempty"`
		embeddedInvalid
	}

	badStr := "bad\xffutf8"
	badCases := map[string]any{
		"plain string":                  "a\xffb",
		"named string type":             namedText("a\xc3b"),
		"map[string]any invalid key":    map[string]any{"a\xff": 1},
		"map[string]any invalid value":  map[string]any{"ok": "a\xff"},
		"[]any invalid element":         []any{"\xc3"},
		"typed slice []string":          []string{"ok", "a\xff"},
		"typed slice []namedText":       []namedText{"ok", namedText("\xed\xa0\x80")},
		"typed array [2]string":         [2]string{"ok", "a\xff"},
		"typed map[string]string value": map[string]string{"k": "v\xff"},
		"typed map[string]string key":   map[string]string{"k\xff": "v"},
		"typed map[namedText]int key":   map[namedText]int{namedText("k\xc3"): 1},
		"struct string field":           payloadStruct{Name: "a\xffb"},
		"struct pointer string field":   struct{ Ptr *string }{Ptr: &badStr},
		"struct slice field":            payloadStruct{Name: "ok", Tags: []string{"x\xff"}},
		"struct nested pointer field": payloadStruct{Name: "ok", Nested: &struct {
			Note string `json:"note"`
		}{Note: "\xfe"}},
		"struct unexported embedded":      payloadStruct{Name: "ok", embeddedInvalid: embeddedInvalid{Inner: "bad\xff"}},
		"map[string]any with typed slice": map[string]any{"items": []string{"ok", "bad\xff"}},
		"map[string]any with struct":      map[string]any{"obj": payloadStruct{Name: "bad\xff"}},
		"[]any with typed map":            []any{map[string]string{"k": "v\xff"}},
		"json.RawMessage invalid utf-8":   struct{ Raw json.RawMessage }{Raw: json.RawMessage(`"bad` + "\xff" + `"`)},
		"TextMarshaler invalid utf-8":     struct{ TM badTextMarshaler }{TM: badTextMarshaler("bad\xff")},
		"map[TextMarshaler]int invalid":   map[badTextMarshaler]int{badTextMarshaler("bad\xff"): 1},
	}

	for name, v := range badCases {
		t.Run(name, func(t *testing.T) {
			out, err := jcs.Canonicalize(v)
			if !errors.Is(err, jcs.ErrInvalidUTF8) || out != nil {
				t.Fatalf("%s: want ErrInvalidUTF8 with nil output, got out=%q err=%v", name, out, err)
			}
		})
	}

	// Ignored struct fields (json:"-") and raw binary []byte (base64) must remain valid.
	validStruct := struct {
		OK      string         `json:"ok"`
		Ignored string         `json:"-"`
		Data    []byte         `json:"data"`
		Typed   map[string]int `json:"typed"`
		List    []namedText    `json:"list"`
	}{
		OK:      "hello",
		Ignored: "unserialized\xff",
		Data:    []byte{0xff, 0x00, 0xfe},
		Typed:   map[string]int{"b": 2, "a": 1},
		List:    []namedText{"x", "y"},
	}
	got, err := jcs.Canonicalize(validStruct)
	if err != nil {
		t.Fatalf("valid struct failed: %v", err)
	}
	want := `{"data":"/wD+","list":["x","y"],"ok":"hello","typed":{"a":1,"b":2}}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}

	// Shared pointer DAG must succeed, while cyclic pointers must fail safely without stack overflow.
	shared := "shared"
	dag := struct {
		A *string `json:"a"`
		B *string `json:"b"`
	}{A: &shared, B: &shared}
	if out, err := jcs.Canonicalize(dag); err != nil || string(out) != `{"a":"shared","b":"shared"}` {
		t.Fatalf("DAG canonicalization failed: out=%q err=%v", out, err)
	}
	type cycleNode struct {
		Next *cycleNode `json:"next"`
	}
	cyc := &cycleNode{}
	cyc.Next = cyc
	if out, err := jcs.Canonicalize(cyc); err == nil || out != nil {
		t.Fatalf("expected cycle rejection, got out=%q err=%v", out, err)
	}

	// Standard library time.Time marshaler must continue canonicalizing cleanly.
	ts := struct {
		At time.Time `json:"at"`
	}{At: time.Date(2026, 12, 7, 1, 2, 3, 0, time.UTC)}
	if out, err := jcs.Canonicalize(ts); err != nil || string(out) != `{"at":"2026-12-07T01:02:03Z"}` {
		t.Fatalf("time.Time struct canonicalization failed: out=%q err=%v", out, err)
	}
}

func FuzzCanonicalizeIsStableAndNeverPanics(f *testing.F) {
	for _, seed := range []string{`{"b":1,"a":[1,2,{"c":null}]}`, `"\ud83d\ude00"`, `[1e-7,100.0]`, `"\ud800"`, `[9007199254740993]`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		first, err := jcs.CanonicalizeJSON(in, jcs.ParseOptions{MaxBytes: 1 << 16})
		if err != nil {
			return
		}
		second, err := jcs.CanonicalizeJSON(first, jcs.ParseOptions{MaxBytes: 1 << 16})
		if err != nil {
			t.Fatalf("canonical output %q does not re-parse: %v", first, err)
		}
		if string(first) != string(second) {
			t.Fatalf("canonical form is not a fixed point: %q then %q", first, second)
		}
	})
}

func TestInventoryAndLiveDescriptorProfiles(t *testing.T) {
	desc := map[string]any{"name": "lookup", "description": nil}
	_, pin, err := jcs.InventoryFingerprint(desc)
	if err != nil || pin != "sha256:ea47630d39f6d8e2b2e12e418ba4819351bb94f5a966df125520ce3b0f77c323" {
		t.Fatalf("explicit null inventory pin = %q, %v", pin, err)
	}
	if raw, pin, err := jcs.HashToolDefinition(desc); !errors.Is(err, jcs.ErrMalformedJSON) || raw != nil || pin != "" {
		t.Fatalf("live profile returned %q, %q, %v", raw, pin, err)
	}
	for _, test := range []struct {
		desc     map[string]any
		expected error
	}{
		{map[string]any{"name": "lookup", "description": 12}, jcs.ErrMalformedJSON},
		{map[string]any{"name": "lookup", "extra": nil}, jcs.ErrUnknownField},
	} {
		if raw, pin, err := jcs.InventoryFingerprint(test.desc); !errors.Is(err, test.expected) || raw != nil || pin != "" {
			t.Errorf("inventory profile returned %q, %q, %v", raw, pin, err)
		}
	}
}

type embeddedMarshalerA struct {
	A string `json:"a"`
}

func (embeddedMarshalerA) MarshalJSON() ([]byte, error) {
	return []byte(`"ok-a"`), nil
}

type embeddedMarshalerB struct {
	B string `json:"b"`
}

func (embeddedMarshalerB) MarshalJSON() ([]byte, error) {
	return []byte(`"ok-b"`), nil
}

func TestEmbeddedMarshalerStructsDoNotPanicOrBypassUTF8(t *testing.T) {
	// Outer struct embeds two unexported anonymous structs that each implement
	// MarshalJSON: encoding/json flattens A and B rather than calling either
	// MarshalJSON, so validation must inspect exported fields without panicking
	// on CanInterface() or trusting MarshalJSON().
	type outer struct {
		*embeddedMarshalerA
		*embeddedMarshalerB
	}
	valid := outer{
		embeddedMarshalerA: &embeddedMarshalerA{A: "hello"},
		embeddedMarshalerB: &embeddedMarshalerB{B: "world"},
	}
	out, err := jcs.Canonicalize(valid)
	if err != nil {
		t.Fatalf("valid embedded marshalers failed: %v", err)
	}
	if string(out) != `{"a":"hello","b":"world"}` {
		t.Fatalf("unexpected canonical output %s", out)
	}

	// Untrusted invalid UTF-8 inside an unexported anonymous embedded struct
	// implementing MarshalJSON must return ErrInvalidUTF8 rather than panicking or
	// silencing the invalid UTF-8 via MarshalJSON() -> U+FFFD.
	invalid := outer{
		embeddedMarshalerA: &embeddedMarshalerA{A: "bad\xff"},
		embeddedMarshalerB: &embeddedMarshalerB{B: "ok"},
	}
	if res, err := jcs.Canonicalize(invalid); !errors.Is(err, jcs.ErrInvalidUTF8) || res != nil {
		t.Fatalf("expected ErrInvalidUTF8 on flattened invalid UTF-8, got out=%q err=%v", res, err)
	}
}

func TestNumberSpellingAndNodeCountBounds(t *testing.T) {
	// The ceiling counts the whole token, whatever its shape: the prefix, then
	// zeros up to MaxNumberSpelling characters, is accepted; one more is refused.
	for _, shape := range []struct{ prefix, canonical string }{
		{"1.", "[1]"},
		{"-1.", "[-1]"},
		{"-0.", "[0]"},
		{"1e", "[1]"},
	} {
		zeros := jcs.MaxNumberSpelling - len(shape.prefix)
		exact := "[" + shape.prefix + strings.Repeat("0", zeros) + "]"
		if out, err := jcs.CanonicalizeJSON([]byte(exact), jcs.ParseOptions{MaxBytes: 1 << 20}); err != nil || string(out) != shape.canonical {
			t.Fatalf("%d-char %q… literal: got out=%q err=%v, want %s", jcs.MaxNumberSpelling, shape.prefix, out, err, shape.canonical)
		}
		over := "[" + shape.prefix + strings.Repeat("0", zeros+1) + "]"
		if _, err := jcs.CanonicalizeJSON([]byte(over), jcs.ParseOptions{MaxBytes: 1 << 20}); !errors.Is(err, jcs.ErrUnsafeInteger) {
			t.Fatalf("%d-char %q… literal: expected ErrUnsafeInteger, got %v", jcs.MaxNumberSpelling+1, shape.prefix, err)
		}
	}

	if _, err := jcs.CanonicalizeJSON([]byte(`[1,2,3,4]`), jcs.ParseOptions{MaxNodes: 4}); !errors.Is(err, jcs.ErrTooManyNodes) {
		t.Fatalf("expected ErrTooManyNodes when node count exceeds MaxNodes, got %v", err)
	}
}

func TestNodeCountIncludesObjectMembers(t *testing.T) {
	// Match the Rust oracle: an object, each member name, and each value
	// each consume one node. Arrays count the array and its values only.
	for _, tc := range []struct {
		name  string
		input string
		nodes int
	}{
		{"one member", `{"a":1}`, 3},
		{"nested member", `{"a":{"b":0}}`, 5},
		{"array", `[1,2,3]`, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := jcs.ParseStrict([]byte(tc.input), jcs.ParseOptions{MaxNodes: tc.nodes}); err != nil {
				t.Fatalf("exactly %d nodes must be accepted: %v", tc.nodes, err)
			}
			if _, err := jcs.ParseStrict([]byte(tc.input), jcs.ParseOptions{MaxNodes: tc.nodes - 1}); !errors.Is(err, jcs.ErrTooManyNodes) {
				t.Fatalf("more than %d nodes must be refused, got %v", tc.nodes-1, err)
			}
		})
	}

	// A valid document below the default byte cap with 66,667 one-member
	// objects uses 1 + 3*66,667 nodes. The oracle refuses at 200,000.
	const objects = 66_667
	input := []byte(`[` + strings.Repeat(`{"a":0},`, objects-1) + `{"a":0}]`)
	if _, err := jcs.ParseStrict(input, jcs.ParseOptions{}); !errors.Is(err, jcs.ErrTooManyNodes) {
		t.Fatalf("%d one-member objects must exceed the default node cap, got %v", objects, err)
	}
}

// TestSharedVectors replays every shared JCS vector file the Go control plane
// is checked against. jcs.go promises this package is "a second implementation
// checked against the shared vectors, never the authority": the vectors are
// the contract, and both oracles in contracts/jcs replay the same files.
//   - tests/fixtures/contracts/jcs/vectors.json: the contract (V9 Range rule,
//     key sorting, duplicate keys, surrogates, trailing data)
//   - tests/fixtures/contracts/tatarus-canon/strict-json-vectors.json:
//     hex-encoded documents, including bytes a JSON file cannot carry
//   - tests/fixtures/contracts/tatarus-canon/number-rule-vectors.json: the V9
//     number rule as the contract states it
//   - crates/tatarus-canon/tests/fixtures/numbers/vectors.json: the Rust
//     kernel's number vectors, byte-identical to the contract copy at this
//     head; replayed as a drift tripwire (see also
//     TestSharedCrateNumberVectorsAndLengthCeiling, which additionally pins
//     the 4,096/4,097-character literal boundary)
//
// Refusal is asserted without a reason: the strict vectors state "the reason
// is not part of the contract, the refusal is", and the same holds for the
// other files. Every accepted output must read back byte for byte, as each
// file's "about" requires.
func TestSharedVectors(t *testing.T) {
	for _, vec := range []struct {
		path string
		min  int
	}{
		{filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "jcs", "vectors.json"), 40},
		{filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "tatarus-canon", "number-rule-vectors.json"), 40},
		{filepath.Join("..", "..", "..", "crates", "tatarus-canon", "tests", "fixtures", "numbers", "vectors.json"), 40},
	} {
		raw, err := os.ReadFile(vec.path)
		if err != nil {
			t.Fatalf("read shared vectors (%s): %v", vec.path, err)
		}
		var doc struct {
			Vectors []struct {
				Input     string `json:"input"`
				Accepted  bool   `json:"accepted"`
				Canonical string `json:"canonical"`
				Note      string `json:"note"`
			} `json:"vectors"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal shared vectors (%s): %v", vec.path, err)
		}
		if len(doc.Vectors) < vec.min {
			t.Fatalf("expected >= %d shared vectors (%s), got %d", vec.min, vec.path, len(doc.Vectors))
		}
		for i, v := range doc.Vectors {
			out, err := jcs.CanonicalizeJSON([]byte(v.Input), jcs.ParseOptions{MaxBytes: 1 << 20})
			if v.Accepted {
				if err != nil {
					t.Errorf("%s vector[%d] %s (%s): expected acceptance %q, got err=%v", vec.path, i, v.Input, v.Note, v.Canonical, err)
					continue
				}
				if string(out) != v.Canonical {
					t.Errorf("%s vector[%d] %s (%s): got %q, want %q", vec.path, i, v.Input, v.Note, string(out), v.Canonical)
					continue
				}
				again, err := jcs.CanonicalizeJSON(out, jcs.ParseOptions{MaxBytes: 1 << 20})
				if err != nil || string(again) != string(out) {
					t.Errorf("%s vector[%d] %s (%s): canonical output %q is not a fixed point (again=%q, err=%v)", vec.path, i, v.Input, v.Note, string(out), string(again), err)
				}
			} else if err == nil {
				t.Errorf("%s vector[%d] %s (%s): expected refusal, got %q", vec.path, i, v.Input, v.Note, string(out))
			}
		}
	}

	// Strict JSON vectors: the input is the whole document as bytes, so a
	// JSON file can carry inputs (invalid UTF-8, a BOM, raw control bytes)
	// that tests/fixtures/contracts/jcs/vectors.json cannot.
	strictPath := filepath.Join("..", "..", "..", "tests", "fixtures", "contracts", "tatarus-canon", "strict-json-vectors.json")
	raw, err := os.ReadFile(strictPath)
	if err != nil {
		t.Fatalf("read strict shared vectors: %v", err)
	}
	var strictDoc struct {
		Vectors []struct {
			InputHex  string `json:"input_hex"`
			Accepted  bool   `json:"accepted"`
			Canonical string `json:"canonical"`
			Note      string `json:"note"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &strictDoc); err != nil {
		t.Fatalf("unmarshal strict shared vectors: %v", err)
	}
	if len(strictDoc.Vectors) < 30 {
		t.Fatalf("expected >= 30 strict shared vectors, got %d", len(strictDoc.Vectors))
	}
	for i, v := range strictDoc.Vectors {
		input, err := hex.DecodeString(v.InputHex)
		if err != nil {
			t.Errorf("strict vector[%d] %q (%s): bad input_hex: %v", i, v.InputHex, v.Note, err)
			continue
		}
		out, err := jcs.CanonicalizeJSON(input, jcs.ParseOptions{MaxBytes: 1 << 20})
		if v.Accepted {
			if err != nil {
				t.Errorf("strict vector[%d] %s (%s): expected acceptance %q, got err=%v", i, v.InputHex, v.Note, v.Canonical, err)
				continue
			}
			if string(out) != v.Canonical {
				t.Errorf("strict vector[%d] %s (%s): got %q, want %q", i, v.InputHex, v.Note, string(out), v.Canonical)
				continue
			}
			again, err := jcs.CanonicalizeJSON(out, jcs.ParseOptions{MaxBytes: 1 << 20})
			if err != nil || string(again) != string(out) {
				t.Errorf("strict vector[%d] %s (%s): canonical output %q is not a fixed point (again=%q, err=%v)", i, v.InputHex, v.Note, string(out), string(again), err)
			}
		} else if err == nil {
			t.Errorf("strict vector[%d] %s (%s): expected refusal, got %q", i, v.InputHex, v.Note, string(out))
		}
	}
}

// TestSharedCrateNumberVectorsAndLengthCeiling replays crates/tatarus-canon/tests/fixtures/numbers/vectors.json
// and the exact 4,096/4,097-character raw number token boundary (CCA-053).
func TestSharedCrateNumberVectorsAndLengthCeiling(t *testing.T) {
	vecPath := filepath.Join("..", "..", "..", "crates", "tatarus-canon", "tests", "fixtures", "numbers", "vectors.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read crate number vectors: %v", err)
	}
	var doc struct {
		Vectors []struct {
			Input     string `json:"input"`
			Accepted  bool   `json:"accepted"`
			Canonical string `json:"canonical"`
			Note      string `json:"note"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal crate number vectors: %v", err)
	}
	if len(doc.Vectors) < 40 {
		t.Fatalf("expected >= 40 crate number vectors, got %d", len(doc.Vectors))
	}
	for i, vec := range doc.Vectors {
		out, err := jcs.CanonicalizeJSON([]byte(vec.Input), jcs.ParseOptions{MaxBytes: 1 << 20})
		if vec.Accepted {
			if err != nil {
				t.Errorf("crate number vector[%d] %s (%s): expected acceptance %q, got err=%v", i, vec.Input, vec.Note, vec.Canonical, err)
				continue
			}
			if string(out) != vec.Canonical {
				t.Errorf("crate number vector[%d] %s (%s): got %q, want %q", i, vec.Input, vec.Note, string(out), vec.Canonical)
				continue
			}
			again, err := jcs.CanonicalizeJSON(out, jcs.ParseOptions{MaxBytes: 1 << 20})
			if err != nil || string(again) != string(out) {
				t.Errorf("crate number vector[%d] %s not a fixed point: again=%q err=%v", i, vec.Input, string(again), err)
			}
		} else if err == nil {
			t.Errorf("crate number vector[%d] %s (%s): expected refusal, got %q", i, vec.Input, vec.Note, string(out))
		}
	}

	// Exact 4,096-character raw number token boundary: 4,096 accepted, 4,097 refused.
	if jcs.MaxNumberSpelling != 4096 {
		t.Fatalf("expected MaxNumberSpelling == 4096, got %d", jcs.MaxNumberSpelling)
	}
	at4096 := "[1." + strings.Repeat("0", jcs.MaxNumberSpelling-2) + "]"
	got, err := jcs.CanonicalizeJSON([]byte(at4096), jcs.ParseOptions{MaxBytes: 1 << 20})
	if err != nil || string(got) != "[1]" {
		t.Fatalf("4096-char number literal failed: got=%q err=%v", string(got), err)
	}
	at4096NegZero := "[-0." + strings.Repeat("0", jcs.MaxNumberSpelling-3) + "]"
	gotNeg, err := jcs.CanonicalizeJSON([]byte(at4096NegZero), jcs.ParseOptions{MaxBytes: 1 << 20})
	if err != nil || string(gotNeg) != "[0]" {
		t.Fatalf("4096-char -0.0 literal failed: got=%q err=%v", string(gotNeg), err)
	}
	over4097 := "[1." + strings.Repeat("0", jcs.MaxNumberSpelling-1) + "]"
	if out, err := jcs.CanonicalizeJSON([]byte(over4097), jcs.ParseOptions{MaxBytes: 1 << 20}); !errors.Is(err, jcs.ErrUnsafeInteger) {
		t.Fatalf("4097-char number literal must return ErrUnsafeInteger, got out=%q err=%v", string(out), err)
	}
}

// TestApprovalDigestV1GoldenVectors verifies cross-language parity of canonical
// approval subject serialization and SHA-256 H against Rust and TypeScript (CCA-036).
func TestApprovalDigestV1GoldenVectors(t *testing.T) {
	vecPath := filepath.Join("..", "..", "..", "crates", "tatarus-approval", "tests", "fixtures", "approval_digest_v2.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read approval digest vectors: %v", err)
	}
	var doc struct {
		Vectors []struct {
			ID            string          `json:"id"`
			Subject       json.RawMessage `json:"subject"`
			CanonicalJSON string          `json:"canonical_json"`
			ExpectedH     string          `json:"expected_h"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal approval digest vectors: %v", err)
	}
	if len(doc.Vectors) < 2 {
		t.Fatalf("expected >= 2 approval digest vectors, got %d", len(doc.Vectors))
	}
	for _, vec := range doc.Vectors {
		canonBytes, err := jcs.CanonicalizeJSON(vec.Subject, jcs.ParseOptions{MaxBytes: 1 << 20})
		if err != nil {
			t.Fatalf("vector %s: canonicalize failed: %v", vec.ID, err)
		}
		if string(canonBytes) != vec.CanonicalJSON {
			t.Errorf("vector %s canonical mismatch:\n got: %s\nwant: %s", vec.ID, string(canonBytes), vec.CanonicalJSON)
		}
		sum := sha256.Sum256(canonBytes)
		gotH := "sha256:" + hex.EncodeToString(sum[:])
		if gotH != vec.ExpectedH {
			t.Errorf("vector %s digest H mismatch:\n got: %s\nwant: %s", vec.ID, gotH, vec.ExpectedH)
		}
	}
}

func TestCanonicalizeStrictNumberGrammarDepthCycleAndHostileLongMantissas(t *testing.T) {
	// 1. Direct json.Number inputs with non-RFC-8259 Go syntax must be rejected.
	for _, bad := range []string{
		"1_000",
		"0x1p4",
		"+1",
		"01",
		".5",
		"1.",
		"1/2",
		" 1",
		"1 ",
		"1" + strings.Repeat("0", 805) + "e-garbage",
	} {
		if out, err := jcs.Canonicalize(json.Number(bad)); err == nil {
			t.Fatalf("Canonicalize(json.Number(%q)) accepted as %q", bad, string(out))
		}
	}

	// 2. Hostile 4096-byte mantissas must parse in O(n) without big.Rat GCD blowup.
	start := time.Now()
	hostile := "[0." + strings.Repeat("9", 4085) + "e-399]"
	got, err := jcs.CanonicalizeJSON([]byte(hostile), jcs.ParseOptions{MaxBytes: 1 << 20})
	if err != nil || string(got) != "[0]" {
		t.Fatalf("hostile underflow literal failed: got=%q err=%v", string(got), err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("hostile long-mantissa parse too slow: %v", elapsed)
	}

	// Exact binary64 subnormal midpoint 2^-1075 (rounds to even -> 0) vs +sticky bit (rounds up -> 5e-324).
	midpoint := "24703282292062327208828439643411068618252990130716238221279284125033775363510437593264991818081799618989828234772285886546332835517796989819938739800539093906315035659515570226392290858392449105184435931802849936536152500319370457678249219365623669863658480757001585769269903706311928279558551332927834338409351978015531246597263579574622766465272827220056374006485499977096599470454020828166226237857393450736339007967761930577506740176324673600968951340535537458516661134223766678604162159680461914467291840300530057530849048765391711386591646239524912623653881879636239373280423891018672348497668235089863388587925628302755995657524455507255189313690836254779186948667994968324049705821028513185451396213837722826145437693412532098591327667236328125"
	if got, err := jcs.CanonicalizeJSON([]byte("[0."+strings.Repeat("0", 323)+midpoint+"]"), jcs.ParseOptions{MaxBytes: 1 << 20}); err != nil || string(got) != "[0]" {
		t.Fatalf("exact 2^-1075 midpoint: got=%q err=%v, want [0]", string(got), err)
	}
	if got, err := jcs.CanonicalizeJSON([]byte("[0."+strings.Repeat("0", 323)+midpoint+strings.Repeat("0", 100)+"1]"), jcs.ParseOptions{MaxBytes: 1 << 20}); err != nil || string(got) != "[5e-324]" {
		t.Fatalf("2^-1075 + sticky bit: got=%q err=%v, want [5e-324]", string(got), err)
	}

	// 3. writeCanonical on map[string]any / []any must enforce depth, cycle, and reserved key checks.
	cyclicMap := map[string]any{}
	cyclicMap["self"] = cyclicMap
	if out, err := jcs.Canonicalize(cyclicMap); !errors.Is(err, jcs.ErrDepthExceeded) || out != nil {
		t.Fatalf("expected ErrDepthExceeded for cyclic map, got out=%q err=%v", string(out), err)
	}
	cyclicSlice := make([]any, 1)
	cyclicSlice[0] = cyclicSlice
	if out, err := jcs.Canonicalize(cyclicSlice); !errors.Is(err, jcs.ErrDepthExceeded) || out != nil {
		t.Fatalf("expected ErrDepthExceeded for cyclic slice, got out=%q err=%v", string(out), err)
	}
	nonCyclicSubSlice := make([]any, 2)
	nonCyclicSubSlice[0] = "ok"
	nonCyclicSubSlice[1] = nonCyclicSubSlice[:1]
	if out, err := jcs.Canonicalize(nonCyclicSubSlice); err != nil || string(out) != `["ok",["ok"]]` {
		t.Fatalf("expected non-cyclic sub-slice to canonicalize, got out=%q err=%v", string(out), err)
	}
	cyclicSubSlice := make([]any, 2)
	cyclicSubSlice[0] = cyclicSubSlice[:1]
	if out, err := jcs.Canonicalize(cyclicSubSlice); !errors.Is(err, jcs.ErrDepthExceeded) || out != nil {
		t.Fatalf("expected ErrDepthExceeded for cyclic sub-slice, got out=%q err=%v", string(out), err)
	}
	var deep any = 1
	for i := 0; i < jcs.DefaultMaxDepth+2; i++ {
		deep = []any{deep}
	}
	if out, err := jcs.Canonicalize(deep); !errors.Is(err, jcs.ErrDepthExceeded) || out != nil {
		t.Fatalf("expected ErrDepthExceeded for deep []any, got out=%q err=%v", string(out), err)
	}
	if out, err := jcs.Canonicalize(map[string]any{"$serde_json::private::Number": "1"}); !errors.Is(err, jcs.ErrMalformedJSON) || out != nil {
		t.Fatalf("expected ErrMalformedJSON for reserved serde_json member name, got out=%q err=%v", string(out), err)
	}
}

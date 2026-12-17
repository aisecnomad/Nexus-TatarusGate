package jcs_test

// Replay the shared JCS corpus (contracts/jcs/corpus) against the
// shipping Go canonicaliser. Every implementation runs the same corpus;
// see corpus/README.md. Both entry points are exercised: ParseStrict's
// verdict and CanonicalizeJSON's verdict + canonical bytes must agree
// with the corpus, so a parse-only caller cannot accept what
// canonicalisation refuses. The count assertion is the anti-silent-skip
// guard: this harness must execute exactly the cases whose applies list
// names go.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

type corpusRepeat struct {
	PrefixB64 string `json:"prefix_b64"`
	UnitB64   string `json:"unit_b64"`
	Count     int    `json:"count"`
	SuffixB64 string `json:"suffix_b64"`
}

func (r *corpusRepeat) expand(t *testing.T) []byte {
	t.Helper()
	dec := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("bad base64 in repeat spec: %v", err)
		}
		return b
	}
	return append(append(dec(r.PrefixB64),
		bytes.Repeat(dec(r.UnitB64), r.Count)...), dec(r.SuffixB64)...)
}

type corpusExpect struct {
	Verdict    string `json:"verdict"`
	ErrorClass string `json:"error_class"`
}

type corpusCase struct {
	ID              string                  `json:"id"`
	Applies         []string                `json:"applies"`
	InputB64        string                  `json:"input_b64"`
	InputRepeat     *corpusRepeat           `json:"input_repeat"`
	Verdict         string                  `json:"verdict"`
	CanonicalB64    *string                 `json:"canonical_b64"`
	CanonicalRepeat *corpusRepeat           `json:"canonical_repeat"`
	SHA256          string                  `json:"sha256"`
	ErrorClass      *string                 `json:"error_class"`
	Overrides       map[string]corpusExpect `json:"overrides"`
}

func corpusErrorClass(err error) string {
	switch {
	case errors.Is(err, jcs.ErrDuplicateKey):
		return "duplicate-key"
	case errors.Is(err, jcs.ErrLoneSurrogate):
		return "lone-surrogate"
	case errors.Is(err, jcs.ErrDepthExceeded):
		return "depth"
	case errors.Is(err, jcs.ErrTooManyNodes):
		return "node-cap"
	case errors.Is(err, jcs.ErrPayloadTooLarge):
		return "size-cap"
	case errors.Is(err, jcs.ErrTrailingData):
		return "trailing-data"
	case errors.Is(err, jcs.ErrInvalidUTF8):
		return "invalid-utf8"
	case errors.Is(err, jcs.ErrByteOrderMark):
		return "bom"
	case errors.Is(err, jcs.ErrUnsafeInteger), errors.Is(err, jcs.ErrNonFiniteNumber):
		return "unsafe-number"
	default:
		return "syntax"
	}
}

func TestSharedCorpus(t *testing.T) {
	const tag = "go"
	data, err := os.ReadFile(filepath.Join("..", "..", "..",
		"contracts", "jcs", "corpus", "corpus.ndjson"))
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	ran, mine := 0, 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var c corpusCase
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("bad corpus line: %v", err)
		}
		applies := false
		for _, a := range c.Applies {
			if a == tag {
				applies = true
			}
		}
		if !applies {
			continue
		}
		mine++
		ran++
		var raw []byte
		if c.InputRepeat != nil {
			raw = c.InputRepeat.expand(t)
		} else {
			raw, err = base64.StdEncoding.DecodeString(c.InputB64)
			if err != nil {
				t.Fatalf("%s: bad input_b64: %v", c.ID, err)
			}
		}
		verdict, errorClass := c.Verdict, ""
		if c.ErrorClass != nil {
			errorClass = *c.ErrorClass
		}
		if ov, ok := c.Overrides[tag]; ok {
			verdict, errorClass = ov.Verdict, ov.ErrorClass
		}
		_, parseErr := jcs.ParseStrict(raw, jcs.ParseOptions{})
		got, err := jcs.CanonicalizeJSON(raw, jcs.ParseOptions{})
		if verdict == "accept" {
			if parseErr != nil {
				t.Errorf("%s: ParseStrict refused (%v), want accept", c.ID, parseErr)
			}
			if err != nil {
				t.Errorf("%s: refused (%v), want accept", c.ID, err)
				continue
			}
			var want []byte
			if c.CanonicalRepeat != nil {
				want = c.CanonicalRepeat.expand(t)
			} else {
				want, err = base64.StdEncoding.DecodeString(*c.CanonicalB64)
				if err != nil {
					t.Fatalf("%s: bad canonical_b64: %v", c.ID, err)
				}
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s: canonical %q, want %q", c.ID, got, want)
			}
			if again, err := jcs.CanonicalizeJSON(got, jcs.ParseOptions{}); err != nil || !bytes.Equal(again, got) {
				t.Errorf("%s: canonical form is not a fixed point (again=%q err=%v)", c.ID, again, err)
			}
			if c.SHA256 != "" {
				sum := sha256.Sum256(got)
				if hex.EncodeToString(sum[:]) != c.SHA256 {
					t.Errorf("%s: sha256 mismatch", c.ID)
				}
			}
		} else {
			if parseErr == nil {
				t.Errorf("%s: ParseStrict accepted, want refuse %s", c.ID, errorClass)
			} else if cls := corpusErrorClass(parseErr); cls != errorClass {
				t.Errorf("%s: ParseStrict error class %s (%v), want %s", c.ID, cls, parseErr, errorClass)
			}
			if err == nil {
				t.Errorf("%s: accepted as %q, want refuse %s", c.ID, got, errorClass)
			} else if cls := corpusErrorClass(err); cls != errorClass {
				t.Errorf("%s: error class %s (%v), want %s", c.ID, cls, err, errorClass)
			}
		}
	}
	if mine < 500 {
		t.Fatalf("corpus shrank or applies tags broke: %d cases for %s", mine, tag)
	}
	if ran != mine {
		t.Fatalf("ran %d of %d corpus cases", ran, mine)
	}
}

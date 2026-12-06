package jcs

import (
	"encoding/json"
	"os"
	"path/filepath"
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

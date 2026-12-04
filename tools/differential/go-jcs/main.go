// Compares the canonical JSON of this branch's tatarus-canon (read from the file that
// tools/differential/canon-emit writes) with the output of another branch's Go package jcs on the same
// bytes. Exit status 1 when one accepts and the other refuses, when both accept and the bytes differ, or
// when the Go package panics. See tools/differential/README.md.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"diffjcs/jcs"
)

type record struct {
	name   string
	input  []byte
	ok     bool
	output []byte
}

func readChunk(r io.Reader) ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.LittleEndian.Uint32(n[:]))
	_, err := io.ReadFull(r, buf)
	return buf, err
}

func readRecord(r *bufio.Reader) (record, error) {
	name, err := readChunk(r)
	if err != nil {
		return record{}, err
	}
	input, err := readChunk(r)
	if err != nil {
		return record{}, err
	}
	status, err := r.ReadByte()
	if err != nil {
		return record{}, err
	}
	output, err := readChunk(r)
	if err != nil {
		return record{}, err
	}
	return record{string(name), input, status == 1, output}, nil
}

// theirs runs the Go package with the limits the other harnesses use (1 MiB, depth 64). A panic is
// reported as its own outcome, not as a refusal: a canonicalizer that panics on hostile input is a defect.
func theirs(input []byte) (out []byte, err error, panicked any) {
	defer func() { panicked = recover() }()
	out, err = jcs.CanonicalizeJSON(input, jcs.ParseOptions{MaxBytes: 1 << 20, MaxDepth: 64})
	return
}

func clip(b []byte) string {
	if len(b) > 70 {
		return string(b[:70]) + "..."
	}
	return string(b)
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go-jcs <emit-file>")
		os.Exit(2)
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)

	classes := map[string][]string{}
	total, bothOK, bothErr := 0, 0, 0
	for {
		rec, err := readRecord(r)
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "reading emit file:", err)
			os.Exit(2)
		}
		total++
		out, gerr, p := theirs(rec.input)
		switch {
		case p != nil:
			classes["the Go package panicked"] = append(classes["the Go package panicked"], fmt.Sprintf("%s -> panic: %v", rec.name, p))
		case rec.ok && gerr == nil && bytes.Equal(rec.output, out):
			bothOK++
		case rec.ok && gerr == nil:
			classes["both accept, bytes differ"] = append(classes["both accept, bytes differ"], fmt.Sprintf("%s\n      mine   %s\n      theirs %s", rec.name, clip(rec.output), clip(out)))
		case rec.ok:
			classes["only mine accepts"] = append(classes["only mine accepts"], fmt.Sprintf("%s -> %s | theirs: %v", rec.name, clip(rec.output), gerr))
		case gerr == nil:
			// Grouped by the reason this branch gave, so a class of difference shows up as one line.
			// The position of the error is dropped so that one reason is one class.
			reason, _, _ := strings.Cut(string(rec.output), ", near ")
			key := "only the Go package accepts; this branch refused: " + reason
			classes[key] = append(classes[key], fmt.Sprintf("%s -> %s", rec.name, clip(out)))
		default:
			bothErr++
		}
	}
	fmt.Printf("inputs: %d  agree: %d (both accept with identical bytes: %d, both refuse: %d)\n", total, bothOK+bothErr, bothOK, bothErr)
	names := make([]string, 0, len(classes))
	for k := range classes {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		v := classes[k]
		fmt.Printf("\n== %s: %d\n", k, len(v))
		for i, line := range v {
			if i == 6 {
				fmt.Printf("  ... %d more\n", len(v)-6)
				break
			}
			fmt.Println("  " + line)
		}
	}
	if len(classes) > 0 {
		os.Exit(1)
	}
}

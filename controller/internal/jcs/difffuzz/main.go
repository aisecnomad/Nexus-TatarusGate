//go:build difffuzz

// Command difffuzz is the shipping-Go half of the JCS differential fuzz
// harness (plan slice 4). It lives under controller/internal/ and is gated
// behind the `difffuzz` build tag so the default verifier module contains
// no command packages and no shipped binary imports it.
//
// Protocol, one case per line in each direction: stdin lines are base64
// of the raw input bytes; stdout lines are
// "accept <base64 canonical bytes>" or "refuse <error-class>", where the
// class is the shared corpus taxonomy (contracts/jcs/corpus/README.md).
// ParseStrict and CanonicalizeJSON verdicts are both checked: if the
// parse-only entry point disagrees with canonicalisation, the reply is
// "internal-mismatch ..." and the driver records a mismatch. The driver
// is contracts/jcs/difffuzz/difffuzz.py.
package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aisecnomad/Nexus-TatarusGate/controller/internal/jcs"
)

func errorClass(err error) string {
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

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	// Inputs may approach the 1 MiB profile cap; base64 inflates by 4/3.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "-" { // the empty input, whose base64 is ""
			line = ""
		}
		raw, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad base64 input:", err)
			os.Exit(2)
		}
		_, parseErr := jcs.ParseStrict(raw, jcs.ParseOptions{})
		canonical, canonErr := jcs.CanonicalizeJSON(raw, jcs.ParseOptions{})
		switch {
		case (parseErr == nil) != (canonErr == nil):
			fmt.Fprintf(out, "internal-mismatch parse=%v canonicalise=%v\n", parseErr, canonErr)
		case canonErr != nil:
			fmt.Fprintf(out, "refuse %s\n", errorClass(canonErr))
		default:
			fmt.Fprintf(out, "accept %s\n", base64.StdEncoding.EncodeToString(canonical))
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "read stdin:", err)
		os.Exit(2)
	}
}

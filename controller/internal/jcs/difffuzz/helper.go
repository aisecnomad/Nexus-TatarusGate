package difffuzz

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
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

// serve speaks the differential-fuzz line protocol on r and w.
func serve(r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	// Inputs may approach the 1 MiB profile cap; base64 inflates by 4/3.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	out := bufio.NewWriter(w)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "-" { // the empty input, whose base64 is ""
			line = ""
		}
		raw, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			_ = out.Flush()
			return fmt.Errorf("bad base64 input: %w", err)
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
		_ = out.Flush()
		return fmt.Errorf("read stdin: %w", err)
	}
	return out.Flush()
}

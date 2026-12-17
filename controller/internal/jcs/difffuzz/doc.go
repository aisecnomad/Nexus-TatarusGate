// Package difffuzz is the shipping-Go half of the JCS differential fuzz
// harness (plan slice 4). It lives under controller/internal/ so the
// production dependency-graph check (tools/ci/check_go_differential.py)
// treats it as differential code: no shipped binary imports it.
//
// The process entry point is a test binary, not a command package. The
// controller module forbids package main (verified-ci: "no command
// packages"). Build and run:
//
//	go test -c -o ../target/difffuzz-go ./internal/jcs/difffuzz
//	JCS_DIFFFUZZ_HELPER=1 ../target/difffuzz-go
//
// Without JCS_DIFFFUZZ_HELPER, `go test` runs this package's tests and
// does not read stdin. The driver is contracts/jcs/difffuzz/difffuzz.py,
// which sets the variable.
//
// Protocol, one case per line in each direction: stdin lines are base64
// of the raw input bytes; stdout lines are
// "accept <base64 canonical bytes>" or "refuse <error-class>", where the
// class is the shared corpus taxonomy (contracts/jcs/corpus/README.md).
// ParseStrict and CanonicalizeJSON verdicts are both checked: if the
// parse-only entry point disagrees with canonicalisation, the reply is
// "internal-mismatch ..." and the driver records a mismatch.
package difffuzz

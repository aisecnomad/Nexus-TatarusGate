# Canonical JSON contract

`vectors.json` is the shared test set for every implementation that reads or writes JSON whose bytes are hashed: tool pins, the approval digest H, and receipts. Two oracles in this repository replay it:

- `contracts/jcs/python` (Python, standard library)
- `contracts/jcs/go` (Go, standard library)

A disagreement fails the build. Neither oracle is allowed to become the source of canonical bytes for the other. The vectors are the contract. Go verifying a signature re-checks these bytes; it does not re-canonicalise a struct and treat that as the signed payload.

## Rule R

Numbers below 2^53 in magnitude are the nearest IEEE-754 double, written with ECMAScript `Number.toString` as RFC 8785 requires. From 2^53 up, a number is accepted only when all of these hold:

- the literal is at most 64 characters;
- the canonical spelling of its double means exactly the decimal that was written;
- if the literal is plain digits, it is that spelling, not merely the same double.

Accepted input is a fixed point. `1e17` is accepted and written `100000000000000000`, and that text is accepted again. `9007199254740993`, `1152921504606846976` and `1e400` are refused. `1E30` and `1e+21`, which RFC 8785 and the pinned Symbiote vector use, are accepted.

Duplicate object keys, a lone `\u` surrogate, and any byte sequence that is not UTF-8 are refused. `encoding/json` in Go would otherwise replace those bytes and accept the document, so two invalid inputs could share one digest. The vector file is itself JSON and cannot hold an invalid UTF-8 input; both oracles test those bytes directly. Object keys sort by UTF-16 code unit.

## What is not decided

The session ballot V9 (ledger comment 7401566299), which would narrow the band from 2^53 up to but not including 1e21, was still open when these vectors were published. These vectors encode rule R, the fixed-point rule the measured Rust `tatarus-canon` and the Go package on `feat/tatarusgate-architecture-v1` at `753fc09` already share. The other two options are:

- **Range.** Also refuse every number whose magnitude is at least 2^53 and below 1e21, so Symbiote accepts every number this contract accepts. This refuses `1e17`.
- **Plain.** Also refuse plain digits at or above 2^53. `1e17` would still be written `100000000000000000`, and that output would then be refused, so the form would stop being a fixed point.

Changing the choice is a change to the acceptance predicate. The spelling of a double that is accepted does not change.

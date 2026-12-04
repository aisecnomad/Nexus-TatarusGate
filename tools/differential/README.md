# Differential comparison of canonicalizers and crypto crates

Two sessions each built `tatarus-canon` (RFC 8785 canonical JSON) and `tatarus-crypto` (digests, MACs,
signatures), and a third wrote a canonicalizer in Go (`pkg/jcs`, now `controller/internal/jcs`). Until one of each remains, this tool runs
them on the same inputs and reports every case where they disagree. It exists so the choice between them
rests on evidence and so that a change to either that breaks agreement is seen the day it happens.

## Run it

```bash
tools/differential/run.sh canon    <other-checkout>   # this tatarus-canon against another Rust one
tools/differential/run.sh crypto   <other-checkout>   # this tatarus-crypto against another Rust one
tools/differential/run.sh canon-go <other-checkout>   # this tatarus-canon against a Go package jcs
```

`<other-checkout>` is a git checkout (or `git archive` extract) that has `crates/tatarus-canon`,
`crates/tatarus-crypto`, `controller/internal/jcs/jcs.go` or `pkg/jcs/jcs.go`. It is only read. The script copies that crate's `src/` into a temporary directory
outside both repositories, gives it another package name (cargo cannot hold two packages called
`tatarus-canon`), builds a small harness against both, and runs it. Dependency versions come from this
repository's `Cargo.lock`. Add `CARGO_FLAGS=--offline` when the registry is not reachable and `KEEP=1` to
keep the temporary directory. `DIFF_ALL=1` lists every difference instead of the first 25, each with its input, so
that a script can check what the differing inputs have in common.

| Exit status | Meaning |
|---|---|
| 0 | every comparison that must agree did |
| 1 | at least one comparison that must agree did not; the output lists the first cases |
| 2 | the script refused to run (bad arguments, no such crate, a `build.rs`, a symbolic link in `src/`) |

**This compiles and runs the other checkout's code.** Run it where that is acceptable: a container, not a
workstation holding credentials. The script refuses a crate with a `build.rs` and a `src/` with symbolic
links, and the crate's own `Cargo.toml` is replaced by the one in `templates/`, so it cannot add a
dependency or a procedural macro without the build failing. For Go it copies the one file `jcs.go`,
refuses it if it imports anything outside the standard library or uses cgo, `go:generate`, `go:linkname`
or `go:embed`, and runs it with the module proxy off. That limits the exposure; it does not remove it.

## What `canon` compares

Both canonicalizers parse and re-serialise the same bytes, with limits matched at 1 MiB and depth 64.
Inputs, all in this repository under `crates/tatarus-canon/tests/fixtures/` (provenance and licences in the
README next to each directory):

- the 6 RFC 8785 input documents from `cyberphone/json-canonicalization` (`jcs/input`);
- all 318 files of JSONTestSuite `test_parsing` (`jsontestsuite/test_parsing`), the `y_`, `n_` and `i_` cases;
- 10 deterministic byte mutations of each of those files up to 4 KiB (a quote, a backslash, a sign, an
  exponent letter, a brace, a newline, and the bytes `0xC3`, `0x00`, `0xFF`);
- 38 hand-written cases (numbers beyond a double, `-0`, subnormals, lone and paired surrogates, duplicate
  keys including one spelled with an escape, `[01]`, `[1,]`, a byte order mark, `NaN`, `Infinity`) and
  nesting at 63, 64 and 65 levels;
- 300,000 generated documents (random 64-bit floats in several spellings, escaped and astral characters,
  shuffled key order), from a fixed seed.
- the 39 documents of `crates/tatarus-canon/tests/fixtures/numbers/vectors.json`, the shared contract for
  numbers of 2^53 or more, and 8 hand-written literals around it (long mantissas, leading zeros in an
  exponent, exponents beyond 64 bits);
- 341,764 documents with 30,000 random doubles of 2^53 or more in magnitude, each written five or six ways
  (exact digits, exact digits with `.0`, shortest digits with `e` and with `E+`, the canonical plain digits when
  there are any, and the exact digits with the last digit changed by one), in an array and in an object.

It fails when one canonicalizer accepts and the other refuses, or when both accept and the bytes differ.

## What `canon-go` compares

The same inputs as `canon`. A small Rust program (`canon-emit`) writes every input and this branch's result
(the canonical bytes, or the reason for the refusal) to one file; a Go program (`go-jcs`) reads it, runs
`jcs.CanonicalizeJSON` with the same limits (1 MiB, depth 64) on each input, and compares. A refusal by this
branch is grouped by its reason, so a class of difference is one line. It also fails when the Go package
panics. The Go program is a test runner, not product code.

## What `crypto` compares

Both crates call `aws-lc-rs`, so a match here says the wrapping code agrees (framing, length and key
checks, accept and reject policy). It says nothing about the primitives themselves, which are checked by
known-answer tests in each crate.

| Part | Compared | Must agree |
|---|---|---|
| T1 | SHA-256: one-shot, incremental and in parts, 0 to 5,000 bytes | yes |
| T2 | HMAC-SHA-256 with 32-byte keys: tag, length-prefixed fields, verification of truncated, extended and bit-flipped tags | yes |
| T3, T3b | Ed25519 from one seed: public key, SPKI, signature bytes, cross-verification; one-bit mutations, wrong lengths, `S + L` malleability | yes |
| T6, T6b | ES256 generated keys: self and cross verification, DER versus fixed form, all 512 single-bit flips of a signature, `r` or `s` equal to 0, `n`, `n-1`, the high-S twin | yes |
| T9 | HKDF-SHA-256: the other crate's `MasterKey::derive` reproduced with this crate's `hkdf_sha256` using its salt and info layout | yes |
| T10 | The `sha256:` text form of a digest (which strings parse, including uppercase, whitespace, wrong lengths and non-ASCII look-alikes) and constant-time equality | yes |
| T4, T4b | Ed25519 small-order public keys and the signatures that verify under them | report only |
| T5 | which random 32-byte Ed25519 keys each crate accepts | report only |
| T7 | which random 65-byte strings each crate accepts as an ES256 key | report only |
| T8 | the key identifier of one key | report only |

The "report only" parts show differences that are choices made by one crate, not defects in the harness.
They are listed below. HMAC keys of other than 32 bytes are not compared: this crate has no constructor for
one outside its tests, by design.

## Result on 2026-12-03

This branch at `610df47` against `claude/zealous-bardeen-biriqv` at `4e0ba4c`.

| | Result |
|---|---|
| `canon` | 303,575 inputs. Both accept with identical bytes on 248,399; both refuse 55,176; no other outcome. |
| `crypto` T1, T2, T3, T3b, T6, T6b, T9, T10 | 6,602 + 32,000 + 6,000 + 15,000 + 1,200 + 156,300 + 15,000 + 69,000 comparisons; no disagreement. |

Differences in the report-only parts (the other crate is the `4e0ba4c` one):

1. **Small-order Ed25519 public keys (T4, T4b).** This crate refuses all 11 encodings tried (the 8
   small-order points, two non-canonical spellings and one sign-bit variant) at construction
   (`KeyError::WeakKey`). The other crate builds a key from any 32 bytes. Under the identity point (`01 00 .. 00`), the 64-byte signature
   `01 00 .. 00 || 00 .. 00` verified for 2,000 of 2,000 random messages. Under the two order-4 points and
   the order-2 point, a fixed signature verified for 25% to 50% of messages. RFC 8032 verification, which
   `aws-lc-rs` implements, does not exclude these keys. It matters wherever an attacker can get a public
   key trusted: enrolment, a published key set, a key named inside a statement the attacker writes.
2. **Which strings are an ES256 key (T7).** This crate checks that the point is on the curve when the key is
   built. The other crate checks the length and the leading `0x04` and finds out at verification time, where
   the signature is refused. The outcome of a verification is the same (0 of 20,000 random strings verified
   anything); only the place of the refusal differs, and a malformed key is accepted at enrolment.
3. **Key identifier (T8).** This crate's `key_id()` is the RFC 7638 JWK thumbprint, base64url, 43
   characters. The other crate's is the lowercase hex SHA-256 of the SPKI, which is the `signer_key_id` of
   the Nexus-Symbiote receipt record. Both are needed: ADR 0009 specifies the second for the receipt chain
   record, and this crate's JWS and DSSE code uses the first (the module documentation of `dsse.rs` says
   so). They should have different method names in whichever crate lands.
4. **Short HKDF input.** The other crate's `MasterKey::from_ikm` refuses fewer than 32 bytes. This crate's
   `hkdf_sha256` refuses only an empty input, and gets its inputs from `Secret<32>` values.

### Result of `canon-go` on 2026-12-03

This branch at `f6742d4` against the Go package `pkg/jcs` of `feat/tatarusgate-architecture-v1` at
`32a9aa5` (the branch of pull request 3), 303,575 inputs.

| Outcome | Inputs |
|---|---:|
| Both accept, identical bytes | 248,399 |
| Both refuse | 26,042 |
| Only the Go package accepts | 29,134 |
| Only this branch accepts, or both accept with different bytes, or the Go package panics | 0 |

Where both accept they agree on every byte, including the ES2015 number form and the UTF-16 key order. The
29,134 acceptances by the Go package are two classes, both of which this crate refuses on purpose:

1. **26,146 inputs with an integer beyond 2^53 - 1 in magnitude.** The Go package rounds it to the nearest
   double: `[9007199254740992]` and `[9007199254740993]` both canonicalise to `[9007199254740992]`, and
   `[9007199254740995]` to `[9007199254740996]`. Two different documents have one canonical form, so one
   hash and one signature. RFC 8785 defines the output of a number that has been read as a double, so this is
   conforming; it is not safe for a value that is compared, pinned or signed, which is why this crate and
   the other Rust crate refuse it (I-JSON says the same).
2. **2,988 inputs with a lone surrogate escape.** The Go package replaces it with U+FFFD: `"\ud800"`,
   `"\udc00"` and a literal U+FFFD canonicalise to the same bytes. RFC 8785 requires well-formed strings.
   Raw invalid UTF-8 is refused by both, so the package's claim of strict UTF-8 holds for raw bytes and not
   for escapes. A second effect: `{"\ud800":1,"\udc00":2}` is refused as a duplicate key.

## Changing it

- The harness sources are `canon/` (`main.rs` and the shared `inputs.rs`), `crypto/main.rs`,
  `canon-emit/main.rs` and `go-jcs/main.go`. They are not part of the cargo workspace and are compiled only
  inside the temporary directory.
- If the other crate's API changes, the harness stops compiling: edit it to match. If its dependencies
  change, edit `templates/theirs-*.toml` and `templates/crypto.toml` together.
- A new input belongs in `crates/tatarus-canon/tests/fixtures/` with its provenance, so that the tests of the
  crate and this tool read the same files.

### Result of `canon-go` on 2026-12-04, after the rule for large numbers

This branch at `8d3c0b0` plus the change below, against the Go package `jcs` of
`feat/tatarusgate-architecture-v1` at `753fc09`, 645,386 inputs.

| Outcome | Inputs |
|---|---:|
| Both accept, identical bytes | 426,765 |
| Both refuse | 218,619 |
| Only the Go package accepts | 0 |
| Both accept with different bytes, or the Go package panics | 0 |
| Only this branch accepts | 2 |

The 2 are hand-written: `[1.00000000000000000000000000000000000000000000000000000000000000000000e30]` and
`[0.00000000000000000000000000000000000000000000000000000000000000000001e100]`. Each means exactly what its
canonical form (`1e+30`, `1e+32`) says, and has 70 characters. The Go package refuses a literal of 2^53 or
more that is longer than 64 characters, to bound its decimal arithmetic. This crate has no such bound, because
the number is bounded by the size limit of the whole document. The difference fails closed on the Go side.

Both implementations apply one rule, implemented separately in Rust and in Go: below 2^53 in magnitude a number
is read as the nearest double; from 2^53 up it is accepted only when the canonical spelling of its double has
exactly the value that was written, and a number written as plain digits must be that spelling. The 39
vectors and the 341,764 generated documents are the part of the run that exercises the rule.

### Result of `canon` against the other Rust crate on 2026-12-04

This branch at `8d3c0b0` plus the same change, against `claude/zealous-bardeen-biriqv` at `2531328`, whose
`crates/tatarus-canon` still applies the earlier rule (plain digits from 2^53 up are refused; a fraction or an
exponent is read as a double and rounded). 645,386 inputs.

| Outcome | Inputs |
|---|---:|
| Both accept, identical bytes | 376,272 |
| Both refuse | 166,464 |
| Only this branch accepts | 50,495 |
| Only the other crate accepts | 52,155 |
| Both accept with different bytes | 0 |

Each of the 102,650 differences comes down to the rule. A script written for this check
(`DIFF_ALL=1` output; it finds the numbers of each differing input outside strings and judges them with its
own code for both rules) puts each difference in one class: this branch accepts and the other crate refuses
because a plain-digit number from 2^53 up is the canonical spelling of its double (50,495 inputs); the other
crate accepts and this branch refuses because a number written with a fraction or an exponent means more
than its double (`9007199254740993.0`, `9.007199254740993e15`, `1.23456789012345678e30`; 52,155 inputs).
No difference is left over. The check shows that each difference has a number the two rules judge differently
and does not prove that the crates are otherwise identical. The first run, of 303,575 inputs that also held
such numbers, agreed in full while both crates applied the earlier rule.

# JCS differential fuzzing

Seeded differential fuzzing of the V9 Range canonical-JSON profile:
identical bytes go to three implementations and verdict, error class
(corpus taxonomy, `../corpus/README.md`) and canonical bytes must agree.

| Implementation | Entry point |
|---|---|
| Rust | `crates/tatarus-canon`, via the feature-gated `canon-difffuzz` helper (`crates/tatarus-canon/difffuzz/main.rs`, non-default `difffuzz` feature — never in a product build) |
| Go (shipping) | `controller/internal/jcs`, via the `controller/internal/jcs/difffuzz` test binary (under `internal/`, so `tools/ci/check_go_differential.py` keeps it out of shipped binaries; not `package main`, so the verifier module's command-package check stays clean; also checks `ParseStrict` vs `CanonicalizeJSON` agree). The driver sets `JCS_DIFFFUZZ_HELPER=1` so the test binary serves the line protocol instead of running its tests |
| Python (oracle) | `contracts/jcs/python/canon.py`, imported in-process |

The Go oracle (`contracts/jcs/go`) is not a fourth arm: the corpus
harnesses already pin it to the same expectations, and the shipping Go
is the admission path that must not drift. One documented equivalence,
as in the corpus: Rust reports lone surrogates as `syntax`.

## Cases

Each invocation starts with eight fixed controls before the seeded run.
They pass the same bytes through the Rust and Go helpers and the Python
oracle. Each result must match the explicit expected bytes or error class.
A shared mistake fails this check even when all three implementations agree.

The controls include the 66,667-object input from [#265](https://github.com/aisecnomad/Nexus-TatarusGate/issues/265)
and escaped names with negative zero at 200,000 and 200,001 nodes.
At depth 64 they combine UTF-16 key ordering, canonical re-encoding,
duplicate names and the safe integer boundary. Depth 65 must fail.
A failed control prints its name, the disagreeing implementations and an
input digest. The controls run once per process, consume no random draws
and do not count toward `--cases` or the campaign duration.

Two seeded generators alternate deterministically (even indices
structured, odd mutated):

- **Structured** — biased to the profile edges: number band boundaries
  and spellings (`2^53`, `1e21`, `1E30`, 64-char cap, subnormals),
  mantissas past the 800 digits Go's `strconv.ParseFloat` reads
  correctly (integer and fraction forms, dense digits and trailing-zero
  runs, sweeping accept/band/overflow/underflow),
  duplicate/escaped/astral/reserved keys, lone surrogates, depth near
  the 64 cap, wide arrays, whitespace/BOM/invalid-UTF-8 prefixes.
- **Mutated** — byte-level mutation (flip/insert/delete/truncate/splice)
  of shared-corpus seeds (`../corpus/corpus.ndjson`, inputs ≤ 4 KiB).

## Running

```sh
cargo build -p tatarus-canon --features difffuzz --bin canon-difffuzz --locked
(cd controller && go test -c -o ../target/difffuzz-go ./internal/jcs/difffuzz)
python3 contracts/jcs/difffuzz/difffuzz.py                    # seed 20261217, 10,000 cases
python3 contracts/jcs/difffuzz/difffuzz.py --seed 42 --cases 50000
python3 contracts/jcs/difffuzz/difffuzz.py --seconds 3600     # campaign; seed advances per batch
```

Helper paths default to `target/debug/canon-difffuzz` and
`target/difffuzz-go`; override with `--rust-bin`/`--go-bin` or
`DIFFFUZZ_RUST_BIN`/`DIFFFUZZ_GO_BIN`. Each helper batch is killed if it
runs longer than 60 seconds (`TimeoutExpired` is a harness error, not a
mismatch). Exit status: 0 zero mismatches, 1 mismatch, 2 harness error.

Every seeded mismatch prints the seed, case index, mode, the input as base64,
each implementation's verdict/class/canonical bytes, and a
corpus-regression NDJSON line (expectations from the Python oracle).
Reproduce with `--seed <seed> --cases <index+1>`. Before landing a fix:
confirm which side is right against the profile, add the case to
`../corpus/gen.py` hand cases (not by appending the printed line
verbatim — the generator is the corpus authority), regenerate, and fix
the wrong implementation in the same PR.

## CI wiring (applied)

The seeded 10,000-case run is required on every PR: it rides the
`contracts` job in `.github/workflows/verified-ci.yml` (already in the
`verified-ci` aggregate `needs:`, already has setup-python and
setup-go), so no new lane, no `lanes.py` change, and the aggregate
fails on any mismatch. It runs directly after the
`Canonical-JSON oracle (Go, standard library)` step:

```yaml
      - name: Install the reviewed toolchain
        run: rustup toolchain install 1.100.0 --profile minimal --no-self-update
      - name: JCS differential fuzz (seeded, 10,000 cases)
        run: |
          cargo +1.100.0 build -p tatarus-canon --features difffuzz \
            --bin canon-difffuzz --locked
          (cd controller && go test -c -o ../target/difffuzz-go ./internal/jcs/difffuzz)
          python3 contracts/jcs/difffuzz/difffuzz.py --seed 20261217 --cases 10000
```

The 10-minute contracts job includes the helper builds, fixed controls
and seeded run. Keep the seed fixed for reproducibility. Rotate it only
in a reviewed change.

## Release gate (applied)

Differential fuzzing as a release gate rides
`.github/workflows/slsa-provenance.yml` (triggers on `v*` tags): the
`difffuzz` job runs before `provenance` needs it, so no attestation is
signed for a tag that has not survived the campaign:

```yaml
  difffuzz:
    name: JCS differential fuzz campaign (release gate)
    runs-on: ubuntu-24.04
    timeout-minutes: 90
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version-file: contracts/jcs/go/go.mod
          cache: false
      - name: Install the reviewed toolchain
        run: rustup toolchain install 1.100.0 --profile minimal --no-self-update
      - name: Differential fuzz campaign (one hour, seeded)
        run: |
          cargo +1.100.0 build -p tatarus-canon --features difffuzz \
            --bin canon-difffuzz --locked
          (cd controller && go test -c -o ../target/difffuzz-go ./internal/jcs/difffuzz)
          python3 contracts/jcs/difffuzz/difffuzz.py --seed 20261217 --seconds 3600
```

At the measured ~2,500 cases/s that is roughly nine million cases per
tag. Campaign batches advance the seed deterministically and the
driver prints the seed range, so any mismatch reproduces with
`--seed/--cases` alone. When a publish job exists it must `needs:`
this job (directly or through `provenance`) — the gate is the
dependency edge, not the workflow's presence.

# How to track workspace coverage

The `Coverage` workflow measures the locked default test suite of the
workspace, on the pinned toolchain, every Wednesday at 03:41 UTC and on
manual dispatch (`gh workflow run coverage.yml`). It is a reporting lane:
it never blocks a merge, so a red run is investigated, not bypassed.

## Reading a run

The run's step summary carries the measured line coverage, the committed
baseline, and the verdict. The `coverage-json` artifact (kept 30 days) is
the full llvm-cov export — every per-file line total — for drilling into a
drop.

Read the number inside its scope, or it misleads:

- The 74 environment-gated tests (`#[ignore]`d on purpose: pinned Envoy,
  Vault, PostgreSQL 17+, OpenFGA, OPA, collectors; each says what it needs
  in its attribute) do not run in the lane and are not in the total. Their
  coverage lives in the Verified CI lanes that run them.
- The fuzz workspace builds separately and is not measured here or by any
  other workflow; the Fuzz workflow runs the targets without coverage.
- A percentage says which lines the locked suite executes. It says nothing
  about what those executions assert; that argument lives in the release
  contract and the requirements register, not in this number.

## The ratchet

`tools/ci/coverage-baseline.json` carries the floor. The ratchet step fails
the lane when the measured value drops below the floor by more than the
baseline's `tolerance_pp`.

- **Raising the floor.** When a run beats the baseline, the ratchet step
  prints the exact JSON to commit over `tools/ci/coverage-baseline.json`
  (with the commit and run URL filled in). Open a pull request with just
  that file; the lane then enforces the higher floor.
- **Lowering the floor.** Only together with the change that removes the
  covered code (for example, dead code deleted with its tests), in the same
  pull request, with the reason in the body. A bare baseline-lower PR is the
  smell the ratchet exists to catch.

## Reproducing locally

The lane's pieces are pinned and local-friendly:

```bash
rustup toolchain install 1.100.0 --profile minimal --component llvm-tools-preview
tools/ci/fetch_cargo_llvm_cov.sh /tmp/cargo-llvm-cov
/tmp/cargo-llvm-cov/cargo-llvm-cov llvm-cov --workspace --locked --json --output-path coverage-full.json
python3 tools/ci/coverage_ratchet.py --current coverage-full.json --baseline tools/ci/coverage-baseline.json
```

The fetch script verifies the archive's SHA-256 against
`tools/ci/cargo-llvm-cov.lock` before anything runs — the same control the
gitleaks fetch applies.

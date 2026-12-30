# How to track workspace coverage

The `Coverage` workflow measures the locked default test suite of the
workspace, on the pinned toolchain, every Wednesday at 03:41 UTC and on
manual dispatch (`gh workflow run coverage.yml`). It also runs on pull requests
that change a workspace crate, the Cargo configuration or toolchain, shared
Rust test fixtures, or the coverage tooling. A new revision cancels the
previous run for the same pull request. Scheduled and manual runs can finish.
Review a red result before merging. Coverage is an advisory check.

For a pull request, the workflow measures the merge candidate using the
instrumentation from the pull request's base commit. A separate job reads the
JSON exports and applies the base commit's comparator and baseline. That split
isolates policy evaluation from pull-request edits, not the measurement job
itself: candidate build scripts and tests execute as the runner user and can
still modify exported JSON before upload, which is why coverage remains an
advisory check. For a scheduled or manual run, the workflow uses the selected
revision for both the measurement and the policy. To validate proposed changes
to the policy or instrumentation, review them and run the workflow manually on
that branch.

## Reading a run

The run's step summary carries the measured line coverage, the committed
baseline, and the verdict. The `coverage-json` artifact (kept 30 days) is
the full LLVM export for the current tree, and during bootstrap the
`coverage-reference-json` artifact holds the separate export for the pinned
reference. Inspect per-file totals to locate a drop.

Read the number inside its scope, or it misleads:

- The environment-gated tests (`#[ignore]`d on purpose: pinned Envoy,
  Vault, PostgreSQL 17+, OpenFGA, OPA, collectors; each says what it needs
  in its attribute) do not run in the lane and are not in the total. Their
  coverage lives in the Verified CI lanes that run them.
- The fuzz workspace builds separately and is not measured here or by any
  other workflow; the Fuzz workflow runs the targets without coverage.
- A percentage says which lines the locked suite executes. It says nothing
  about what those executions assert; that argument lives in the release
  contract and the requirements register, not in this number.

## The ratchet

While the selected policy's `tools/ci/coverage-baseline.json` has a null
`lines_percent`, the workflow checks out a literal Git commit beside the
candidate. The plan must match that reviewed pin in `coverage.yml` and
`source.commit`. The workflow checks the actual Git revision again before
running the build.
It measures both workspaces on the same runner with the same
toolchain and instrumentation. The first run can therefore detect a drop.
A missing or mismatched reference fails the comparison. The step recomputes
each percentage from LLVM's line counts, rounds to two decimal places and
allows a drop of at most 0.50 percentage points.

Review the two exports and the candidate revision before recording a floor.
After a reviewed percentage is committed the workflow skips the reference
build. The recorded percentage must exceed the allowed tolerance.

- **Raising the floor.** On a passing bootstrap or an improvement, the step
  prints the exact JSON to commit over `tools/ci/coverage-baseline.json`
  (with the commit and run URL filled in). Open a pull request with just
  that file. The updated floor applies to subsequent pull requests targeting
  the new base.
- **Lowering the floor.** Only together with the change that removes the
  covered code (for example, dead code deleted with its tests), in the same
  pull request, with the reason in the body. The pull request still displays
  any regression against its original floor for review.

## Reproducing locally

Use a clean checkout on Linux x86-64 and run the following in Bash. The
reference worktree lives in a temporary directory outside the repository.

```bash
set -euo pipefail
unset NETWORK RUST_LOG LOG_FORMAT
export CARGO_INCREMENTAL=0 RUSTFLAGS="" RUSTUP_TOOLCHAIN=1.100.0
rustup toolchain install 1.100.0 --profile minimal --component llvm-tools-preview
out="$(mktemp -d)"
bash tools/ci/fetch_cargo_llvm_cov.sh "$out/tool"
baseline=tools/ci/coverage-baseline.json
plan="$(python3 -I tools/ci/coverage_ratchet.py --plan --baseline "$baseline")"
ref="${plan#reference_commit=}"
args=()
if [[ -n "$ref" ]]; then
  git worktree add --detach "$out/ref" "$ref"
  (cd "$out/ref" && "$out/tool/cargo-llvm-cov" llvm-cov --workspace --locked --json --output-path "$out/reference.json")
  args+=(--reference "$out/reference.json" --reference-commit "$(git -C "$out/ref" rev-parse HEAD)")
  git worktree remove "$out/ref"
fi
"$out/tool/cargo-llvm-cov" llvm-cov --workspace --locked --json --output-path "$out/current.json"
python3 -I tools/ci/coverage_ratchet.py --current "$out/current.json" --baseline "$baseline" "${args[@]}"
```

The fetch script verifies the archive's SHA-256 against
`tools/ci/cargo-llvm-cov.lock` before anything runs — the same control the
gitleaks fetch applies.

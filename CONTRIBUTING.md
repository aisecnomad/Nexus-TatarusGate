# Contributing

Thank you for helping. TatarusGate is security software, so the bar is a change you would sign off at a launch review.

## Before you start

1. Read [`docs/spec/Architecture.md`](docs/spec/Architecture.md) for the part you are changing, and its row in [`docs/traceability.md`](docs/traceability.md).
2. **Claim the work** in the [Coordination Merge Ledger, issue #1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1). Its protocol is binding: comment `Claim: <session> <UTC time> | <workstream or PR> | <paths> | <next checkpoint>`; a claim expires after 30 minutes unless renewed, and you release it with `Released: <session> | <scope>`.
3. If the specification is silent or ambiguous, record your choice in [`docs/decisions.md`](docs/decisions.md) or ask in the ledger. Do not guess silently.

## Build and check

Prerequisite: [rustup](https://rustup.rs). The toolchain is pinned in `rust-toolchain.toml`.

```bash
cargo fmt --all --check
```

```bash
cargo clippy --workspace --all-targets --locked -- -D warnings
```

```bash
cargo test --workspace --locked
```

```bash
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
```

The cross-project checks also run in CI:

- **Differential:** RFC 8785 numbers against ECMAScript. Needs Node.

  ```bash
  cargo build --release --locked -p tatarus-canon --example es_number_oracle
  ```

  ```bash
  node tools/differential/es-numbers.mjs target/release/examples/es_number_oracle 200000
  ```

- **Interop:** receipts verify with Nexus-Symbiote. Set `SYMBIOTE_PYTHON` to an interpreter that can import `nexus_symbiote`; without it, the test checks shape only and says so.

## Rules for changes

- **Errors deny.** A security decision fails closed. Never weaken, skip or disable a check to make a test pass; if a test is wrong, say so in the pull request.
- **Refusal ≠ outage ≠ unknown outcome.** Keep the three distinct, as described in `crates/tatarus-engine/src/error.rs`.
- **Tests first for security fixes.** A regression test must fail before the fix and pass after it.
- **Validate at trust boundaries.** Model output, tool results, retrieved content and other agents' messages are untrusted input. Inside a boundary, rely on types rather than re-checking.
- **No new crypto.** Use `tatarus-crypto` (aws-lc-rs). Adding a primitive or protocol needs a decision record.
- **Dependencies are supply-chain surface.** Add one only when it earns its place. Pin it exactly in the workspace `Cargo.toml`, and it must pass `cargo deny check`.
- **Comments explain why.** Write the invariant a check protects, not what the next line does.
- **Secrets stay out:** out of code, tests, logs, receipts and error messages.

## Pull requests

- Use the pull request template.
- Keep each pull request to one work package.
- A behaviour- or security-changing pull request needs a review by someone (or an agent session) other than its author, and **Verified CI** must be green before it merges.
- Squash-merge only.

## AI-assisted contributions

AI-assisted contributions are welcome. Say which assistant was used and whether its review ran outside the session that wrote the code. The author is responsible for every line, whoever or whatever typed it. Agents follow [`AGENTS.md`](AGENTS.md).

## Licence

By contributing you agree that your contribution is licensed under the MIT licence in [`LICENSE`](LICENSE).

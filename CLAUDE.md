# Nexus TatarusGate

@AGENTS.md

## Quick reference

- Build and check: `cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked`
- End-to-end demo: `cargo run -q -p tatarusctl -- demo --out demo-out`
- Spec: `docs/spec/Architecture.md` (about 2,800 lines; search it by heading rather than reading it whole).
- Test files start with an `#![allow(clippy::unwrap_used, …)]` block. Library code may not use `unwrap`, `expect`, indexing or unchecked arithmetic.

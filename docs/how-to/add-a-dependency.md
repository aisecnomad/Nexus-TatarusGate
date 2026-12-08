# How to add a dependency

Every dependency is a supply-chain decision. This page is the procedure the
root `Cargo.toml` points at. The workspace enforces these rules in CI via the
`deny` lane of `Verified CI`: `python3 tools/ci/check_workspace_deps.py`
enforces exact `=x.y.z` pins, single workspace declaration,
`default-features = false`, and no member-level feature overrides, while
`cargo deny check advisories bans licenses sources` enforces advisories, bans,
licences, and registry sources; this page explains the decision you are making
when you add a line.

## The rules

1. **One line, one review.** Every third-party crate is declared exactly once,
   in the `[workspace.dependencies]` table of the root `Cargo.toml`. A member
   crate writes `foo.workspace = true` and never adds features of its own
   (enforced by `tools/ci/check_workspace_deps.py`).
   A dependency change is therefore one reviewable line, and every member
   builds each dependency with the same features.

2. **Exact pin, fixed features.** Declare `version = "=x.y.z"` and set
   `default-features = false`, then name the smallest feature set that
   compiles. No caret or tilde ranges: the lock file and the manifest agree,
   and `--locked` fails if they do not.

3. **One registry.** crates.io only. `deny.toml` refuses git dependencies and
   every other registry (`[sources]`), so an un-vetted mirror cannot slip in.

4. **Licence on the allowlist.** `deny.toml` `[licenses]` carries the closed
   allowlist derived from the locked tree. Nothing under AGPL, SSPL, RSAL or
   BUSL may ship. A new licence in the graph is a policy change, not a routine
   update.

5. **One cryptography provider.** All cryptography goes through
   `tatarus-crypto`, the only crate that names `aws-lc-rs` (ADR 0004). `ring`,
   `openssl`, `openssl-sys` and `native-tls` are banned in `[bans]`, as are
   `rustls-native-certs` and `webpki-roots` (ambient trust) and `reqwest`
   (its own TLS and proxy behaviour).

6. **Justify in the PR.** State what the crate is for, what the alternatives
   were, and why its maintenance state is acceptable. If the crate is
   unmaintained or the advisory database carries anything against it, the
   check fails; an acceptance goes in `[advisories] ignore` with a reason and
   a revisit condition, and it is called out in the PR description — an
   acceptance is a recorded decision, not a pass.

## Steps

1. Add the line to `[workspace.dependencies]` in the root `Cargo.toml`.
2. Add `foo.workspace = true` to the member crate's `[dependencies]`
   (or `[dev-dependencies]` — test-only tooling stays out of shipped
   binaries; see the CI rule that keeps `tatarus-devpki` a dev-dependency).
3. `cargo update -p <crate> --precise x.y.z` (or let the initial add write
   the lock entry), then `cargo build --workspace --locked`.
4. `cargo deny --locked --all-features check advisories bans licenses sources`
   must pass. If it does not, do not widen the policy to make it pass —
   resolve the finding or record the acceptance with a reason.
5. Run `cargo tree --workspace -e normal,build -i <crate>` and read who
   depends on it. A surprise edge means someone else already pulled it in:
   reconcile the feature sets instead of declaring a second version.
6. The PR carries the manifest line, the lock delta, and the justification.

## Review checklist for the reviewer

- The pin is exact and features are closed and minimal.
- The crate is maintained; its advisory record is clean or the acceptance is
  written down with a revisit condition.
- The licence is on the allowlist.
- Nothing about the change weakens `deny.toml`; policy edits are separate
  PRs with their own justification.
- The dependency is not reachable from a path that a release build must not
  carry (for example, the development CA).

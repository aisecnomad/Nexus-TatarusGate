# 0020. One Rust workspace with deny-by-default lints

Status: Accepted

Numbered 0001 while this record lived only on the kernel branch. `main` already
had `0001-language-follows-the-plane.md`, so the record took the next free number
when the branches met. Nothing else cited it by number.

## Context

TatarusGate sits in the request path of every agent action and holds the keys
that make a delegation or a receipt believable. A memory-safety bug or a panic
in that path is a security bug. The specification already assumes Rust for the
gateway (the upstream proxy it forks is written in Rust).

## Decision

The product is one Cargo workspace. Every component is a library crate under
`crates/`, and each binary is a thin `main` over a library. Dependencies point
in one direction:

```
tatarus-core            vocabulary: identifiers, reasons, limits, time
  tatarus-canon         strict JSON, RFC 8785 canonical bytes, exact decimals
  tatarus-crypto        the only crate that does cryptography
    tatarus-trust       pinned roots, key certificates, signer thresholds
    tatarus-net         mutual TLS 1.3 with SPIFFE identities, HTTP
  tatarus-policy        Cedar evaluation
    kernel crates       token, registry, receipt, wal, revocation, approval, schema, mcp
      service crates    engine, token-service, revocation-service, approval-verifier
        binaries        gateway, tatarusctl
```

The workspace lint table forbids `unsafe` and denies `unwrap`, `expect`,
`panic!`, `unreachable!`, `todo!`, indexing and slicing that can panic, lossy
numeric casts and discarded `Result`s outside tests. A crate may not relax
them. A single item may, with a comment that gives the reason.

Every third-party crate is declared once in the root manifest with an exact
version and a fixed feature set. `Cargo.lock` is committed.

Library code takes the time from a `Clock` argument and randomness from
`tatarus-crypto`. It does not read environment variables.

## Consequences

- A decision path cannot panic through the common routes, and a reviewer can
  find every exception by searching for `#[allow`.
- A dependency change is one reviewable line.
- Tests control time, so expiry and freshness rules are tested exactly instead
  of with sleeps.
- The lints make some code more verbose (`get` in place of indexing, explicit
  conversions). That cost is accepted.

## Alternatives considered

- **Go.** Simpler concurrency, but no way to make a verified value a distinct
  type whose constructor is private to the verifier, which this design leans
  on (`Permit`, `VerifiedToken`, `CertifiedKey`).
- **Per-crate dependency versions.** Rejected: two crates could build one
  dependency with different features, and review of the supply chain would
  have many places to look.

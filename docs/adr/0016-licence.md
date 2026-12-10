# 0016. The licence is MIT

Status: Accepted

## Context

The architecture specification contradicts itself. Its capability table
labels the core "Core (MIT)". Its "Licences" section says the project is
released under Apache-2.0. The repository was created with an MIT `LICENSE`
file.

## Decision

The Rust workspace is licensed MIT, matching the repository's `LICENSE`
file. Every crate inherits `license = "MIT"` from the workspace manifest.

Third-party crates are accepted only under the permissive allowlist enforced in
`deny.toml`: Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-3-Clause, CC0-1.0,
ISC, MIT, MIT-0, Unicode-3.0, Unlicense, or Zlib. Test vectors copied from other
projects keep their own licence files next to them.

The maintainer confirmed that the licence is MIT and that the Apache-2.0
reference in the specification was an error. The patent-grant question
remains open: the maintainer may dual-license under MIT OR Apache-2.0
before the first release while there is a single copyright holder.

## Consequences

- MIT carries no patent grant. If the maintainer intends the patent grant
  that Apache-2.0 gives, the change is one line in the workspace manifest
  plus the `LICENSE` file, and should be made before the first release,
  while there is a single copyright holder to agree to it.
- The contradiction is recorded in the specification-issues list and on the
  coordination ledger.

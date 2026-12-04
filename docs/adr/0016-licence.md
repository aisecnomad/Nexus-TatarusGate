# 0016. The licence is MIT

Status: Accepted, pending the maintainer's confirmation

## Context

The architecture specification contradicts itself. Its capability table
labels the core "Core (MIT)". Its "Licences" section says the project is
released under Apache-2.0. The repository was created with an MIT `LICENSE`
file.

## Decision

The Rust workspace is licensed MIT, matching the repository's `LICENSE`
file. Every crate inherits `license = "MIT"` from the workspace manifest.

Third-party crates are accepted only under MIT, Apache-2.0, BSD-2-Clause,
BSD-3-Clause, ISC, Unicode-3.0 or Zlib. Test vectors copied from other
projects keep their own licence files next to them.

## Consequences

- MIT carries no patent grant. If the maintainer intends the patent grant
  that Apache-2.0 gives, the change is one line in the workspace manifest
  plus the `LICENSE` file, and should be made before the first release,
  while there is a single copyright holder to agree to it.
- The contradiction is recorded in the specification-issues list and on the
  coordination ledger.

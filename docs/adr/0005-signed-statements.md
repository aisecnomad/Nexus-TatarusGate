# 0005. Signed statements are canonical JSON in DSSE, verified against pinned roots

Status: Accepted

## Context

Policy bundles, Registry files, key certificates, revocation entries,
heartbeats, dispatch intents and checkpoints are all documents whose
signature must mean the same thing to every component. Two parsers that read
one signed byte string differently are a vulnerability.

## Decision

- A signed document is a typed value serialised as RFC 8785 canonical JSON
  and carried in a DSSE envelope. The payload type is
  `application/vnd.tatarusgate.<kind>.v1+json`. A verifier checks the payload
  type before it parses the payload, so a valid signature on one kind of
  statement can never be replayed as another.
- `tatarus-canon` is the only JSON parser for untrusted bytes. It refuses
  duplicate member names at every depth, invalid UTF-8, lone surrogates,
  numbers outside the interoperable range, and input over a size or depth
  limit. Wire types deny unknown members. Money and other exact quantities
  are four-place decimals, never floats.
- Trust starts from a `TrustRoots` file that names root keys and people, each
  with their keys and roles. A threshold counts **distinct people**, not
  keys, so one person with two keys is one signer.
- A statement that has a version (a bundle, a Registry file, a trust-roots
  file) is checked against a `VersionGuard` that records the highest version
  accepted. The version only rises. The guard is updated after every other
  check has passed.
- A verified value has its own type with private fields. Code that holds a
  `CertifiedKey` or a loaded `Registry` cannot have skipped verification.

## Consequences

- Signed configuration is JSON, not YAML. Unsigned local configuration (the
  standalone gateway's own file) may be YAML; nothing security-relevant is
  taken from it without a signed counterpart.
- The rollback guard needs durable local state. Losing it resets the floor
  to the version in the first statement seen afterwards, which is recorded as
  residual risk in the threat model.

## Alternatives considered

- **JWS for everything.** DSSE separates the payload type from the payload
  and signs both, and it is the envelope the supply-chain tooling the
  specification cites already uses.
- **Signing the bytes as received without canonicalising.** Workable for
  DSSE, but receipts and pins must be recomputed by third parties from
  values, which needs one canonical form anyway.

# 0004. One cryptography crate, key classes and custody that is reported honestly

Status: Accepted

## Context

The specification requires that signing keys live in a key manager or HSM,
that each key class has one purpose, and that a component which merely holds
a key in process memory cannot make high-impact decisions look trustworthy.
No HSM, KMS or PKCS#11 device was available to build or test against.

## Decision

**One crate.** `tatarus-crypto` is the only crate that names a cryptographic
library. It wraps `aws-lc-rs` and exposes digests, HMAC, HKDF, random bytes,
signature creation and verification, DSSE envelopes and compact JWS. No other
crate implements or composes a primitive. TLS uses `rustls` with the same
provider, TLS 1.3 only.

**Algorithms.** Root and people's keys are ECDSA P-256. Delegation tokens are
signed with ES256. Node audit keys and the Revocation service's entry and
freshness keys are Ed25519. Identity-provider tokens are verified with RS256
or ES256 (verification only; RSA keys shorter than 2048 bits are refused).
The algorithm is always taken from pinned configuration, never from the
message being verified.

**Key classes.** Every working key is certified for exactly one class
(`token_signing`, `revocation_entry`, `freshness`, `node_audit`, and so on)
by a root pinned in configuration, with a validity period that verifiers
enforce: twelve hours for a working key and thirty days for a node audit
key. A verifier refuses a key presented for a class it was not certified for.
The freshness key and the revocation-entry key are different classes, so that
a component which can publish list entries cannot vouch that a list is
current.

**Custody.** Signing goes through a `KeyManager` trait. A key reports its
custody: `Hardware` or `Evaluation`. `SoftwareKeyStore` keeps keys in process
memory and always reports `Evaluation`. `tatarus-keymanager-pkcs11` reports
`Hardware` only when the slot reports `CKF_HW_SLOT`; SoftHSM reports
`Evaluation`. Custody cannot be configured. Any high-impact action that
would be decided or signed under `Evaluation` custody is refused with the
reason `evaluation_key_custody`. A key-manager double that reports another
custody exists only in the unpublished lab crate that the tests use.

## Consequences

- The shipped binaries refuse high-impact calls on evaluation custody. This
  is intended. A deployment that wants them must use a PKCS#11 slot that
  reports hardware custody. Cloud KMS adapters are not built.
- An auditor has one crate to read for cryptography.
- `aws-lc-rs` brings a C library into the build. It is the provider with a
  FIPS-validated variant, which the specification's FIPS build needs; the
  manifest marks the one line that changes for it.

## Residual risk

The custody value is a statement by the adapter. A dishonest or mistaken
adapter can report `Hardware` for a key held in memory. Custody is recorded
in every key certificate, which a person signs, so the claim is at least
attributable.

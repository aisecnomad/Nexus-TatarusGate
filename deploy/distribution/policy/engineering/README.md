# Release 1a engineering floor

`policy-bundle.json` is a version 1 DSSE platform bundle containing the 4,641-byte canonical Release 1a Cedar floor, the base policy schema, zero team policies and zero floor exceptions. The publisher used the repository's `sign_platform_bundle` entry point and two ephemeral Ed25519 fixture signers. Their private keys existed only in the publishing process. `trust-roots.json` contains public verification keys for the isolated `floor-verification.invalid` domain, under evaluation custody. [Canonical Cedar source](https://github.com/aisecnomad/Nexus-TatarusGate/blob/f935081e28c9c4a11650d9e62d6899223fa6d33e/crates/tatarus-policy/floor/release-1a.cedar)

| Measured bytes | SHA-256 |
| --- | --- |
| Public verification roots | `e1b30728306c5137854f085dc012842ce68febf292fd3c50714bb5ae74ffa004` |
| Signed envelope | `1705c771f06da4a3527149bec894284f13e8d55571e76f279d019b2970ac2fe7` |
| Cedar source in the signed payload | `c5eb7366d750844d19b2d18d22ccdd179cb33c1c3b57aeaf7f3061ee4ad72e7a` |

Run from this directory with the packaged Linux CLI. Compare the public root pin with an independently obtained copy before verifying.

```sh
tatarusctl policy verify \
  --trust-roots trust-roots.json \
  --trust-roots-digest e1b30728306c5137854f085dc012842ce68febf292fd3c50714bb5ae74ffa004 \
  --bundle policy-bundle.json \
  --as-of-ms 1797517624805
```

The verifier reports a platform bundle, version 1, with two fixture signers and, as `floor_sha256`, the digest of the Cedar source above. The timestamp reproduces the check at 2026-12-17T14:27:04.805Z. The issuer validity window starts at that time, and the issuer and both signers expire at 2027-01-16T14:27:04.805Z. Omit `--as-of-ms` to verify against the current clock. `verification.json` records the pins and times for offline tooling.

For a deployment, commission independent trust roots and authorized policy signers, generate the schema from the signed Registry, and have those signers verify and sign the floor with the applicable team policies. Pin the deployment roots in the processor using an independent channel. The artifact here carries no team permits. Test verification does not establish maintainer release approval, deployment qualification or authorization for a workload. [Release 1a evidence](https://github.com/aisecnomad/Nexus-TatarusGate/blob/f935081e28c9c4a11650d9e62d6899223fa6d33e/docs/how-to/qualify-release-1a.md)

# Evaluation key ceremony

Run the Phase 0 rehearsal on Linux with the workspace Rust toolchain.

```bash
cargo run --locked -p tatarus-trust --example key_ceremony > evaluation-ceremony.json
```

The script enrolls five disposable custodian keys and a separate platform
administrator key in a pinned evaluation trust document. It checks that two
custodians cannot authorize the plan, including when the administrator also
signs. Three custodians authorize the plan and attest to the resulting public
root keys in a separate signed record. The script verifies both signed
statements with the trust layer and deletes the temporary software key store
on exit. The report contains the public roster and the two DSSE envelopes.

Trust-root loading rejects a person assigned both roles, including when the
assignments appear under different keys. When a person changes between the
two roles, load a new trust document with the prior assignment removed.

RMP-017 release evidence requires a selected hardware-backed key manager and
a witnessed ceremony with the enrolled custodians. Compare their membership
against the administrator role at the identity provider before the ceremony,
capture the module's own quorum evidence, and retain the signed record in
the Audit Ledger when that service is available.

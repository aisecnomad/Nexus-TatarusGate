//! The platform floor that ships with Release 1a.
//!
//! [ADR 0027](https://github.com/aisecnomad/Nexus-TatarusGate/blob/main/docs/adr/0027-release-1a-is-one-qualified-path.md)
//! fixes Release 1a as one path with one signed platform floor. This module
//! is the text of that floor, read from `floor/release-1a.cedar` at compile
//! time, so the floor a deployment signs and the floor the tests prove are
//! the same bytes.
//!
//! The text is forbids and holds only. It is loaded like any other floor,
//! through [`crate::PlatformFloor::load`], and nothing here bypasses that
//! load: a deployment signs it with `tatarus-pap`, and the Engine installs
//! the signed bundle. The constant exists so that the shipped text has one
//! home and one name.

/// The Cedar text of the Release 1a platform floor.
///
/// Rules, by `@id` (each qualified as `platform::<id>` in a decision):
///
/// | Rule | Effect |
/// |---|---|
/// | `gateway-mode-only` | forbid: `context.mode != "gateway"` |
/// | `no-code-execution` | forbid: a tool in the `code_execution` class |
/// | `high-impact-needs-hardware-keys` | forbid: a high-impact tool under any custody but `hardware` |
/// | `high-impact-needs-high-assurance` | forbid: a high-impact tool without the high-assurance exchange proof |
/// | `financial-transaction-needs-approval` | hold, self, entry mode: every `financial_transaction` call |
/// | `destructive-needs-approval` | hold, self, entry mode: every destructive call |
/// | `production-write-needs-approval` | hold, self, entry mode: a non-read call in a `production_*` class |
/// | `tainted-sink-needs-approval` | hold, self, entry mode: an `external_sink` call on a tree with sensitive data and untrusted or assumed content |
/// | `outside-task-needs-approval` | hold, self, entry mode: a write outside the signed grant or a read violating a matching clause |
pub const RELEASE_1A_FLOOR: &str = include_str!("../floor/release-1a.cedar");

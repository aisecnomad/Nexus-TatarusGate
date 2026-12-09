//! Signed statements of Nexus TatarusGate: pinned roots, working-key certificates, signer sets and threshold signatures.
//!
//! Every signed statement in the product has one shape: a typed JSON document,
//! written as RFC 8785 canonical JSON, inside a DSSE envelope whose payload
//! type names the kind of statement. This crate defines who may sign:
//!
//! * [`TrustRoots`] is the set of keys a node pins at start-up, by the digest
//!   of the file, and the people and roles that may sign statements.
//! * [`KeyCertificate`] binds a short-lived working key to the one workload
//!   that may use it, under a pinned root. [`issue_key_certificate`] writes
//!   the custody that a [`CustodyAttestation`](tatarus_crypto::CustodyAttestation)
//!   verified under the pinned roots proves, never the key manager's own
//!   word. [`verify_key_certificate`] and [`verify_node_chain`] check one,
//!   and return a [`CertifiedKey`] that cannot be built any other way.
//! * [`verify_signed_statement`] and [`verify_and_parse`] count the distinct
//!   people who signed a statement in a given role, which is how the
//!   two-person rules are enforced.
//! * [`VersionGuard`] remembers the highest version of each signed document
//!   across restarts, so an old document that was once correctly signed
//!   cannot be replayed.
//!
//! # Signatures never cross kinds
//!
//! DSSE signs the payload type together with the payload. A signature on a
//! revocation entry is therefore a signature over that type and those bytes,
//! and the same envelope with another type fails verification. Verifiers also
//! compare the type with the one they expect before they read the payload.
//! See [`payload_type`].
//!
//! # Rules the crate keeps
//!
//! * **Parse, do not validate.** [`TrustRoots`], [`CertifiedKey`] and
//!   [`VerifiedStatement`] have private fields and are produced only by the
//!   functions that check them.
//! * **One byte representation.** A statement that is not RFC 8785 canonical
//!   JSON is refused.
//! * **Fail closed.** A corrupt version state, an expired key, a missing role
//!   and an unreadable payload are all refusals, never defaults.
//! * **No ambient authority.** Times are arguments and nothing reads a clock.
//!   The only file the crate touches is the [`VersionGuard`] state file.
//!   Randomness comes from [`tatarus_crypto`].

mod certificate;
mod hex;
mod payload;
pub mod payload_type;
mod role;
#[cfg(unix)]
mod rollback;
mod roots;
mod statement;

#[cfg(test)]
mod testkit;

pub use certificate::{
    CertificateError, CertificateRequest, CertificateSerial, CertifiedKey, CustodyAttestationRef,
    KEY_CERTIFICATE_SCHEMA, KeyCertificate, NodeCertificateRequest, NodeChain, SerialParseError,
    WorkingKeyClass, issue_key_certificate, issue_node_certificate, verify_custody_attestation,
    verify_key_certificate, verify_node_chain,
};
pub use payload::PayloadError;
pub use role::Role;
#[cfg(unix)]
pub use rollback::{Accepted, MAX_ENTRIES, MAX_NAME_LEN, MAX_VERSION, RollbackError, VersionGuard};
pub use roots::{
    MAX_ROOTS, MAX_SIGNERS, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument,
    TrustRootsError, TrustSigner,
};
pub use statement::{
    MAX_STATEMENT_BYTES, StatementError, StatementSigner, VerifiedStatement, sign_statement,
    verify_and_parse, verify_signed_statement,
};

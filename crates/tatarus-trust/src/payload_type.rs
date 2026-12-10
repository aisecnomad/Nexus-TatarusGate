//! The payload type of every kind of signed statement.
//!
//! A statement is a typed JSON document, written as RFC 8785 canonical JSON
//! and carried in a DSSE envelope. The envelope's payload type names the kind
//! of statement. DSSE signs the type together with the payload (the
//! pre-authentication encoding binds the length and the bytes of both), so a
//! signature made over a revocation entry is a signature over the pair
//! (revocation entry, those bytes) and over nothing else. Presenting the same
//! envelope as a policy bundle changes the pair, and the signature fails.
//!
//! A verifier therefore always states the kind it expects, compares it with
//! the envelope's type **before it parses the payload**, and passes the same
//! expected type to the signature check. Both steps are in
//! [`crate::verify_signed_statement`] and [`crate::verify_key_certificate`].
//! The constants here are the only spellings of the types, so a typo cannot
//! become a second kind.
//!
//! The form is `application/vnd.tatarusgate.<kind>.v1+json`. A change that
//! older verifiers must not read as the old kind gets a new version in the
//! name.

/// The pinned trust roots of a deployment.
pub const TRUST_ROOTS: &str = "application/vnd.tatarusgate.trust-roots.v1+json";
/// A certificate that binds a working key to one workload.
pub const KEY_CERTIFICATE: &str = "application/vnd.tatarusgate.key-certificate.v1+json";
/// A policy bundle.
pub const POLICY_BUNDLE: &str = "application/vnd.tatarusgate.policy-bundle.v1+json";
/// A Registry file.
pub const REGISTRY: &str = "application/vnd.tatarusgate.registry.v1+json";
/// An entry of the revocation list.
pub const REVOCATION_ENTRY: &str = "application/vnd.tatarusgate.revocation-entry.v1+json";
/// The deployment's authorized readers of its revocation journal.
pub const REVOCATION_READERS: &str = "application/vnd.tatarusgate.revocation-readers.v1+json";
/// A freshness statement: the signed timestamp that names the newest list and
/// bundle.
pub const FRESHNESS: &str = "application/vnd.tatarusgate.freshness.v1+json";
/// A receipt.
pub const RECEIPT: &str = "application/vnd.tatarusgate.receipt.v1+json";
/// A dispatch intent, written before a call leaves the enforcement point.
pub const DISPATCH_INTENT: &str = "application/vnd.tatarusgate.dispatch-intent.v1+json";
/// A checkpoint over a node's receipt chain.
pub const CHECKPOINT: &str = "application/vnd.tatarusgate.checkpoint.v1+json";
/// The publication of a bundle, which names it in the freshness statement.
pub const BUNDLE_PUBLICATION: &str = "application/vnd.tatarusgate.bundle-publication.v1+json";
/// The enrolment of an approver's authenticator.
pub const APPROVER_ENROLMENT: &str = "application/vnd.tatarusgate.approver-enrolment.v1+json";
/// Who may write which kind of statement to one cluster's Receipt WAL
/// replicas, who may record a person's decision there, and who may read.
pub const WAL_ACCESS: &str = "application/vnd.tatarusgate.wal-access.v1+json";

/// Every payload type in this module, for code that must cover all of them.
pub const ALL: [&str; 13] = [
    TRUST_ROOTS,
    KEY_CERTIFICATE,
    POLICY_BUNDLE,
    REGISTRY,
    REVOCATION_ENTRY,
    REVOCATION_READERS,
    FRESHNESS,
    RECEIPT,
    DISPATCH_INTENT,
    CHECKPOINT,
    BUNDLE_PUBLICATION,
    APPROVER_ENROLMENT,
    WAL_ACCESS,
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn every_type_has_the_documented_form_and_a_distinct_kind() {
        let mut kinds = BTreeSet::new();
        for payload_type in ALL {
            let kind = payload_type
                .strip_prefix("application/vnd.tatarusgate.")
                .and_then(|rest| rest.strip_suffix(".v1+json"))
                .unwrap_or_else(|| panic!("{payload_type} does not have the documented form"));
            assert!(
                !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{kind}"
            );
            assert!(kinds.insert(kind), "{kind} is named twice");
        }
        assert_eq!(kinds.len(), 13);
    }

    #[test]
    fn the_listed_constants_are_the_ones_in_all() {
        for expected in [
            TRUST_ROOTS,
            KEY_CERTIFICATE,
            POLICY_BUNDLE,
            REGISTRY,
            REVOCATION_ENTRY,
            REVOCATION_READERS,
            FRESHNESS,
            RECEIPT,
            DISPATCH_INTENT,
            CHECKPOINT,
            BUNDLE_PUBLICATION,
            APPROVER_ENROLMENT,
            WAL_ACCESS,
        ] {
            assert!(ALL.contains(&expected));
        }
    }
}

//! The key a token is bound to: its `cnf` claim.

use tatarus_core::Sha256Digest;

/// The key the presenter of a token must prove (`cnf`).
///
/// Every delegation token carries one (exchange rule 8, key binding): an
/// unbound token is never issued, so [`crate::DelegationClaims::cnf`] is not
/// optional. When an SVID rotates, tokens bound to the old certificate stop
/// working; they are at most 60 seconds old and the workload exchanges again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Confirmation {
    /// The SHA-256 thumbprint of the presenter's X.509 SVID, which RFC 8705
    /// carries as `x5t#S256`.
    SvidThumbprint(Sha256Digest),
    /// The SHA-256 thumbprint of the presenter's DPoP key, which RFC 9449
    /// carries as `jkt`.
    DpopThumbprint(Sha256Digest),
}

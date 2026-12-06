use std::collections::BTreeSet;

use serde::Deserialize;
use tatarus_core::{SpiffeId, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::{
    Role, RollbackError, StatementError, TrustRoots, VersionGuard, verify_and_parse,
};

const VERSION_KIND: &str = "revocation-readers";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReaderDocument {
    version: u64,
    cluster: String,
    authority: SpiffeId,
    readers: Vec<SpiffeId>,
}

/// A reader allowlist validated against signed deployment policy.
pub struct ReaderPolicy {
    readers: BTreeSet<SpiffeId>,
}

/// Why a reader allowlist could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ReaderPolicyError {
    /// A platform admin signature or the canonical policy payload was invalid.
    #[error("revocation reader policy signature or payload is invalid")]
    Statement(#[from] StatementError),
    /// The policy names another cluster, server, or trust domain.
    #[error("revocation reader policy does not match this cluster and authority")]
    Scope,
    /// The policy lists the same reader more than once.
    #[error("revocation reader policy repeats a SPIFFE ID")]
    DuplicateReader,
    /// The deployment could not durably accept the policy version.
    #[error("revocation reader policy version was refused")]
    Version(#[from] RollbackError),
}

impl ReaderPolicy {
    /// Verify the allowlist against the pinned roots and this server's identity.
    ///
    /// Require a platform administrator signature and a policy bound to the
    /// exact cluster and serving SPIFFE ID. All readers are within the pinned
    /// deployment trust domain. An empty allowlist denies every reader. The
    /// checked policy becomes usable once its version and digest are durable.
    ///
    /// # Errors
    /// Rejects invalid signatures, scope, repeated identities and rollback.
    pub fn verify(
        envelope: &Envelope,
        roots: &TrustRoots,
        versions: &VersionGuard,
        cluster: &str,
        authority: &SpiffeId,
        now: UnixMillis,
    ) -> Result<Self, ReaderPolicyError> {
        let (document, statement) = verify_and_parse::<ReaderDocument>(
            envelope,
            roots,
            tatarus_trust::payload_type::REVOCATION_READERS,
            Role::PlatformAdmin,
            1,
            now,
        )?;
        let trust_domain = roots.trust_domain().as_str();
        if document.cluster != cluster
            || &document.authority != authority
            || authority.trust_domain() != trust_domain
            || document
                .readers
                .iter()
                .any(|id| id.trust_domain() != trust_domain)
        {
            return Err(ReaderPolicyError::Scope);
        }
        let reader_count = document.readers.len();
        let readers: BTreeSet<_> = document.readers.into_iter().collect();
        if readers.len() != reader_count {
            return Err(ReaderPolicyError::DuplicateReader);
        }
        versions.accept(
            VERSION_KIND,
            cluster,
            document.version,
            &statement.payload_digest(),
        )?;
        Ok(Self { readers })
    }

    /// Consume this policy and supply its exact readers to the listener.
    #[must_use]
    pub fn into_readers(self) -> BTreeSet<SpiffeId> {
        self.readers
    }
}

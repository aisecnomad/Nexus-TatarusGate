//! A compact, independently retained commitment to every authenticated replica's
//! ordered history. Each scan still verifies every copy before reconciliation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{RootKeyClass, RootSigner, Sha256, sha256};
use tatarus_trust::TrustRoots;

use super::{ReplicaUnion, UnionError};
use crate::client::MAX_REPLICAS;
use crate::wire::WireRecord;

const PAYLOAD_TYPE: &str = "application/vnd.tatarusgate.wal-prefix.v1+json";
const MAX_BYTES: usize = 32 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prefix {
    pub(super) position: u64,
    digest: Sha256Digest,
}

/// Previously witnessed WAL prefixes, verified against the ledger signing
/// root and the independently stored digest for this deployment.
#[derive(Debug)]
pub struct ReplicaCheckpoint(pub(super) BTreeMap<SpiffeId, Prefix>);

impl ReplicaCheckpoint {
    /// Authenticate a checkpoint before passing it to [`super::UnionReader::read_after`].
    /// The current payload digest must come from monotonic storage independent of
    /// both the replicas and the envelope. An older valid signature alone is stale.
    ///
    /// # Errors
    /// Returns [`UnionError::Checkpoint`] for stale, malformed, unauthorised or
    /// noncanonical checkpoints.
    pub fn verify(
        envelope: &Envelope,
        pinned_digest: Sha256Digest,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<Self, UnionError> {
        let invalid = UnionError::Checkpoint;
        if envelope.payload_type != PAYLOAD_TYPE || envelope.signatures.len() != 1 {
            return Err(invalid);
        }
        let verified = dsse::verify(
            envelope,
            &|kid| {
                roots
                    .roots_for(RootKeyClass::LedgerCheckpoint, as_of)
                    .find(|root| root.key.key_id() == *kid)
                    .map(|root| root.key.clone())
            },
            MAX_BYTES,
        )
        .map_err(|_| UnionError::Checkpoint)?;
        if sha256(verified.payload()) != pinned_digest {
            return Err(invalid);
        }
        let prefixes: BTreeMap<SpiffeId, Prefix> =
            parse_as(verified.payload(), &Limits::new(MAX_BYTES, 4, 128))
                .map_err(|_| UnionError::Checkpoint)?;
        if prefixes.is_empty()
            || prefixes.len() > MAX_REPLICAS
            || canonical_bytes_of(&prefixes).map_err(|_| UnionError::Checkpoint)?
                != verified.payload()
        {
            return Err(invalid);
        }
        Ok(Self(prefixes))
    }
}

impl ReplicaUnion {
    /// Sign only a full scan with no unverified copies. Keep the signed document
    /// and the SHA-256 of its payload separately. This attests the exact prefixes
    /// observed, including unresolved operations, and makes no claim of settlement.
    ///
    /// # Errors
    /// Returns [`UnionError::Checkpoint`] if evidence was rejected, the signer
    /// lacks ledger authority, or signing or encoding failed.
    pub fn sign_checkpoint(&self, signer: &RootSigner<'_>) -> Result<Envelope, UnionError> {
        if !self.unverified.is_empty() || signer.class() != RootKeyClass::LedgerCheckpoint {
            return Err(UnionError::Checkpoint);
        }
        let bytes = canonical_bytes_of(&self.prefixes).map_err(|_| UnionError::Checkpoint)?;
        if bytes.len() > MAX_BYTES {
            return Err(UnionError::Checkpoint);
        }
        dsse::sign(PAYLOAD_TYPE, &bytes, &[signer]).map_err(|_| UnionError::Checkpoint)
    }
}

impl Prefix {
    pub(super) fn new(replica: &SpiffeId, profile: crate::WalProfile) -> Self {
        let mut hash = Sha256::new();
        // Preserve production checkpoint bytes and separate even empty test logs.
        if profile.is_test_environment() {
            hash.update(b"tatarusgate/wal-prefix/test-environment/v1\0");
        } else {
            hash.update(b"tatarusgate/wal-prefix/v1\0");
        }
        hash.update(replica.as_str().as_bytes());
        Self {
            position: 0,
            digest: hash.finish(),
        }
    }

    pub(super) fn extend(&mut self, wire: &WireRecord) -> Result<(), UnionError> {
        // The canonical wire record includes position, DSSE envelope and
        // certificate chain. Hash before deduplication across replicas.
        let bytes = canonical_bytes_of(wire).map_err(|_| UnionError::Checkpoint)?;
        let mut hash = Sha256::new();
        hash.update(self.digest.as_bytes());
        hash.update(sha256(&bytes).as_bytes());
        self.digest = hash.finish();
        self.position = wire.position;
        Ok(())
    }

    pub(super) fn check(&self, prior: Option<&Self>, replica: &SpiffeId) -> Result<(), UnionError> {
        if prior.is_some_and(|p| p.position == self.position && p.digest != self.digest) {
            return Err(UnionError::History(replica.clone()));
        }
        Ok(())
    }
}

//! The fixture every integration test presents its proofs through: an issuer
//! that stands in for the Token Service, the revocation list and the sandbox
//! dispatch record, and implements the crate's [`ReleaseProofVerifier`] port
//! over them (`EM-05`).
//!
//! No test builds a [`VerifiedReleaseProof`]. A test asks the issuer for the
//! text a caller would present, and the crate's own
//! [`VerifiedReleaseProof::verify`] turns that text into the sealed proof the
//! broker takes, as a gateway would. The crate links no cryptography, so the
//! presented text is a reference the issuer looks up, as a call handle is; a
//! text the issuer did not hand out authenticates nothing.

// Each test file uses a different part of this module, and helpers outside
// `#[test]` functions assert, which the workspace lints allow only inside
// test functions.
#![allow(dead_code, clippy::expect_used)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_vault::{CallHandleProof, ReleaseProof, ReleaseProofVerifier, VerifiedReleaseProof};

/// Test-only transcript commitment (distinct inputs map to distinct 32-byte digests).
pub(crate) fn deterministic_digest(transcript: &[u8]) -> Sha256Digest {
    let mut acc = [0_u8; 32];
    for chunk in transcript.chunks(32) {
        for (slot, &b) in acc.iter_mut().zip(chunk) {
            *slot = slot.wrapping_mul(31).wrapping_add(b);
        }
    }
    Sha256Digest::from_bytes(acc)
}

/// What the revocation list and the dispatch record are keyed by: whether the
/// proof is a call handle, its tenant, and its identifier.
type ProofKey = (bool, String, String);

fn key_of(claims: &ReleaseProof) -> ProofKey {
    match claims {
        ReleaseProof::DelegationToken(token) => {
            (false, token.tenant_id.clone(), token.token_id.clone())
        }
        ReleaseProof::CallHandle(handle) => {
            (true, handle.tenant_id.clone(), handle.handle_id.clone())
        }
    }
}

/// Issues proofs, revokes them, records redemptions, and answers the broker's
/// verifier port from those three records.
#[derive(Default)]
pub(crate) struct ProofIssuer {
    issued: BTreeMap<String, ReleaseProof>,
    revoked: BTreeSet<ProofKey>,
    redeemed: BTreeSet<ProofKey>,
    asked: Cell<usize>,
}

impl ProofIssuer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Issues a proof with `claims` and gives back the text its holder presents.
    pub(crate) fn issue(&mut self, claims: ReleaseProof) -> String {
        let presented = format!("presented-proof-{}", self.issued.len());
        self.issued.insert(presented.clone(), claims);
        presented
    }

    /// Puts the proof presented as `presented` on the revocation list.
    pub(crate) fn revoke(&mut self, presented: &str) {
        let key = self.key_of_issued(presented);
        self.revoked.insert(key);
    }

    /// Records in the dispatch record that the call handle presented as
    /// `presented` was redeemed, as another replica of the broker would have.
    pub(crate) fn record_redemption(&mut self, presented: &str) {
        let key = self.key_of_issued(presented);
        self.redeemed.insert(key);
    }

    fn key_of_issued(&self, presented: &str) -> ProofKey {
        key_of(
            self.issued
                .get(presented)
                .expect("a text this issuer handed out"),
        )
    }

    /// What the crate seals for `presented` at `now`: the one way a test gets
    /// a proof the broker takes.
    pub(crate) fn verify(&self, presented: &str, now: UnixMillis) -> Option<VerifiedReleaseProof> {
        VerifiedReleaseProof::verify(self, presented, now)
    }

    /// How many times the crate asked this verifier to authenticate a proof.
    pub(crate) fn times_asked(&self) -> usize {
        self.asked.get()
    }
}

impl ReleaseProofVerifier for ProofIssuer {
    fn verify_proof(&self, raw_proof: &str, _now: UnixMillis) -> Option<ReleaseProof> {
        self.asked.set(self.asked.get().saturating_add(1));
        self.issued.get(raw_proof).cloned()
    }

    fn is_revoked(&self, proof: &ReleaseProof, _now: UnixMillis) -> bool {
        self.revoked.contains(&key_of(proof))
    }

    fn is_consumed(&self, handle: &CallHandleProof, _now: UnixMillis) -> bool {
        self.redeemed
            .contains(&(true, handle.tenant_id.clone(), handle.handle_id.clone()))
    }
}

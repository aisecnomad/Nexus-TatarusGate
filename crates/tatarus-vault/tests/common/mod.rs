//! The fixture every integration test presents its proofs through: an issuer
//! that stands in for the Token Service, the revocation list and the sandbox
//! dispatch record, and implements the crate's [`ReleaseProofVerifier`] port
//! over them (`EM-05`).
//!
//! A test builds its broker with a handle on the issuer, as a host installs
//! its verifier, and then only presents text: the broker under test asks the
//! issuer, and the issuer counts the questions and remembers the time of the
//! last one. The crate links no cryptography, so the presented text is a
//! reference the issuer looks up, as a call handle is; a text the issuer did
//! not hand out authenticates nothing.

// Each test file uses a different part of this module, and helpers outside
// `#[test]` functions assert, which the workspace lints allow only inside
// test functions.
#![allow(dead_code, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_vault::{DEFAULT_MAX_CREDENTIAL_TTL, ReleaseProof, ReleaseProofVerifier, VaultBroker};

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

#[derive(Default)]
struct Records {
    issued: BTreeMap<String, ReleaseProof>,
    /// Revoked from the given time on.
    revoked: BTreeMap<ProofKey, UnixMillis>,
    /// Redeemed, as the dispatch record has it, from the given time on.
    redeemed: BTreeMap<ProofKey, UnixMillis>,
    asked_authentic: usize,
    asked_revoked: usize,
    asked_consumed: usize,
    last_asked_at: Option<UnixMillis>,
    last_authenticated_at: Option<UnixMillis>,
}

/// Issues proofs, revokes them, records redemptions, and answers the broker's
/// verifier port from those three records. A clone is another handle on the
/// same records: the test keeps one and the broker owns the other.
#[derive(Clone, Default)]
pub(crate) struct ProofIssuer {
    records: Arc<Mutex<Records>>,
}

impl ProofIssuer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn records(&self) -> MutexGuard<'_, Records> {
        self.records
            .lock()
            .expect("no test panics while it holds the records")
    }

    /// The handle a broker is built with.
    pub(crate) fn verifier(&self) -> Box<dyn ReleaseProofVerifier + Send + Sync> {
        Box::new(self.clone())
    }

    /// A broker with the default credential ceiling that asks this issuer.
    pub(crate) fn broker(&self) -> VaultBroker {
        VaultBroker::new(DEFAULT_MAX_CREDENTIAL_TTL, self.verifier())
    }

    /// Issues a proof with `claims` and gives back the text its holder presents.
    pub(crate) fn issue(&mut self, claims: ReleaseProof) -> String {
        let mut records = self.records();
        let presented = format!("presented-proof-{}", records.issued.len());
        records.issued.insert(presented.clone(), claims);
        presented
    }

    /// Puts the proof presented as `presented` on the revocation list, for
    /// every time.
    pub(crate) fn revoke(&mut self, presented: &str) {
        self.revoke_from(presented, UnixMillis(i64::MIN));
    }

    /// Puts the proof on the revocation list from `at` on: a question about
    /// an earlier time is still answered "not revoked".
    pub(crate) fn revoke_from(&mut self, presented: &str, at: UnixMillis) {
        let key = self.key_of_issued(presented);
        self.records().revoked.insert(key, at);
    }

    /// Records in the dispatch record that the single-use proof presented as
    /// `presented` was redeemed, as another replica of the broker would have.
    pub(crate) fn record_redemption(&mut self, presented: &str) {
        self.record_redemption_from(presented, UnixMillis(i64::MIN));
    }

    /// As [`Self::record_redemption`], from `at` on.
    pub(crate) fn record_redemption_from(&mut self, presented: &str, at: UnixMillis) {
        let key = self.key_of_issued(presented);
        self.records().redeemed.insert(key, at);
    }

    fn key_of_issued(&self, presented: &str) -> ProofKey {
        key_of(
            self.records()
                .issued
                .get(presented)
                .expect("a text this issuer handed out"),
        )
    }

    /// How many times the broker asked this verifier to authenticate a proof.
    pub(crate) fn times_asked(&self) -> usize {
        self.records().asked_authentic
    }

    /// How many times the broker asked whether a proof is revoked.
    pub(crate) fn times_asked_revoked(&self) -> usize {
        self.records().asked_revoked
    }

    /// How many times the broker asked whether a proof was redeemed.
    pub(crate) fn times_asked_consumed(&self) -> usize {
        self.records().asked_consumed
    }

    /// The `now` of the last question the broker asked, of any kind.
    pub(crate) fn last_asked_at(&self) -> Option<UnixMillis> {
        self.records().last_asked_at
    }
}

impl ProofIssuer {
    /// The `now` at which the broker last asked for a proof to be authenticated.
    pub(crate) fn last_authenticated_at(&self) -> Option<UnixMillis> {
        self.records().last_authenticated_at
    }
}

impl ReleaseProofVerifier for ProofIssuer {
    fn verify_proof(&self, raw_proof: &str, now: UnixMillis) -> Option<ReleaseProof> {
        let mut records = self.records();
        records.asked_authentic = records.asked_authentic.saturating_add(1);
        records.last_asked_at = Some(now);
        records.last_authenticated_at = Some(now);
        records.issued.get(raw_proof).cloned()
    }

    fn is_revoked(&self, proof: &ReleaseProof, now: UnixMillis) -> bool {
        let mut records = self.records();
        records.asked_revoked = records.asked_revoked.saturating_add(1);
        records.last_asked_at = Some(now);
        records
            .revoked
            .get(&key_of(proof))
            .is_some_and(|from| now >= *from)
    }

    fn is_consumed(&self, proof: &ReleaseProof, now: UnixMillis) -> bool {
        let mut records = self.records();
        records.asked_consumed = records.asked_consumed.saturating_add(1);
        records.last_asked_at = Some(now);
        records
            .redeemed
            .get(&key_of(proof))
            .is_some_and(|from| now >= *from)
    }
}

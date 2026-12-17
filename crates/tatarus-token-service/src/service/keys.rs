//! Working key rotation, publication and verification.

use std::time::Duration;

use tatarus_core::UnixMillis;
use tatarus_core::limits::delegation::TOKEN_MAX_TTL;
use tatarus_core::limits::keys::WORKING_KEY_TTL;
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{KeyManager, RootKeyClass, SignatureAlgorithm, SigningKey};
use tatarus_token::{MAX_CLOCK_SKEW, MAX_PINNED_KEYS, WorkingKey};
use tatarus_trust::{
    CertificateRequest, TrustRoots, WorkingKeyClass, issue_key_certificate, verify_key_certificate,
};

use super::{MintError, TokenService};

/// How long a superseded working key's certificate stays published: the longest life of a token
/// it signed, and the clock skew verifiers allow.
pub const SUPERSEDED_KEY_GRACE: Duration = Duration::from_secs(
    TOKEN_MAX_TTL
        .as_secs()
        .saturating_add(MAX_CLOCK_SKEW.as_secs()),
);

impl TokenService {
    /// Rotates the active ES256 `TokenSigning` working key via `key_manager`.
    ///
    /// The superseded certificate stays published for [`SUPERSEDED_KEY_GRACE`], long enough for
    /// the tokens it signed to expire, and no longer: a rotation is also how a suspect key is
    /// replaced, and a key that verifies for the rest of its certificate's lifetime has not been
    /// replaced. [`TokenService::retire_superseded_working_keys`] ends the grace at once.
    ///
    /// # Errors
    /// Returns [`MintError`] if `alg != Es256`, if key generation or Key-Manager certification
    /// fails, or if verifiers would be handed more certificates than they pin
    /// ([`MAX_PINNED_KEYS`]). A refused rotation never replaces the active key.
    /// Expired superseded certificates may still be pruned first.
    pub fn rotate_working_key(
        &mut self,
        alg: SignatureAlgorithm,
        key_manager: &dyn KeyManager,
        now: UnixMillis,
    ) -> Result<Envelope, MintError> {
        if alg != SignatureAlgorithm::Es256 {
            return Err(MintError::KeyManagement(
                "tatarus-token pins ES256 for WorkingKeyClass::TokenSigning".to_owned(),
            ));
        }
        self.prune_working_certificates(now);
        if self.published_certs.len() >= MAX_PINNED_KEYS {
            return Err(MintError::KeyManagement(
                "too many superseded working keys are still in their grace".to_owned(),
            ));
        }
        let next_key =
            SigningKey::generate(alg).map_err(|e| MintError::KeyManagement(e.to_string()))?;
        let next_cert = issue_key_certificate(
            key_manager,
            RootKeyClass::Issuer,
            &self.service_spiffe,
            CertificateRequest {
                class: WorkingKeyClass::TokenSigning,
                key: next_key.public_key(),
                subject: self.service_spiffe.clone(),
                pod_uid: None,
                issued_at: now,
                not_before: now,
                not_after: now.plus(WORKING_KEY_TTL),
            },
        )
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        self.working_key = next_key;
        self.working_cert = next_cert.clone();
        self.working_window = (now, now.plus(WORKING_KEY_TTL));
        self.superseded_until.push(now.plus(SUPERSEDED_KEY_GRACE));
        self.published_certs.push(next_cert.clone());
        Ok(next_cert)
    }

    /// Stops publishing superseded certificates whose grace has ended at `now`. Every exchange
    /// and renewal does this first, so a superseded key verifies nothing here after its grace.
    pub fn prune_working_certificates(&mut self, now: UnixMillis) {
        let ended = self
            .superseded_until
            .iter()
            .take_while(|until| **until <= now)
            .count();
        self.superseded_until.drain(..ended);
        self.published_certs.drain(..ended);
    }

    /// Stops publishing every superseded certificate at once, leaving only the active one.
    ///
    /// For a working key that is known or suspected to have leaked: rotate, then call this.
    /// Tokens the superseded keys signed stop verifying immediately; their holders exchange or
    /// renew again.
    pub fn retire_superseded_working_keys(&mut self) {
        let superseded = self.superseded_until.len();
        self.superseded_until.clear();
        self.published_certs.drain(..superseded);
    }

    /// Returns the currently active `WorkingKeyClass::TokenSigning` certificate envelope.
    #[must_use]
    pub const fn active_working_certificate(&self) -> &Envelope {
        &self.working_cert
    }

    /// The span the active working key's certificate covers: when it was issued and when it
    /// ends. The service mints nothing from the second the certificate ends, so a process that
    /// runs the service rotates the key well before then ([`TokenService::rotate_working_key`])
    /// and reports how long the key has left.
    #[must_use]
    pub const fn working_key_window(&self) -> (UnixMillis, UnixMillis) {
        self.working_window
    }

    /// Returns the working-key certificates verifiers accept: superseded ones still in their
    /// grace as of the last [`TokenService::prune_working_certificates`], then the active one.
    #[must_use]
    pub fn published_working_certificates(&self) -> &[Envelope] {
        &self.published_certs
    }

    pub(super) fn active_working_key<'a>(
        &'a self,
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<WorkingKey<'a>, MintError> {
        let certified = verify_key_certificate(
            &self.working_cert,
            roots,
            WorkingKeyClass::TokenSigning,
            now,
        )
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        WorkingKey::certified(&self.working_key, &certified, &self.service_spiffe)
            .map_err(|e| MintError::KeyManagement(e.to_string()))
    }
}

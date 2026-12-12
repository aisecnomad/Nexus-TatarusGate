//! Protected native access-token storage and exact consent selection at egress.
//!
//! Storage receives encrypted records. The vault selects a grant from the
//! authenticated proof and the consent authority, then uses the same verified
//! broker checks as an external vault. The native path requires live consent
//! and key custody on every release, including model routes.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, KeyId, Namespace, ResourceUri, ScopeName, Sha256Digest, SpiffeId, UnixMillis,
    UserHandle,
};
use tatarus_crypto::{Secret, aead::SealingKey, frame_fields, sha256};
use zeroize::Zeroizing;

use crate::credential::DEFAULT_MAX_CREDENTIAL_TTL;
use crate::{
    CallerRole, CredentialError, CredentialKind, ExternalVaultKind, ExternalVaultPort,
    MIN_SECRET_LEN, RawVaultReply, ReleaseOutcome, VaultBroker, VaultError, VaultSecretRef,
    VerifiedCredentialReleaseRequest, VerifiedReleaseProof,
};

#[cfg(unix)]
mod file;
#[cfg(unix)]
pub use file::FileGrantStore;

const MAX_TOKEN_BYTES: usize = 8 * 1024;
const MAX_RECORD_BYTES: usize = 16 * 1024;
const MAX_WRAPPED_KEY: usize = 4 * 1024;
const GRANT_LABEL: &[u8] = b"tatarusgate/native-vault/v1";

/// Immutable consent scope. The authorization service supplies all fields
/// from approved records and authenticated provider and workload identity.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Grant {
    /// Tenant that enrolled the consent and owns its wrapping keys.
    pub tenant: Namespace,
    /// Original user who consented to the credential.
    pub subject: UserHandle,
    /// Server-assigned, immutable registration identity of the consented
    /// client. A new registration gets a fresh identity even if it reuses
    /// a previous registration's display name or redirect URI.
    pub client: Sha256Digest,
    /// Exact agent workload allowed to act under the grant.
    pub agent: SpiffeId,
    /// Registry backend receiving the credential at egress.
    pub backend: BackendName,
    /// Third-party resource for which the token was issued.
    pub resource: ResourceUri,
    /// Exact normalized provider scopes, after any required narrowing.
    pub scopes: BTreeSet<ScopeName>,
}

impl Grant {
    fn address(&self) -> Result<Sha256Digest, Error> {
        if self.agent.namespace().as_ref() != Some(&self.tenant)
            || self.scopes.is_empty()
            || self.scopes.len() > 128
        {
            return Err(Error::Scope);
        }
        let data = canonical_bytes_of(self).map_err(|_| Error::Scope)?;
        Ok(sha256(&frame_fields(&[GRANT_LABEL, &data])))
    }

    /// Derives the backend-bound reference for trusted broker approval policy.
    /// An egress release resolves this reference again from current consent.
    ///
    /// # Errors
    /// Refuses an invalid grant scope or reference.
    pub fn broker_reference(&self) -> Result<VaultSecretRef, Error> {
        self.reference_at(self.address()?)
    }

    fn reference_at(&self, address: Sha256Digest) -> Result<VaultSecretRef, Error> {
        VaultSecretRef::new(
            ExternalVaultKind::CustomExternal,
            self.tenant.as_str(),
            &format!("native/{}", address.to_hex()),
        )
        .map(|reference| reference.with_bound_backend(self.backend.clone()))
        .map_err(|_| Error::Scope)
    }
}

/// Authoritative consent enrollment and release checks.
pub trait ConsentAuthority {
    /// Confirms user consent and an authenticated provider response for the
    /// exact grant, SHA-256 token digest and provider-advertised expiry. The
    /// authority derives its expectation independently of the enrollment call.
    /// This must be a repeatable, read-only check of the *current* provider
    /// binding. It runs at enrollment and again after decryption on every
    /// release. Reject superseded credentials, including after a restore.
    /// Do not log or return the digest to the caller.
    fn enrollment_allowed(
        &self,
        grant: &Grant,
        token_digest: Sha256Digest,
        expires_at: UnixMillis,
        now: UnixMillis,
    ) -> bool;

    /// Resolves current consent from the verified token or call handle and
    /// Registry facts about the requested action. The adapter binds client
    /// registration, agent, resource and scopes to authenticated claims or
    /// dispatch records, and checks consent and revocation at release time.
    /// This read must be repeatable and live. The vault checks before storage
    /// access and again after unwrapping, within the same release budget.
    fn select_grant(
        &self,
        proof: &VerifiedReleaseProof,
        backend: &BackendName,
        now: UnixMillis,
    ) -> Option<Grant>;
}

/// Opaque data key wrapped by the tenant's key manager.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedKey {
    /// Wrapping-key version selected by the tenant's key manager.
    pub key_id: KeyId,
    /// Authenticated, wrapped data-key material.
    pub bytes: Vec<u8>,
}

/// Tenant-scoped wrapping interface. Implementations authenticate the exact
/// tenant and grant address on every wrap and unwrap. Destroyed keys must fail
/// even if an old encrypted vault database is restored.
pub trait KeyCustody {
    /// Wraps a new data key under the tenant's current authorized key.
    fn wrap(
        &self,
        tenant: &Namespace,
        grant: Sha256Digest,
        key: &Secret<32>,
    ) -> Result<WrappedKey, VaultError>;

    /// Unwraps a data key only in the same tenant and grant context.
    fn unwrap(
        &self,
        tenant: &Namespace,
        grant: Sha256Digest,
        wrapped: &WrappedKey,
    ) -> Result<Secret<32>, VaultError>;
}

/// A stored credential in encrypted form. Administrative storage access
/// yields these bytes and the key reference.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedGrant {
    /// The tenant's wrapped data key.
    pub wrapped: WrappedKey,
    /// Ciphertext and authentication tag covering the approved grant binding.
    pub ciphertext: Vec<u8>,
}

/// Native persistence boundary. The store receives only ciphertext. `save`
/// must replace records atomically so a concurrent reader sees complete data.
pub trait GrantStore {
    /// Persists the protected record at the exact grant address.
    fn save(&mut self, address: Sha256Digest, protected: SealedGrant) -> Result<(), VaultError>;

    /// Reads protected bytes at the exact grant address.
    fn load(&mut self, address: Sha256Digest) -> Result<Option<SealedGrant>, VaultError>;
}

/// Safe native vault enrollment or release error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Consent does not cover the requested enrollment or release.
    #[error("native credential consent refused")]
    Consent,
    /// Grant scope or transport is invalid.
    #[error("native credential scope refused")]
    Scope,
    /// Only a bounded, valid access token may be enrolled.
    #[error("native credential format refused")]
    Credential,
    /// A dependency could not deliver an authenticated protected record.
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// Native vault with one key manager and a protected persistence adapter.
pub struct NativeVault<S, K> {
    store: S,
    custody: K,
}

impl<S: GrantStore, K: KeyCustody> NativeVault<S, K> {
    /// Builds a vault with the tenant-aware custody and protected storage ports.
    #[must_use]
    pub const fn new(store: S, custody: K) -> Self {
        Self { store, custody }
    }

    /// Stores a short-lived access token after exact consent validation. A
    /// fresh random data key protects each stored credential independently.
    ///
    /// # Errors
    /// Refuses unauthorized grants, unsafe credentials, and any failed wrap,
    /// seal or store operation.
    pub fn enroll(
        &mut self,
        authority: &impl ConsentAuthority,
        grant: &Grant,
        credential: RawVaultReply,
        now: UnixMillis,
    ) -> Result<(), Error> {
        let address = grant.address()?;
        if credential.kind != CredentialKind::ShortLivedAccessToken
            || !valid_bearer_token(&credential.secret)
            || !credential.header_name.eq_ignore_ascii_case("authorization")
            || credential.header_prefix != "Bearer"
            || credential.expires_at <= now
            || credential.expires_at.since(now) > DEFAULT_MAX_CREDENTIAL_TTL
        {
            return Err(Error::Credential);
        }
        if !authority.enrollment_allowed(
            grant,
            sha256(credential.secret.as_bytes()),
            credential.expires_at,
            now,
        ) {
            return Err(Error::Consent);
        }
        let key = Secret::<32>::random().map_err(|_| VaultError::Unavailable)?;
        let wrapped = self.custody.wrap(&grant.tenant, address, &key)?;
        if wrapped.bytes.is_empty() || wrapped.bytes.len() > MAX_WRAPPED_KEY {
            return Err(VaultError::Unavailable.into());
        }
        let expiry = credential.expires_at.0.to_be_bytes();
        let mut data = Zeroizing::new(Vec::with_capacity(
            credential.secret.len().saturating_add(expiry.len()),
        ));
        data.extend_from_slice(&expiry);
        data.extend_from_slice(credential.secret.as_bytes());
        let protected = SealingKey::new(&key).map_err(|_| VaultError::Unavailable)?;
        let ciphertext = protected
            .seal(&binding(address, &wrapped.key_id), &data)
            .map_err(|_| VaultError::Unavailable)?;
        self.store.save(
            address,
            SealedGrant {
                wrapped,
                ciphertext,
            },
        )?;
        Ok(())
    }

    /// Uses authenticated consent and the existing broker checks to release a
    /// credential to the egress boundary. The broker request must leave
    /// `secret_ref` empty. This method builds it from the resolved grant.
    ///
    /// # Errors
    /// Refuses unresolved consent, identity mismatch or invalid grant scope.
    pub fn release(
        &mut self,
        broker: &mut VaultBroker,
        authority: &impl ConsentAuthority,
        request: &VerifiedCredentialReleaseRequest<'_>,
        now: UnixMillis,
    ) -> Result<ReleaseOutcome, Error> {
        let started = Instant::now();
        if request.caller_role != CallerRole::EgressGateway || request.secret_ref.is_some() {
            return Err(Error::Consent);
        }
        if !request.requires_brokered_credential {
            return Ok(ReleaseOutcome::NotRequired);
        }
        let proof = request.proof.ok_or(Error::Consent)?;
        let facts = proof.as_proof();
        if facts.is_revoked()
            || now >= facts.expires_at()
            || facts.target_backend() != request.target_backend
        {
            return Err(Error::Consent);
        }
        let grant = authority
            .select_grant(proof, request.target_backend, now)
            .ok_or(Error::Consent)?;
        if grant.tenant.as_str() != facts.tenant_id()
            || facts.subject().as_user() != Some(&grant.subject)
            || &grant.backend != request.target_backend
        {
            return Err(Error::Consent);
        }
        let address = grant.address()?;
        let secret_ref = grant.reference_at(address)?;
        // Storage and key custody can overlap withdrawal or rotation. Recheck
        // the decrypted record before the broker can spend a single-use proof.
        let confirm = |digest, expiry| {
            let checked = now.plus(started.elapsed());
            checked < facts.expires_at()
                && authority
                    .select_grant(proof, request.target_backend, checked)
                    .as_ref()
                    == Some(&grant)
                && authority.enrollment_allowed(&grant, digest, expiry, now.plus(started.elapsed()))
        };
        let mut adapter = NativeAdapter {
            store: &mut self.store,
            custody: &self.custody,
            expected: &secret_ref,
            address,
            tenant: &grant.tenant,
            started,
            confirm: &confirm,
            consent_denied: false,
        };
        let request = VerifiedCredentialReleaseRequest {
            secret_ref: Some(&secret_ref),
            ..request.clone()
        };
        let result = broker.release_verified_with_model_lease(&request, &mut adapter, now, false);
        if adapter.consent_denied {
            return Err(Error::Consent);
        }
        if let ReleaseOutcome::Released { credential, .. } = &result {
            let elapsed = started.elapsed();
            let completed = now.plus(elapsed);
            if elapsed > crate::VAULT_DEADLINE || completed >= credential.expires_at() {
                return Ok(ReleaseOutcome::Outage(crate::VaultOutage {
                    http_status: 503,
                    retry_after_secs: crate::DEFAULT_VAULT_RETRY_AFTER_SECS,
                    reason: tatarus_core::Reason::DependencyUnavailable,
                    detail: VaultError::Timeout,
                }));
            }
            if completed >= facts.expires_at() {
                return Err(Error::Consent);
            }
        }
        Ok(result)
    }
}

struct NativeAdapter<'a, S, K> {
    store: &'a mut S,
    custody: &'a K,
    expected: &'a VaultSecretRef,
    address: Sha256Digest,
    tenant: &'a Namespace,
    started: Instant,
    confirm: &'a dyn Fn(Sha256Digest, UnixMillis) -> bool,
    consent_denied: bool,
}

impl<S: GrantStore, K: KeyCustody> ExternalVaultPort for NativeAdapter<'_, S, K> {
    fn fetch_short_lived_credential(
        &mut self,
        reference: &VaultSecretRef,
        deadline: Duration,
    ) -> Result<RawVaultReply, VaultError> {
        if reference != self.expected {
            return Err(VaultError::SecretNotFound);
        }
        let stored = self
            .store
            .load(self.address)?
            .ok_or(VaultError::SecretNotFound)?;
        let invalid = VaultError::NonCompliantCredential(CredentialError::InvalidSecretValue);
        if stored.wrapped.bytes.is_empty()
            || stored.wrapped.bytes.len() > MAX_WRAPPED_KEY
            || stored.ciphertext.len() > MAX_RECORD_BYTES
        {
            return Err(invalid);
        }
        let key = self
            .custody
            .unwrap(self.tenant, self.address, &stored.wrapped)?;
        let protector = SealingKey::new(&key).map_err(|_| VaultError::Unavailable)?;
        let plaintext = protector
            .open(
                &binding(self.address, &stored.wrapped.key_id),
                &stored.ciphertext,
            )
            .map_err(|_| invalid.clone())?;
        let (expiry, secret) = plaintext
            .split_first_chunk()
            .ok_or_else(|| invalid.clone())?;
        let secret = std::str::from_utf8(secret).map_err(|_| invalid.clone())?;
        if self.started.elapsed() > deadline {
            return Err(VaultError::Timeout);
        }
        if !valid_bearer_token(secret) {
            return Err(invalid);
        }
        let expires_at = UnixMillis(i64::from_be_bytes(*expiry));
        // Use the original provider expiry before the broker clamps it.
        // The external port has no consent error. Preserve the native reason
        // separately and never return unapproved bytes to the broker.
        if !(self.confirm)(sha256(secret.as_bytes()), expires_at) {
            self.consent_denied = true;
            return Err(VaultError::Unavailable);
        }
        Ok(RawVaultReply {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: secret.to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at,
            elapsed: self.started.elapsed(),
        })
    }
}

fn valid_bearer_token(secret: &str) -> bool {
    let content = secret.trim_end_matches('=');
    (MIN_SECRET_LEN..=MAX_TOKEN_BYTES).contains(&secret.len())
        && !content.is_empty()
        && content
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
}

fn binding(address: Sha256Digest, version: &KeyId) -> Vec<u8> {
    frame_fields(&[GRANT_LABEL, address.as_bytes(), version.as_str().as_bytes()])
}

//! One signed policy configures both ends of the subject mapping channel.

use std::time::Duration;

use serde::Deserialize;
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Namespace, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::{PublicKey, RsaPublicKey, dsse::Envelope};
use tatarus_idp_events::{
    Cause, IssuerKey, IssuerName, IssuerSpec, PinnedKey, ReceiverConfig, event_types,
};
use tatarus_trust::{Role, TrustRoots, VersionGuard, payload_type, verify_and_parse};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u64,
    cluster: String,
    authority: SpiffeId,
    relay: SpiffeId,
    mapper: SpiffeId,
    expires_at: UnixMillis,
    audience: String,
    issuers: Vec<Provider>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    name: String,
    issuer: String,
    tenant: Namespace,
    subject_issuers: Vec<String>,
    keys: Vec<Key>,
    events: Vec<String>,
    max_age_seconds: Option<u64>,
    writes_per_minute: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    kid: Option<String>,
    algorithm: String,
    jwk: serde_json::Value,
}

impl Key {
    fn pin(self) -> Result<PinnedKey, PolicyError> {
        let bytes = canonical_bytes_of(&self.jwk).map_err(|_| PolicyError::Key)?;
        let key = match self.algorithm.as_str() {
            "ES256" => IssuerKey::es256(PublicKey::from_jwk(&bytes).map_err(|_| PolicyError::Key)?)
                .map_err(|_| PolicyError::Key)?,
            "RS256" => {
                IssuerKey::Rs256(RsaPublicKey::from_jwk(&bytes).map_err(|_| PolicyError::Key)?)
            }
            _ => return Err(PolicyError::Key),
        };
        Ok(PinnedKey { kid: self.kid, key })
    }
}

impl Provider {
    fn check(self) -> Result<IssuerSpec, PolicyError> {
        let mut events = Vec::new();
        for uri in self.events {
            let cause = match uri.as_str() {
                event_types::CAEP_SESSION_REVOKED => Cause::SessionRevoked,
                event_types::RISC_ACCOUNT_DISABLED | event_types::SCIM_DEACTIVATE => {
                    Cause::UserDisabled
                }
                event_types::RISC_ACCOUNT_PURGED => Cause::UserDeleted,
                _ => return Err(PolicyError::Event),
            };
            events.push((uri, cause));
        }
        Ok(IssuerSpec {
            issuer: self.issuer,
            name: IssuerName::parse(&self.name)?,
            tenant: self.tenant,
            subject_issuers: self.subject_issuers,
            keys: self
                .keys
                .into_iter()
                .map(Key::pin)
                .collect::<Result<_, _>>()?,
            events,
            max_age: self.max_age_seconds.map(Duration::from_secs),
            writes_per_minute: self.writes_per_minute,
        })
    }
}

/// A signed configuration scoped to one cluster, service pair and relay.
pub struct EventPolicy {
    pub(super) authority: SpiffeId,
    pub(super) relay: SpiffeId,
    pub(super) mapper: SpiffeId,
    pub(super) expires_at: UnixMillis,
    pub(super) digest: Sha256Digest,
    pub(super) config: ReceiverConfig,
}

/// The delivery configuration could not be activated.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// Signature, type, signer or payload invalid.
    #[error("invalid IdP delivery statement")]
    Statement(#[from] tatarus_trust::StatementError),
    /// Policy belongs to another deployment, has expired or conflates roles.
    #[error("IdP delivery scope mismatch")]
    Scope,
    /// Ambiguous or invalid issuer data.
    #[error("invalid IdP provider configuration")]
    Provider(#[from] tatarus_idp_events::ConfigError),
    /// Malformed or unsupported public key.
    #[error("invalid IdP delivery public key")]
    Key,
    /// Unknown event type.
    #[error("unsupported IdP delivery event")]
    Event,
    /// Durable version check failed.
    #[error("IdP delivery policy version refused")]
    Version(#[from] tatarus_trust::RollbackError),
}

impl EventPolicy {
    /// Verify the full policy and commit its version only after validation.
    /// Use the same document and independent durable guards at both services.
    ///
    /// # Errors
    /// Refuses wrong signers, stale or malformed documents, and mismatched identities.
    pub fn verify(
        envelope: &Envelope,
        roots: &TrustRoots,
        versions: &VersionGuard,
        cluster: &str,
        authority: &SpiffeId,
        now: UnixMillis,
    ) -> Result<Self, PolicyError> {
        let (doc, statement) = verify_and_parse::<Document>(
            envelope,
            roots,
            payload_type::IDP_DELIVERY,
            Role::PlatformAdmin,
            1,
            now,
        )?;
        if doc.cluster != cluster
            || &doc.authority != authority
            || doc.expires_at <= now
            || doc.mapper == doc.relay
            || doc.relay == doc.authority
            || doc.mapper == doc.authority
            || [&doc.authority, &doc.mapper, &doc.relay]
                .iter()
                .any(|id| id.trust_domain() != roots.trust_domain().as_str())
        {
            return Err(PolicyError::Scope);
        }
        let providers = doc
            .issuers
            .into_iter()
            .map(Provider::check)
            .collect::<Result<_, _>>()?;
        let config = ReceiverConfig::new(&doc.audience, providers)?;
        let digest = statement.payload_digest();
        versions.accept("idp-delivery", cluster, doc.version, &digest)?;
        Ok(Self {
            authority: doc.authority,
            relay: doc.relay,
            mapper: doc.mapper,
            digest,
            expires_at: doc.expires_at,
            config,
        })
    }
}

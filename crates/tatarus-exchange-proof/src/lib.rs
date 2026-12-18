//! The agent's forwarded, SVID-bound exchange proof from ADR 0006.
//!
//! The agent signs the canonical target, HTTP method, hashes of the exact
//! body and presented access token, issue time and a fresh nonce. The
//! Token Service resolves the expected workload from its own verified data,
//! validates the forwarded certificate under its own current bundle, checks
//! the signature and request, and consumes the nonce before returning success.
//! Token verification, Registry authorization and minting belong to the caller.

use std::{future::Future, sync::Arc};

use http::Method;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tatarus_core::limits::{
    delegation::TOKEN_MAX_TTL, freshness::MAX_CLOCK_SKEW, size::LLM_MEDIA_REQUEST_MAX,
};
use tatarus_core::{Jti, PodUid, ResourceUri, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::jws::{b64url_encode, sign_compact, split_compact, verify_compact_pinned};
use tatarus_crypto::random::random_array;
use tatarus_crypto::sig::{PublicKey, SignatureAlgorithm, Signer};
use tatarus_crypto::{constant_time_eq, sha256};
use tatarus_net::{IdentitySource, WorkloadIdentity};

/// Maximum compact proof size, including a canonical resource URI up to 2 KiB.
pub const MAX_PROOF_BYTES: usize = 8192;

/// Request data computed at each end from the actual exchange. The token
/// and body are discarded after hashing. Enforce transport size limits
/// before passing their bytes here.
pub struct ExchangeRequest<'a> {
    target: &'a ResourceUri,
    method: &'a Method,
    body_hash: Sha256Digest,
    token_hash: Sha256Digest,
}

impl<'a> ExchangeRequest<'a> {
    /// Binds the actual body bytes and the compact token presented with them.
    ///
    /// # Errors
    /// Refuses a missing or oversized parent token or HTTP method, and a body
    /// larger than the platform's largest supported route class. The caller
    /// applies its own route-specific limit before this point.
    pub fn new(
        target: &'a ResourceUri,
        method: &'a Method,
        body: &[u8],
        presented_token: &str,
    ) -> Result<Self, ProofError> {
        if presented_token.is_empty()
            || presented_token.len() > 8192
            || method.as_str().len() > 64
            || body.len() > LLM_MEDIA_REQUEST_MAX
        {
            return Err(ProofError::Invalid);
        }
        Ok(Self {
            target,
            method,
            body_hash: sha256(body),
            token_hash: sha256(presented_token.as_bytes()),
        })
    }
}

fn object_only<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectOnly<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectOnly<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectOnly(std::marker::PhantomData))
}

fn parse_json_object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ProofError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let val = object_only(&mut de).map_err(|_| ProofError::Invalid)?;
    de.end().map_err(|_| ProofError::Invalid)?;
    Ok(val)
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PublicJwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
}

impl PublicJwk {
    fn from_key(key: &PublicKey) -> Result<Self, ProofError> {
        if key.algorithm() != SignatureAlgorithm::Es256 {
            return Err(ProofError::Key);
        }
        parse_json_object(key.to_jwk().as_bytes()).map_err(|_| ProofError::Key)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Header {
    typ: String,
    alg: String,
    #[serde(deserialize_with = "object_only")]
    jwk: PublicJwk,
    #[serde(rename = "x5t#S256")]
    leaf: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    htu: String,
    htm: String,
    ath: String,
    body_hash: String,
    iat: i64,
    jti: Jti,
}

/// Result of making one signed nonce single-use at the Token Service.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReplayError {
    /// Another exchange has already consumed this actor's nonce.
    #[error("proof nonce was already used")]
    AlreadyUsed,
    /// The store could not establish or durably record exclusive use.
    #[error("proof replay store unavailable")]
    Unavailable,
}

/// The Token Service's shared replay authority. All replicas must use the
/// same durable, atomic insert-if-absent keyed by actor and nonce. A live
/// entry may never be evicted to admit another. An authority that prunes
/// expired records must retain a durable collection watermark so a clock
/// rollback cannot reopen a removed nonce. Storage errors fail closed.
pub trait ReplayStore {
    /// Records an unused nonce until its exclusive expiry, or returns the
    /// reason the caller must refuse. Reuse after a signer or pod rotation is
    /// still reuse by this actor.
    ///
    /// # Errors
    /// Returns [`ReplayError`] on duplicate, capacity or persistence failure.
    fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError>;
}

/// An asynchronous shared replay authority with the same atomicity,
/// durability and collection requirements as [`ReplayStore`].
pub trait AsyncReplayStore {
    /// Commits a single nonce or refuses the exchange. An ambiguous commit
    /// or expired deadline must return [`ReplayError::Unavailable`].
    fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires_at: UnixMillis,
    ) -> impl Future<Output = Result<(), ReplayError>> + Send;
}

/// Fixed categories safe to report without reflecting tokens or request data.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProofError {
    /// An input is malformed or outside the proof profile.
    #[error("invalid exchange proof")]
    Invalid,
    /// Unsupported or unavailable signing key.
    #[error("unusable agent proof key")]
    Key,
    /// The producer could not generate a nonce or sign the proof.
    #[error("agent proof signing failed")]
    Signing,
    /// The trusted certificate, signature, or bound exchange does not match.
    #[error("agent or exchange binding failed")]
    Binding,
    /// The issue time or certificate is outside the time window.
    #[error("proof is outside its validity window")]
    Time,
    /// The nonce could not be consumed exactly once.
    #[error(transparent)]
    Replay(#[from] ReplayError),
}

/// Signs the exchange using the agent's P-256 SVID key. The digest of the
/// leaf is also signed so that certificates which share a key cannot be
/// substituted. The DPoP `jti` is the single-use agent-generated nonce.
///
/// # Errors
/// Returns [`ProofError`] on a bad key, timestamp, or signing failure.
pub fn sign(
    signer: &dyn Signer,
    leaf: &CertificateDer<'_>,
    request: &ExchangeRequest<'_>,
    now: UnixMillis,
) -> Result<String, ProofError> {
    if now.as_millis() < 0 {
        return Err(ProofError::Time);
    }
    let header = Header {
        typ: "dpop+jwt".into(),
        alg: "ES256".into(),
        jwk: PublicJwk::from_key(&signer.public_key())?,
        leaf: b64url_encode(sha256(leaf.as_ref()).as_bytes()),
    };
    let claims = Claims {
        htu: request.target.as_str().to_owned(),
        htm: request.method.as_str().to_owned(),
        ath: b64url_encode(request.token_hash.as_bytes()),
        body_hash: b64url_encode(request.body_hash.as_bytes()),
        iat: now.as_secs(),
        jti: Jti::from_random(random_array().map_err(|_| ProofError::Signing)?),
    };
    let header = serde_json::to_vec(&header).map_err(|_| ProofError::Signing)?;
    let claims = serde_json::to_vec(&claims).map_err(|_| ProofError::Signing)?;
    sign_compact(&header, &claims, signer).map_err(|_| ProofError::Signing)
}

/// Authenticates this single exchange and consumes its nonce before success.
/// Obtain `actor` and `pod` from independently verified exchange state. Pass
/// the Token Service's identity source for current trust roots and time.
/// Authentication of the forwarding enforcement point remains mandatory.
///
/// # Errors
/// Any certificate, JWS, binding, freshness or replay failure refuses the
/// exchange. If the trust generation or clock changes adversely during a
/// store write, the nonce stays consumed and the exchange is refused.
pub fn verify_and_consume(
    source: &IdentitySource,
    actor: &SpiffeId,
    pod: &PodUid,
    chain: &[CertificateDer<'_>],
    compact: &str,
    request: &ExchangeRequest<'_>,
    store: &impl ReplayStore,
) -> Result<(), ProofError> {
    let pending = check(source, actor, pod, chain, compact, request)?;
    store.consume(actor, &pending.nonce, pending.expires_at)?;
    pending.finish(source)
}

/// Authenticates the same proof as [`verify_and_consume`], waiting for an
/// asynchronous durable commit without blocking the service's runtime.
///
/// # Errors
/// The same certificate, binding, time and replay failures as the synchronous
/// operation. Cancelling this future cannot return an accepted proof.
pub async fn verify_and_consume_async(
    source: &IdentitySource,
    actor: &SpiffeId,
    pod: &PodUid,
    chain: &[CertificateDer<'_>],
    compact: &str,
    request: &ExchangeRequest<'_>,
    store: &impl AsyncReplayStore,
) -> Result<(), ProofError> {
    let pending = check(source, actor, pod, chain, compact, request)?;
    store
        .consume(actor, &pending.nonce, pending.expires_at)
        .await?;
    pending.finish(source)
}

struct Pending {
    trust: Arc<WorkloadIdentity>,
    checked_at: UnixMillis,
    expires_at: UnixMillis,
    nonce: Jti,
}

impl Pending {
    fn finish(self, source: &IdentitySource) -> Result<(), ProofError> {
        let after = source.clock().now();
        if !Arc::ptr_eq(&self.trust, &source.current()) {
            return Err(ProofError::Binding);
        }
        if after < self.checked_at || after >= self.expires_at {
            return Err(ProofError::Time);
        }
        Ok(())
    }
}

fn check(
    source: &IdentitySource,
    actor: &SpiffeId,
    pod: &PodUid,
    chain: &[CertificateDer<'_>],
    compact: &str,
    request: &ExchangeRequest<'_>,
) -> Result<Pending, ProofError> {
    let parts = split_compact(compact, MAX_PROOF_BYTES).map_err(|_| ProofError::Invalid)?;
    let trust = source.current();
    let now = source.clock().now();
    let svid = trust
        .verify_forwarded_svid(chain, actor, pod, now)
        .map_err(|_| ProofError::Binding)?;
    let expected_jwk = PublicJwk::from_key(svid.key())?;
    let verified = verify_compact_pinned(&parts, svid.key()).map_err(|_| ProofError::Binding)?;
    let header: Header = parse_json_object(verified.header())?;
    if header.typ != "dpop+jwt"
        || header.alg != "ES256"
        || header.jwk != expected_jwk
        || header.leaf != b64url_encode(svid.thumbprint().as_bytes())
    {
        return Err(ProofError::Binding);
    }
    let claims: Claims = parse_json_object(verified.payload())?;
    if claims.htu != request.target.as_str()
        || claims.htm != request.method.as_str()
        || !constant_time_eq(
            claims.ath.as_bytes(),
            b64url_encode(request.token_hash.as_bytes()).as_bytes(),
        )
        || !constant_time_eq(
            claims.body_hash.as_bytes(),
            b64url_encode(request.body_hash.as_bytes()).as_bytes(),
        )
    {
        return Err(ProofError::Binding);
    }
    if claims.iat < 0 || claims.iat.checked_mul(1000).is_none() {
        return Err(ProofError::Time);
    }
    let issued = UnixMillis::from_secs(claims.iat);
    if issued > now.plus(MAX_CLOCK_SKEW) {
        return Err(ProofError::Time);
    }
    let expires_at = issued.plus(TOKEN_MAX_TTL).min(svid.not_after());
    if issued < svid.not_before() || now >= expires_at {
        return Err(ProofError::Time);
    }
    Ok(Pending {
        trust,
        checked_at: now,
        expires_at,
        nonce: claims.jti,
    })
}

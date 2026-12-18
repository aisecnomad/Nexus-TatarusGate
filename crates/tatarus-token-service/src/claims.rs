//! Certified working-key pinning and internal OAuth 2.1 Resource Server verification
//! built directly over [`tatarus_token`] (`RMP-020`, `RMP-029`, `RMP-030`, `DEL-012`).
//!
//! Per the Round 13 `V25` composition decision, all delegation token claims, wire
//! serialization, compact `at+jwt` header rules, and ES256 signature verification
//! live in [`tatarus_token`]. This module supplies the certificate-chain adapter
//! ([`verify_token_cryptography_and_profile`]) and resource-server presenter/audience
//! enforcement ([`OAuthResourceServer`]) without duplicating claim or JWS types.

use std::collections::BTreeSet;

use tatarus_core::{PodUid, ResourceUri, ScopeName, SpiffeId, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_token::{
    ActorChain, ClaimsError, Confirmation, IssuerKeys, PinError, TokenError, VerifiedToken, verify,
};
use tatarus_trust::{
    CertificateError, CertifiedKey, KeyCertificate, TrustRoots, WorkingKeyClass,
    verify_key_certificate,
};

use crate::entry_file::SignedEntryCatalog;

pub use tatarus_token::{
    ActorChain as DelegationActorChain, Confirmation as SenderConfirmation, DelegationClaims,
    MAX_TOKEN_LEN as MAX_COMPACT_TOKEN_BYTES, Scope as TokenScope, TOKEN_TYPE as AT_JWT_TYP,
    VerifiedToken as VerifiedAccessToken,
};

/// Errors returned when verifying an inbound access token at a resource server or the Token Service.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResourceVerifyError {
    /// Request carried no bearer token (`RMP-030`).
    #[error("missing bearer access token")]
    MissingToken,
    /// Compact token failed [`tatarus_token::verify`] profile/cryptography validation (`RMP-020`).
    #[error("token verification failed: {0}")]
    InvalidToken(#[from] TokenError),
    /// Working-key certificate failed verification against `TrustRoots`.
    #[error("working-key certificate invalid: {0}")]
    InvalidWorkingKeyCert(#[from] CertificateError),
    /// Certified working keys could not be pinned into [`IssuerKeys`].
    #[error("working-key pin set invalid: {0}")]
    Pin(#[from] PinError),
    /// `iss` does not match the pinned Token Service issuer URI.
    #[error("token issuer mismatch")]
    IssuerMismatch,
    /// `client_id` claim is missing or malformed (`RMP-020`).
    #[error("token is missing a valid client_id claim")]
    InvalidClientId,
    /// Token is expired, not yet valid, or outside its 60s lifetime / key certificate window.
    #[error("token is expired, not yet valid, or exceeds 60s max TTL")]
    ExpiredOrInvalidWindow,
    /// `aud` does not match this resource server's canonical `ResourceUri` (`RMP-030`, `RMP-045` audience-replay).
    #[error("token audience `{got}` does not match resource `{expected}`")]
    AudienceMismatch {
        /// Resource server's own `ResourceUri`.
        expected: ResourceUri,
        /// `aud` claim inside the token.
        got: ResourceUri,
    },
    /// Authenticated mTLS peer `SpiffeId` does not match the token's actor or authorized forwarder (`RMP-045` confused-deputy).
    #[error("mTLS caller `{peer}` does not match token actor `{token_actor}`")]
    CallerActorMismatch {
        /// Peer workload identity on the mTLS connection.
        peer: SpiffeId,
        /// Current actor inside the token (`act`).
        token_actor: SpiffeId,
    },
    /// Authenticated peer `PodUid` does not match `claims.pod_uid` (`RMP-029` pod-instance binding).
    #[error("pod instance `{peer_pod}` does not match token-bound pod `{token_pod}`")]
    PodInstanceMismatch {
        /// Presenting pod instance UID.
        peer_pod: PodUid,
        /// Pod instance UID bound inside the token.
        token_pod: PodUid,
    },
    /// Sender-constraint thumbprint (`x5t#S256` or `jkt`) does not match the connection/proof (`RMP-029`).
    #[error("sender-constraint confirmation (`cnf`) mismatch")]
    SenderConstraintMismatch,
    /// Token does not grant the scope required by the protected operation.
    #[error("token lacks required scope `{0}`")]
    InsufficientScope(ScopeName),
}

/// Builds a certified [`IssuerKeys`] set from DSSE working-key certificates verified under `roots`.
///
/// Time-expired historical certificates are skipped when at least one valid working certificate
/// remains active so routine rotation never breaks live keys; if *all* certificates are expired
/// or any certificate fails cryptographic/class/subject verification, fails closed immediately.
///
/// # Errors
/// Returns [`ResourceVerifyError`] if no valid working certificate exists or any certificate is invalid.
pub fn pin_certified_issuer_keys(
    expected_issuer: &ResourceUri,
    token_service_spiffe: &SpiffeId,
    published_working_certs: &[Envelope],
    roots: &TrustRoots,
    now: UnixMillis,
) -> Result<IssuerKeys, ResourceVerifyError> {
    Ok(pin_certified_with_retired(
        expected_issuer,
        token_service_spiffe,
        published_working_certs,
        roots,
        now,
    )?
    .0)
}

fn pin_certified_with_retired(
    expected_issuer: &ResourceUri,
    token_service_spiffe: &SpiffeId,
    published_working_certs: &[Envelope],
    roots: &TrustRoots,
    now: UnixMillis,
) -> Result<
    (
        IssuerKeys,
        std::collections::BTreeMap<tatarus_core::KeyId, CertificateError>,
    ),
    ResourceVerifyError,
> {
    let mut active_keys: Vec<CertifiedKey> = Vec::with_capacity(published_working_certs.len());
    let mut retired_kids = std::collections::BTreeMap::new();
    let mut first_window_err: Option<CertificateError> = None;

    for cert_env in published_working_certs {
        match verify_key_certificate(cert_env, roots, WorkingKeyClass::TokenSigning, now) {
            Ok(cert) => {
                if cert.subject() != token_service_spiffe {
                    return Err(ResourceVerifyError::Pin(PinError::WrongSubject));
                }
                active_keys.push(cert);
            }
            Err(
                err @ (CertificateError::Expired
                | CertificateError::NotYetValid
                | CertificateError::IssuedInFuture),
            ) => {
                if let Ok(kc) = serde_json::from_slice::<KeyCertificate>(&cert_env.payload) {
                    if &kc.subject != token_service_spiffe {
                        return Err(ResourceVerifyError::Pin(PinError::WrongSubject));
                    }
                    retired_kids
                        .entry(kc.key.key_id())
                        .or_insert_with(|| err.clone());
                }
                first_window_err.get_or_insert(err);
            }
            Err(err) => return Err(ResourceVerifyError::InvalidWorkingKeyCert(err)),
        }
    }

    if active_keys.is_empty() {
        if let Some(err) = first_window_err {
            return Err(ResourceVerifyError::InvalidWorkingKeyCert(err));
        }
        return Err(ResourceVerifyError::Pin(PinError::Empty));
    }

    let pinned = IssuerKeys::certified(expected_issuer.clone(), token_service_spiffe, active_keys)
        .map_err(ResourceVerifyError::Pin)?;
    Ok((pinned, retired_kids))
}

#[derive(serde::Deserialize)]
struct UnverifiedHeaderKid {
    kid: Option<String>,
}

/// Verifies a compact `at+jwt` access token against `published_working_certs` and `roots` by
/// delegating directly to [`tatarus_token::verify`] (`RMP-020`, `RMP-031`, `DEL-012`).
///
/// # Errors
/// Returns [`ResourceVerifyError`] if the token is missing, malformed, signed with an unpinned key
/// or algorithm, issued by another issuer, outside its 60s / certificate window, or carries invalid claims.
pub fn verify_token_cryptography_and_profile(
    compact_token: Option<&str>,
    expected_issuer: &ResourceUri,
    token_service_spiffe: &SpiffeId,
    published_working_certs: &[Envelope],
    roots: &TrustRoots,
    now: UnixMillis,
) -> Result<VerifiedToken, ResourceVerifyError> {
    let raw = match compact_token {
        Some(s) if !s.is_empty() => s,
        _ => return Err(ResourceVerifyError::MissingToken),
    };

    let (issuer_keys, retired_kids) = pin_certified_with_retired(
        expected_issuer,
        token_service_spiffe,
        published_working_certs,
        roots,
        now,
    )?;

    match verify(raw, &issuer_keys, now) {
        Ok(verified) => Ok(verified),
        Err(TokenError::UnknownKey) => {
            if let Ok(parts) = tatarus_crypto::jws::split_compact(raw, MAX_COMPACT_TOKEN_BYTES)
                && let Ok(hdr) =
                    serde_json::from_slice::<UnverifiedHeaderKid>(parts.unverified_header())
                && let Some(kid_str) = hdr.kid
                && let Ok(kid) = tatarus_core::KeyId::parse(&kid_str)
                && let Some(cert_err) = retired_kids.get(&kid)
            {
                return Err(ResourceVerifyError::InvalidWorkingKeyCert(cert_err.clone()));
            }
            Err(ResourceVerifyError::InvalidToken(TokenError::UnknownKey))
        }
        Err(err) => Err(map_token_error(err)),
    }
}

fn map_token_error(err: TokenError) -> ResourceVerifyError {
    match err {
        TokenError::WrongIssuer => ResourceVerifyError::IssuerMismatch,
        TokenError::Claims(
            ClaimsError::Missing("client_id") | ClaimsError::Malformed("client_id"),
        ) => ResourceVerifyError::InvalidClientId,
        TokenError::Expired
        | TokenError::NotYetValid
        | TokenError::OutOfBounds
        | TokenError::KeyNotInForce => ResourceVerifyError::ExpiredOrInvalidWindow,
        TokenError::Malformed
        | TokenError::Header
        | TokenError::UnknownKey
        | TokenError::Signature
        | TokenError::Claims(_) => ResourceVerifyError::InvalidToken(err),
    }
}

/// Authenticated mTLS/DPoP peer identity, pod UID, and sender-constraint confirmation (`RMP-029`).
#[derive(Debug, Clone, Copy)]
pub struct PeerBinding<'a> {
    /// Peer SPIFFE ID verified over TLS 1.3 mTLS.
    pub spiffe_id: &'a SpiffeId,
    /// Peer pod instance UID attested in its X.509-SVID (`RMP-029`).
    pub pod_uid: &'a PodUid,
    /// Sender-constraint confirmation (`x5t#S256` or `jkt`) proved on the connection.
    pub cnf: Confirmation,
}

/// Internal OAuth 2.1 Resource Server verifier enforcing audience pinning, pod-instance binding,
/// sender-constrained `cnf` thumbprints, separate forwarding-gateway egress keys (`ADR 0006`),
/// and scope authorization over [`tatarus_token`] (`RMP-029`, `RMP-030`, `RMP-045`).
#[derive(Debug, Clone)]
pub struct OAuthResourceServer {
    resource_uri: ResourceUri,
    expected_issuer: ResourceUri,
    token_service_spiffe: SpiffeId,
    resource_spiffe: Option<SpiffeId>,
    forwarding_gateways: BTreeSet<SpiffeId>,
}

impl OAuthResourceServer {
    /// Creates an [`OAuthResourceServer`] pinned to `resource_uri`, `expected_issuer`, and
    /// `token_service_spiffe`.
    #[must_use]
    pub fn new(
        resource_uri: ResourceUri,
        expected_issuer: ResourceUri,
        token_service_spiffe: SpiffeId,
    ) -> Self {
        Self {
            resource_uri,
            expected_issuer,
            token_service_spiffe,
            resource_spiffe: None,
            forwarding_gateways: BTreeSet::new(),
        }
    }

    /// Authorizes the forwarding gateway identities listed in `catalog` (`ADR 0006`) and pins
    /// the workload [`SpiffeId`] owning `resource_uri` when registered in `catalog`.
    ///
    /// A forwarding gateway in this set may present a child token ONLY when `claims.act` is
    /// present and the Token Service cryptographically bound that gateway pod's own X.509-SVID
    /// thumbprint into `claims.cnf`.
    #[must_use]
    pub fn with_catalog(mut self, catalog: &SignedEntryCatalog) -> Self {
        self.forwarding_gateways = catalog.forwarding_gateways().clone();
        self.resource_spiffe = catalog.spiffe_by_uri(&self.resource_uri).cloned();
        self
    }

    /// Pins the workload [`SpiffeId`] owning this resource server so a self-entry root token
    /// (`claims.act == None`) can only be presented directly by this workload itself and never
    /// by another workload.
    #[must_use]
    pub fn with_resource_spiffe(mut self, spiffe_id: SpiffeId) -> Self {
        self.resource_spiffe = Some(spiffe_id);
        self
    }

    /// Authorizes an explicit set of forwarding gateway SPIFFE IDs (`ADR 0006`).
    #[must_use]
    pub fn with_forwarding_gateways(
        mut self,
        gateways: impl IntoIterator<Item = SpiffeId>,
    ) -> Self {
        self.forwarding_gateways = gateways.into_iter().collect();
        self
    }

    /// Canonical audience URI of this resource server.
    #[must_use]
    pub const fn resource_uri(&self) -> &ResourceUri {
        &self.resource_uri
    }

    /// Verifies a certificate-bound access token using the peer on this resource's live mTLS connection.
    ///
    /// # Errors
    /// Returns [`ResourceVerifyError`] on expired peer certificate, missing pod UID, or token refusal.
    pub fn verify_mtls_access_token(
        &self,
        compact_token: Option<&str>,
        published_working_certs: &[Envelope],
        roots: &TrustRoots,
        peer: &tatarus_net::PeerIdentity,
        required_scope: Option<&ScopeName>,
        now: UnixMillis,
    ) -> Result<VerifiedToken, ResourceVerifyError> {
        if now < peer.not_before() || peer.is_expired_at(now) {
            return Err(ResourceVerifyError::SenderConstraintMismatch);
        }
        let binding = PeerBinding {
            spiffe_id: peer.spiffe_id(),
            pod_uid: peer
                .pod_uid()
                .ok_or(ResourceVerifyError::SenderConstraintMismatch)?,
            cnf: Confirmation::SvidThumbprint(*peer.certificate_thumbprint()),
        };
        self.verify_access_token(
            compact_token,
            published_working_certs,
            roots,
            &binding,
            required_scope,
            now,
        )
    }

    /// Verifies an inbound bearer token against `published_working_certs`, `roots`, `peer`,
    /// and an optional `required_scope` (`RMP-029`, `RMP-030`).
    ///
    /// # Errors
    /// Returns [`ResourceVerifyError`] on missing token, bad signature/algorithm, expired token,
    /// wrong audience (`AudienceMismatch`), wrong presenter (`CallerActorMismatch`), wrong pod replica
    /// (`PodInstanceMismatch`), wrong `cnf` (`SenderConstraintMismatch`), or missing scope.
    pub fn verify_access_token(
        &self,
        compact_token: Option<&str>,
        published_working_certs: &[Envelope],
        roots: &TrustRoots,
        peer: &PeerBinding<'_>,
        required_scope: Option<&ScopeName>,
        now: UnixMillis,
    ) -> Result<VerifiedToken, ResourceVerifyError> {
        let verified = verify_token_cryptography_and_profile(
            compact_token,
            &self.expected_issuer,
            &self.token_service_spiffe,
            published_working_certs,
            roots,
            now,
        )?;
        let c = verified.claims();

        if c.aud != self.resource_uri {
            return Err(ResourceVerifyError::AudienceMismatch {
                expected: self.resource_uri.clone(),
                got: c.aud.clone(),
            });
        }

        // Only exchanged tokens (`c.act.is_some()`) may be presented by an authorized forwarding
        // gateway; a token without `act` is strictly a self-entry root token (`target == entry`).
        let is_authorized_forwarder =
            c.act.is_some() && self.forwarding_gateways.contains(peer.spiffe_id);
        if !is_authorized_forwarder {
            match c.act.as_ref().map(ActorChain::current) {
                Some(act) => {
                    if peer.spiffe_id != act {
                        return Err(ResourceVerifyError::CallerActorMismatch {
                            peer: peer.spiffe_id.clone(),
                            token_actor: act.clone(),
                        });
                    }
                }
                None => {
                    if let Some(expected_spiffe) = &self.resource_spiffe {
                        if peer.spiffe_id != expected_spiffe {
                            return Err(ResourceVerifyError::CallerActorMismatch {
                                peer: peer.spiffe_id.clone(),
                                token_actor: expected_spiffe.clone(),
                            });
                        }
                    } else if self.forwarding_gateways.contains(peer.spiffe_id) {
                        return Err(ResourceVerifyError::SenderConstraintMismatch);
                    }
                }
            }
            if peer.pod_uid != &c.pod_uid {
                return Err(ResourceVerifyError::PodInstanceMismatch {
                    peer_pod: peer.pod_uid.clone(),
                    token_pod: c.pod_uid.clone(),
                });
            }
        }

        if c.cnf != peer.cnf {
            return Err(ResourceVerifyError::SenderConstraintMismatch);
        }

        if let Some(req_scope) = required_scope
            && !c.scope.contains(req_scope)
        {
            return Err(ResourceVerifyError::InsufficientScope(req_scope.clone()));
        }

        Ok(verified)
    }
}

//! Token profile claims and OAuth 2.1 Resource Server verification (`RMP-020`, `RMP-029`, `RMP-030`, `DEL-012`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::limits::delegation::TOKEN_MAX_TTL;
use tatarus_core::{
    Jti, KeyId, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject,
    ToolName, Txn, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::jws::{JwsError, sign_compact, split_compact, verify_compact_pinned};
use tatarus_crypto::{SignatureAlgorithm, Signer};
use tatarus_registry::StateIsolation;
use tatarus_trust::{
    CertificateError, CertifiedKey, KeyCertificate, TrustRoots, WorkingKeyClass,
    verify_key_certificate,
};

/// Required RFC 9068 JOSE `typ` header for TatarusGate delegation access tokens.
pub const AT_JWT_TYP: &str = "at+jwt";

/// Maximum accepted length of a compact JWS access token (`8 KiB`).
pub const MAX_COMPACT_TOKEN_BYTES: usize = 8 * 1024;

const TOKEN_JSON_LIMITS: Limits = Limits::new(MAX_COMPACT_TOKEN_BYTES, 8, 512);

/// Authenticated JWS header of a TatarusGate delegation token (`RMP-020`, `DEL-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenHeader {
    /// Always [`AT_JWT_TYP`] (`"at+jwt"`).
    pub typ: String,
    /// Pinned JOSE signature algorithm (`"EdDSA"` or `"ES256"`).
    pub alg: String,
    /// Identifier of the certified `WorkingKeyClass::TokenSigning` working key.
    pub kid: KeyId,
}

/// RFC 7800 / RFC 8705 / RFC 9449 sender-constraint confirmation (`cnf`) claim (`RMP-029`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SenderConfirmation {
    /// SHA-256 thumbprint of the caller's X.509-SVID mTLS client certificate (`x5t#S256`).
    #[serde(rename = "x5t#S256")]
    pub x5t_s256: Sha256Digest,
    /// Optional SHA-256 thumbprint of an application-layer DPoP key (`jkt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jkt: Option<Sha256Digest>,
}

/// Authenticated gateway presenting a child token on its egress connection (ADR 0006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forwarder {
    /// SPIFFE ID of the authorized gateway.
    pub spiffe_id: SpiffeId,
    /// Pod on the gateway's authenticated connection.
    pub pod_uid: PodUid,
}

/// Canonical payload claims of a TatarusGate delegation token (`RMP-020`, `RMP-029..031`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationClaims {
    /// Canonical Token Service issuer URI (`iss`).
    pub iss: ResourceUri,
    /// Originating principal (`sub`: opaque `usr_<16hex>` handle or scheduled `spiffe://...`).
    pub sub: Subject,
    /// Single target backend/agent audience URI (`aud`, `RMP-030`, `RMP-045`).
    pub aud: ResourceUri,
    /// Specific tool authorized at mint, when the request names one.
    pub target_tool: Option<ToolName>,
    /// OAuth 2.1 `client_id` identifying the initiating client/entry (`RMP-020`).
    pub client_id: String,
    /// Immediate calling workload (`act`).
    pub act: SpiffeId,
    /// Bound pod instance UID (`RMP-029`).
    pub pod_uid: PodUid,
    /// Sender-constrained mTLS / DPoP thumbprint (`cnf`).
    pub cnf: SenderConfirmation,
    /// Gateway whose egress certificate is bound in `cnf`, when it forwards for the actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder: Option<Forwarder>,
    /// Root delegation tree identifier (`txn`).
    pub txn: Txn,
    /// Unique token identifier (`jti`).
    pub jti: Jti,
    /// Issued-at timestamp (`iat`).
    pub iat: UnixMillis,
    /// Not-before timestamp (`nbf`).
    pub nbf: UnixMillis,
    /// Expiry timestamp (`exp`, at most `iat + 60 s` per `TOKEN_MAX_TTL`).
    pub exp: UnixMillis,
    /// Granted scopes for `aud`.
    pub scope: BTreeSet<ScopeName>,
    /// Remaining agentic delegation hops (`0..=HOPS_CEILING`).
    pub hops_left: u8,
    /// Effective state isolation recorded on the `txn` (`RMP-031`).
    pub state_isolation: StateIsolation,
    /// Whether High-Assurance Mode is active on this delegation tree (`RMP-031`).
    pub high_assurance: bool,
    /// Start of this credential chain's standard renewal window, signed at root mint or direct actor authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_window_started_at: Option<UnixMillis>,
    /// Optional logical agent label inside a shared runtime (`REV-022`, `REV-023`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_label: Option<String>,
    /// Optional dispatched high-impact operation ID bound to a durable `DispatchIntent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// Digest of the request bound to the operation, carried across renewals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest: Option<Sha256Digest>,
    /// Optional originating IdP session start time for `V23` / `RMP-033` session-cutoff checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_started_at: Option<UnixMillis>,
}

/// Unverified header peek used solely to locate `kid` BEFORE cryptographic signature verification.
#[derive(Deserialize)]
struct UnverifiedKidOnly {
    kid: KeyId,
}

/// Verified access token produced only by [`OAuthResourceServer::verify_access_token`] or
/// [`verify_token_cryptography_and_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAccessToken {
    header: TokenHeader,
    claims: DelegationClaims,
    signing_key: CertifiedKey,
}

impl VerifiedAccessToken {
    /// Authenticated JWS header.
    #[must_use]
    pub const fn header(&self) -> &TokenHeader {
        &self.header
    }

    /// Authenticated and profile-validated delegation claims.
    #[must_use]
    pub const fn claims(&self) -> &DelegationClaims {
        &self.claims
    }

    /// Certified working key that signed the token.
    #[must_use]
    pub const fn signing_key(&self) -> &CertifiedKey {
        &self.signing_key
    }
}

/// Errors returned when verifying a compact JWS token at an OAuth 2.1 Resource Server or Token Service.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResourceVerifyError {
    /// Request presented no bearer token or an empty string (`RMP-030`).
    #[error("missing bearer access token")]
    MissingToken,
    /// JWS structure, base64url encoding, pinned algorithm, or signature failed (`DEL-012`, `RMP-020`).
    #[error("JWS verification failed: {0}")]
    InvalidJws(#[from] JwsError),
    /// Working-key certificate failed verification against `TrustRoots`.
    #[error("working-key certificate invalid: {0}")]
    InvalidWorkingKeyCert(#[from] CertificateError),
    /// Header `kid` did not match any active certified `TokenSigning` working key.
    #[error("unknown or expired token signing key `{0}`")]
    UnknownSigningKey(KeyId),
    /// Header or payload JSON is malformed or not canonical.
    #[error("malformed token header or claims JSON")]
    MalformedClaims,
    /// JOSE `typ` is not `"at+jwt"`.
    #[error("token header typ must be `at+jwt`")]
    WrongTokenType,
    /// `client_id` is empty or contains non-printable ASCII (`RMP-020`).
    #[error("token is missing a valid client_id claim")]
    InvalidClientId,
    /// `iss` does not match the pinned Token Service issuer URI.
    #[error("token issuer mismatch")]
    IssuerMismatch,
    /// `aud` does not match this resource server's canonical `ResourceUri` (`RMP-030`, `RMP-045` audience-replay).
    #[error("token audience `{got}` does not match resource `{expected}`")]
    AudienceMismatch {
        /// Resource server's own `ResourceUri`.
        expected: ResourceUri,
        /// `aud` claim inside the token.
        got: ResourceUri,
    },
    /// Token is expired (`now >= exp`), not yet valid (`now < nbf`), issued in the future, or exceeds `TOKEN_MAX_TTL` (`60 s`).
    #[error("token is expired, not yet valid, or exceeds 60s max TTL")]
    ExpiredOrInvalidWindow,
    /// Authenticated mTLS peer `SpiffeId` does not match `claims.act` (`RMP-045` confused-deputy).
    #[error("mTLS caller `{peer}` does not match token actor `{token_actor}`")]
    CallerActorMismatch {
        /// Peer workload identity on the mTLS connection.
        peer: SpiffeId,
        /// `act` claim inside the token.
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

pub(crate) fn sign_delegation_jws(
    claims: &DelegationClaims,
    working_signer: &dyn Signer,
) -> Result<String, JwsError> {
    let alg = match working_signer.algorithm() {
        SignatureAlgorithm::Ed25519 => "EdDSA",
        SignatureAlgorithm::Es256 => "ES256",
    };
    let header = TokenHeader {
        typ: AT_JWT_TYP.to_owned(),
        alg: alg.to_owned(),
        kid: working_signer.key_id(),
    };
    let header_bytes = canonical_bytes_of(&header).map_err(|_| JwsError::Header)?;
    let payload_bytes = canonical_bytes_of(claims).map_err(|_| JwsError::Encoding)?;
    sign_compact(&header_bytes, &payload_bytes, working_signer)
}

/// Verifies a compact JWS signature, pinned algorithm, JOSE header, `iss`, `client_id`, and TTL
/// against `published_working_certs` and `roots` (`DEL-012`, `RMP-020`, `RMP-031`), without yet
/// checking a specific target `aud` or caller peer binding.
///
/// # Errors
/// Returns [`ResourceVerifyError`] if any cryptographic, certificate, header, or lifetime rule fails.
pub fn verify_token_cryptography_and_profile(
    compact_token: Option<&str>,
    expected_issuer: &ResourceUri,
    published_working_certs: &[Envelope],
    roots: &TrustRoots,
    now: UnixMillis,
) -> Result<VerifiedAccessToken, ResourceVerifyError> {
    let raw = compact_token
        .map(str::trim_matches_empty_check)
        .transpose()?
        .ok_or(ResourceVerifyError::MissingToken)?;

    let parts = split_compact(raw, MAX_COMPACT_TOKEN_BYTES)?;
    let peek: UnverifiedKidOnly = serde_json::from_slice(parts.unverified_header())
        .map_err(|_| ResourceVerifyError::MalformedClaims)?;

    // Resolve `kid` ONLY against `WorkingKeyClass::TokenSigning` certificates verified under `roots`.
    // Skip time-window-expired older certificates while scanning so key rotation never breaks active keys,
    // while failing closed immediately on any cryptographic/class/trust-domain error.
    let mut matched_cert: Option<CertifiedKey> = None;
    let mut matched_window_err: Option<CertificateError> = None;
    for cert_env in published_working_certs {
        match verify_key_certificate(cert_env, roots, WorkingKeyClass::TokenSigning, now) {
            Ok(cert) => {
                if cert.key_id() == peek.kid {
                    matched_cert = Some(cert);
                    break;
                }
            }
            Err(
                err @ (CertificateError::Expired
                | CertificateError::NotYetValid
                | CertificateError::IssuedInFuture),
            ) => {
                if let Ok(kc) = serde_json::from_slice::<KeyCertificate>(&cert_env.payload)
                    && kc.key.key_id() == peek.kid
                {
                    matched_window_err.get_or_insert(err);
                }
            }
            Err(err) => return Err(ResourceVerifyError::InvalidWorkingKeyCert(err)),
        }
    }
    let signing_key = if let Some(cert) = matched_cert {
        cert
    } else if let Some(err) = matched_window_err {
        return Err(ResourceVerifyError::InvalidWorkingKeyCert(err));
    } else {
        return Err(ResourceVerifyError::UnknownSigningKey(peek.kid));
    };

    // Verify signature FIRST and enforce pinned JOSE `alg` (`DEL-012`, `RMP-020`).
    let verified = verify_compact_pinned(&parts, signing_key.public_key())?;

    let header: TokenHeader = parse_as(verified.header(), &TOKEN_JSON_LIMITS)
        .map_err(|_| ResourceVerifyError::MalformedClaims)?;
    if header.typ != AT_JWT_TYP {
        return Err(ResourceVerifyError::WrongTokenType);
    }
    if header.kid != signing_key.key_id() {
        return Err(ResourceVerifyError::UnknownSigningKey(header.kid));
    }

    let claims: DelegationClaims = parse_as(verified.payload(), &TOKEN_JSON_LIMITS)
        .map_err(|_| ResourceVerifyError::MalformedClaims)?;

    if &claims.iss != expected_issuer {
        return Err(ResourceVerifyError::IssuerMismatch);
    }
    if !is_valid_client_id(&claims.client_id) {
        return Err(ResourceVerifyError::InvalidClientId);
    }
    if claims.iat > now
        || now < claims.nbf
        || now >= claims.exp
        || claims.nbf > claims.exp
        || claims.exp.since(claims.iat) > TOKEN_MAX_TTL
    {
        return Err(ResourceVerifyError::ExpiredOrInvalidWindow);
    }

    Ok(VerifiedAccessToken {
        header,
        claims,
        signing_key,
    })
}

trait EmptyTokenCheck {
    fn trim_matches_empty_check(&self) -> Result<&str, ResourceVerifyError>;
}

impl EmptyTokenCheck for str {
    fn trim_matches_empty_check(&self) -> Result<&str, ResourceVerifyError> {
        if self.is_empty() {
            return Err(ResourceVerifyError::MissingToken);
        }
        Ok(self)
    }
}

fn is_valid_client_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b' '))
}

/// OAuth 2.1 Resource Server verifier enforcing audience pinning, pod-instance binding,
/// sender-constrained `cnf` thumbprints, and scope authorization (`RMP-029`, `RMP-030`, `RMP-045`).
#[derive(Debug, Clone)]
pub struct OAuthResourceServer {
    resource_uri: ResourceUri,
    expected_issuer: ResourceUri,
}

/// Authenticated mTLS peer identity, pod UID, and sender-constraint thumbprints (`RMP-029`).
#[derive(Debug, Clone, Copy)]
pub struct PeerBinding<'a> {
    /// Verified mTLS peer workload SPIFFE ID.
    pub spiffe_id: &'a SpiffeId,
    /// Verified presenting pod instance UID.
    pub pod_uid: &'a PodUid,
    /// Verified sender-constraint `cnf` (`x5t#S256` / `jkt`).
    pub cnf: &'a SenderConfirmation,
}

impl OAuthResourceServer {
    /// Creates an [`OAuthResourceServer`] pinned to `resource_uri` and `expected_issuer`.
    #[must_use]
    pub const fn new(resource_uri: ResourceUri, expected_issuer: ResourceUri) -> Self {
        Self {
            resource_uri,
            expected_issuer,
        }
    }

    /// Canonical audience URI of this resource server.
    #[must_use]
    pub const fn resource_uri(&self) -> &ResourceUri {
        &self.resource_uri
    }

    /// Verifies a certificate-bound access token using the peer on this resource's live mTLS connection.
    /// Callers processing DPoP also need the independently verified proof through `verify_access_token`.
    ///
    /// # Errors
    /// Returns a binding error for an expired certificate or missing pod, or the token verifier's refusal.
    pub fn verify_mtls_access_token(
        &self,
        compact_token: Option<&str>,
        published_working_certs: &[Envelope],
        roots: &TrustRoots,
        peer: &tatarus_net::PeerIdentity,
        required_scope: Option<&ScopeName>,
        now: UnixMillis,
    ) -> Result<VerifiedAccessToken, ResourceVerifyError> {
        if now < peer.not_before() || peer.is_expired_at(now) {
            return Err(ResourceVerifyError::SenderConstraintMismatch);
        }
        let binding = PeerBinding {
            spiffe_id: peer.spiffe_id(),
            pod_uid: peer
                .pod_uid()
                .ok_or(ResourceVerifyError::SenderConstraintMismatch)?,
            cnf: &SenderConfirmation {
                x5t_s256: *peer.certificate_thumbprint(),
                jkt: None,
            },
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
    /// wrong audience (`AudienceMismatch`), wrong actor (`CallerActorMismatch`), wrong pod replica
    /// (`PodInstanceMismatch`), wrong `cnf`, or missing scope.
    pub fn verify_access_token(
        &self,
        compact_token: Option<&str>,
        published_working_certs: &[Envelope],
        roots: &TrustRoots,
        peer: &PeerBinding<'_>,
        required_scope: Option<&ScopeName>,
        now: UnixMillis,
    ) -> Result<VerifiedAccessToken, ResourceVerifyError> {
        let verified = verify_token_cryptography_and_profile(
            compact_token,
            &self.expected_issuer,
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
        let (presenter, presenting_pod) = c
            .forwarder
            .as_ref()
            .map_or((&c.act, &c.pod_uid), |gateway| {
                (&gateway.spiffe_id, &gateway.pod_uid)
            });
        if presenter != peer.spiffe_id {
            return Err(ResourceVerifyError::CallerActorMismatch {
                peer: peer.spiffe_id.clone(),
                token_actor: presenter.clone(),
            });
        }
        if presenting_pod != peer.pod_uid {
            return Err(ResourceVerifyError::PodInstanceMismatch {
                peer_pod: peer.pod_uid.clone(),
                token_pod: presenting_pod.clone(),
            });
        }
        if &c.cnf != peer.cnf {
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

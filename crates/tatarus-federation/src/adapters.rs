//! Federation adapters for Entra ID, Okta/Ping, Keycloak, AWS STS, and Google Cloud STS
//! (`RMP-032`, `RMP-034`).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use tatarus_canon::{Limits, Value, from_value, parse};
use tatarus_core::{Namespace, ResourceUri, ScopeName, UnixMillis};
use tatarus_crypto::jws::{split_compact, verify_compact_pinned};
use tatarus_crypto::sha256;

use crate::types::{
    AuthFlow, ExchangeBootstrap, FederatedIdentity, FederationError, MAX_CREDENTIAL_BYTES,
    MAX_FEDERATED_LIFETIME_SECS, PinnedKeySet, ProviderKind,
};

const MAX_CLOCK_SKEW_SECS: i64 = 30;
const MAX_IDENTIFIER_BYTES: usize = 512;

#[derive(Deserialize)]
struct JwtHeader {
    kid: Option<String>,
    alg: Option<String>,
}

fn parse_strict_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, FederationError> {
    let value = parse(bytes, &Limits::DEFAULT).map_err(|_| FederationError::MalformedCredential)?;
    if !matches!(value, Value::Object(_)) {
        return Err(FederationError::MalformedCredential);
    }
    from_value(&value).map_err(|_| FederationError::MalformedCredential)
}

fn is_clean_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn is_clean_segment(value: &str) -> bool {
    is_clean_identifier(value) && !value.contains(':')
}

fn gcp_prefix_matches(sub: &str, prefix: &str) -> bool {
    let sub_path = sub.strip_prefix("principal://").unwrap_or(sub);
    if prefix.is_empty()
        || sub.contains("..")
        || sub.contains("/./")
        || sub_path.contains("//")
        || sub.bytes().any(|b| matches!(b, b'%' | b'\\' | b'?' | b'#'))
    {
        return false;
    }
    if let Some(rest) = sub.strip_prefix(prefix) {
        prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/')
    } else {
        false
    }
}

fn verify_pinned_jws(
    compact: &str,
    keys: &PinnedKeySet,
) -> Result<(Vec<u8>, tatarus_core::KeyId), FederationError> {
    if compact.is_empty() || compact.len() > MAX_CREDENTIAL_BYTES {
        return Err(FederationError::MalformedCredential);
    }
    let parts = split_compact(compact, MAX_CREDENTIAL_BYTES)
        .map_err(|_| FederationError::MalformedCredential)?;
    let unverified_header: JwtHeader = parse_strict_json(parts.unverified_header())?;
    let kid = unverified_header
        .kid
        .as_deref()
        .filter(|k| !k.is_empty())
        .ok_or(FederationError::UnknownKey)?;
    let key = keys.get(kid).ok_or(FederationError::UnknownKey)?;
    let verified =
        verify_compact_pinned(&parts, key).map_err(|_| FederationError::InvalidSignature)?;
    let auth_header: JwtHeader = parse_strict_json(verified.header())?;
    if auth_header.kid.as_deref() != Some(kid) {
        return Err(FederationError::InvalidSignature);
    }
    let expected_alg = match key.algorithm() {
        tatarus_crypto::sig::SignatureAlgorithm::Es256 => "ES256",
        tatarus_crypto::sig::SignatureAlgorithm::Ed25519 => "EdDSA",
    };
    if auth_header.alg.as_deref() != Some(expected_alg) {
        return Err(FederationError::UnsupportedAlgorithm);
    }
    Ok((verified.payload().to_vec(), key.key_id()))
}

fn check_time_window(
    iat: i64,
    nbf: Option<i64>,
    exp: i64,
    now: UnixMillis,
) -> Result<UnixMillis, FederationError> {
    let now_s = now.as_secs();
    if iat <= 0 || exp <= iat {
        return Err(FederationError::TimeWindow);
    }
    if exp.saturating_sub(iat) > MAX_FEDERATED_LIFETIME_SECS {
        return Err(FederationError::TimeWindow);
    }
    if iat > now_s.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(FederationError::TimeWindow);
    }
    if let Some(not_before) = nbf
        && (not_before <= 0 || not_before > now_s.saturating_add(MAX_CLOCK_SKEW_SECS))
    {
        return Err(FederationError::TimeWindow);
    }
    if now_s >= exp {
        return Err(FederationError::TimeWindow);
    }
    Ok(UnixMillis::from_secs(exp))
}

fn parse_scope_str(raw: Option<&str>) -> Result<BTreeSet<ScopeName>, FederationError> {
    let mut set = BTreeSet::new();
    let Some(text) = raw else {
        return Ok(set);
    };
    for part in text.split_whitespace() {
        let scope = ScopeName::parse(part).map_err(|_| FederationError::MissingClaim)?;
        set.insert(scope);
    }
    Ok(set)
}

fn parse_scope_list(raw: &[String]) -> Result<BTreeSet<ScopeName>, FederationError> {
    let mut set = BTreeSet::new();
    for part in raw {
        let scope = ScopeName::parse(part).map_err(|_| FederationError::MissingClaim)?;
        set.insert(scope);
    }
    Ok(set)
}

// ---- 1. Microsoft Entra ID / Entra Agent ID & OBO ---------------------------

/// Configuration for [`EntraAdapter`].
#[derive(Debug, Clone)]
pub struct EntraConfig {
    /// Expected Entra tenant GUID (`tid` claim).
    pub tenant_id: String,
    /// Exact pinned issuer (`https://login.microsoftonline.com/<tenant_id>/v2.0`).
    pub issuer: String,
    /// Expected `aud` claim.
    pub audience: String,
    /// TatarusGate tenant namespace mapped from this Entra tenant.
    pub namespace: Namespace,
    /// Pinned issuer public keys.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct EntraClaims {
    iss: String,
    aud: String,
    tid: String,
    sub: String,
    oid: Option<String>,
    azp: Option<String>,
    idtyp: Option<String>,
    sid: Option<String>,
    scp: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    iat: i64,
    nbf: Option<i64>,
    exp: i64,
}

/// Microsoft Entra ID / Entra Agent ID & On-Behalf-Of adapter (`RMP-032`, `RMP-034`).
#[derive(Debug, Clone)]
pub struct EntraAdapter {
    config: EntraConfig,
}

impl EntraAdapter {
    /// Creates an Entra adapter from `config`.
    #[must_use]
    pub const fn new(config: EntraConfig) -> Self {
        Self { config }
    }

    /// Verifies an Entra token for `expected_flow` at `now`.
    ///
    /// # Errors
    /// Fails closed on bad signature, issuer/audience/`tid` mismatch, wrong flow,
    /// missing required claims, or expired/oversized lifetime.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        let (payload, verified_key_id) = verify_pinned_jws(compact, &self.config.keys)?;
        let claims: EntraClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        if claims.aud != self.config.audience {
            return Err(FederationError::AudienceMismatch);
        }
        if claims.tid != self.config.tenant_id {
            return Err(FederationError::TenantMismatch);
        }
        let expires_at = check_time_window(claims.iat, claims.nbf, claims.exp, now)?;
        let is_app_token = claims.idtyp.as_deref() == Some("app");
        let (principal, scopes, session_id) = match expected_flow {
            AuthFlow::TwoLegged => {
                if !is_app_token {
                    return Err(FederationError::FlowMismatch);
                }
                let oid = claims
                    .oid
                    .filter(|s| is_clean_segment(s))
                    .ok_or(FederationError::MissingClaim)?;
                let scopes = parse_scope_list(&claims.roles)?;
                (
                    format!("entra:app:{}:{oid}", self.config.tenant_id),
                    scopes,
                    None,
                )
            }
            AuthFlow::ThreeLegged => {
                if is_app_token {
                    return Err(FederationError::FlowMismatch);
                }
                let sid = claims
                    .sid
                    .filter(|s| is_clean_identifier(s))
                    .ok_or(FederationError::MissingClaim)?;
                let principal = match claims.oid {
                    Some(oid) => {
                        if !is_clean_segment(&oid) {
                            return Err(FederationError::MissingClaim);
                        }
                        oid
                    }
                    None => {
                        if !is_clean_segment(&claims.sub) {
                            return Err(FederationError::MissingClaim);
                        }
                        claims.sub
                    }
                };
                let scopes = parse_scope_str(claims.scp.as_deref())?;
                (
                    format!("entra:user:{}:{principal}", self.config.tenant_id),
                    scopes,
                    Some(sid),
                )
            }
        };
        Ok(FederatedIdentity {
            provider: ProviderKind::Entra,
            flow: expected_flow,
            issuer: claims.iss,
            tenant: self.config.namespace.clone(),
            principal,
            client_id: claims.azp,
            session_id,
            expires_at,
            scopes,
            verified_key_id,
            credential_digest: sha256(compact.as_bytes()),
        })
    }
}

// ---- 2. Okta / PingFederate -------------------------------------------------

/// Configuration for [`OktaAdapter`].
#[derive(Debug, Clone)]
pub struct OktaConfig {
    /// Exact pinned issuer URL (`https://<org>/oauth2/<server>`).
    pub issuer: String,
    /// Expected `aud` claim.
    pub audience: String,
    /// Allowed OAuth client IDs (`cid`).
    pub allowed_clients: BTreeSet<String>,
    /// TatarusGate tenant namespace mapped from this Okta authorization server.
    pub namespace: Namespace,
    /// Pinned issuer public keys.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct OktaClaims {
    iss: String,
    aud: String,
    sub: String,
    cid: String,
    uid: Option<String>,
    sid: Option<String>,
    #[serde(default)]
    scp: Vec<String>,
    iat: i64,
    nbf: Option<i64>,
    exp: i64,
}

/// Okta / PingFederate OAuth 2.1 / OIDC adapter (`RMP-032`, `RMP-034`).
#[derive(Debug, Clone)]
pub struct OktaAdapter {
    config: OktaConfig,
}

impl OktaAdapter {
    /// Creates an Okta adapter from `config`.
    #[must_use]
    pub const fn new(config: OktaConfig) -> Self {
        Self { config }
    }

    /// Verifies an Okta token for `expected_flow` at `now`.
    ///
    /// # Errors
    /// Fails closed on bad signature, issuer/audience/client mismatch, flow mismatch, or expiry.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        let (payload, verified_key_id) = verify_pinned_jws(compact, &self.config.keys)?;
        let claims: OktaClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        if claims.aud != self.config.audience {
            return Err(FederationError::AudienceMismatch);
        }
        if !is_clean_segment(&claims.cid) || !self.config.allowed_clients.contains(&claims.cid) {
            return Err(FederationError::TenantMismatch);
        }
        let expires_at = check_time_window(claims.iat, claims.nbf, claims.exp, now)?;
        let scopes = parse_scope_list(&claims.scp)?;
        let is_client_creds = claims.uid.is_none() && claims.sub == claims.cid;
        let (principal, session_id) = match expected_flow {
            AuthFlow::TwoLegged => {
                if !is_client_creds {
                    return Err(FederationError::FlowMismatch);
                }
                (format!("okta:client:{}", claims.cid), None)
            }
            AuthFlow::ThreeLegged => {
                if is_client_creds {
                    return Err(FederationError::FlowMismatch);
                }
                let uid = claims
                    .uid
                    .filter(|s| is_clean_segment(s))
                    .ok_or(FederationError::MissingClaim)?;
                let sid = claims
                    .sid
                    .filter(|s| is_clean_identifier(s))
                    .ok_or(FederationError::MissingClaim)?;
                (format!("okta:user:{uid}"), Some(sid))
            }
        };
        Ok(FederatedIdentity {
            provider: ProviderKind::Okta,
            flow: expected_flow,
            issuer: claims.iss,
            tenant: self.config.namespace.clone(),
            principal,
            client_id: Some(claims.cid),
            session_id,
            expires_at,
            scopes,
            verified_key_id,
            credential_digest: sha256(compact.as_bytes()),
        })
    }
}

// ---- 3. Keycloak ------------------------------------------------------------

/// Configuration for [`KeycloakAdapter`].
#[derive(Debug, Clone)]
pub struct KeycloakConfig {
    /// Exact pinned realm issuer URL.
    pub issuer: String,
    /// Expected `aud` claim.
    pub audience: String,
    /// Allowed authorized party (`azp`) client IDs.
    pub allowed_clients: BTreeSet<String>,
    /// TatarusGate tenant namespace mapped from this realm.
    pub namespace: Namespace,
    /// Pinned realm public keys.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct KeycloakClaims {
    iss: String,
    aud: String,
    sub: String,
    azp: String,
    client_id: Option<String>,
    sid: Option<String>,
    scope: Option<String>,
    iat: i64,
    nbf: Option<i64>,
    exp: i64,
}

/// Keycloak realm adapter completing the 6-cell `RMP-032` conformance matrix.
#[derive(Debug, Clone)]
pub struct KeycloakAdapter {
    config: KeycloakConfig,
}

impl KeycloakAdapter {
    /// Creates a Keycloak adapter from `config`.
    #[must_use]
    pub const fn new(config: KeycloakConfig) -> Self {
        Self { config }
    }

    /// Verifies a Keycloak token for `expected_flow` at `now`.
    ///
    /// # Errors
    /// Fails closed on bad signature, issuer/audience/client mismatch, flow mismatch, or expiry.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        let (payload, verified_key_id) = verify_pinned_jws(compact, &self.config.keys)?;
        let claims: KeycloakClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        if claims.aud != self.config.audience {
            return Err(FederationError::AudienceMismatch);
        }
        if !is_clean_segment(&claims.azp) || !self.config.allowed_clients.contains(&claims.azp) {
            return Err(FederationError::TenantMismatch);
        }
        if !is_clean_segment(&claims.sub) {
            return Err(FederationError::MissingClaim);
        }
        let expires_at = check_time_window(claims.iat, claims.nbf, claims.exp, now)?;
        let scopes = parse_scope_str(claims.scope.as_deref())?;
        let is_service_account =
            claims.client_id.as_deref() == Some(claims.azp.as_str()) && claims.sid.is_none();
        let (principal, session_id) = match expected_flow {
            AuthFlow::TwoLegged => {
                if !is_service_account {
                    return Err(FederationError::FlowMismatch);
                }
                (format!("keycloak:sa:{}:{}", claims.azp, claims.sub), None)
            }
            AuthFlow::ThreeLegged => {
                if is_service_account {
                    return Err(FederationError::FlowMismatch);
                }
                let sid = claims
                    .sid
                    .filter(|s| is_clean_identifier(s))
                    .ok_or(FederationError::MissingClaim)?;
                (format!("keycloak:user:{}", claims.sub), Some(sid))
            }
        };
        Ok(FederatedIdentity {
            provider: ProviderKind::Keycloak,
            flow: expected_flow,
            issuer: claims.iss,
            tenant: self.config.namespace.clone(),
            principal,
            client_id: Some(claims.azp),
            session_id,
            expires_at,
            scopes,
            verified_key_id,
            credential_digest: sha256(compact.as_bytes()),
        })
    }
}

// ---- 4. AWS STS -------------------------------------------------------------

/// Configuration for [`AwsStsAdapter`] (`RMP-034`).
#[derive(Debug, Clone)]
pub struct AwsStsConfig {
    /// Expected pinned attestation issuer (e.g. `https://sts.us-east-1.amazonaws.com`).
    pub issuer: String,
    /// Expected audience.
    pub audience: String,
    /// Allowed 12-digit AWS account IDs.
    pub allowed_accounts: BTreeSet<String>,
    /// Allowed IAM role names.
    pub allowed_roles: BTreeSet<String>,
    /// TatarusGate tenant namespace mapped from this AWS trust boundary.
    pub namespace: Namespace,
    /// Pinned public keys of the verified STS identity bridge / OIDC verifier.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct AwsStsClaims {
    iss: String,
    aud: String,
    account: String,
    arn: String,
    #[serde(default)]
    scopes: Vec<String>,
    iat: i64,
    nbf: Option<i64>,
    exp: i64,
}

/// AWS STS federation adapter (`RMP-034`).
#[derive(Debug, Clone)]
pub struct AwsStsAdapter {
    config: AwsStsConfig,
}

impl AwsStsAdapter {
    /// Creates an AWS STS adapter from `config`.
    #[must_use]
    pub const fn new(config: AwsStsConfig) -> Self {
        Self { config }
    }

    /// Verifies a signed AWS STS caller-identity attestation at `now` (always [`AuthFlow::TwoLegged`]).
    ///
    /// # Errors
    /// Fails closed on bad signature, account/role not allowlisted, malformed assumed-role ARN,
    /// wrong flow, or expired assertion.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        if expected_flow != AuthFlow::TwoLegged {
            return Err(FederationError::FlowMismatch);
        }
        let (payload, verified_key_id) = verify_pinned_jws(compact, &self.config.keys)?;
        let claims: AwsStsClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        if claims.aud != self.config.audience {
            return Err(FederationError::AudienceMismatch);
        }
        if claims.account.len() != 12
            || !claims.account.bytes().all(|b| b.is_ascii_digit())
            || !self.config.allowed_accounts.contains(&claims.account)
        {
            return Err(FederationError::TenantMismatch);
        }
        // Strict ARN syntax: arn:aws:sts::<12-digit-account>:assumed-role/<role>/<session>
        let prefix = format!("arn:aws:sts::{}:assumed-role/", claims.account);
        let rest = claims
            .arn
            .strip_prefix(&prefix)
            .ok_or(FederationError::TenantMismatch)?;
        let (role, session) = rest.split_once('/').ok_or(FederationError::MissingClaim)?;
        if !is_clean_identifier(role) || !is_clean_identifier(session) || session.contains('/') {
            return Err(FederationError::MissingClaim);
        }
        if !self.config.allowed_roles.contains(role) {
            return Err(FederationError::TenantMismatch);
        }
        let role_owned = role.to_owned();
        let expires_at = check_time_window(claims.iat, claims.nbf, claims.exp, now)?;
        let scopes = parse_scope_list(&claims.scopes)?;
        Ok(FederatedIdentity {
            provider: ProviderKind::AwsSts,
            flow: AuthFlow::TwoLegged,
            issuer: claims.iss,
            tenant: self.config.namespace.clone(),
            principal: claims.arn,
            client_id: Some(role_owned),
            session_id: None,
            expires_at,
            scopes,
            verified_key_id,
            credential_digest: sha256(compact.as_bytes()),
        })
    }
}

// ---- 5. Google Cloud STS / Workload Identity Federation ---------------------

/// Configuration for [`GcpStsAdapter`] (`RMP-034`).
#[derive(Debug, Clone)]
pub struct GcpStsConfig {
    /// Pinned Google issuer (`https://accounts.google.com` or `https://sts.googleapis.com`).
    pub issuer: String,
    /// Expected audience.
    pub audience: String,
    /// Allowed Google Cloud project numbers or Workload Identity Pool prefixes.
    pub allowed_principal_prefixes: BTreeSet<String>,
    /// TatarusGate tenant namespace.
    pub namespace: Namespace,
    /// Pinned issuer public keys.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct GcpStsClaims {
    iss: String,
    aud: String,
    sub: String,
    email: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    iat: i64,
    nbf: Option<i64>,
    exp: i64,
}

/// Google Cloud STS / Workload Identity Federation adapter (`RMP-034`).
#[derive(Debug, Clone)]
pub struct GcpStsAdapter {
    config: GcpStsConfig,
}

impl GcpStsAdapter {
    /// Creates a Google Cloud STS adapter from `config`.
    #[must_use]
    pub const fn new(config: GcpStsConfig) -> Self {
        Self { config }
    }

    /// Verifies a Google Cloud STS / Workload Identity token at `now` (always [`AuthFlow::TwoLegged`]).
    ///
    /// # Errors
    /// Fails closed on bad signature, issuer/audience/pool-prefix mismatch, wrong flow, or expiry.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        if expected_flow != AuthFlow::TwoLegged {
            return Err(FederationError::FlowMismatch);
        }
        let (payload, verified_key_id) = verify_pinned_jws(compact, &self.config.keys)?;
        let claims: GcpStsClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        if claims.aud != self.config.audience {
            return Err(FederationError::AudienceMismatch);
        }
        if !is_clean_identifier(&claims.sub)
            || !self
                .config
                .allowed_principal_prefixes
                .iter()
                .any(|prefix| gcp_prefix_matches(&claims.sub, prefix))
        {
            return Err(FederationError::TenantMismatch);
        }
        let expires_at = check_time_window(claims.iat, claims.nbf, claims.exp, now)?;
        let scopes = parse_scope_list(&claims.scopes)?;
        Ok(FederatedIdentity {
            provider: ProviderKind::GcpSts,
            flow: AuthFlow::TwoLegged,
            issuer: claims.iss,
            tenant: self.config.namespace.clone(),
            principal: claims.sub,
            client_id: claims.email,
            session_id: None,
            expires_at,
            scopes,
            verified_key_id,
            credential_digest: sha256(compact.as_bytes()),
        })
    }
}

// ---- Unified Federation Router ----------------------------------------------

#[derive(Debug, Clone)]
enum RegisteredAdapter {
    Entra(EntraAdapter),
    Okta(OktaAdapter),
    Keycloak(KeycloakAdapter),
    AwsSts(AwsStsAdapter),
    GcpSts(GcpStsAdapter),
}

/// Routes federation requests by explicit [`ProviderKind`] (never guessing from
/// unverified claims) and produces an [`ExchangeBootstrap`] bound to the target
/// audience and tenant namespace.
#[derive(Debug, Default, Clone)]
pub struct FederationRouter {
    adapters: BTreeMap<ProviderKind, RegisteredAdapter>,
}

impl FederationRouter {
    /// Creates an empty router.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an [`EntraAdapter`].
    pub fn register_entra(&mut self, adapter: EntraAdapter) {
        self.adapters
            .insert(ProviderKind::Entra, RegisteredAdapter::Entra(adapter));
    }

    /// Registers an [`OktaAdapter`].
    pub fn register_okta(&mut self, adapter: OktaAdapter) {
        self.adapters
            .insert(ProviderKind::Okta, RegisteredAdapter::Okta(adapter));
    }

    /// Registers a [`KeycloakAdapter`].
    pub fn register_keycloak(&mut self, adapter: KeycloakAdapter) {
        self.adapters
            .insert(ProviderKind::Keycloak, RegisteredAdapter::Keycloak(adapter));
    }

    /// Registers an [`AwsStsAdapter`].
    pub fn register_aws_sts(&mut self, adapter: AwsStsAdapter) {
        self.adapters
            .insert(ProviderKind::AwsSts, RegisteredAdapter::AwsSts(adapter));
    }

    /// Registers a [`GcpStsAdapter`].
    pub fn register_gcp_sts(&mut self, adapter: GcpStsAdapter) {
        self.adapters
            .insert(ProviderKind::GcpSts, RegisteredAdapter::GcpSts(adapter));
    }

    /// Verifies `compact` through the adapter configured for `provider`, checks
    /// tenant isolation against `expected_tenant`, and produces an [`ExchangeBootstrap`].
    ///
    /// # Errors
    /// Fails closed if `provider` is unconfigured, credential verification fails,
    /// or the verified identity belongs to another tenant.
    pub fn bootstrap_exchange(
        &self,
        provider: ProviderKind,
        expected_flow: AuthFlow,
        expected_tenant: &Namespace,
        target_audience: ResourceUri,
        compact: &str,
        now: UnixMillis,
    ) -> Result<ExchangeBootstrap, FederationError> {
        let adapter = self
            .adapters
            .get(&provider)
            .ok_or(FederationError::ProviderNotConfigured)?;
        let identity = match adapter {
            RegisteredAdapter::Entra(a) => a.verify(compact, expected_flow, now)?,
            RegisteredAdapter::Okta(a) => a.verify(compact, expected_flow, now)?,
            RegisteredAdapter::Keycloak(a) => a.verify(compact, expected_flow, now)?,
            RegisteredAdapter::AwsSts(a) => a.verify(compact, expected_flow, now)?,
            RegisteredAdapter::GcpSts(a) => a.verify(compact, expected_flow, now)?,
        };
        if &identity.tenant != expected_tenant {
            return Err(FederationError::TenantMismatch);
        }
        let max_tree_ends_at = identity.expires_at;
        Ok(ExchangeBootstrap {
            identity,
            target_audience,
            max_tree_ends_at,
        })
    }
}

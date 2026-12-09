//! Federation adapters for Entra ID, Okta/Ping, Keycloak, AWS STS, and Google Cloud STS
//! (`RMP-032`, `RMP-034`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use tatarus_canon::{Limits, Value, from_value, parse};
use tatarus_core::freshness::FreshnessPolicy;
use tatarus_core::{Namespace, ResourceUri, ScopeName, Sha256Digest, UnixMillis};
use tatarus_crypto::jws::{
    JwsError, split_compact, verify_compact_pinned, verify_compact_rs256_pinned,
};
use tatarus_crypto::{frame_fields, sha256};

use crate::types::{
    AuthFlow, ExchangeBootstrap, FederatedIdentity, FederationError, MAX_CREDENTIAL_BYTES,
    MAX_FEDERATED_LIFETIME_SECS, MAX_REPLAY_ENTRIES, MAX_REPLAY_ENTRIES_PER_SUBJECT, PinnedKeySet,
    ProviderKind,
};

/// The clock rule every federation adapter applies unless tightened with its
/// `with_freshness`: `iat` and `nbf` may be at most thirty seconds ahead of
/// the gateway's clock, and `exp` gets no leeway (CR-18).
///
/// Thirty seconds is the allowance the adapters have made since `RMP-032`
/// for an outside identity provider whose clock the gateway does not
/// discipline: wider than [`FreshnessPolicy::DEFAULT`]'s one second, which
/// is for tokens minted inside the cluster, and well inside RFC 9068
/// section 4's "no more than a few minutes".
pub const DEFAULT_FEDERATED_FRESHNESS: FreshnessPolicy =
    match FreshnessPolicy::new(Duration::from_secs(30), Duration::ZERO) {
        Ok(policy) => policy,
        // Thirty seconds is below both caps, so this arm is never taken;
        // were the caps ever lowered below it, the default policy is stricter
        // on both counts and the adapters fail closed.
        Err(_) => FreshnessPolicy::DEFAULT,
    };
const MAX_IDENTIFIER_BYTES: usize = 512;
const MAX_JTI_BYTES: usize = 256;
const MAX_AUDIENCES: usize = 16;

#[derive(Deserialize)]
struct JwtHeader {
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    kid: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    alg: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    typ: Option<String>,
}

fn deserialize_opt_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn deserialize_audience<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    struct AudienceVisitor;

    impl<'de> serde::de::Visitor<'de> for AudienceVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a string or an array of strings")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Vec<String>, E> {
            Ok(vec![value.to_owned()])
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Vec<String>, A::Error> {
            let mut audiences = Vec::new();
            while let Some(audience) = seq.next_element::<String>()? {
                if audiences.len() >= MAX_AUDIENCES {
                    return Err(serde::de::Error::custom("too many audiences"));
                }
                audiences.push(audience);
            }
            Ok(audiences)
        }
    }

    deserializer.deserialize_any(AudienceVisitor)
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

fn normalize_typ(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 128 || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    let stripped = lower.strip_prefix("application/").unwrap_or(&lower);
    if stripped.is_empty() {
        return None;
    }
    Some(stripped.to_owned())
}

fn validate_typ(typ: Option<&str>, allowed_typs: &BTreeSet<String>) -> Result<(), FederationError> {
    let Some(raw) = typ else {
        return Err(FederationError::InvalidTokenType);
    };
    let Some(norm) = normalize_typ(raw) else {
        return Err(FederationError::InvalidTokenType);
    };
    if matches!(
        norm.as_str(),
        "secevent+jwt" | "dpop+jwt" | "logout+jwt" | "refresh+jwt" | "id_token+jwt"
    ) {
        return Err(FederationError::InvalidTokenType);
    }
    let matches_allowed = allowed_typs
        .iter()
        .any(|allowed| normalize_typ(allowed).as_deref() == Some(norm.as_str()));
    if matches_allowed {
        Ok(())
    } else {
        Err(FederationError::InvalidTokenType)
    }
}

fn check_audience(
    auds: &[String],
    primary: &str,
    extra_allowed: &BTreeSet<String>,
) -> Result<(), FederationError> {
    if auds.is_empty() {
        return Err(FederationError::AudienceMismatch);
    }
    let mut seen = BTreeSet::new();
    for aud in auds {
        if !is_clean_identifier(aud) || !seen.insert(aud.as_str()) {
            return Err(FederationError::AudienceMismatch);
        }
    }
    if extra_allowed.is_empty() {
        if auds.len() == 1 && auds.first().map(String::as_str) == Some(primary) {
            return Ok(());
        }
        return Err(FederationError::AudienceMismatch);
    }
    let has_primary = auds.iter().any(|aud| aud == primary);
    let all_allowed = auds
        .iter()
        .all(|aud| aud == primary || extra_allowed.contains(aud));
    if has_primary && all_allowed {
        Ok(())
    } else {
        Err(FederationError::AudienceMismatch)
    }
}

fn strip_gcp_scheme(value: &str) -> Option<(&'static str, &str)> {
    if let Some(rest) = value.strip_prefix("principal://") {
        Some(("principal://", rest))
    } else if let Some(rest) = value.strip_prefix("principalSet://") {
        Some(("principalSet://", rest))
    } else {
        None
    }
}

fn gcp_prefix_matches(sub: &str, prefix: &str) -> bool {
    if prefix.is_empty()
        || sub.is_empty()
        || sub.bytes().any(|b| matches!(b, b'%' | b'\\' | b'?' | b'#'))
    {
        return false;
    }
    let sub_path = match strip_gcp_scheme(sub) {
        Some((scheme, path)) => {
            let Some((p_scheme, p_path)) = strip_gcp_scheme(prefix) else {
                return false;
            };
            if scheme != p_scheme || p_path.is_empty() {
                return false;
            }
            path
        }
        None => {
            if sub.contains("://") || prefix.contains("://") {
                return false;
            }
            sub
        }
    };
    if sub_path.is_empty()
        || sub_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.contains(".."))
    {
        return false;
    }
    let Some(rest) = sub.strip_prefix(prefix) else {
        return false;
    };
    if prefix.ends_with('/') {
        !rest.is_empty()
    } else {
        rest.is_empty() || rest.starts_with('/')
    }
}

fn map_jws_error(err: JwsError) -> FederationError {
    match err {
        JwsError::AlgMismatch => FederationError::UnsupportedAlgorithm,
        JwsError::Signature(_) => FederationError::InvalidSignature,
        JwsError::Header
        | JwsError::Critical
        | JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding
        | JwsError::Sign(_) => FederationError::MalformedCredential,
    }
}

fn verify_pinned_jws(
    compact: &str,
    keys: &PinnedKeySet,
    allowed_typs: &BTreeSet<String>,
) -> Result<(Vec<u8>, tatarus_core::KeyId, Sha256Digest), FederationError> {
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
    let (verified_header, verified_payload, key_id, alg_ok) = if let Some(key) = keys.get(kid) {
        let verified = verify_compact_pinned(&parts, key).map_err(map_jws_error)?;
        let auth_header: JwtHeader = parse_strict_json(verified.header())?;
        if auth_header.kid.as_deref() != Some(kid) {
            return Err(FederationError::InvalidSignature);
        }
        let alg_matches = match key.algorithm() {
            tatarus_crypto::sig::SignatureAlgorithm::Es256 => {
                auth_header.alg.as_deref() == Some("ES256")
            }
            tatarus_crypto::sig::SignatureAlgorithm::Ed25519 => {
                matches!(auth_header.alg.as_deref(), Some("EdDSA" | "Ed25519"))
            }
        };
        (
            auth_header,
            verified.payload().to_vec(),
            key.key_id(),
            alg_matches,
        )
    } else if let Some(rsa_key) = keys.get_rsa(kid) {
        let verified = verify_compact_rs256_pinned(&parts, rsa_key).map_err(map_jws_error)?;
        let auth_header: JwtHeader = parse_strict_json(verified.header())?;
        if auth_header.kid.as_deref() != Some(kid) {
            return Err(FederationError::InvalidSignature);
        }
        let alg_matches = auth_header.alg.as_deref() == Some("RS256");
        (
            auth_header,
            verified.payload().to_vec(),
            rsa_key.key_id(),
            alg_matches,
        )
    } else {
        return Err(FederationError::UnknownKey);
    };

    if !alg_ok {
        return Err(FederationError::UnsupportedAlgorithm);
    }
    validate_typ(verified_header.typ.as_deref(), allowed_typs)?;
    let signing_digest = sha256(parts.signing_input());
    Ok((verified_payload, key_id, signing_digest))
}

/// Judges a credential's `iat`, `nbf` and `exp` at `now` under `freshness`
/// and returns the moment it expires. The claims are whole seconds; the
/// policy compares them in milliseconds, which refuses and admits exactly
/// what the whole-second comparison did.
fn check_time_window(
    freshness: &FreshnessPolicy,
    iat: i64,
    nbf: Option<i64>,
    exp: i64,
    now: UnixMillis,
) -> Result<UnixMillis, FederationError> {
    if iat <= 0 || exp <= iat {
        return Err(FederationError::TimeWindow);
    }
    if exp.saturating_sub(iat) > MAX_FEDERATED_LIFETIME_SECS {
        return Err(FederationError::TimeWindow);
    }
    if freshness.is_not_yet_valid(UnixMillis::from_secs(iat), now) {
        return Err(FederationError::TimeWindow);
    }
    if let Some(not_before) = nbf
        && (not_before <= 0 || freshness.is_not_yet_valid(UnixMillis::from_secs(not_before), now))
    {
        return Err(FederationError::TimeWindow);
    }
    let expires_at = UnixMillis::from_secs(exp);
    if freshness.is_expired(expires_at, now) {
        return Err(FederationError::TimeWindow);
    }
    Ok(expires_at)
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

fn validate_optional_jti(jti: Option<&str>) -> Result<Option<&str>, FederationError> {
    let Some(jti) = jti else {
        return Ok(None);
    };
    if jti.is_empty()
        || jti.len() > MAX_JTI_BYTES
        || jti.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(FederationError::MissingClaim);
    }
    Ok(Some(jti))
}

#[derive(Debug)]
struct JtiReplayInner {
    entries: BTreeMap<Sha256Digest, (UnixMillis, u64, Sha256Digest)>,
    order: BTreeMap<(UnixMillis, u64), Sha256Digest>,
    subject_counts: BTreeMap<Sha256Digest, usize>,
    next_seq: u64,
}

impl JtiReplayInner {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            subject_counts: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn decrement_subject(&mut self, subject_key: &Sha256Digest) {
        if let Some(count) = self.subject_counts.get_mut(subject_key) {
            if *count <= 1 {
                let _ = self.subject_counts.remove(subject_key);
            } else {
                *count = count.saturating_sub(1);
            }
        }
    }
}

/// The tokens an adapter has accepted, until each expires.
///
/// Clones share one memory: an adapter cloned for each worker must not
/// accept, once per clone, a token another clone has already accepted. A
/// fresh memory is made only by [`JtiReplayGuard::new`], which each
/// adapter's constructor and `with_replay_capacity` call.
///
/// A per-subject cap ([`MAX_REPLAY_ENTRIES_PER_SUBJECT`], clamped to
/// `max_entries`) prevents any single principal holding valid IdP tokens from
/// exhausting the shared replay store for other principals.
#[derive(Debug, Clone)]
struct JtiReplayGuard {
    inner: Arc<Mutex<JtiReplayInner>>,
    max_entries: usize,
    max_per_subject: usize,
}

impl JtiReplayGuard {
    fn new(max_entries: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(JtiReplayInner::new())),
            max_entries,
            max_per_subject: MAX_REPLAY_ENTRIES_PER_SUBJECT.min(max_entries),
        }
    }

    fn compute_subject_key(namespace: &Namespace, issuer: &str, principal: &str) -> Sha256Digest {
        sha256(&frame_fields(&[
            b"tatarusgate/federation/subject/v1",
            namespace.as_str().as_bytes(),
            issuer.as_bytes(),
            principal.as_bytes(),
        ]))
    }

    fn compute_key(
        namespace: &Namespace,
        issuer: &str,
        jti: Option<&str>,
        signing_digest: &Sha256Digest,
        require_jti: bool,
    ) -> Result<Sha256Digest, FederationError> {
        if let Some(jti_val) = validate_optional_jti(jti)? {
            return Ok(sha256(&frame_fields(&[
                b"tatarusgate/federation/jti/v1",
                namespace.as_str().as_bytes(),
                issuer.as_bytes(),
                jti_val.as_bytes(),
            ])));
        }
        if require_jti {
            return Err(FederationError::MissingClaim);
        }
        Ok(sha256(&frame_fields(&[
            b"tatarusgate/federation/signing-input/v1",
            namespace.as_str().as_bytes(),
            issuer.as_bytes(),
            signing_digest.as_bytes(),
        ])))
    }

    fn check_and_record(
        &self,
        key: Sha256Digest,
        subject_key: Sha256Digest,
        expires_at: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), FederationError> {
        if self.max_entries == 0 || self.max_per_subject == 0 {
            return Err(FederationError::ReplayStoreFull);
        }
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some((&(exp, _), _)) = guard.order.first_key_value() {
            if exp <= now {
                if let Some((_, expired_key)) = guard.order.pop_first()
                    && let Some((_, _, expired_subject)) = guard.entries.remove(&expired_key)
                {
                    guard.decrement_subject(&expired_subject);
                }
            } else {
                break;
            }
        }
        if let Some(&(existing_exp, old_seq, old_subject)) = guard.entries.get(&key) {
            if existing_exp > now {
                return Err(FederationError::ReplayDetected);
            }
            guard.order.remove(&(existing_exp, old_seq));
            guard.entries.remove(&key);
            guard.decrement_subject(&old_subject);
        }
        let subject_used = guard.subject_counts.get(&subject_key).copied().unwrap_or(0);
        if subject_used >= self.max_per_subject || guard.entries.len() >= self.max_entries {
            return Err(FederationError::ReplayStoreFull);
        }
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.entries.insert(key, (expires_at, seq, subject_key));
        guard.order.insert((expires_at, seq), key);
        let entry = guard.subject_counts.entry(subject_key).or_insert(0);
        *entry = entry.saturating_add(1);
        Ok(())
    }
}

// ---- 1. Microsoft Entra ID / Entra Agent ID & OBO ---------------------------

/// Configuration for [`EntraAdapter`].
#[derive(Debug, Clone)]
pub struct EntraConfig {
    /// Expected Entra tenant GUID (`tid` claim).
    pub tenant_id: String,
    /// Exact pinned issuer (`https://login.microsoftonline.com/<tenant_id>/v2.0`).
    pub issuer: String,
    /// Expected primary `aud` claim.
    pub audience: String,
    /// Allowed Entra client application IDs (`azp` claim).
    pub allowed_clients: BTreeSet<String>,
    /// Allowed JWS `typ` header values (case-insensitive, e.g. `JWT`).
    pub allowed_typs: BTreeSet<String>,
    /// TatarusGate tenant namespace mapped from this Entra tenant.
    pub namespace: Namespace,
    /// Pinned issuer public keys.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct EntraClaims {
    iss: String,
    #[serde(deserialize_with = "deserialize_audience")]
    aud: Vec<String>,
    tid: String,
    sub: String,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    oid: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    azp: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    idtyp: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    sid: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    scp: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    jti: Option<String>,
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
    extra_audiences: BTreeSet<String>,
    require_jti: bool,
    replay: JtiReplayGuard,
    freshness: FreshnessPolicy,
}

impl EntraAdapter {
    /// Creates an Entra adapter from `config`.
    #[must_use]
    pub fn new(config: EntraConfig) -> Self {
        Self {
            config,
            extra_audiences: BTreeSet::new(),
            require_jti: false,
            replay: JtiReplayGuard::new(MAX_REPLAY_ENTRIES),
            freshness: DEFAULT_FEDERATED_FRESHNESS,
        }
    }

    /// Replaces [`DEFAULT_FEDERATED_FRESHNESS`] with `freshness` for every
    /// credential this adapter judges. Meant to tighten the rule for a
    /// provider whose clock is known to be disciplined; the caps in
    /// [`FreshnessPolicy`] bound how far it can be loosened.
    #[must_use]
    pub const fn with_freshness(mut self, freshness: FreshnessPolicy) -> Self {
        self.freshness = freshness;
        self
    }

    /// The clock rule this adapter judges `iat`, `nbf` and `exp` by.
    #[must_use]
    pub const fn freshness(&self) -> &FreshnessPolicy {
        &self.freshness
    }

    /// Configures additional allowlisted companion audiences alongside `config.audience`.
    #[must_use]
    pub fn with_allowed_audiences(mut self, audiences: BTreeSet<String>) -> Self {
        self.extra_audiences = audiences;
        self
    }

    /// Sets the bounded replay guard entry capacity (clamped to [`MAX_REPLAY_ENTRIES`]).
    #[must_use]
    pub fn with_replay_capacity(mut self, max_entries: usize) -> Self {
        self.replay = JtiReplayGuard::new(max_entries.min(MAX_REPLAY_ENTRIES));
        self
    }

    /// Requires a valid `jti` claim on every credential when `require` is `true`.
    #[must_use]
    pub const fn with_require_jti(mut self, require: bool) -> Self {
        self.require_jti = require;
        self
    }

    /// Verifies an Entra token for `expected_flow` at `now`.
    ///
    /// # Errors
    /// Fails closed on bad signature, unexpected `typ`, issuer/audience/`tid`/`azp` mismatch,
    /// wrong flow, missing/invalid required claims (including `sub` when `oid` is present),
    /// expired/oversized lifetime, or replayed `jti`.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        let (payload, verified_key_id, signing_digest) =
            verify_pinned_jws(compact, &self.config.keys, &self.config.allowed_typs)?;
        let claims: EntraClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        check_audience(&claims.aud, &self.config.audience, &self.extra_audiences)?;
        if claims.tid != self.config.tenant_id {
            return Err(FederationError::TenantMismatch);
        }
        if !is_clean_segment(&claims.sub) {
            return Err(FederationError::MissingClaim);
        }
        let azp = claims
            .azp
            .filter(|client| is_clean_segment(client))
            .ok_or(FederationError::MissingClaim)?;
        if !self.config.allowed_clients.contains(&azp) {
            return Err(FederationError::TenantMismatch);
        }
        let expires_at =
            check_time_window(&self.freshness, claims.iat, claims.nbf, claims.exp, now)?;
        let is_app_token = claims.idtyp.as_deref() == Some("app");
        let (principal, scopes, session_id) = match expected_flow {
            AuthFlow::TwoLegged => {
                if !is_app_token || claims.sid.is_some() || claims.scp.is_some() {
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
                if let Some(ref idtyp) = claims.idtyp
                    && idtyp != "user"
                {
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
                    None => claims.sub,
                };
                let scopes = parse_scope_str(claims.scp.as_deref())?;
                (
                    format!("entra:user:{}:{principal}", self.config.tenant_id),
                    scopes,
                    Some(sid),
                )
            }
        };
        let replay_key = JtiReplayGuard::compute_key(
            &self.config.namespace,
            &claims.iss,
            claims.jti.as_deref(),
            &signing_digest,
            self.require_jti,
        )?;
        let subject_key =
            JtiReplayGuard::compute_subject_key(&self.config.namespace, &claims.iss, &principal);
        self.replay
            .check_and_record(replay_key, subject_key, expires_at, now)?;
        Ok(FederatedIdentity {
            provider: ProviderKind::Entra,
            flow: expected_flow,
            issuer: claims.iss,
            tenant: self.config.namespace.clone(),
            principal,
            client_id: Some(azp),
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
    /// Expected primary `aud` claim.
    pub audience: String,
    /// Allowed OAuth client IDs (`cid`).
    pub allowed_clients: BTreeSet<String>,
    /// Allowed JWS `typ` header values (case-insensitive, e.g. `JWT` or `at+jwt`).
    pub allowed_typs: BTreeSet<String>,
    /// TatarusGate tenant namespace mapped from this Okta authorization server.
    pub namespace: Namespace,
    /// Pinned issuer public keys.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct OktaClaims {
    iss: String,
    #[serde(deserialize_with = "deserialize_audience")]
    aud: Vec<String>,
    sub: String,
    cid: String,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    uid: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    sid: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    jti: Option<String>,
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
    extra_audiences: BTreeSet<String>,
    require_jti: bool,
    replay: JtiReplayGuard,
    freshness: FreshnessPolicy,
}

impl OktaAdapter {
    /// Creates an Okta adapter from `config`.
    #[must_use]
    pub fn new(config: OktaConfig) -> Self {
        Self {
            config,
            extra_audiences: BTreeSet::new(),
            require_jti: false,
            replay: JtiReplayGuard::new(MAX_REPLAY_ENTRIES),
            freshness: DEFAULT_FEDERATED_FRESHNESS,
        }
    }

    /// Replaces [`DEFAULT_FEDERATED_FRESHNESS`] with `freshness` for every
    /// credential this adapter judges. Meant to tighten the rule for a
    /// provider whose clock is known to be disciplined; the caps in
    /// [`FreshnessPolicy`] bound how far it can be loosened.
    #[must_use]
    pub const fn with_freshness(mut self, freshness: FreshnessPolicy) -> Self {
        self.freshness = freshness;
        self
    }

    /// The clock rule this adapter judges `iat`, `nbf` and `exp` by.
    #[must_use]
    pub const fn freshness(&self) -> &FreshnessPolicy {
        &self.freshness
    }

    /// Configures additional allowlisted companion audiences alongside `config.audience`.
    #[must_use]
    pub fn with_allowed_audiences(mut self, audiences: BTreeSet<String>) -> Self {
        self.extra_audiences = audiences;
        self
    }

    /// Sets the bounded replay guard entry capacity (clamped to [`MAX_REPLAY_ENTRIES`]).
    #[must_use]
    pub fn with_replay_capacity(mut self, max_entries: usize) -> Self {
        self.replay = JtiReplayGuard::new(max_entries.min(MAX_REPLAY_ENTRIES));
        self
    }

    /// Requires a valid `jti` claim on every credential when `require` is `true`.
    #[must_use]
    pub const fn with_require_jti(mut self, require: bool) -> Self {
        self.require_jti = require;
        self
    }

    /// Verifies an Okta token for `expected_flow` at `now`.
    ///
    /// # Errors
    /// Fails closed on bad signature, unexpected `typ`, issuer/audience/client mismatch,
    /// flow mismatch, expiry, or replayed `jti`.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        let (payload, verified_key_id, signing_digest) =
            verify_pinned_jws(compact, &self.config.keys, &self.config.allowed_typs)?;
        let claims: OktaClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        check_audience(&claims.aud, &self.config.audience, &self.extra_audiences)?;
        if !is_clean_segment(&claims.cid) || !self.config.allowed_clients.contains(&claims.cid) {
            return Err(FederationError::TenantMismatch);
        }
        if !is_clean_segment(&claims.sub) {
            return Err(FederationError::MissingClaim);
        }
        let expires_at =
            check_time_window(&self.freshness, claims.iat, claims.nbf, claims.exp, now)?;
        let scopes = parse_scope_list(&claims.scp)?;
        let is_client_creds =
            claims.uid.is_none() && claims.sub == claims.cid && claims.sid.is_none();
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
        let replay_key = JtiReplayGuard::compute_key(
            &self.config.namespace,
            &claims.iss,
            claims.jti.as_deref(),
            &signing_digest,
            self.require_jti,
        )?;
        let subject_key =
            JtiReplayGuard::compute_subject_key(&self.config.namespace, &claims.iss, &principal);
        self.replay
            .check_and_record(replay_key, subject_key, expires_at, now)?;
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
    /// Expected primary `aud` claim.
    pub audience: String,
    /// Allowed authorized party (`azp`) client IDs for two-legged `client_credentials` flows.
    pub two_legged_clients: BTreeSet<String>,
    /// Allowed authorized party (`azp`) client IDs for three-legged user flows.
    pub three_legged_clients: BTreeSet<String>,
    /// Allowed JWS `typ` header values (case-insensitive, e.g. `at+jwt` or `JWT`).
    pub allowed_typs: BTreeSet<String>,
    /// TatarusGate tenant namespace mapped from this realm.
    pub namespace: Namespace,
    /// Pinned realm public keys.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct KeycloakClaims {
    iss: String,
    #[serde(deserialize_with = "deserialize_audience")]
    aud: Vec<String>,
    sub: String,
    azp: String,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    client_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    sid: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    session_state: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    preferred_username: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    given_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    family_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    gty: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    grant_type: Option<String>,
    auth_time: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    scope: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    jti: Option<String>,
    iat: i64,
    nbf: Option<i64>,
    exp: i64,
}

/// Keycloak realm adapter completing the 6-cell `RMP-032` conformance matrix.
#[derive(Debug, Clone)]
pub struct KeycloakAdapter {
    config: KeycloakConfig,
    extra_audiences: BTreeSet<String>,
    require_jti: bool,
    replay: JtiReplayGuard,
    freshness: FreshnessPolicy,
}

impl KeycloakAdapter {
    /// Creates a Keycloak adapter from `config`.
    #[must_use]
    pub fn new(config: KeycloakConfig) -> Self {
        Self {
            config,
            extra_audiences: BTreeSet::new(),
            require_jti: false,
            replay: JtiReplayGuard::new(MAX_REPLAY_ENTRIES),
            freshness: DEFAULT_FEDERATED_FRESHNESS,
        }
    }

    /// Replaces [`DEFAULT_FEDERATED_FRESHNESS`] with `freshness` for every
    /// credential this adapter judges. Meant to tighten the rule for a
    /// provider whose clock is known to be disciplined; the caps in
    /// [`FreshnessPolicy`] bound how far it can be loosened.
    #[must_use]
    pub const fn with_freshness(mut self, freshness: FreshnessPolicy) -> Self {
        self.freshness = freshness;
        self
    }

    /// The clock rule this adapter judges `iat`, `nbf` and `exp` by.
    #[must_use]
    pub const fn freshness(&self) -> &FreshnessPolicy {
        &self.freshness
    }

    /// Configures additional allowlisted companion audiences alongside `config.audience`.
    #[must_use]
    pub fn with_allowed_audiences(mut self, audiences: BTreeSet<String>) -> Self {
        self.extra_audiences = audiences;
        self
    }

    /// Sets the bounded replay guard entry capacity (clamped to [`MAX_REPLAY_ENTRIES`]).
    #[must_use]
    pub fn with_replay_capacity(mut self, max_entries: usize) -> Self {
        self.replay = JtiReplayGuard::new(max_entries.min(MAX_REPLAY_ENTRIES));
        self
    }

    /// Requires a valid `jti` claim on every credential when `require` is `true`.
    #[must_use]
    pub const fn with_require_jti(mut self, require: bool) -> Self {
        self.require_jti = require;
        self
    }

    /// Verifies a Keycloak token for `expected_flow` at `now`.
    ///
    /// # Errors
    /// Fails closed on bad signature, unexpected `typ`, issuer/audience/client mismatch,
    /// flow mismatch, missing/invalid claims, expiry, or replayed `jti`.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        let (payload, verified_key_id, signing_digest) =
            verify_pinned_jws(compact, &self.config.keys, &self.config.allowed_typs)?;
        let claims: KeycloakClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        check_audience(&claims.aud, &self.config.audience, &self.extra_audiences)?;
        if !is_clean_segment(&claims.azp) {
            return Err(FederationError::TenantMismatch);
        }
        let in_two_legged = self.config.two_legged_clients.contains(&claims.azp);
        let in_three_legged = self.config.three_legged_clients.contains(&claims.azp);
        if !in_two_legged && !in_three_legged {
            return Err(FederationError::TenantMismatch);
        }
        if !is_clean_segment(&claims.sub) {
            return Err(FederationError::MissingClaim);
        }
        if let Some(ref client_id) = claims.client_id
            && (!is_clean_segment(client_id) || client_id != &claims.azp)
        {
            return Err(FederationError::FlowMismatch);
        }
        let expires_at =
            check_time_window(&self.freshness, claims.iat, claims.nbf, claims.exp, now)?;
        let scopes = parse_scope_str(claims.scope.as_deref())?;

        let grant = claims.gty.as_deref().or(claims.grant_type.as_deref());
        let expected_sa_username = format!("service-account-{}", claims.azp);
        let has_sa_marker = grant == Some("client_credentials")
            || claims.preferred_username.as_deref() == Some(expected_sa_username.as_str());
        let has_user_claims = claims.sid.is_some()
            || claims.session_state.is_some()
            || claims.auth_time.is_some()
            || claims.email.is_some()
            || claims.given_name.is_some()
            || claims.family_name.is_some()
            || claims.name.is_some()
            || claims
                .preferred_username
                .as_deref()
                .is_some_and(|u| u != expected_sa_username)
            || grant.is_some_and(|g| g != "client_credentials");

        let (principal, session_id) = match expected_flow {
            AuthFlow::TwoLegged => {
                if !in_two_legged || has_user_claims {
                    return Err(FederationError::FlowMismatch);
                }
                if in_three_legged && !has_sa_marker {
                    return Err(FederationError::FlowMismatch);
                }
                (format!("keycloak:sa:{}:{}", claims.azp, claims.sub), None)
            }
            AuthFlow::ThreeLegged => {
                if !in_three_legged || has_sa_marker {
                    return Err(FederationError::FlowMismatch);
                }
                let Some(sid) = claims.sid else {
                    return Err(FederationError::FlowMismatch);
                };
                if !is_clean_identifier(&sid) {
                    return Err(FederationError::MissingClaim);
                }
                (format!("keycloak:user:{}", claims.sub), Some(sid))
            }
        };
        let replay_key = JtiReplayGuard::compute_key(
            &self.config.namespace,
            &claims.iss,
            claims.jti.as_deref(),
            &signing_digest,
            self.require_jti,
        )?;
        let subject_key =
            JtiReplayGuard::compute_subject_key(&self.config.namespace, &claims.iss, &principal);
        self.replay
            .check_and_record(replay_key, subject_key, expires_at, now)?;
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
    /// Expected primary audience.
    pub audience: String,
    /// Allowed `(12-digit AWS account_id, IAM role_name)` pairs (prevents cross-account substitution).
    pub allowed_account_roles: BTreeSet<(String, String)>,
    /// Allowed JWS `typ` header values (case-insensitive, e.g. `JWT`).
    pub allowed_typs: BTreeSet<String>,
    /// TatarusGate tenant namespace mapped from this AWS trust boundary.
    pub namespace: Namespace,
    /// Pinned public keys of the verified STS identity bridge / OIDC verifier.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct AwsStsClaims {
    iss: String,
    #[serde(deserialize_with = "deserialize_audience")]
    aud: Vec<String>,
    account: String,
    arn: String,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    jti: Option<String>,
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
    extra_audiences: BTreeSet<String>,
    require_jti: bool,
    replay: JtiReplayGuard,
    freshness: FreshnessPolicy,
}

impl AwsStsAdapter {
    /// Creates an AWS STS adapter from `config`.
    #[must_use]
    pub fn new(config: AwsStsConfig) -> Self {
        Self {
            config,
            extra_audiences: BTreeSet::new(),
            require_jti: false,
            replay: JtiReplayGuard::new(MAX_REPLAY_ENTRIES),
            freshness: DEFAULT_FEDERATED_FRESHNESS,
        }
    }

    /// Replaces [`DEFAULT_FEDERATED_FRESHNESS`] with `freshness` for every
    /// credential this adapter judges. Meant to tighten the rule for a
    /// provider whose clock is known to be disciplined; the caps in
    /// [`FreshnessPolicy`] bound how far it can be loosened.
    #[must_use]
    pub const fn with_freshness(mut self, freshness: FreshnessPolicy) -> Self {
        self.freshness = freshness;
        self
    }

    /// The clock rule this adapter judges `iat`, `nbf` and `exp` by.
    #[must_use]
    pub const fn freshness(&self) -> &FreshnessPolicy {
        &self.freshness
    }

    /// Configures additional allowlisted companion audiences alongside `config.audience`.
    #[must_use]
    pub fn with_allowed_audiences(mut self, audiences: BTreeSet<String>) -> Self {
        self.extra_audiences = audiences;
        self
    }

    /// Sets the bounded replay guard entry capacity (clamped to [`MAX_REPLAY_ENTRIES`]).
    #[must_use]
    pub fn with_replay_capacity(mut self, max_entries: usize) -> Self {
        self.replay = JtiReplayGuard::new(max_entries.min(MAX_REPLAY_ENTRIES));
        self
    }

    /// Requires a valid `jti` claim on every credential when `require` is `true`.
    #[must_use]
    pub const fn with_require_jti(mut self, require: bool) -> Self {
        self.require_jti = require;
        self
    }

    /// Verifies a signed AWS STS caller-identity attestation at `now` (always [`AuthFlow::TwoLegged`]).
    ///
    /// # Errors
    /// Fails closed on bad signature, unexpected `typ`, `(account, role)` not paired in allowlist,
    /// malformed assumed-role ARN, wrong flow, expired assertion, or replayed `jti`.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        if expected_flow != AuthFlow::TwoLegged {
            return Err(FederationError::FlowMismatch);
        }
        let (payload, verified_key_id, signing_digest) =
            verify_pinned_jws(compact, &self.config.keys, &self.config.allowed_typs)?;
        let claims: AwsStsClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        check_audience(&claims.aud, &self.config.audience, &self.extra_audiences)?;
        if claims.account.len() != 12 || !claims.account.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FederationError::TenantMismatch);
        }
        // Strict ARN syntax: arn:aws:sts::<12-digit-account>:assumed-role/<role>/<session>
        let prefix = format!("arn:aws:sts::{}:assumed-role/", claims.account);
        let rest = claims
            .arn
            .strip_prefix(&prefix)
            .ok_or(FederationError::TenantMismatch)?;
        let (role, session) = rest.split_once('/').ok_or(FederationError::MissingClaim)?;
        if !is_clean_segment(role)
            || role == "."
            || role.contains("..")
            || !is_clean_identifier(session)
            || session.contains('/')
            || session == "."
            || session.contains("..")
        {
            return Err(FederationError::MissingClaim);
        }
        let pair_allowed = self
            .config
            .allowed_account_roles
            .iter()
            .any(|(acct, r)| acct == &claims.account && r == role);
        if !pair_allowed {
            return Err(FederationError::TenantMismatch);
        }
        let role_owned = role.to_owned();
        let expires_at =
            check_time_window(&self.freshness, claims.iat, claims.nbf, claims.exp, now)?;
        let scopes = parse_scope_list(&claims.scopes)?;
        let replay_key = JtiReplayGuard::compute_key(
            &self.config.namespace,
            &claims.iss,
            claims.jti.as_deref(),
            &signing_digest,
            self.require_jti,
        )?;
        let subject_key =
            JtiReplayGuard::compute_subject_key(&self.config.namespace, &claims.iss, &claims.arn);
        self.replay
            .check_and_record(replay_key, subject_key, expires_at, now)?;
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
    /// Expected primary audience.
    pub audience: String,
    /// Allowed Google Cloud project numbers or Workload Identity Pool prefixes
    /// (`principal://` or `principalSet://`).
    pub allowed_principal_prefixes: BTreeSet<String>,
    /// Allowed JWS `typ` header values (case-insensitive, e.g. `JWT`).
    pub allowed_typs: BTreeSet<String>,
    /// TatarusGate tenant namespace.
    pub namespace: Namespace,
    /// Pinned issuer public keys.
    pub keys: PinnedKeySet,
}

#[derive(Deserialize)]
struct GcpStsClaims {
    iss: String,
    #[serde(deserialize_with = "deserialize_audience")]
    aud: Vec<String>,
    sub: String,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    jti: Option<String>,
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
    extra_audiences: BTreeSet<String>,
    require_jti: bool,
    replay: JtiReplayGuard,
    freshness: FreshnessPolicy,
}

impl GcpStsAdapter {
    /// Creates a Google Cloud STS adapter from `config`.
    #[must_use]
    pub fn new(config: GcpStsConfig) -> Self {
        Self {
            config,
            extra_audiences: BTreeSet::new(),
            require_jti: false,
            replay: JtiReplayGuard::new(MAX_REPLAY_ENTRIES),
            freshness: DEFAULT_FEDERATED_FRESHNESS,
        }
    }

    /// Replaces [`DEFAULT_FEDERATED_FRESHNESS`] with `freshness` for every
    /// credential this adapter judges. Meant to tighten the rule for a
    /// provider whose clock is known to be disciplined; the caps in
    /// [`FreshnessPolicy`] bound how far it can be loosened.
    #[must_use]
    pub const fn with_freshness(mut self, freshness: FreshnessPolicy) -> Self {
        self.freshness = freshness;
        self
    }

    /// The clock rule this adapter judges `iat`, `nbf` and `exp` by.
    #[must_use]
    pub const fn freshness(&self) -> &FreshnessPolicy {
        &self.freshness
    }

    /// Configures additional allowlisted companion audiences alongside `config.audience`.
    #[must_use]
    pub fn with_allowed_audiences(mut self, audiences: BTreeSet<String>) -> Self {
        self.extra_audiences = audiences;
        self
    }

    /// Sets the bounded replay guard entry capacity (clamped to [`MAX_REPLAY_ENTRIES`]).
    #[must_use]
    pub fn with_replay_capacity(mut self, max_entries: usize) -> Self {
        self.replay = JtiReplayGuard::new(max_entries.min(MAX_REPLAY_ENTRIES));
        self
    }

    /// Requires a valid `jti` claim on every credential when `require` is `true`.
    #[must_use]
    pub const fn with_require_jti(mut self, require: bool) -> Self {
        self.require_jti = require;
        self
    }

    /// Verifies a Google Cloud STS / Workload Identity token at `now` (always [`AuthFlow::TwoLegged`]).
    ///
    /// # Errors
    /// Fails closed on bad signature, unexpected `typ`, issuer/audience/pool-prefix mismatch,
    /// wrong flow, expiry, or replayed `jti`.
    pub fn verify(
        &self,
        compact: &str,
        expected_flow: AuthFlow,
        now: UnixMillis,
    ) -> Result<FederatedIdentity, FederationError> {
        if expected_flow != AuthFlow::TwoLegged {
            return Err(FederationError::FlowMismatch);
        }
        let (payload, verified_key_id, signing_digest) =
            verify_pinned_jws(compact, &self.config.keys, &self.config.allowed_typs)?;
        let claims: GcpStsClaims = parse_strict_json(&payload)?;
        if claims.iss != self.config.issuer {
            return Err(FederationError::IssuerMismatch);
        }
        check_audience(&claims.aud, &self.config.audience, &self.extra_audiences)?;
        if !is_clean_identifier(&claims.sub)
            || !self
                .config
                .allowed_principal_prefixes
                .iter()
                .any(|prefix| gcp_prefix_matches(&claims.sub, prefix))
        {
            return Err(FederationError::TenantMismatch);
        }
        if let Some(ref email) = claims.email
            && !is_clean_identifier(email)
        {
            return Err(FederationError::MissingClaim);
        }
        let expires_at =
            check_time_window(&self.freshness, claims.iat, claims.nbf, claims.exp, now)?;
        let scopes = parse_scope_list(&claims.scopes)?;
        let replay_key = JtiReplayGuard::compute_key(
            &self.config.namespace,
            &claims.iss,
            claims.jti.as_deref(),
            &signing_digest,
            self.require_jti,
        )?;
        let subject_key =
            JtiReplayGuard::compute_subject_key(&self.config.namespace, &claims.iss, &claims.sub);
        self.replay
            .check_and_record(replay_key, subject_key, expires_at, now)?;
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

/// Routes federation requests by explicit `(Namespace, ProviderKind)` (never guessing from
/// unverified claims and refusing silent overwrites) and produces an [`ExchangeBootstrap`]
/// bound to the target audience and tenant namespace.
#[derive(Debug, Default, Clone)]
pub struct FederationRouter {
    adapters: BTreeMap<(Namespace, ProviderKind), RegisteredAdapter>,
}

impl FederationRouter {
    /// Creates an empty router.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_unique(
        &mut self,
        namespace: Namespace,
        provider: ProviderKind,
        adapter: RegisteredAdapter,
    ) -> Result<(), FederationError> {
        let key = (namespace, provider);
        if self.adapters.contains_key(&key) {
            return Err(FederationError::DuplicateRegistration);
        }
        self.adapters.insert(key, adapter);
        Ok(())
    }

    /// Registers an [`EntraAdapter`] for its configured tenant namespace.
    ///
    /// # Errors
    /// Returns [`FederationError::DuplicateRegistration`] if an Entra adapter is
    /// already registered for the same tenant namespace.
    pub fn register_entra(&mut self, adapter: EntraAdapter) -> Result<(), FederationError> {
        let ns = adapter.config.namespace.clone();
        self.insert_unique(ns, ProviderKind::Entra, RegisteredAdapter::Entra(adapter))
    }

    /// Registers an [`OktaAdapter`] for its configured tenant namespace.
    ///
    /// # Errors
    /// Returns [`FederationError::DuplicateRegistration`] if an Okta adapter is
    /// already registered for the same tenant namespace.
    pub fn register_okta(&mut self, adapter: OktaAdapter) -> Result<(), FederationError> {
        let ns = adapter.config.namespace.clone();
        self.insert_unique(ns, ProviderKind::Okta, RegisteredAdapter::Okta(adapter))
    }

    /// Registers a [`KeycloakAdapter`] for its configured tenant namespace.
    ///
    /// # Errors
    /// Returns [`FederationError::DuplicateRegistration`] if a Keycloak adapter is
    /// already registered for the same tenant namespace.
    pub fn register_keycloak(&mut self, adapter: KeycloakAdapter) -> Result<(), FederationError> {
        let ns = adapter.config.namespace.clone();
        self.insert_unique(
            ns,
            ProviderKind::Keycloak,
            RegisteredAdapter::Keycloak(adapter),
        )
    }

    /// Registers an [`AwsStsAdapter`] for its configured tenant namespace.
    ///
    /// # Errors
    /// Returns [`FederationError::DuplicateRegistration`] if an AWS STS adapter is
    /// already registered for the same tenant namespace.
    pub fn register_aws_sts(&mut self, adapter: AwsStsAdapter) -> Result<(), FederationError> {
        let ns = adapter.config.namespace.clone();
        self.insert_unique(ns, ProviderKind::AwsSts, RegisteredAdapter::AwsSts(adapter))
    }

    /// Registers a [`GcpStsAdapter`] for its configured tenant namespace.
    ///
    /// # Errors
    /// Returns [`FederationError::DuplicateRegistration`] if a GCP STS adapter is
    /// already registered for the same tenant namespace.
    pub fn register_gcp_sts(&mut self, adapter: GcpStsAdapter) -> Result<(), FederationError> {
        let ns = adapter.config.namespace.clone();
        self.insert_unique(ns, ProviderKind::GcpSts, RegisteredAdapter::GcpSts(adapter))
    }

    /// Verifies `compact` through the adapter configured for `(expected_tenant, provider)`,
    /// checks tenant isolation against `expected_tenant`, and produces an [`ExchangeBootstrap`].
    ///
    /// # Errors
    /// Fails closed if `provider` is unconfigured, no adapter matches `expected_tenant`,
    /// or credential verification fails.
    pub fn bootstrap_exchange(
        &self,
        provider: ProviderKind,
        expected_flow: AuthFlow,
        expected_tenant: &Namespace,
        target_audience: ResourceUri,
        compact: &str,
        now: UnixMillis,
    ) -> Result<ExchangeBootstrap, FederationError> {
        let key = (expected_tenant.clone(), provider);
        let adapter = match self.adapters.get(&key) {
            Some(adapter) => adapter,
            None => {
                if self.adapters.keys().any(|(_, p)| *p == provider) {
                    return Err(FederationError::TenantMismatch);
                }
                return Err(FederationError::ProviderNotConfigured);
            }
        };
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

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: UnixMillis = UnixMillis(1_795_478_400_000);

    fn window(freshness: &FreshnessPolicy, iat: i64, exp: i64, now: UnixMillis) -> bool {
        check_time_window(freshness, iat, None, exp, now).is_ok()
    }

    /// The default rule is thirty seconds ahead and no leeway on expiry,
    /// judged to the millisecond: `iat` thirty whole seconds ahead of a clock
    /// anywhere inside its second is taken, thirty-one is not, and `exp` is
    /// the first millisecond refused.
    #[test]
    fn the_default_policy_is_thirty_seconds_ahead_and_no_expiry_leeway() {
        let policy = DEFAULT_FEDERATED_FRESHNESS;
        assert_eq!(policy.max_skew_ahead(), Duration::from_secs(30));
        assert_eq!(policy.expiry_leeway(), Duration::ZERO);
        let now_s = NOW.as_secs();
        for now in [
            NOW,
            NOW.plus(Duration::from_millis(1)),
            NOW.plus(Duration::from_millis(999)),
        ] {
            assert!(window(&policy, now_s + 29, now_s + 600, now), "{now:?}");
            assert!(window(&policy, now_s + 30, now_s + 600, now), "{now:?}");
            assert!(!window(&policy, now_s + 31, now_s + 600, now), "{now:?}");
        }
        let exp = now_s + 60;
        let at_exp = UnixMillis::from_secs(exp);
        assert!(window(
            &policy,
            now_s,
            exp,
            at_exp.minus(Duration::from_millis(1))
        ));
        assert!(!window(&policy, now_s, exp, at_exp));
        assert!(!window(
            &policy,
            now_s,
            exp,
            at_exp.plus(Duration::from_millis(1))
        ));
        assert_eq!(
            check_time_window(&policy, now_s, None, exp, NOW),
            Ok(at_exp)
        );
    }

    /// `nbf` follows the same skew as `iat`, and a zero or negative `nbf` is
    /// refused whatever the clock says.
    #[test]
    fn not_before_follows_the_same_skew_as_issued_at() {
        let policy = DEFAULT_FEDERATED_FRESHNESS;
        let now_s = NOW.as_secs();
        let exp = now_s + 600;
        assert!(check_time_window(&policy, now_s, Some(now_s + 30), exp, NOW).is_ok());
        assert_eq!(
            check_time_window(&policy, now_s, Some(now_s + 31), exp, NOW),
            Err(FederationError::TimeWindow)
        );
        assert_eq!(
            check_time_window(&policy, now_s, Some(0), exp, NOW),
            Err(FederationError::TimeWindow)
        );
        assert_eq!(
            check_time_window(&policy, now_s, Some(-1), exp, NOW),
            Err(FederationError::TimeWindow)
        );
    }

    /// A tightened policy moves the `iat` boundary and nothing else.
    #[test]
    fn a_tightened_policy_moves_the_boundary() {
        let strict = FreshnessPolicy::new(Duration::from_secs(5), Duration::ZERO).unwrap();
        let now_s = NOW.as_secs();
        assert!(window(&strict, now_s + 5, now_s + 600, NOW));
        assert!(!window(&strict, now_s + 6, now_s + 600, NOW));
        assert!(window(
            &DEFAULT_FEDERATED_FRESHNESS,
            now_s + 6,
            now_s + 600,
            NOW
        ));
        let exp = now_s + 60;
        let at_exp = UnixMillis::from_secs(exp);
        assert!(window(
            &strict,
            now_s,
            exp,
            at_exp.minus(Duration::from_millis(1))
        ));
        assert!(!window(&strict, now_s, exp, at_exp));
    }
}

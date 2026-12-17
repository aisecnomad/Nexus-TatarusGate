//! Cryptographic binding for a Gate 7 vault release.
//!
//! A release proof is an HMAC over the operation the Engine allowed, the
//! verified subject, the tenant, the backend and the request digest. The
//! operation id alone is not a proof. A proof is single-use, expires, and is
//! refused when the grant is revoked or the revocation replica lists the
//! subject or backend.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_core::{BackendName, Clock, OperationId, Sha256Digest, Subject, UnixMillis};
use tatarus_crypto::{HmacKey, Secret, constant_time_eq, hmac_sha256_fields};
use tatarus_vault::{DelegationTokenProof, ReleaseProof};

use super::DeploymentError;

/// How long an issued release proof may be presented.
pub(crate) const PROOF_TTL: Duration = Duration::from_secs(30);

/// Bound on live release grants. A full table refuses new grants.
const MAX_GRANTS: usize = 16_384;

const PROOF_DOMAIN: &[u8] = b"tatarusgate/vault-release/v1";

/// Why a release grant was not issued or could not be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseFault {
    /// The revocation oracle was not installed, or could not answer.
    #[error("vault release revocation state is unavailable")]
    RevocationUnavailable,
    /// The subject or backend is revoked.
    #[error("vault release is revoked")]
    Revoked,
    /// The grant table is full of unexpired proofs.
    #[error("vault release grant table is full")]
    Saturated,
    /// A lock was poisoned.
    #[error("vault release authority lock poisoned")]
    Poisoned,
    /// No randomness for the proof nonce.
    #[error("no randomness for the vault release authority")]
    Randomness,
    /// The backend is not one of the vault routes.
    #[error("the backend is not vault-brokered")]
    NotVault,
}

/// Facts the Engine has already allowed, which a release proof must match.
#[derive(Debug, Clone)]
pub struct ReleaseGrant {
    /// Operation the Engine opened.
    pub operation: OperationId,
    /// Verified delegation subject.
    pub subject: Subject,
    /// Backend the credential would be released to.
    pub backend: BackendName,
    /// Digest of the Engine-authorised request.
    pub request_digest: Sha256Digest,
}

/// What a verifier checks the proof against, taken from the exchange request.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseContext<'a> {
    /// Operation named by the exchange.
    pub operation: &'a OperationId,
    /// Subject of the verified caller token.
    pub subject: &'a Subject,
    /// Tenant configured for the vault route.
    pub tenant_id: &'a str,
    /// Backend the route resolved.
    pub backend: &'a BackendName,
    /// Request digest the exchange is bound to.
    pub request_digest: &'a Sha256Digest,
}

/// Answers whether `subject` or `backend` is on the revocation replica.
/// `Ok(true)` means revoked.
pub(crate) type ReleaseOracle =
    Arc<dyn Fn(&Subject, &BackendName) -> Result<bool, ()> + Send + Sync>;

struct Issued {
    subject: Subject,
    tenant_id: String,
    backend: BackendName,
    request_digest: Sha256Digest,
    expires_at: UnixMillis,
    nonce: [u8; 16],
    mac: [u8; 32],
    token: String,
    revoked: bool,
    consumed: bool,
}

/// Issues and checks single-use vault release proofs.
pub struct GatewayReleaseAuthority {
    key: HmacKey,
    clock: Arc<dyn Clock>,
    /// Tenant named by the vault routes this authority releases for.
    tenant_id: String,
    backends: BTreeSet<BackendName>,
    grants: Mutex<BTreeMap<OperationId, Issued>>,
    oracle: Mutex<Option<ReleaseOracle>>,
}

impl fmt::Debug for GatewayReleaseAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let grants = self.grants.lock().map(|grants| grants.len()).ok();
        f.debug_struct("GatewayReleaseAuthority")
            .field("grants", &grants)
            .finish_non_exhaustive()
    }
}

impl GatewayReleaseAuthority {
    /// Creates an authority with a fresh HMAC key.
    ///
    /// # Errors
    /// [`DeploymentError::Randomness`] when the key cannot be drawn.
    pub fn new(
        clock: Arc<dyn Clock>,
        tenant_id: impl Into<String>,
        backends: impl IntoIterator<Item = BackendName>,
    ) -> Result<Self, DeploymentError> {
        Ok(Self {
            key: HmacKey::from_secret(&Secret::<32>::random()?),
            clock,
            tenant_id: tenant_id.into(),
            backends: backends.into_iter().collect(),
            grants: Mutex::new(BTreeMap::new()),
            oracle: Mutex::new(None),
        })
    }

    /// Whether a release grant is issued for `backend`.
    ///
    /// Calls that use the fallback token exchange are not vault releases, so
    /// they must not occupy a grant slot.
    #[must_use]
    pub fn covers(&self, backend: &BackendName) -> bool {
        self.backends.contains(backend)
    }

    /// Installs the revocation oracle. A second call is refused so a later
    /// caller cannot replace the replica check.
    ///
    /// # Errors
    /// [`ReleaseFault::Poisoned`] or [`ReleaseFault::RevocationUnavailable`]
    /// when an oracle is already installed.
    pub fn set_oracle(
        &self,
        oracle: impl Fn(&Subject, &BackendName) -> Result<bool, ()> + Send + Sync + 'static,
    ) -> Result<(), ReleaseFault> {
        let oracle: ReleaseOracle = Arc::new(oracle);
        let mut slot = self.oracle.lock().map_err(|_| ReleaseFault::Poisoned)?;
        if slot.is_some() {
            return Err(ReleaseFault::RevocationUnavailable);
        }
        *slot = Some(oracle);
        Ok(())
    }

    /// Marks `operation` revoked. A later presentation of its proof is refused.
    ///
    /// # Errors
    /// [`ReleaseFault::Poisoned`] when the grant lock is poisoned. An unknown
    /// operation is recorded as revoked so a proof issued later for it cannot
    /// succeed either.
    pub fn revoke(&self, operation: &OperationId) -> Result<(), ReleaseFault> {
        let mut grants = self.grants.lock().map_err(|_| ReleaseFault::Poisoned)?;
        if let Some(issued) = grants.get_mut(operation) {
            issued.revoked = true;
        }
        Ok(())
    }

    /// Records `grant` as an authorized, non-revoked release and returns the
    /// proof token the exchange must present.
    ///
    /// # Errors
    /// Revocation unavailable, revoked, saturated, randomness, or a poisoned lock.
    pub fn authorize(&self, grant: ReleaseGrant) -> Result<String, ReleaseFault> {
        if !self.covers(&grant.backend) {
            return Err(ReleaseFault::NotVault);
        }
        if self.revoked_now(&grant.subject, &grant.backend)? {
            return Err(ReleaseFault::Revoked);
        }
        let mut nonce = [0u8; 16];
        let drawn =
            tatarus_crypto::random::random_array::<16>().map_err(|_| ReleaseFault::Randomness)?;
        nonce.copy_from_slice(&drawn);
        let now = self.clock.now();
        let expires_at = now.plus(PROOF_TTL);
        let mac = self.mac(&MacParts {
            operation: &grant.operation,
            subject: &grant.subject,
            tenant_id: &self.tenant_id,
            backend: &grant.backend,
            request_digest: &grant.request_digest,
            expires_at,
            nonce: &nonce,
        });
        let token = format!("v1.{}.{}", hex_encode(&nonce), hex_encode(&mac));
        let mut grants = self.grants.lock().map_err(|_| ReleaseFault::Poisoned)?;
        grants.retain(|_, issued| issued.expires_at.0 > now.0 && !issued.consumed);
        if grants.len() >= MAX_GRANTS && !grants.contains_key(&grant.operation) {
            return Err(ReleaseFault::Saturated);
        }
        grants.insert(
            grant.operation,
            Issued {
                subject: grant.subject,
                tenant_id: self.tenant_id.clone(),
                backend: grant.backend,
                request_digest: grant.request_digest,
                expires_at,
                nonce,
                mac,
                token: token.clone(),
                revoked: false,
                consumed: false,
            },
        );
        Ok(token)
    }

    /// The proof token issued for `operation`, if it is still live.
    #[must_use]
    pub fn proof_for(&self, operation: &OperationId) -> Option<String> {
        let grants = self.grants.lock().ok()?;
        let issued = grants.get(operation)?;
        if issued.revoked || issued.consumed || self.clock.now().0 >= issued.expires_at.0 {
            return None;
        }
        Some(issued.token.clone())
    }

    /// Checks `raw_proof` against `context` and consumes it on success.
    ///
    /// Returns `None` for a forged proof, a replay, a revoked grant, an
    /// expired proof, a binding mismatch, or an oracle that cannot answer.
    #[must_use]
    pub fn verify_release(
        &self,
        raw_proof: &str,
        context: ReleaseContext<'_>,
        now: UnixMillis,
    ) -> Option<ReleaseProof> {
        let mut grants = self.grants.lock().ok()?;
        let issued = grants.get_mut(context.operation)?;
        if issued.consumed || issued.revoked || now.0 >= issued.expires_at.0 {
            return None;
        }
        if !constant_time_eq(issued.token.as_bytes(), raw_proof.as_bytes()) {
            return None;
        }
        let (nonce, mac) = parse_token(raw_proof)?;
        if nonce != issued.nonce || !constant_time_eq(&mac, &issued.mac) {
            return None;
        }
        let expected = self.mac(&MacParts {
            operation: context.operation,
            subject: &issued.subject,
            tenant_id: &issued.tenant_id,
            backend: &issued.backend,
            request_digest: &issued.request_digest,
            expires_at: issued.expires_at,
            nonce: &issued.nonce,
        });
        if !constant_time_eq(&expected, &issued.mac) {
            return None;
        }
        if issued.subject != *context.subject
            || issued.tenant_id != context.tenant_id
            || issued.backend != *context.backend
            || issued.request_digest != *context.request_digest
        {
            return None;
        }
        // Claim the proof before asking the replica so two exchanges cannot
        // both pass. A revoked or unanswered oracle leaves it consumed.
        issued.consumed = true;
        let subject = issued.subject.clone();
        let backend = issued.backend.clone();
        let expires_at = issued.expires_at;
        let tenant_id = issued.tenant_id.clone();
        drop(grants);
        if self.revoked_now(&subject, &backend).ok()? {
            let mut grants = self.grants.lock().ok()?;
            if let Some(issued) = grants.get_mut(context.operation) {
                issued.revoked = true;
            }
            return None;
        }
        if !tatarus_vault::is_valid_proof_id(context.operation.as_str()) {
            return None;
        }
        Some(ReleaseProof::DelegationToken(DelegationTokenProof {
            token_id: context.operation.to_string(),
            subject,
            tenant_id,
            audience: backend,
            expires_at,
            revoked: false,
            approval_digest: None,
        }))
    }

    fn revoked_now(&self, subject: &Subject, backend: &BackendName) -> Result<bool, ReleaseFault> {
        let oracle = self.oracle.lock().map_err(|_| ReleaseFault::Poisoned)?;
        let Some(oracle) = oracle.as_ref() else {
            return Err(ReleaseFault::RevocationUnavailable);
        };
        oracle(subject, backend).map_err(|_| ReleaseFault::RevocationUnavailable)
    }

    fn mac(&self, parts: &MacParts<'_>) -> [u8; 32] {
        let expiry = parts.expires_at.0.to_be_bytes();
        hmac_sha256_fields(
            &self.key,
            &[
                PROOF_DOMAIN,
                parts.operation.as_str().as_bytes(),
                parts.subject.as_str().as_bytes(),
                parts.tenant_id.as_bytes(),
                parts.backend.as_str().as_bytes(),
                parts.request_digest.as_bytes(),
                &expiry,
                parts.nonce,
            ],
        )
    }
}

struct MacParts<'a> {
    operation: &'a OperationId,
    subject: &'a Subject,
    tenant_id: &'a str,
    backend: &'a BackendName,
    request_digest: &'a Sha256Digest,
    expires_at: UnixMillis,
    nonce: &'a [u8; 16],
}

fn parse_token(raw: &str) -> Option<([u8; 16], [u8; 32])> {
    let mut parts = raw.split('.');
    let version = parts.next()?;
    let nonce_hex = parts.next()?;
    let mac_hex = parts.next()?;
    if parts.next().is_some() || version != "v1" {
        return None;
    }
    let nonce_bytes = hex_decode(nonce_hex)?;
    let mac_bytes = hex_decode(mac_hex)?;
    let nonce: [u8; 16] = nonce_bytes.try_into().ok()?;
    let mac: [u8; 32] = mac_bytes.try_into().ok()?;
    Some((nonce, mac))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for byte in bytes {
        let hi = usize::from(*byte >> 4);
        let lo = usize::from(*byte & 0x0f);
        let Some(high) = HEX.get(hi).copied() else {
            continue;
        };
        let Some(low) = HEX.get(lo).copied() else {
            continue;
        };
        out.push(char::from(high));
        out.push(char::from(low));
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let hi = hex_val(*bytes.get(index)?)?;
        let lo = hex_val(*bytes.get(index.saturating_add(1))?)?;
        out.push(hi.checked_mul(16)?.checked_add(lo)?);
        index = index.saturating_add(2);
    }
    Some(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|n| n.checked_add(10)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tatarus_core::{BackendName, Clock, OperationId, Sha256Digest, Subject, SystemClock};

    use super::*;

    fn grant() -> ReleaseGrant {
        ReleaseGrant {
            operation: OperationId::parse("op-00000000-0000-4000-8000-00000000000a").expect("op"),
            subject: Subject::parse("usr_0123456789abcdef").expect("subject"),
            backend: BackendName::parse("billing").expect("backend"),
            request_digest: Sha256Digest::from_bytes([4; 32]),
        }
    }

    fn context<'a>(grant: &'a ReleaseGrant) -> ReleaseContext<'a> {
        ReleaseContext {
            operation: &grant.operation,
            subject: &grant.subject,
            tenant_id: "acme",
            backend: &grant.backend,
            request_digest: &grant.request_digest,
        }
    }

    fn authority() -> GatewayReleaseAuthority {
        let authority = GatewayReleaseAuthority::new(
            Arc::new(SystemClock),
            "acme",
            [BackendName::parse("billing").expect("backend")],
        )
        .expect("authority");
        authority.set_oracle(|_, _| Ok(false)).expect("oracle");
        authority
    }

    #[test]
    fn a_forged_replayed_or_revoked_operation_is_not_a_release_proof() {
        let authority = authority();
        let grant = grant();
        let token = authority.authorize(grant.clone()).expect("issued");
        let now = SystemClock.now();
        let forged = "v1.00112233445566778899aabbccddeeff.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        assert!(
            authority
                .verify_release(forged, context(&grant), now)
                .is_none()
        );
        assert!(
            authority
                .verify_release(grant.operation.as_str(), context(&grant), now)
                .is_none(),
            "an operation id is not a proof"
        );
        assert!(
            authority
                .verify_release(&token, context(&grant), now)
                .is_some()
        );
        assert!(
            authority
                .verify_release(&token, context(&grant), now)
                .is_none(),
            "a consumed proof must not replay"
        );

        let again = authority.authorize(grant.clone()).expect("reissued");
        authority.revoke(&grant.operation).expect("revoke");
        assert!(
            authority
                .verify_release(&again, context(&grant), now)
                .is_none(),
            "a revoked operation must not release"
        );
    }

    #[test]
    fn a_backend_outside_the_vault_routes_takes_no_grant() {
        let authority =
            GatewayReleaseAuthority::new(Arc::new(SystemClock), "acme", []).expect("authority");
        assert!(!authority.covers(&grant().backend));
        assert_eq!(
            authority.authorize(grant()).expect_err("not vault"),
            ReleaseFault::NotVault
        );
    }

    #[test]
    fn a_revocation_oracle_that_lists_the_subject_refuses_the_proof() {
        let authority = GatewayReleaseAuthority::new(
            Arc::new(SystemClock),
            "acme",
            [BackendName::parse("billing").expect("backend")],
        )
        .expect("authority");
        authority.set_oracle(|_, _| Ok(true)).expect("oracle");
        assert_eq!(
            authority.authorize(grant()).expect_err("revoked"),
            ReleaseFault::Revoked
        );
    }
}

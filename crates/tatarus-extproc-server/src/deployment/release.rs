//! Cryptographic binding for a Gate 7 vault release.
//!
//! A release proof is an HMAC over the operation the Engine allowed, the
//! verified subject, the tenant, the backend and the request digest. The
//! operation id alone is not a proof. A proof is single-use, expires, and is
//! checked against the same authenticated selectors at admission and again
//! after WAL quorum. A local operation cancellation remains effective through
//! the longest possible call window. Durable selector revocations belong to
//! the replica. The grant lock is never held while consulting that replica.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_core::{BackendName, Clock, OperationId, Reason, Sha256Digest, Subject, UnixMillis};
use tatarus_crypto::{HmacKey, Secret, constant_time_eq, hmac_sha256_fields};
use tatarus_dispatch_record::MAX_CALL_WINDOW_CEILING;
use tatarus_pep::PortFailure;
use tatarus_revocation_state::revocation::Selector;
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
    /// A selector or the operation itself is revoked.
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
    /// The proof's lifetime has ended.
    #[error("vault release proof has expired")]
    Expired,
    /// The proof was already presented.
    #[error("vault release proof was already used")]
    Consumed,
    /// The proof does not match a live grant.
    #[error("vault release proof does not match a grant")]
    Unbound,
}

/// The admission reason for a grant that was not issued.
///
/// A revoked subject is a permanent refusal. An outage, a full table, a
/// poisoned lock, or a failure to draw a nonce is retryable.
#[must_use]
pub(crate) fn admission_reason(fault: ReleaseFault) -> Reason {
    match fault {
        ReleaseFault::Revoked => Reason::Revoked,
        ReleaseFault::RevocationUnavailable
        | ReleaseFault::Saturated
        | ReleaseFault::Poisoned
        | ReleaseFault::Randomness => Reason::DependencyUnavailable,
        ReleaseFault::NotVault
        | ReleaseFault::Expired
        | ReleaseFault::Consumed
        | ReleaseFault::Unbound => Reason::PolicyError,
    }
}

/// The exchange failure for a proof that was not released.
///
/// A revoked subject is a refusal (`Malformed`, which the exchange reports as
/// 403). An expired proof is a deadline. A used proof, a revocation outage, a
/// poisoned lock, a full table, or a missing nonce is unavailable.
#[must_use]
pub(crate) fn exchange_failure(fault: ReleaseFault) -> PortFailure {
    match fault {
        ReleaseFault::Revoked | ReleaseFault::NotVault | ReleaseFault::Unbound => {
            PortFailure::Malformed
        }
        ReleaseFault::Expired => PortFailure::DeadlineExceeded,
        ReleaseFault::Consumed
        | ReleaseFault::RevocationUnavailable
        | ReleaseFault::Saturated
        | ReleaseFault::Poisoned
        | ReleaseFault::Randomness => PortFailure::Unavailable,
    }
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

/// Immutable facts retained by the issuing authority, never taken from a
/// downstream request or reconstructed from a renewed token's issue time.
pub(super) struct ReleaseScope {
    pub selectors: Vec<Selector>,
    pub tree_started: Option<u64>,
}

type ReleaseOracle =
    Arc<dyn Fn(&Subject, &BackendName, Option<&ReleaseScope>) -> Result<bool, ()> + Send + Sync>;

struct Issued {
    scope: Option<Arc<ReleaseScope>>,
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
    grants: Mutex<GrantState>,
    oracle: Mutex<Option<ReleaseOracle>>,
}

struct GrantState {
    live: BTreeMap<OperationId, Issued>,
    /// Explicit local cancellations, including those preceding issuance.
    /// Never drop a live cancellation to make room for another operation.
    revoked: BTreeMap<OperationId, UnixMillis>,
}

impl fmt::Debug for GatewayReleaseAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let grants = self.grants.lock().map(|grants| grants.live.len()).ok();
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
            grants: Mutex::new(GrantState {
                live: BTreeMap::new(),
                revoked: BTreeMap::new(),
            }),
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

    /// Tenant scope bound to this release authority.
    #[must_use]
    pub(crate) fn tenant_id(&self) -> &str {
        &self.tenant_id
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
        self.install_oracle(Arc::new(move |subject, backend, _| {
            oracle(subject, backend)
        }))
    }

    /// A deployed gateway must supply all authenticated call facts. A caller
    /// using the standalone grant API cannot bypass that requirement.
    pub(super) fn set_call_oracle(
        &self,
        oracle: impl Fn(&ReleaseScope) -> Result<bool, ()> + Send + Sync + 'static,
    ) -> Result<(), ReleaseFault> {
        self.install_oracle(Arc::new(move |_, _, scope| oracle(scope.ok_or(())?)))
    }

    fn install_oracle(&self, oracle: ReleaseOracle) -> Result<(), ReleaseFault> {
        let mut slot = self.oracle.lock().map_err(|_| ReleaseFault::Poisoned)?;
        if slot.is_some() {
            return Err(ReleaseFault::RevocationUnavailable);
        }
        *slot = Some(oracle);
        Ok(())
    }

    /// Marks `operation` revoked. A later presentation of its proof is refused.
    ///
    /// The cancellation covers even an unknown operation for the maximum
    /// dispatch window, longer than the proof lifetime. Operation IDs are
    /// unique per call. Long-lived kills must be published to the replica.
    ///
    /// # Errors
    /// [`ReleaseFault::Poisoned`] when the grant lock is poisoned.
    /// [`ReleaseFault::Saturated`] when the tombstone set is full and this
    /// operation is not already recorded.
    pub fn revoke(&self, operation: &OperationId) -> Result<(), ReleaseFault> {
        let mut grants = self.grants.lock().map_err(|_| ReleaseFault::Poisoned)?;
        if let Some(issued) = grants.live.get_mut(operation) {
            issued.revoked = true;
        }
        let now = self.clock.now();
        grants.revoked.retain(|_, until| *until > now);
        if grants.revoked.len() >= MAX_GRANTS && !grants.revoked.contains_key(operation) {
            return Err(ReleaseFault::Saturated);
        }
        grants
            .revoked
            .insert(operation.clone(), now.plus(MAX_CALL_WINDOW_CEILING));
        Ok(())
    }

    /// Removes an unconsumed live grant for `operation` when an allowed call
    /// settles without completing its vault exchange, immediately invalidating
    /// its proof and freeing the live slot without consuming a tombstone slot.
    pub fn cancel_live(&self, operation: &OperationId) {
        if let Ok(mut grants) = self.grants.lock() {
            grants.live.remove(operation);
        }
    }

    /// Records a grant for a standalone authority with a caller-supplied
    /// oracle. A deployed gateway requires the full authenticated call scope
    /// and rejects a grant issued through this unscoped entry point.
    ///
    /// # Errors
    /// Revocation unavailable, revoked, saturated, randomness, or a poisoned lock.
    pub fn authorize(&self, grant: ReleaseGrant) -> Result<String, ReleaseFault> {
        self.issue(grant, None)
    }

    pub(super) fn authorize_call(
        &self,
        grant: ReleaseGrant,
        scope: ReleaseScope,
    ) -> Result<String, ReleaseFault> {
        self.issue(grant, Some(Arc::new(scope)))
    }

    fn issue(
        &self,
        grant: ReleaseGrant,
        scope: Option<Arc<ReleaseScope>>,
    ) -> Result<String, ReleaseFault> {
        if !self.covers(&grant.backend) {
            return Err(ReleaseFault::NotVault);
        }
        if self.tombstoned(&grant.operation)? {
            return Err(ReleaseFault::Revoked);
        }
        if self.revoked_now(&grant.subject, &grant.backend, scope.as_deref())? {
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
        if grants
            .revoked
            .get(&grant.operation)
            .is_some_and(|until| *until > now)
        {
            return Err(ReleaseFault::Revoked);
        }
        grants
            .live
            .retain(|_, issued| issued.expires_at.0 > now.0 && !issued.consumed);
        if grants.live.len() >= MAX_GRANTS && !grants.live.contains_key(&grant.operation) {
            return Err(ReleaseFault::Saturated);
        }
        grants.live.insert(
            grant.operation,
            Issued {
                scope,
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

    /// The live proof token for `operation`, or why it cannot be presented.
    ///
    /// # Errors
    /// A missing, revoked, expired, consumed, or unreadable grant.
    pub fn proof_status(
        &self,
        operation: &OperationId,
        now: UnixMillis,
    ) -> Result<String, ReleaseFault> {
        let grants = self.grants.lock().map_err(|_| ReleaseFault::Poisoned)?;
        if grants
            .revoked
            .get(operation)
            .is_some_and(|until| *until > now)
        {
            return Err(ReleaseFault::Revoked);
        }
        let Some(issued) = grants.live.get(operation) else {
            return Err(ReleaseFault::Unbound);
        };
        if issued.revoked {
            return Err(ReleaseFault::Revoked);
        }
        if issued.consumed {
            return Err(ReleaseFault::Consumed);
        }
        if now.0 >= issued.expires_at.0 {
            return Err(ReleaseFault::Expired);
        }
        Ok(issued.token.clone())
    }

    /// Checks `raw_proof` against `context` and consumes it on success.
    ///
    /// # Errors
    /// A forged proof, a replay, a revoked or expired grant, a binding
    /// mismatch, a poisoned lock, or an oracle that cannot answer.
    pub fn verify_release(
        &self,
        raw_proof: &str,
        context: ReleaseContext<'_>,
        now: UnixMillis,
    ) -> Result<ReleaseProof, ReleaseFault> {
        let mut grants = self.grants.lock().map_err(|_| ReleaseFault::Poisoned)?;
        if grants
            .revoked
            .get(context.operation)
            .is_some_and(|until| *until > now)
        {
            return Err(ReleaseFault::Revoked);
        }
        let Some(issued) = grants.live.get_mut(context.operation) else {
            return Err(ReleaseFault::Unbound);
        };
        if issued.revoked {
            return Err(ReleaseFault::Revoked);
        }
        if issued.consumed {
            return Err(ReleaseFault::Consumed);
        }
        if now.0 >= issued.expires_at.0 {
            return Err(ReleaseFault::Expired);
        }
        if !constant_time_eq(issued.token.as_bytes(), raw_proof.as_bytes()) {
            return Err(ReleaseFault::Unbound);
        }
        let Some((nonce, mac)) = parse_token(raw_proof) else {
            return Err(ReleaseFault::Unbound);
        };
        if nonce != issued.nonce || !constant_time_eq(&mac, &issued.mac) {
            return Err(ReleaseFault::Unbound);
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
            return Err(ReleaseFault::Unbound);
        }
        if issued.subject != *context.subject
            || issued.tenant_id != context.tenant_id
            || issued.backend != *context.backend
            || issued.request_digest != *context.request_digest
        {
            return Err(ReleaseFault::Unbound);
        }
        // Claim the proof before asking the replica so two exchanges cannot
        // both pass. A revoked or unanswered oracle leaves it consumed.
        issued.consumed = true;
        let subject = issued.subject.clone();
        let backend = issued.backend.clone();
        let expires_at = issued.expires_at;
        let tenant_id = issued.tenant_id.clone();
        let scope = issued.scope.clone();
        drop(grants);
        // Replica kills already have their own retention and the acknowledged
        // intent and proof are spent. Do not allocate permanent local entries.
        if self.revoked_now(&subject, &backend, scope.as_deref())?
            || self.tombstoned(context.operation)?
        {
            return Err(ReleaseFault::Revoked);
        }
        if self.clock.now() >= expires_at {
            return Err(ReleaseFault::Expired);
        }
        if !tatarus_vault::is_valid_proof_id(context.operation.as_str()) {
            return Err(ReleaseFault::Unbound);
        }
        Ok(ReleaseProof::DelegationToken(DelegationTokenProof {
            token_id: context.operation.to_string(),
            subject,
            tenant_id,
            audience: backend,
            expires_at,
            revoked: false,
            approval_digest: None,
        }))
    }

    fn tombstoned(&self, operation: &OperationId) -> Result<bool, ReleaseFault> {
        let grants = self.grants.lock().map_err(|_| ReleaseFault::Poisoned)?;
        Ok(grants
            .revoked
            .get(operation)
            .is_some_and(|until| *until > self.clock.now()))
    }

    fn revoked_now(
        &self,
        subject: &Subject,
        backend: &BackendName,
        scope: Option<&ReleaseScope>,
    ) -> Result<bool, ReleaseFault> {
        let oracle = {
            let guard = self.oracle.lock().map_err(|_| ReleaseFault::Poisoned)?;
            guard.clone().ok_or(ReleaseFault::RevocationUnavailable)?
        };
        oracle(subject, backend, scope).map_err(|_| ReleaseFault::RevocationUnavailable)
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

    use tatarus_core::{
        BackendName, Clock, OperationId, Reason, Sha256Digest, Subject, SystemClock,
    };
    use tatarus_pep::PortFailure;

    use super::*;

    use tatarus_revocation_state::revocation::{Authority, Kill, Kind, Replica};
    use tatarus_revocation_state::signing_key_from_seed;

    const HEARTBEAT: u64 = 1_796_309_511_000;

    fn scope(tree_started: Option<u64>) -> ReleaseScope {
        let selectors = [
            (Kind::Workload, "spiffe://acme.example/ns/team/sa/agent"),
            (Kind::Instance, "pod-engineering"),
            (
                Kind::Transaction,
                "del-00000000-0000-4000-8000-000000000001",
            ),
            (Kind::User, "usr_0123456789abcdef"),
            (Kind::LogicalAgent, "finance-agent"),
            (Kind::Backend, "billing"),
            (Kind::Tool, "billing/invoice.read"),
        ]
        .into_iter()
        .map(|(kind, value)| Selector {
            tenant: "acme".into(),
            kind,
            value: value.into(),
        })
        .collect();
        ReleaseScope {
            selectors,
            tree_started,
        }
    }

    struct Fixture {
        authority: GatewayReleaseAuthority,
        writer: Authority,
        replica: Arc<Mutex<Replica>>,
        _dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let journal = dir.path().join("kills");
            Authority::initialize(&journal).unwrap();
            let entry = || signing_key_from_seed(&[47; 32]).unwrap();
            let freshness = || signing_key_from_seed(&[83; 32]).unwrap();
            let writer = Authority::open(&journal, "cluster-a", entry(), freshness()).unwrap();
            let mut replica =
                Replica::new("cluster-a", entry().public_key(), freshness().public_key()).unwrap();
            replica
                .apply_heartbeat(
                    &writer.heartbeat(HEARTBEAT).unwrap(),
                    HEARTBEAT,
                    std::time::Instant::now(),
                )
                .unwrap();
            let replica = Arc::new(Mutex::new(replica));
            let authority =
                GatewayReleaseAuthority::new(Arc::new(SystemClock), "acme", [grant().backend])
                    .unwrap();
            crate::deployment::arm_release_oracle(&authority, &replica, "acme").unwrap();
            Self {
                authority,
                writer,
                replica,
                _dir: dir,
            }
        }

        fn publish(&mut self, kill: Kill) {
            let record = self.writer.kill(kill).unwrap();
            let mut replica = self.replica.lock().unwrap();
            replica.apply_entry(&record).unwrap();
            let next = HEARTBEAT + 1;
            replica
                .apply_heartbeat(
                    &self.writer.heartbeat(next).unwrap(),
                    next,
                    std::time::Instant::now(),
                )
                .unwrap();
        }
    }

    #[test]
    fn every_selector_is_rechecked_after_the_grant_and_before_vault_release() {
        for selector in scope(None).selectors {
            let mut fixture = Fixture::new();
            let proof = fixture
                .authority
                .authorize_call(grant(), scope(None))
                .unwrap();
            let kind = selector.kind;
            fixture.publish(Kill::operator(selector, "operator-1", "drill"));
            assert_eq!(
                fixture
                    .authority
                    .verify_release(&proof, context(&grant()), SystemClock.now())
                    .unwrap_err(),
                ReleaseFault::Revoked,
                "{kind:?}"
            );
            // A replica refusal spends the proof without occupying a local
            // cancellation slot for the lifetime of the gateway.
            assert!(fixture.authority.grants.lock().unwrap().revoked.is_empty());
        }
    }

    #[test]
    fn a_cutoff_uses_only_the_verified_root_session_time() {
        for start in [None, Some(HEARTBEAT - 1), Some(HEARTBEAT)] {
            let mut fixture = Fixture::new();
            let proof = fixture
                .authority
                .authorize_call(grant(), scope(start))
                .unwrap();
            fixture.publish(Kill::session_cutoff(
                "acme",
                "usr_0123456789abcdef",
                "idp:okta",
                "idp_session_revoked",
                HEARTBEAT - 1,
            ));
            let result =
                fixture
                    .authority
                    .verify_release(&proof, context(&grant()), SystemClock.now());
            if start == Some(HEARTBEAT) {
                result.expect("session established after cutoff");
            } else {
                assert_eq!(result.unwrap_err(), ReleaseFault::Revoked);
            }
        }
    }

    #[test]
    fn a_release_requires_a_complete_scope_and_a_current_heartbeat() {
        let mut fixture = Fixture::new();
        let mut incomplete = scope(None);
        incomplete.selectors.pop();
        assert_eq!(
            fixture
                .authority
                .authorize_call(grant(), incomplete)
                .unwrap_err(),
            ReleaseFault::RevocationUnavailable
        );
        assert_eq!(
            fixture.authority.authorize(grant()).unwrap_err(),
            ReleaseFault::RevocationUnavailable
        );
        let proof = fixture
            .authority
            .authorize_call(grant(), scope(Some(HEARTBEAT - 1)))
            .unwrap();
        // A new signed head with no corresponding heartbeat invalidates the
        // previous clearance, even though this unrelated kill does not match.
        let record = fixture
            .writer
            .kill(Kill::operator(
                Selector {
                    tenant: "acme".into(),
                    kind: Kind::Backend,
                    value: "other".into(),
                },
                "operator-1",
                "drill",
            ))
            .unwrap();
        fixture
            .replica
            .lock()
            .unwrap()
            .apply_entry(&record)
            .unwrap();
        assert_eq!(
            fixture
                .authority
                .verify_release(&proof, context(&grant()), SystemClock.now())
                .unwrap_err(),
            ReleaseFault::RevocationUnavailable
        );
    }

    #[test]
    fn local_cancellations_are_reclaimed_after_the_maximum_call_window() {
        let clock = Arc::new(tatarus_core::ManualClock::new(SystemClock.now()));
        let authority =
            GatewayReleaseAuthority::new(clock.clone(), "acme", [grant().backend]).unwrap();
        let before = grant().operation;
        authority.revoke(&before).unwrap();
        clock.advance(MAX_CALL_WINDOW_CEILING);
        let next = OperationId::parse("op-00000000-0000-4000-8000-00000000000b").unwrap();
        authority.revoke(&next).unwrap();
        let state = authority.grants.lock().unwrap();
        assert_eq!(state.revoked.len(), 1);
        assert!(state.revoked.contains_key(&next));
    }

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
        assert_eq!(
            authority
                .verify_release(forged, context(&grant), now)
                .expect_err("forged"),
            ReleaseFault::Unbound
        );
        assert_eq!(
            authority
                .verify_release(grant.operation.as_str(), context(&grant), now)
                .expect_err("operation id"),
            ReleaseFault::Unbound,
            "an operation id is not a proof"
        );
        assert!(
            authority
                .verify_release(&token, context(&grant), now)
                .is_ok()
        );
        assert_eq!(
            authority
                .verify_release(&token, context(&grant), now)
                .expect_err("replay"),
            ReleaseFault::Consumed,
            "a consumed proof must not replay"
        );

        let again = authority.authorize(grant.clone()).expect("reissued");
        authority.revoke(&grant.operation).expect("revoke");
        assert_eq!(
            authority
                .verify_release(&again, context(&grant), now)
                .expect_err("revoked"),
            ReleaseFault::Revoked,
            "a revoked operation must not release"
        );
        assert_eq!(
            authority.authorize(grant).expect_err("reauthorized"),
            ReleaseFault::Revoked,
            "authorize must not clear a revocation"
        );
    }

    #[test]
    fn revoking_an_unknown_operation_blocks_a_later_grant() {
        let authority = authority();
        let grant = grant();
        authority.revoke(&grant.operation).expect("tombstone");
        assert_eq!(
            authority.authorize(grant).expect_err("tombstoned"),
            ReleaseFault::Revoked
        );
    }

    #[test]
    fn an_expired_proof_is_not_a_malformed_refusal() {
        let clock = Arc::new(tatarus_core::ManualClock::new(SystemClock.now()));
        let authority = GatewayReleaseAuthority::new(
            clock.clone(),
            "acme",
            [BackendName::parse("billing").expect("backend")],
        )
        .expect("authority");
        authority.set_oracle(|_, _| Ok(false)).expect("oracle");
        let grant = grant();
        authority.authorize(grant.clone()).expect("issued");
        clock.advance(PROOF_TTL + std::time::Duration::from_secs(1));
        let now = clock.now();
        assert_eq!(
            authority
                .proof_status(&grant.operation, now)
                .expect_err("expired"),
            ReleaseFault::Expired
        );
        assert_eq!(
            exchange_failure(ReleaseFault::Expired),
            PortFailure::DeadlineExceeded
        );
    }

    #[test]
    fn each_release_fault_maps_to_one_admission_and_exchange_class() {
        let cases = [
            (
                ReleaseFault::Revoked,
                Reason::Revoked,
                PortFailure::Malformed,
            ),
            (
                ReleaseFault::RevocationUnavailable,
                Reason::DependencyUnavailable,
                PortFailure::Unavailable,
            ),
            (
                ReleaseFault::Saturated,
                Reason::DependencyUnavailable,
                PortFailure::Unavailable,
            ),
            (
                ReleaseFault::Poisoned,
                Reason::DependencyUnavailable,
                PortFailure::Unavailable,
            ),
            (
                ReleaseFault::Randomness,
                Reason::DependencyUnavailable,
                PortFailure::Unavailable,
            ),
            (
                ReleaseFault::NotVault,
                Reason::PolicyError,
                PortFailure::Malformed,
            ),
            (
                ReleaseFault::Expired,
                Reason::PolicyError,
                PortFailure::DeadlineExceeded,
            ),
            (
                ReleaseFault::Consumed,
                Reason::PolicyError,
                PortFailure::Unavailable,
            ),
            (
                ReleaseFault::Unbound,
                Reason::PolicyError,
                PortFailure::Malformed,
            ),
        ];
        for (fault, reason, failure) in cases {
            assert_eq!(admission_reason(fault), reason, "{fault:?}");
            assert_eq!(exchange_failure(fault), failure, "{fault:?}");
        }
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

    #[test]
    fn verify_release_rechecks_tombstone_inserted_during_oracle_call() {
        let clock = Arc::new(tatarus_core::ManualClock::new(SystemClock.now()));
        let authority = Arc::new(
            GatewayReleaseAuthority::new(clock.clone(), "acme", [grant().backend]).unwrap(),
        );
        let auth_in_oracle = Arc::clone(&authority);
        let op = grant().operation;
        let oracle_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_in_oracle = Arc::clone(&oracle_calls);
        authority
            .set_oracle(move |_, _| {
                // On the second oracle invocation (inside `verify_release`),
                // insert a local tombstone while the grant lock is released.
                if calls_in_oracle.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                    auth_in_oracle.revoke(&op).unwrap();
                }
                Ok(false)
            })
            .unwrap();
        let g = grant();
        let token = authority.authorize(g.clone()).unwrap();
        assert_eq!(
            authority
                .verify_release(&token, context(&g), clock.now())
                .unwrap_err(),
            ReleaseFault::Revoked,
            "tombstone inserted while oracle runs must block release"
        );
    }

    #[test]
    fn tombstone_table_enforces_max_grants_cap_and_allows_idempotent_re_revoke() {
        let clock = Arc::new(tatarus_core::ManualClock::new(SystemClock.now()));
        let authority =
            GatewayReleaseAuthority::new(clock.clone(), "acme", [grant().backend]).unwrap();
        let mut first_op = None;
        for i in 0..MAX_GRANTS {
            let op = OperationId::parse(&format!("op-00000000-0000-4000-8000-{i:012x}")).unwrap();
            if first_op.is_none() {
                first_op = Some(op.clone());
            }
            authority.revoke(&op).unwrap();
        }
        // Re-revoking an already-tombstoned operation succeeds.
        authority.revoke(first_op.as_ref().unwrap()).unwrap();
        // A distinct (MAX_GRANTS + 1)-th operation fails closed with Saturated.
        let overflow =
            OperationId::parse(&format!("op-00000000-0000-4000-8000-{MAX_GRANTS:012x}")).unwrap();
        assert_eq!(authority.revoke(&overflow), Err(ReleaseFault::Saturated));
    }
}

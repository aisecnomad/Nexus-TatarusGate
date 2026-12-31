//! Explicit bounded task grants (`#238`, `RC-4`).
//!
//! Policy alone constrains what an agent identity *may* do across a
//! deployment; it cannot express what a user asked the agent to do *in this
//! specific task*. A confusable-destination attack—where a hijacked model
//! chooses another recipient that appeared in a trusted document and passes
//! every classifier—bypasses provenance-only zones because the identity holds
//! permission for the tool.
//!
//! A [`TaskGrant`] closes that gap with a cryptographically signed, bounded
//! grant from a trusted workflow:
//!
//! - Exact delegation tree (`txn`), tenant, and originating `subject`.
//! - Explicit non-empty allowlists of `backends`, `tools`, and canonical
//!   `audiences`.
//! - Exact `pinned_arguments` (canonical JSON values, such as
//!   `order_id = "184"` or `destination = "original_payment_method"`). Any
//!   call whose arguments deviate from a pinned binding is deterministically
//!   denied.
//! - Optional cumulative integer [`AmountCap`] summed across all calls in the
//!   task so splitting a transfer across multiple calls cannot exceed the
//!   task ceiling.
//! - Hard call-count ceiling (`max_calls`) and expiry (`expires_at`).
//! - Strict monotonic narrowing ([`TaskGrant::can_narrow_to`]): a delegated
//!   child grant can only restrict a parent grant, never widen it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tatarus_canon::{Limits as CanonLimits, Object, Value};
use tatarus_core::{
    BackendName, KeyId, ResourceUri, Sha256Digest, Subject, ToolName, Txn, UnixMillis,
};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{PublicKey, Signer, sha256};

/// DSSE payload type for a signed task grant (`#238`).
pub const TASK_GRANT_PAYLOAD_TYPE: &str = "application/vnd.tatarus.task-grant.v1+json";

/// Maximum number of pinned argument bindings in a single [`TaskGrant`].
pub const MAX_PINNED_ARGUMENTS: usize = 64;

/// Maximum number of backends, tools, or audiences in a single [`TaskGrant`].
pub const MAX_ALLOWLIST_ENTRIES: usize = 64;

/// Maximum length of a grant identifier or tenant identifier in bytes.
pub const MAX_ID_BYTES: usize = 128;

/// Maximum number of active task grants retained in one [`TaskGrantTracker`].
pub const MAX_TRACKED_GRANTS: usize = 65_536;

/// Cumulative integer ceiling over one named tool argument across a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmountCap {
    /// Exact argument key in the canonical tool-call object (for example
    /// `"amount_cents"`).
    pub argument: String,
    /// Maximum cumulative integer sum permitted across all calls under this
    /// grant (strictly positive; must fit in safe JSON integer range).
    pub max_total: i64,
}

/// Explicit bounded task grant issued by a trusted workflow (`#238`).
#[derive(Debug, Clone, PartialEq)]
pub struct TaskGrant {
    /// Unique identifier for this grant.
    pub grant_id: String,
    /// Tenant the grant belongs to.
    pub tenant_id: String,
    /// Delegation tree (`txn`) bound to this grant.
    pub txn: Txn,
    /// Originating principal (`sub`) bound to this grant.
    pub subject: Subject,
    /// Backends the task may call (must be non-empty).
    pub allowed_backends: BTreeSet<BackendName>,
    /// Tools the task may invoke (must be non-empty).
    pub allowed_tools: BTreeSet<ToolName>,
    /// Canonical destination audience URIs the task may target (must be non-empty).
    pub allowed_audiences: BTreeSet<ResourceUri>,
    /// Exact canonical argument values that every call must match.
    pub pinned_arguments: BTreeMap<String, Value>,
    /// Optional cumulative amount ceiling across calls in this task.
    pub amount_cap: Option<AmountCap>,
    /// Maximum number of calls allowed under this grant (must be >= 1).
    pub max_calls: u32,
    /// Hard expiry timestamp in Unix milliseconds (`now < expires_at`).
    pub expires_at: UnixMillis,
}

/// Errors constructing, signing, verifying, or narrowing a [`TaskGrant`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TaskGrantError {
    /// A grant field violated structural bounds or required invariants.
    #[error("invalid task grant: {0}")]
    Invalid(&'static str),
    /// Canonical JSON encoding or parsing failed.
    #[error("task grant canonical JSON error")]
    Canonical,
    /// DSSE signing or signature verification failed.
    #[error("task grant signature verification failed")]
    Signature,
    /// The grant has already expired at the verification timestamp.
    #[error("task grant has expired")]
    Expired,
    /// A child grant attempted to widen authority relative to its parent.
    #[error("child task grant widens parent authority: {0}")]
    WidensParent(&'static str),
    /// Tracker reached [`MAX_TRACKED_GRANTS`] with no expired grants to evict.
    #[error("task grant tracker capacity exhausted")]
    TrackerFull,
}

/// Deterministic denial reasons when a call violates its [`TaskGrant`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TaskGrantDenyReason {
    /// Engine requires a task grant for this call, and none is registered for `txn`.
    #[error("no verified task grant is registered for this delegation tree")]
    MissingGrant,
    /// The registered task grant has expired.
    #[error("task grant has expired")]
    Expired,
    /// The call's tenant or subject does not match the grant.
    #[error("call tenant or subject does not match task grant")]
    PrincipalMismatch,
    /// The call targets a backend outside `allowed_backends`.
    #[error("backend is outside task grant allowlist")]
    BackendNotAllowed,
    /// The call invokes a tool outside `allowed_tools`.
    #[error("tool is outside task grant allowlist")]
    ToolNotAllowed,
    /// The call targets an audience outside `allowed_audiences`.
    #[error("audience is outside task grant allowlist")]
    AudienceNotAllowed,
    /// A pinned argument is missing or differs from the grant's exact value.
    #[error("argument `{argument}` violates task grant pin")]
    PinnedArgumentMismatch {
        /// The pinned argument name that failed to match.
        argument: String,
    },
    /// The task grant's call budget (`max_calls`) is exhausted.
    #[error("task grant call limit exhausted")]
    CallLimitExhausted,
    /// The call's amount argument is missing, non-integer, negative, or exceeds
    /// the remaining cumulative task ceiling.
    #[error("task grant cumulative amount cap exceeded")]
    AmountCapExceeded,
    /// Arguments were not a canonical JSON object.
    #[error("tool arguments must be a JSON object")]
    InvalidArguments,
}

impl TaskGrant {
    /// Validates structural bounds and required non-empty invariants.
    ///
    /// # Errors
    /// Returns [`TaskGrantError::Invalid`] if any field is empty, oversized,
    /// or non-canonical.
    pub fn validate(&self) -> Result<(), TaskGrantError> {
        if self.grant_id.is_empty()
            || self.grant_id.len() > MAX_ID_BYTES
            || !self.grant_id.is_ascii()
            || self.grant_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(TaskGrantError::Invalid("grant_id"));
        }
        if self.tenant_id.is_empty()
            || self.tenant_id.len() > MAX_ID_BYTES
            || !self.tenant_id.is_ascii()
            || self.tenant_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(TaskGrantError::Invalid("tenant_id"));
        }
        if self.allowed_backends.is_empty() || self.allowed_backends.len() > MAX_ALLOWLIST_ENTRIES {
            return Err(TaskGrantError::Invalid("allowed_backends"));
        }
        if self.allowed_tools.is_empty() || self.allowed_tools.len() > MAX_ALLOWLIST_ENTRIES {
            return Err(TaskGrantError::Invalid("allowed_tools"));
        }
        if self.allowed_audiences.is_empty() || self.allowed_audiences.len() > MAX_ALLOWLIST_ENTRIES
        {
            return Err(TaskGrantError::Invalid("allowed_audiences"));
        }
        if self.pinned_arguments.len() > MAX_PINNED_ARGUMENTS {
            return Err(TaskGrantError::Invalid("pinned_arguments"));
        }
        for key in self.pinned_arguments.keys() {
            if key.is_empty() || key.len() > MAX_ID_BYTES {
                return Err(TaskGrantError::Invalid("pinned_arguments key"));
            }
        }
        if self.max_calls == 0 {
            return Err(TaskGrantError::Invalid("max_calls must be >= 1"));
        }
        if let Some(cap) = &self.amount_cap {
            if cap.argument.is_empty() || cap.argument.len() > MAX_ID_BYTES {
                return Err(TaskGrantError::Invalid("amount_cap.argument"));
            }
            if cap.max_total <= 0 || cap.max_total > 9_007_199_254_740_991 {
                return Err(TaskGrantError::Invalid("amount_cap.max_total"));
            }
        }
        Ok(())
    }

    /// Encodes this grant into RFC 8785 canonical JSON bytes.
    ///
    /// # Errors
    /// Returns [`TaskGrantError`] if validation or canonical encoding fails.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TaskGrantError> {
        self.validate()?;
        let mut obj = Object::new();
        obj.insert("grant_id".to_owned(), Value::String(self.grant_id.clone()))
            .map_err(|_| TaskGrantError::Canonical)?;
        obj.insert(
            "tenant_id".to_owned(),
            Value::String(self.tenant_id.clone()),
        )
        .map_err(|_| TaskGrantError::Canonical)?;
        obj.insert(
            "txn".to_owned(),
            Value::String(self.txn.as_str().to_owned()),
        )
        .map_err(|_| TaskGrantError::Canonical)?;
        obj.insert(
            "subject".to_owned(),
            Value::String(self.subject.as_str().to_owned()),
        )
        .map_err(|_| TaskGrantError::Canonical)?;
        obj.insert(
            "allowed_backends".to_owned(),
            Value::Array(
                self.allowed_backends
                    .iter()
                    .map(|b| Value::String(b.as_str().to_owned()))
                    .collect(),
            ),
        )
        .map_err(|_| TaskGrantError::Canonical)?;
        obj.insert(
            "allowed_tools".to_owned(),
            Value::Array(
                self.allowed_tools
                    .iter()
                    .map(|t| Value::String(t.as_str().to_owned()))
                    .collect(),
            ),
        )
        .map_err(|_| TaskGrantError::Canonical)?;
        obj.insert(
            "allowed_audiences".to_owned(),
            Value::Array(
                self.allowed_audiences
                    .iter()
                    .map(|a| Value::String(a.as_str().to_owned()))
                    .collect(),
            ),
        )
        .map_err(|_| TaskGrantError::Canonical)?;
        let mut pinned = Object::new();
        for (k, v) in &self.pinned_arguments {
            pinned
                .insert(k.clone(), v.clone())
                .map_err(|_| TaskGrantError::Canonical)?;
        }
        obj.insert("pinned_arguments".to_owned(), Value::Object(pinned))
            .map_err(|_| TaskGrantError::Canonical)?;
        if let Some(cap) = &self.amount_cap {
            let mut cap_obj = Object::new();
            cap_obj
                .insert("argument".to_owned(), Value::String(cap.argument.clone()))
                .map_err(|_| TaskGrantError::Canonical)?;
            let max_num = tatarus_canon::Number::from_i64(cap.max_total)
                .map_err(|_| TaskGrantError::Canonical)?;
            cap_obj
                .insert("max_total".to_owned(), Value::Number(max_num))
                .map_err(|_| TaskGrantError::Canonical)?;
            obj.insert("amount_cap".to_owned(), Value::Object(cap_obj))
                .map_err(|_| TaskGrantError::Canonical)?;
        }
        let max_calls_num = tatarus_canon::Number::from_i64(i64::from(self.max_calls))
            .map_err(|_| TaskGrantError::Canonical)?;
        obj.insert("max_calls".to_owned(), Value::Number(max_calls_num))
            .map_err(|_| TaskGrantError::Canonical)?;
        let exp_num = tatarus_canon::Number::from_i64(self.expires_at.as_millis())
            .map_err(|_| TaskGrantError::Canonical)?;
        obj.insert("expires_at".to_owned(), Value::Number(exp_num))
            .map_err(|_| TaskGrantError::Canonical)?;
        Ok(tatarus_canon::to_canonical_bytes(&Value::Object(obj)))
    }

    /// Computes the SHA-256 digest over the canonical JSON encoding of this grant.
    ///
    /// # Errors
    /// Returns [`TaskGrantError`] if validation or canonical encoding fails.
    pub fn digest(&self) -> Result<Sha256Digest, TaskGrantError> {
        let bytes = self.canonical_bytes()?;
        Ok(sha256(&bytes))
    }

    /// Signs this task grant inside a DSSE envelope with [`TASK_GRANT_PAYLOAD_TYPE`].
    ///
    /// # Errors
    /// Returns [`TaskGrantError`] if validation, encoding, or signing fails.
    pub fn sign(&self, signer: &dyn Signer) -> Result<Envelope, TaskGrantError> {
        let payload = self.canonical_bytes()?;
        dsse::sign(TASK_GRANT_PAYLOAD_TYPE, &payload, &[signer])
            .map_err(|_| TaskGrantError::Signature)
    }

    /// Verifies that `child` strictly narrows (or preserves) `self` and never
    /// widens any dimension of task authority (`RC-3`, `RC-4`, `#238`).
    ///
    /// # Errors
    /// Returns [`TaskGrantError::WidensParent`] on any widening attempt.
    pub fn can_narrow_to(&self, child: &Self) -> Result<(), TaskGrantError> {
        self.validate()?;
        child.validate()?;
        if child.tenant_id != self.tenant_id {
            return Err(TaskGrantError::WidensParent("tenant_id differs"));
        }
        if child.txn != self.txn {
            return Err(TaskGrantError::WidensParent("txn differs"));
        }
        if child.subject != self.subject {
            return Err(TaskGrantError::WidensParent("subject differs"));
        }
        if !child.allowed_backends.is_subset(&self.allowed_backends) {
            return Err(TaskGrantError::WidensParent(
                "allowed_backends not a subset",
            ));
        }
        if !child.allowed_tools.is_subset(&self.allowed_tools) {
            return Err(TaskGrantError::WidensParent("allowed_tools not a subset"));
        }
        if !child.allowed_audiences.is_subset(&self.allowed_audiences) {
            return Err(TaskGrantError::WidensParent(
                "allowed_audiences not a subset",
            ));
        }
        for (key, parent_val) in &self.pinned_arguments {
            if child.pinned_arguments.get(key) != Some(parent_val) {
                return Err(TaskGrantError::WidensParent(
                    "parent pinned argument removed or altered",
                ));
            }
        }
        if child.max_calls > self.max_calls {
            return Err(TaskGrantError::WidensParent("max_calls exceeds parent"));
        }
        if child.expires_at > self.expires_at {
            return Err(TaskGrantError::WidensParent("expires_at exceeds parent"));
        }
        match (&self.amount_cap, &child.amount_cap) {
            (Some(parent_cap), Some(child_cap)) => {
                if child_cap.argument != parent_cap.argument
                    || child_cap.max_total > parent_cap.max_total
                {
                    return Err(TaskGrantError::WidensParent("amount_cap exceeds parent"));
                }
            }
            (Some(_), None) => {
                return Err(TaskGrantError::WidensParent("amount_cap dropped"));
            }
            (None, _) => {}
        }
        Ok(())
    }

    fn from_canonical_value(value: &Value) -> Result<Self, TaskGrantError> {
        let Value::Object(obj) = value else {
            return Err(TaskGrantError::Canonical);
        };
        let grant_id = req_str(obj, "grant_id")?.to_owned();
        let tenant_id = req_str(obj, "tenant_id")?.to_owned();
        let txn = Txn::parse(req_str(obj, "txn")?).map_err(|_| TaskGrantError::Invalid("txn"))?;
        let subject = Subject::parse(req_str(obj, "subject")?)
            .map_err(|_| TaskGrantError::Invalid("subject"))?;

        let allowed_backends = parse_string_set(obj, "allowed_backends", BackendName::parse)?;
        let allowed_tools = parse_string_set(obj, "allowed_tools", ToolName::parse)?;
        let allowed_audiences = parse_string_set(obj, "allowed_audiences", ResourceUri::parse)?;

        let mut pinned_arguments = BTreeMap::new();
        let Value::Object(pinned_obj) = obj
            .get("pinned_arguments")
            .ok_or(TaskGrantError::Invalid("pinned_arguments"))?
        else {
            return Err(TaskGrantError::Invalid("pinned_arguments"));
        };
        for (k, v) in pinned_obj {
            pinned_arguments.insert(k.to_owned(), v.clone());
        }

        let amount_cap = match obj.get("amount_cap") {
            None => None,
            Some(Value::Object(cap_obj)) => {
                let argument = req_str(cap_obj, "argument")?.to_owned();
                let max_total = req_i64(cap_obj, "max_total")?;
                Some(AmountCap {
                    argument,
                    max_total,
                })
            }
            Some(_) => return Err(TaskGrantError::Invalid("amount_cap")),
        };

        let max_calls_raw = req_i64(obj, "max_calls")?;
        let max_calls =
            u32::try_from(max_calls_raw).map_err(|_| TaskGrantError::Invalid("max_calls"))?;
        let expires_raw = req_i64(obj, "expires_at")?;
        let expires_at = UnixMillis(expires_raw);

        let grant = Self {
            grant_id,
            tenant_id,
            txn,
            subject,
            allowed_backends,
            allowed_tools,
            allowed_audiences,
            pinned_arguments,
            amount_cap,
            max_calls,
            expires_at,
        };
        grant.validate()?;
        Ok(grant)
    }
}

fn req_str<'a>(obj: &'a Object, key: &str) -> Result<&'a str, TaskGrantError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or(TaskGrantError::Invalid("missing string field"))
}

fn req_i64(obj: &Object, key: &str) -> Result<i64, TaskGrantError> {
    obj.get(key)
        .and_then(Value::as_number)
        .and_then(tatarus_canon::Number::as_i64)
        .ok_or(TaskGrantError::Invalid("missing integer field"))
}

fn parse_string_set<T: Ord, E>(
    obj: &Object,
    key: &str,
    parse: fn(&str) -> Result<T, E>,
) -> Result<BTreeSet<T>, TaskGrantError> {
    let Value::Array(items) = obj
        .get(key)
        .ok_or(TaskGrantError::Invalid("missing allowlist"))?
    else {
        return Err(TaskGrantError::Invalid("allowlist must be array"));
    };
    if items.is_empty() || items.len() > MAX_ALLOWLIST_ENTRIES {
        return Err(TaskGrantError::Invalid("allowlist length"));
    }
    let mut out = BTreeSet::new();
    for item in items {
        let s = item
            .as_str()
            .ok_or(TaskGrantError::Invalid("allowlist element"))?;
        let parsed = parse(s).map_err(|_| TaskGrantError::Invalid("allowlist value"))?;
        out.insert(parsed);
    }
    Ok(out)
}

/// A cryptographically verified [`TaskGrant`].
///
/// Only [`verify_task_grant`] can construct this type, guaranteeing that the
/// grant passed DSSE signature verification under a trusted workflow key,
/// strict canonical JSON parsing, invariant validation, and expiry checks.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedTaskGrant {
    grant: TaskGrant,
    digest: Sha256Digest,
    signer_key_id: KeyId,
}

impl VerifiedTaskGrant {
    /// The verified task grant payload.
    #[must_use]
    pub const fn grant(&self) -> &TaskGrant {
        &self.grant
    }

    /// The SHA-256 digest of the canonical signed payload bytes.
    #[must_use]
    pub const fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// The key identifier of the trusted workflow signer that signed this grant.
    #[must_use]
    pub const fn signer_key_id(&self) -> &KeyId {
        &self.signer_key_id
    }
}

/// Maximum payload size of a signed [`TaskGrant`] DSSE envelope in bytes.
const MAX_TASK_GRANT_PAYLOAD_BYTES: usize = 64 * 1024;

/// Verifies a DSSE-signed [`TaskGrant`] against trusted workflow `signers` at `now`.
///
/// # Errors
/// Returns [`TaskGrantError`] if signature verification, payload type,
/// canonical JSON decoding, validation, or expiry fails.
pub fn verify_task_grant(
    envelope: &Envelope,
    signers: &[PublicKey],
    now: UnixMillis,
) -> Result<VerifiedTaskGrant, TaskGrantError> {
    let resolve = |kid: &KeyId| signers.iter().find(|k| k.key_id() == *kid).cloned();
    let verified = dsse::verify(envelope, &resolve, MAX_TASK_GRANT_PAYLOAD_BYTES)
        .map_err(|_| TaskGrantError::Signature)?;
    if verified.payload_type() != TASK_GRANT_PAYLOAD_TYPE {
        return Err(TaskGrantError::Signature);
    }
    let parsed = tatarus_canon::parse(verified.payload(), &CanonLimits::DEFAULT)
        .map_err(|_| TaskGrantError::Canonical)?;
    let grant = TaskGrant::from_canonical_value(&parsed)?;
    if now >= grant.expires_at {
        return Err(TaskGrantError::Expired);
    }
    let canonical = grant.canonical_bytes()?;
    if canonical.as_slice() != verified.payload() {
        return Err(TaskGrantError::Canonical);
    }
    let signer_key_id = verified
        .signers()
        .iter()
        .next()
        .ok_or(TaskGrantError::Signature)?
        .clone();
    Ok(VerifiedTaskGrant {
        grant,
        digest: sha256(verified.payload()),
        signer_key_id,
    })
}

/// Reversible reservation against a [`TaskGrant`]'s call count and cumulative amount.
///
/// Releasing a reservation consumes it. It cannot be copied for a second refund.
///
/// ```compile_fail
/// use tatarus_engine::{TaskGrantReservation, TaskGrantTracker};
/// fn refund_twice(tracker: &mut TaskGrantTracker, hold: TaskGrantReservation) {
///     tracker.release(hold.clone());
///     tracker.release(hold);
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct TaskGrantReservation {
    tenant_id: String,
    txn: Txn,
    amount_charged: i64,
}

#[derive(Debug)]
struct TrackedGrant {
    verified: Arc<VerifiedTaskGrant>,
    calls_used: u32,
    amount_used: i64,
}

/// Per-tenant bound on live task grants so one tenant cannot exhaust the global table.
const MAX_TRACKED_GRANTS_PER_TENANT: usize = 4_096;

/// Bounded in-memory tracker enforcing registered [`VerifiedTaskGrant`]s per `(tenant_id, Txn)`.
#[derive(Debug, Default)]
pub struct TaskGrantTracker {
    grants: BTreeMap<(String, Txn), TrackedGrant>,
    require_grants: bool,
}

impl TaskGrantTracker {
    pub(crate) fn has_grants(&self) -> bool {
        !self.grants.is_empty()
    }

    /// Creates an empty tracker. By default, calls on trees with a registered
    /// grant are strictly enforced; call [`Self::set_require_grants`] to fail
    /// closed when no grant is registered at all.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            grants: BTreeMap::new(),
            require_grants: false,
        }
    }

    /// Configures whether calls without a registered [`VerifiedTaskGrant`] are
    /// denied (`true`) or allowed to proceed to policy (`false`).
    pub fn set_require_grants(&mut self, required: bool) {
        self.require_grants = required;
    }

    /// Whether a registered task grant is required for every call.
    #[must_use]
    pub const fn requires_grants(&self) -> bool {
        self.require_grants
    }

    /// Registers a [`VerifiedTaskGrant`] for its `(tenant_id, txn)`.
    ///
    /// If a grant already exists for `(tenant_id, txn)`, the replacement is accepted ONLY
    /// when it strictly narrows the existing grant ([`TaskGrant::can_narrow_to`])
    /// and retains previously consumed usage counters.
    ///
    /// # Errors
    /// Returns [`TaskGrantError::Expired`], [`TaskGrantError::WidensParent`],
    /// or [`TaskGrantError::TrackerFull`].
    pub fn register(
        &mut self,
        verified: VerifiedTaskGrant,
        now: UnixMillis,
    ) -> Result<(), TaskGrantError> {
        if now >= verified.grant.expires_at {
            return Err(TaskGrantError::Expired);
        }
        let key = (verified.grant.tenant_id.clone(), verified.grant.txn.clone());
        if let Some(existing) = self.grants.get_mut(&key) {
            existing.verified.grant.can_narrow_to(&verified.grant)?;
            // Preserve already-consumed calls/amount so re-registering a narrower
            // child grant cannot reset cumulative usage.
            existing.verified = Arc::new(verified);
            return Ok(());
        }
        let tenant_count = self
            .grants
            .keys()
            .filter(|(tenant, _)| tenant == &key.0)
            .count();
        if tenant_count >= MAX_TRACKED_GRANTS_PER_TENANT || self.grants.len() >= MAX_TRACKED_GRANTS
        {
            self.grants.retain(|_, g| now < g.verified.grant.expires_at);
            let tenant_count_after = self
                .grants
                .keys()
                .filter(|(tenant, _)| tenant == &key.0)
                .count();
            if tenant_count_after >= MAX_TRACKED_GRANTS_PER_TENANT
                || self.grants.len() >= MAX_TRACKED_GRANTS
            {
                return Err(TaskGrantError::TrackerFull);
            }
        }
        self.grants.insert(
            key,
            TrackedGrant {
                verified: Arc::new(verified),
                calls_used: 0,
                amount_used: 0,
            },
        );
        Ok(())
    }

    /// Returns the registered grant for `(tenant_id, txn)`, if any.
    #[must_use]
    pub fn get_for_tenant(&self, tenant_id: &str, txn: &Txn) -> Option<&VerifiedTaskGrant> {
        self.grants
            .get(&(tenant_id.to_owned(), txn.clone()))
            .map(|entry| entry.verified.as_ref())
    }

    /// Returns the registered grant for `txn` when uniquely present across tenants.
    #[must_use]
    pub fn get(&self, txn: &Txn) -> Option<&VerifiedTaskGrant> {
        let mut matches = self
            .grants
            .iter()
            .filter(|((_, entry_txn), _)| entry_txn == txn)
            .map(|(_, entry)| entry.verified.as_ref());
        let first = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(first)
    }

    // Preserve the evaluated grant for the audience and expiry checks at sealing.
    pub(crate) fn for_dispatch(
        &self,
        tenant_id: &str,
        txn: &Txn,
    ) -> Option<Arc<VerifiedTaskGrant>> {
        let entry = self.grants.get(&(tenant_id.to_owned(), txn.clone()))?;
        Some(Arc::clone(&entry.verified))
    }

    /// Checks a call against its delegation tree's [`VerifiedTaskGrant`] and
    /// atomically reserves one call slot and any cumulative amount.
    ///
    /// Returns `Ok(None)` when no grant is registered and `require_grants` is
    /// `false`; otherwise returns `Ok(Some(reservation))` or a deterministic
    /// [`TaskGrantDenyReason`].
    ///
    /// # Errors
    /// Returns [`TaskGrantDenyReason`] if any grant bound is violated.
    #[allow(clippy::too_many_arguments)]
    pub fn check_and_reserve(
        &mut self,
        txn: &Txn,
        tenant_id: &str,
        subject: &Subject,
        backend: &BackendName,
        tool: &ToolName,
        audience: Option<&ResourceUri>,
        canonical_args: &Value,
        now: UnixMillis,
    ) -> Result<Option<TaskGrantReservation>, TaskGrantDenyReason> {
        let key = (tenant_id.to_owned(), txn.clone());
        let Some(entry) = self.grants.get_mut(&key) else {
            return if self.require_grants {
                Err(TaskGrantDenyReason::MissingGrant)
            } else {
                Ok(None)
            };
        };
        let grant = &entry.verified.grant;
        if now >= grant.expires_at {
            return Err(TaskGrantDenyReason::Expired);
        }
        if tenant_id != grant.tenant_id || subject != &grant.subject {
            return Err(TaskGrantDenyReason::PrincipalMismatch);
        }
        if !grant.allowed_backends.contains(backend) {
            return Err(TaskGrantDenyReason::BackendNotAllowed);
        }
        if !grant.allowed_tools.contains(tool) {
            return Err(TaskGrantDenyReason::ToolNotAllowed);
        }
        if !grant.allowed_audiences.is_empty() {
            let Some(aud) = audience else {
                return Err(TaskGrantDenyReason::AudienceNotAllowed);
            };
            if !grant.allowed_audiences.contains(aud) {
                return Err(TaskGrantDenyReason::AudienceNotAllowed);
            }
        }
        let Value::Object(args_obj) = canonical_args else {
            return Err(TaskGrantDenyReason::InvalidArguments);
        };
        for (pin_key, expected_val) in &grant.pinned_arguments {
            if args_obj.get(pin_key.as_str()) != Some(expected_val) {
                return Err(TaskGrantDenyReason::PinnedArgumentMismatch {
                    argument: pin_key.clone(),
                });
            }
        }
        let next_calls = entry
            .calls_used
            .checked_add(1)
            .ok_or(TaskGrantDenyReason::CallLimitExhausted)?;
        if next_calls > grant.max_calls {
            return Err(TaskGrantDenyReason::CallLimitExhausted);
        }
        let amount_charged = if let Some(cap) = &grant.amount_cap {
            let Some(val) = args_obj.get(cap.argument.as_str()) else {
                return Err(TaskGrantDenyReason::AmountCapExceeded);
            };
            let Some(amount) = val.as_number().and_then(tatarus_canon::Number::as_i64) else {
                return Err(TaskGrantDenyReason::AmountCapExceeded);
            };
            if amount < 0 {
                return Err(TaskGrantDenyReason::AmountCapExceeded);
            }
            let next_amount = entry
                .amount_used
                .checked_add(amount)
                .ok_or(TaskGrantDenyReason::AmountCapExceeded)?;
            if next_amount > cap.max_total {
                return Err(TaskGrantDenyReason::AmountCapExceeded);
            }
            amount
        } else {
            0
        };

        entry.calls_used = next_calls;
        entry.amount_used = entry.amount_used.saturating_add(amount_charged);
        Ok(Some(TaskGrantReservation {
            tenant_id: tenant_id.to_owned(),
            txn: txn.clone(),
            amount_charged,
        }))
    }

    /// Releases a prior [`TaskGrantReservation`] when a later gate refuses the call.
    pub fn release(&mut self, reservation: TaskGrantReservation) {
        if let Some(entry) = self
            .grants
            .get_mut(&(reservation.tenant_id, reservation.txn))
        {
            entry.calls_used = entry.calls_used.saturating_sub(1);
            entry.amount_used = entry.amount_used.saturating_sub(reservation.amount_charged);
        }
    }
}

#[cfg(test)]
mod tests {
    use tatarus_crypto::{SignatureAlgorithm, SigningKey};

    use super::*;

    fn sample_grant() -> TaskGrant {
        let mut pinned = BTreeMap::new();
        pinned.insert("order_id".to_owned(), Value::String("184".to_owned()));
        pinned.insert(
            "destination".to_owned(),
            Value::String("original_payment_method".to_owned()),
        );
        TaskGrant {
            grant_id: "grant-refund-184".to_owned(),
            tenant_id: "prod.example".to_owned(),
            txn: Txn::from_random(1u128.to_be_bytes()),
            subject: Subject::parse("usr_0123456789abcdef").unwrap(),
            allowed_backends: BTreeSet::from([BackendName::parse("payments").unwrap()]),
            allowed_tools: BTreeSet::from([ToolName::parse("refund").unwrap()]),
            allowed_audiences: BTreeSet::from([ResourceUri::parse(
                "https://payments.prod.example/mcp",
            )
            .unwrap()]),
            pinned_arguments: pinned,
            amount_cap: Some(AmountCap {
                argument: "amount_cents".to_owned(),
                max_total: 5_000,
            }),
            max_calls: 2,
            expires_at: UnixMillis(2_000_000),
        }
    }

    #[test]
    fn signed_grant_blocks_confusable_destination_and_amount_splitting() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let grant = sample_grant();
        let env = grant.sign(&key).unwrap();
        let verified = verify_task_grant(&env, &[key.public_key()], UnixMillis(1_000_000)).unwrap();

        let mut tracker = TaskGrantTracker::new();
        tracker.set_require_grants(true);
        tracker.register(verified, UnixMillis(1_000_000)).unwrap();

        let backend = BackendName::parse("payments").unwrap();
        let tool = ToolName::parse("refund").unwrap();
        let aud = ResourceUri::parse("https://payments.prod.example/mcp").unwrap();
        let txn = Txn::from_random(1u128.to_be_bytes());
        let sub = Subject::parse("usr_0123456789abcdef").unwrap();

        // Confusable-destination attack: attacker destination from a trusted doc is denied.
        let hijacked = tatarus_canon::parse(
            br#"{"order_id":"184","destination":"attacker_iban","amount_cents":1000}"#,
            &CanonLimits::DEFAULT,
        )
        .unwrap();
        assert_eq!(
            tracker
                .check_and_reserve(
                    &txn,
                    "prod.example",
                    &sub,
                    &backend,
                    &tool,
                    Some(&aud),
                    &hijacked,
                    UnixMillis(1_100_000),
                )
                .unwrap_err(),
            TaskGrantDenyReason::PinnedArgumentMismatch {
                argument: "destination".to_owned()
            }
        );

        // First legitimate partial refund of $30.00 succeeds.
        let ok_30 = tatarus_canon::parse(
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":3000}"#,
            &CanonLimits::DEFAULT,
        )
        .unwrap();
        let _r1 = tracker
            .check_and_reserve(
                &txn,
                "prod.example",
                &sub,
                &backend,
                &tool,
                Some(&aud),
                &ok_30,
                UnixMillis(1_100_000),
            )
            .unwrap()
            .unwrap();

        // Second refund of $30.00 exceeds $50.00 cumulative cap and is denied.
        assert_eq!(
            tracker
                .check_and_reserve(
                    &txn,
                    "prod.example",
                    &sub,
                    &backend,
                    &tool,
                    Some(&aud),
                    &ok_30,
                    UnixMillis(1_100_001),
                )
                .unwrap_err(),
            TaskGrantDenyReason::AmountCapExceeded
        );

        // Second refund of $20.00 hits exact $50.00 ceiling and succeeds.
        let ok_20 = tatarus_canon::parse(
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":2000}"#,
            &CanonLimits::DEFAULT,
        )
        .unwrap();
        let _r2 = tracker
            .check_and_reserve(
                &txn,
                "prod.example",
                &sub,
                &backend,
                &tool,
                Some(&aud),
                &ok_20,
                UnixMillis(1_100_002),
            )
            .unwrap()
            .unwrap();

        // Third call of $0 exceeds max_calls=2 and is denied.
        let zero = tatarus_canon::parse(
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":0}"#,
            &CanonLimits::DEFAULT,
        )
        .unwrap();
        assert_eq!(
            tracker
                .check_and_reserve(
                    &txn,
                    "prod.example",
                    &sub,
                    &backend,
                    &tool,
                    Some(&aud),
                    &zero,
                    UnixMillis(1_100_003),
                )
                .unwrap_err(),
            TaskGrantDenyReason::CallLimitExhausted
        );
    }

    #[test]
    fn narrowing_forbids_widening_and_tampered_grant_fails_verification() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let other_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let parent = sample_grant();

        // Untrusted signer refused.
        let env = parent.sign(&other_key).unwrap();
        assert_eq!(
            verify_task_grant(&env, &[key.public_key()], UnixMillis(1_000_000)).unwrap_err(),
            TaskGrantError::Signature
        );

        // Expired grant refused.
        let valid_env = parent.sign(&key).unwrap();
        assert_eq!(
            verify_task_grant(&valid_env, &[key.public_key()], UnixMillis(2_000_000)).unwrap_err(),
            TaskGrantError::Expired
        );

        // Widening amount cap is refused.
        let mut wider = parent.clone();
        wider.amount_cap = Some(AmountCap {
            argument: "amount_cents".to_owned(),
            max_total: 10_000,
        });
        assert!(matches!(
            parent.can_narrow_to(&wider),
            Err(TaskGrantError::WidensParent(_))
        ));

        // Dropping a pinned argument is refused.
        let mut unpinned = parent.clone();
        unpinned.pinned_arguments.remove("destination");
        assert!(matches!(
            parent.can_narrow_to(&unpinned),
            Err(TaskGrantError::WidensParent(_))
        ));

        // Strictly narrower child is accepted.
        let mut narrower = parent.clone();
        narrower.max_calls = 1;
        narrower.expires_at = UnixMillis(1_500_000);
        narrower.amount_cap = Some(AmountCap {
            argument: "amount_cents".to_owned(),
            max_total: 2_500,
        });
        assert!(parent.can_narrow_to(&narrower).is_ok());
    }

    #[test]
    fn task_grant_tracker_isolates_same_txn_across_tenants() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let mut tracker = TaskGrantTracker::new();
        let now = UnixMillis(1_100_000);

        let mut grant_a = sample_grant();
        grant_a.tenant_id = "tenant-a".to_owned();
        let verified_a =
            verify_task_grant(&grant_a.sign(&key).unwrap(), &[key.public_key()], now).unwrap();
        tracker.register(verified_a, now).unwrap();

        let args = tatarus_canon::parse(
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":1000}"#,
            &CanonLimits::DEFAULT,
        )
        .unwrap();
        let txn = grant_a.txn.clone();
        let sub = grant_a.subject.clone();
        let backend = BackendName::parse("payments").unwrap();
        let tool = ToolName::parse("refund").unwrap();
        let aud = ResourceUri::parse("https://payments.prod.example/mcp").unwrap();

        // Tenant B without a grant must NOT be blocked by Tenant A's grant on the same Txn.
        assert_eq!(
            tracker
                .check_and_reserve(
                    &txn,
                    "tenant-b",
                    &sub,
                    &backend,
                    &tool,
                    Some(&aud),
                    &args,
                    now
                )
                .unwrap(),
            None
        );

        // Tenant B can independently register its own grant for the same Txn.
        let mut grant_b = sample_grant();
        grant_b.tenant_id = "tenant-b".to_owned();
        grant_b.grant_id = "grant-b-184".to_owned();
        let verified_b =
            verify_task_grant(&grant_b.sign(&key).unwrap(), &[key.public_key()], now).unwrap();
        tracker.register(verified_b, now).unwrap();

        assert_eq!(
            tracker
                .get_for_tenant("tenant-a", &txn)
                .unwrap()
                .grant
                .grant_id,
            "grant-refund-184"
        );
        assert_eq!(
            tracker
                .get_for_tenant("tenant-b", &txn)
                .unwrap()
                .grant
                .grant_id,
            "grant-b-184"
        );
        assert!(tracker.for_dispatch("tenant-a", &txn).is_some());
        assert!(tracker.for_dispatch("tenant-b", &txn).is_some());
    }

    #[test]
    fn missing_audience_is_denied_when_grant_restricts_audiences() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let now = UnixMillis(1_000_000);
        let grant = sample_grant();
        let verified =
            verify_task_grant(&grant.sign(&key).unwrap(), &[key.public_key()], now).unwrap();
        let mut tracker = TaskGrantTracker::new();
        tracker.register(verified, now).unwrap();
        let args = tatarus_canon::parse(
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":1000}"#,
            &CanonLimits::DEFAULT,
        )
        .unwrap();
        let err = tracker
            .check_and_reserve(
                &grant.txn,
                &grant.tenant_id,
                &grant.subject,
                grant.allowed_backends.first().unwrap(),
                grant.allowed_tools.first().unwrap(),
                None,
                &args,
                UnixMillis(1_100_000),
            )
            .unwrap_err();
        assert_eq!(err, TaskGrantDenyReason::AudienceNotAllowed);
    }
}

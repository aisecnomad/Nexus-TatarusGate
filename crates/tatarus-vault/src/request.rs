//! Request and response types for vault operations.
//!
//! Every vault operation takes one of these types and returns either the
//! typed response or a [`VaultError`]. The enforcement point builds a
//! request; it never constructs sealed credential bytes directly.
//!
//! [`VaultError`]: crate::VaultError

use tatarus_core::{Namespace, ResourceUri, TicketId, TrustTier, Txn};

use crate::credential::{CredentialKind, CredentialValue};
use crate::entry::VaultEntryId;
use crate::policy::ReleasePolicy;

/// A request to store a credential in the vault.
pub struct StoreRequest {
    tenant: Namespace,
    kind: CredentialKind,
    value: CredentialValue,
    policy: ReleasePolicy,
}

impl StoreRequest {
    /// Builds a store request.
    #[must_use]
    pub fn new(
        tenant: Namespace,
        kind: CredentialKind,
        value: CredentialValue,
        policy: ReleasePolicy,
    ) -> Self {
        Self {
            tenant,
            kind,
            value,
            policy,
        }
    }

    /// The tenant that owns the credential.
    #[must_use]
    pub fn tenant(&self) -> &Namespace {
        &self.tenant
    }

    /// The credential kind.
    #[must_use]
    pub fn kind(&self) -> CredentialKind {
        self.kind
    }

    /// The credential value. The vault seals this on store.
    #[must_use]
    pub fn value(&self) -> &CredentialValue {
        &self.value
    }

    /// The release policy for the credential.
    #[must_use]
    pub fn policy(&self) -> &ReleasePolicy {
        &self.policy
    }

    /// Consumes the request, returning the value for sealing.
    #[must_use]
    pub fn into_parts(self) -> (Namespace, CredentialKind, CredentialValue, ReleasePolicy) {
        (self.tenant, self.kind, self.value, self.policy)
    }
}

impl std::fmt::Debug for StoreRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreRequest")
            .field("tenant", &self.tenant)
            .field("kind", &self.kind)
            .field("value", &"<redacted>")
            .field("policy", &self.policy)
            .finish()
    }
}

/// A request to release a credential from the vault.
#[derive(Debug)]
pub struct ReleaseRequest {
    tenant: Namespace,
    entry_id: VaultEntryId,
    origin: ResourceUri,
    caller_tier: TrustTier,
    txn: Txn,
    approval_ticket: Option<TicketId>,
}

impl ReleaseRequest {
    /// Builds a release request.
    #[must_use]
    pub fn new(
        tenant: Namespace,
        entry_id: VaultEntryId,
        origin: ResourceUri,
        caller_tier: TrustTier,
        txn: Txn,
        approval_ticket: Option<TicketId>,
    ) -> Self {
        Self {
            tenant,
            entry_id,
            origin,
            caller_tier,
            txn,
            approval_ticket,
        }
    }

    /// The tenant that owns the credential.
    #[must_use]
    pub fn tenant(&self) -> &Namespace {
        &self.tenant
    }

    /// The identifier of the credential entry.
    #[must_use]
    pub fn entry_id(&self) -> &VaultEntryId {
        &self.entry_id
    }

    /// The origin resource URI of the caller.
    #[must_use]
    pub fn origin(&self) -> &ResourceUri {
        &self.origin
    }

    /// The caller's trust tier.
    #[must_use]
    pub fn caller_tier(&self) -> TrustTier {
        self.caller_tier
    }

    /// The delegation tree this release belongs to.
    #[must_use]
    pub fn txn(&self) -> &Txn {
        &self.txn
    }

    /// The human-approval ticket, if the credential requires one.
    #[must_use]
    pub fn approval_ticket(&self) -> Option<&TicketId> {
        self.approval_ticket.as_ref()
    }
}

/// A request to revoke a credential entry.
#[derive(Debug)]
pub struct RevokeRequest {
    tenant: Namespace,
    entry_id: VaultEntryId,
    reason: String,
}

impl RevokeRequest {
    /// Builds a revocation request.
    #[must_use]
    pub fn new(tenant: Namespace, entry_id: VaultEntryId, reason: String) -> Self {
        Self {
            tenant,
            entry_id,
            reason,
        }
    }

    /// The tenant.
    #[must_use]
    pub fn tenant(&self) -> &Namespace {
        &self.tenant
    }

    /// The credential entry to revoke.
    #[must_use]
    pub fn entry_id(&self) -> &VaultEntryId {
        &self.entry_id
    }

    /// A human-readable reason for the revocation.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// The result of a successful store operation.
#[derive(Debug, Clone)]
pub struct StoreResponse {
    entry_id: VaultEntryId,
}

impl StoreResponse {
    /// Builds a store response.
    #[must_use]
    pub fn new(entry_id: VaultEntryId) -> Self {
        Self { entry_id }
    }

    /// The identifier assigned to the new credential entry.
    #[must_use]
    pub fn entry_id(&self) -> &VaultEntryId {
        &self.entry_id
    }
}

/// The result of a successful release operation.
///
/// The `Debug` implementation never shows the credential value.
pub struct ReleaseResponse {
    entry_id: VaultEntryId,
    kind: CredentialKind,
    value: CredentialValue,
}

impl ReleaseResponse {
    /// Builds a release response.
    #[must_use]
    pub fn new(entry_id: VaultEntryId, kind: CredentialKind, value: CredentialValue) -> Self {
        Self {
            entry_id,
            kind,
            value,
        }
    }

    /// The credential entry that was released.
    #[must_use]
    pub fn entry_id(&self) -> &VaultEntryId {
        &self.entry_id
    }

    /// The credential kind.
    #[must_use]
    pub fn kind(&self) -> CredentialKind {
        self.kind
    }

    /// The credential value. Zeroised on drop.
    #[must_use]
    pub fn into_value(self) -> CredentialValue {
        self.value
    }
}

impl std::fmt::Debug for ReleaseResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleaseResponse")
            .field("entry_id", &self.entry_id)
            .field("kind", &self.kind)
            .field("value", &"<redacted>")
            .finish()
    }
}

//! The two services the receiver depends on, as traits.
//!
//! Both are reached through a port, not linked, for a reason of authority.
//!
//! * **The opaque handle.** The Token Service derives a user's `usr_` handle
//!   from the identity provider's issuer and subject with a keyed function,
//!   and `tatarus_crypto::AccessPolicy` gives the subject-map derivation
//!   master to exactly one workload. The receiver runs in the Revocation
//!   service, so it asks the Token Service, through [`SubjectResolver`], and
//!   never holds that key.
//! * **The list.** The Revocation service owns the revocation list and its
//!   signing keys. The receiver hands it a [`UserRevocation`] through
//!   [`RevocationSink`] and waits until the entry is durable.

use std::fmt;
use std::sync::Arc;

use tatarus_core::{Namespace, UnixMillis, UserHandle};

use crate::claims::{IdpSubject, ScimUserResource};
use crate::config::{Cause, IssuerName};

/// A dependency could not answer. The receiver answers `503`, writes nothing
/// it has not already made durable, and lets the transmitter retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a dependency of the receiver is unavailable")]
pub struct Unavailable;

/// Result of looking up an enrolled SCIM user resource in the Token Service
/// directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScimLookup {
    /// The SCIM resource is enrolled and resolves to this identity-provider
    /// subject.
    Enrolled(IdpSubject),
    /// The directory answered and has no enrollment for this
    /// `(tenant, transmitter, resource)` tuple.
    NotEnrolled,
}

/// Maps a person, as an identity provider names them, to their opaque
/// handle in a tenant.
///
/// The mapping must be the one the Token Service applies when the person's
/// access token is exchanged at the edge, or the revocation names a handle
/// no tree carries. A deterministic keyed derivation has no "unknown
/// person": every pair has a handle, whether or not the person has a live
/// tree, so an event for someone who never used the gateway still writes an
/// entry and cannot be missed by a race with their first sign-in.
pub trait SubjectResolver: Send + Sync {
    /// The handle of `subject` in `tenant`.
    ///
    /// # Errors
    /// [`Unavailable`] when the mapping cannot be computed now.
    fn resolve(&self, tenant: &Namespace, subject: &IdpSubject) -> Result<UserHandle, Unavailable>;

    /// Look up the canonical OIDC identity for an enrolled SCIM User. Key the lookup
    /// by tenant, pinned transmitter and exact relative path. Never fetch that path.
    ///
    /// Implementations must handle SCIM lookup explicitly (returning
    /// [`ScimLookup::NotEnrolled`] when absent) rather than defaulting to
    /// unavailable.
    ///
    /// # Errors
    /// Return [`Unavailable`] only when the enrollment store cannot answer so
    /// delivery can retry.
    fn enrolled_scim_user(
        &self,
        tenant: &Namespace,
        transmitter: &str,
        resource: &ScimUserResource,
    ) -> Result<ScimLookup, Unavailable>;
}

/// Outcome when a verified event cannot be mapped to a local user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingError {
    /// The directory answered and has no enrollment for this resource.
    NotEnrolled,
    /// Enrollment contradicts the issuer's signed scope. Keep the rate charge.
    WrongIssuer,
    /// The mapping service could not answer. Retry without spending a write.
    Unavailable,
}

/// Map only after signature, replay and issuer budget checks. An off-process
/// implementation can forward the original signed token to the Token Service
/// so that it independently authenticates the event before deriving a handle.
pub trait EventResolver: Send + Sync {
    /// Resolve the subject of this authenticated token in its pinned tenant.
    /// Never persist or log the supplied token.
    ///
    /// # Errors
    /// Returns a mapping error when no trustworthy handle is available.
    fn resolve_event(
        &self,
        event: &crate::VerifiedEvent<'_, crate::EventSubject>,
        token: &[u8],
    ) -> Result<UserHandle, MappingError>;
}

impl<T: SubjectResolver + ?Sized> EventResolver for T {
    fn resolve_event(
        &self,
        event: &crate::VerifiedEvent<'_, crate::EventSubject>,
        _token: &[u8],
    ) -> Result<UserHandle, MappingError> {
        let issuer = event.issuer();
        let mapped;
        let identity = match event.subject() {
            crate::EventSubject::Identity(identity) => identity,
            crate::EventSubject::Scim(resource) => {
                mapped = match self.enrolled_scim_user(issuer.tenant(), issuer.issuer(), resource) {
                    Ok(ScimLookup::Enrolled(identity)) => identity,
                    Ok(ScimLookup::NotEnrolled) => return Err(MappingError::NotEnrolled),
                    Err(_) => return Err(MappingError::Unavailable),
                };
                if !issuer.speaks_for(mapped.issuer()) {
                    return Err(MappingError::WrongIssuer);
                }
                &mapped
            }
        };
        self.resolve(issuer.tenant(), identity)
            .map_err(|_| MappingError::Unavailable)
    }
}

/// A user entry to write to a tenant's revocation list.
#[derive(Clone, PartialEq, Eq)]
pub struct UserRevocation {
    /// The tenant, from configuration.
    pub tenant: Namespace,
    /// The user's opaque handle.
    pub user: UserHandle,
    /// What the identity provider reported.
    pub cause: Cause,
    /// The issuer whose event caused the entry, by its configured name.
    pub issuer: IssuerName,
    /// For a session revocation, the bound of the entry: it covers the
    /// user's trees whose root access token was issued at or before this
    /// time, so a later sign-in is not refused ("every live tree for that
    /// sub is revoked"). `None` for a disablement or a deletion, which covers
    /// every tree until two people lift it.
    ///
    /// A list that cannot express the bound must write the entry without it:
    /// refusing more is the safe failure. The Phase 0 journal is such a list.
    pub issued_before: Option<UnixMillis>,
}

impl fmt::Debug for UserRevocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserRevocation")
            .field("tenant", &self.tenant.as_str())
            .field("user", &self.user.as_str())
            .field("cause", &self.cause)
            .field("issuer", &self.issuer.as_str())
            .field("issued_before", &self.issued_before)
            .finish()
    }
}

/// Writes user entries to the revocation list.
pub trait RevocationSink: Send + Sync {
    /// Writes `revocation` and returns once it is durable: once a restart of
    /// the list's store would still find it. Writing an entry for a user who
    /// already has one must succeed and change nothing.
    ///
    /// # Errors
    /// [`Unavailable`] when the entry is not durable.
    fn revoke_user(&self, revocation: &UserRevocation) -> Result<(), Unavailable>;
}

impl<T: SubjectResolver + ?Sized> SubjectResolver for &T {
    fn resolve(&self, tenant: &Namespace, subject: &IdpSubject) -> Result<UserHandle, Unavailable> {
        (**self).resolve(tenant, subject)
    }

    fn enrolled_scim_user(
        &self,
        tenant: &Namespace,
        transmitter: &str,
        resource: &ScimUserResource,
    ) -> Result<ScimLookup, Unavailable> {
        (**self).enrolled_scim_user(tenant, transmitter, resource)
    }
}

impl<T: SubjectResolver + ?Sized> SubjectResolver for Arc<T> {
    fn resolve(&self, tenant: &Namespace, subject: &IdpSubject) -> Result<UserHandle, Unavailable> {
        (**self).resolve(tenant, subject)
    }

    fn enrolled_scim_user(
        &self,
        tenant: &Namespace,
        transmitter: &str,
        resource: &ScimUserResource,
    ) -> Result<ScimLookup, Unavailable> {
        (**self).enrolled_scim_user(tenant, transmitter, resource)
    }
}

impl<T: RevocationSink + ?Sized> RevocationSink for &T {
    fn revoke_user(&self, revocation: &UserRevocation) -> Result<(), Unavailable> {
        (**self).revoke_user(revocation)
    }
}

impl<T: RevocationSink + ?Sized> RevocationSink for Arc<T> {
    fn revoke_user(&self, revocation: &UserRevocation) -> Result<(), Unavailable> {
        (**self).revoke_user(revocation)
    }
}

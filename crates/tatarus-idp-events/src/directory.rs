//! Token Service adapter for authenticated identity-provider notifications.
//!
//! Keep this adapter and the key manager on the mapping workload. Only the
//! opaque result goes to the Revocation service.

use std::sync::Arc;

use tatarus_core::{Namespace, SpiffeId, UserHandle};
use tatarus_crypto::{KeyManager, keymanager::derive_user_handle};

use crate::{IdpSubject, ScimLookup, ScimUserResource, SubjectResolver, Unavailable};

/// A trusted local source of SCIM enrollments. Do not fetch the resource URL.
pub trait Enrollments: Send + Sync {
    /// Look up the exact tenant, transmitter and enrolled relative path.
    /// Return [`ScimLookup::NotEnrolled`] only for an authoritative absence.
    ///
    /// # Errors
    /// Return [`Unavailable`] if the directory cannot answer.
    fn lookup(
        &self,
        tenant: &Namespace,
        transmitter: &str,
        resource: &ScimUserResource,
    ) -> Result<ScimLookup, Unavailable>;
}

/// Subject map bound at startup to the Token Service's authenticated workload
/// and existing key manager. The event cannot select the derivation caller.
pub struct SubjectDirectory<E> {
    workload: SpiffeId,
    manager: Arc<dyn KeyManager>,
    enrollments: E,
}

impl<E: Enrollments> SubjectDirectory<E> {
    /// Use the service's own attested identity and the manager used at mint.
    pub fn new(workload: SpiffeId, manager: Arc<dyn KeyManager>, enrollments: E) -> Self {
        Self {
            workload,
            manager,
            enrollments,
        }
    }
}

impl<E: Enrollments> SubjectResolver for SubjectDirectory<E> {
    fn resolve(&self, tenant: &Namespace, subject: &IdpSubject) -> Result<UserHandle, Unavailable> {
        derive_user_handle(
            self.manager.as_ref(),
            &self.workload,
            tenant,
            subject.issuer(),
            subject.subject(),
        )
        .map_err(|_| Unavailable)
    }

    fn enrolled_scim_user(
        &self,
        tenant: &Namespace,
        transmitter: &str,
        resource: &ScimUserResource,
    ) -> Result<ScimLookup, Unavailable> {
        self.enrollments.lookup(tenant, transmitter, resource)
    }
}

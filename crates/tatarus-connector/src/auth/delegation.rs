//! Opt-in, one-shot verification of a read on the test deployment. The
//! credential is borrowed only for the synchronous verifier calls. Nothing
//! here mints a token, dispatches a request or changes a verifier decision.

use std::sync::atomic::{AtomicBool, Ordering};

use tatarus_core::{KeyCustody, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_net::PeerIdentity;
use tatarus_token::{Confirmation, DelegationClaims};
use tatarus_token_service::{OAuthResourceServer, PeerBinding, ResourceVerifyError};

use super::{Authorizer, Loaded, Tool};

const MAX_OBSERVATION_BYTES: usize = 2048;

#[derive(Debug)]
pub(super) struct Check {
    token_service: SpiffeId,
    armed: AtomicBool,
    publish: fn(&str),
}

impl Authorizer {
    /// Exercise the installed verifier once on a verified read, under
    /// evaluation roots only. Returns `None` for other custody profiles.
    /// Supply the same Token Service identity as the resource server.
    ///
    /// The callback receives bounded JSON after the first spend, without a
    /// token, subject, operation, request body, raw transaction or token ID.
    /// Any unexpected control result leaves the observation absent.
    #[must_use]
    pub fn with_test_environment_delegation_check(
        mut self,
        token_service: SpiffeId,
        publish: fn(&str),
    ) -> Option<Self> {
        if self.loaded.get_mut().ok()?.trust.roots.custody() != KeyCustody::Evaluation {
            return None;
        }
        self.delegation_check = Some(Check {
            token_service,
            armed: AtomicBool::new(true),
            publish,
        });
        Some(self)
    }
}

impl Check {
    pub(super) fn publish(&self, observation: &str) {
        (self.publish)(observation);
    }

    pub(super) fn observe(
        &self,
        loaded: &Loaded,
        token: &str,
        claims: &DelegationClaims,
        peer: &PeerIdentity,
        now: UnixMillis,
    ) -> Option<String> {
        // Claim the attempt before checking anything. A later successful
        // request cannot conceal a failed or inconclusive control.
        if !self.armed.swap(false, Ordering::Relaxed)
            || loaded.trust.roots.custody() != KeyCustody::Evaluation
        {
            return None;
        }
        let Confirmation::SvidThumbprint(bound) = claims.cnf else {
            return None;
        };
        let caller = *peer.certificate_thumbprint();
        let binding = PeerBinding {
            spiffe_id: peer.spiffe_id(),
            pod_uid: peer.pod_uid()?,
            cnf: Confirmation::SvidThumbprint(caller),
        };
        let verify = |resource: &OAuthResourceServer, presenter: &PeerBinding<'_>, scope, time| {
            resource.verify_access_token(
                Some(token),
                &loaded.trust.working_certificates,
                &loaded.trust.roots,
                presenter,
                scope,
                time,
            )
        };

        // Reuse the exact signed child. Change one input at a time. The
        // alternative resource is the actor's registered entry audience.
        let agent = loaded
            .trust
            .catalog
            .agent_by_spiffe(claims.act.as_ref()?.current())?;
        let other = OAuthResourceServer::new(
            agent.resource_uri.clone()?,
            claims.iss.clone(),
            self.token_service.clone(),
        )
        .with_catalog(&loaded.trust.catalog);
        let read_scope = Tool::GetRecord.scope().ok()?;
        let write_scope = Tool::AnnotateRecord.scope().ok()?;
        let read = Some(&read_scope);
        let other_key = PeerBinding {
            cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([0; 32])),
            ..binding
        };
        let issued_ms = claims.iat.checked_mul(1000)?;
        let expires_ms = claims.exp.checked_mul(1000)?;
        let late = UnixMillis(expires_ms.checked_add(1)?);
        let resource = &loaded.resource;
        if caller != bound
            || !matches!(
                verify(&other, &binding, read, now),
                Err(ResourceVerifyError::AudienceMismatch { expected, got })
                    if expected == *other.resource_uri() && got == claims.aud
            )
            || !matches!(
                verify(resource, &binding, Some(&write_scope), now),
                Err(ResourceVerifyError::InsufficientScope(scope)) if scope == write_scope
            )
            || !matches!(
                verify(resource, &binding, read, late),
                Err(ResourceVerifyError::ExpiredOrInvalidWindow)
            )
            || !matches!(
                verify(resource, &other_key, read, now),
                Err(ResourceVerifyError::SenderConstraintMismatch)
            )
        {
            return None;
        }
        let observation = serde_json::json!({
            "txn_sha256": sha256(claims.txn.as_str().as_bytes()).to_hex(),
            "jti_sha256": sha256(claims.jti.as_str().as_bytes()).to_hex(),
            "caller_key_sha256": caller.to_hex(),
            "bound_key_sha256": bound.to_hex(),
            "issuer": claims.iss.as_str(),
            "audience": claims.aud.as_str(),
            "granted_scopes": claims.scope.names().map(|s| s.as_str()).collect::<Vec<_>>(),
            "issued_ms": issued_ms,
            "expires_ms": expires_ms,
            "checks": {
                "extra_audience": "audience_mismatch",
                "wider_scope": "insufficient_scope",
                "later_expiry": "expired_or_invalid_window",
                "wrong_key": "sender_constraint_mismatch",
            },
        });
        let line = serde_json::to_string(&observation).ok()?;
        (line.len() <= MAX_OBSERVATION_BYTES).then_some(line)
    }
}

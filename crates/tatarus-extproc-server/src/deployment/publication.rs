//! A single replay witness for the commissioned test deployment. The policy
//! decision, the visibility filter and the release check remain authoritative.

use std::sync::atomic::{AtomicBool, Ordering};

use tatarus_core::{ActionClass, KeyCustody, Sha256Digest};
use tatarus_crypto::sha256;
use tatarus_policy::{Decision, DecisionInput, DenialDetail};
use tatarus_token::DelegationClaims;
use tatarus_trust::TrustRoots;

use super::{Deployment, ExchangeSource};

const MAX_OBSERVATION_BYTES: usize = 512;

pub(super) struct Check {
    armed: AtomicBool,
    publish: fn(&str),
}

impl<X: ExchangeSource> Deployment<X> {
    /// Observe the first authenticated tool list under evaluation roots only.
    /// Returns `None` if already configured, shared, or using another custody.
    /// The callback receives bounded JSON after the final release checks,
    /// never a credential, principal, raw transaction or policy input.
    #[must_use]
    pub fn with_test_environment_publication_check(mut self, publish: fn(&str)) -> Option<Self> {
        let shared = std::sync::Arc::get_mut(&mut self.shared)?;
        if shared.publication.is_some() || shared.trust().roots.custody() != KeyCustody::Evaluation
        {
            return None;
        }
        shared.publication = Some(Check {
            armed: AtomicBool::new(true),
            publish,
        });
        Some(self)
    }
}

impl Check {
    pub(super) fn begin(
        &self,
        roots: &TrustRoots,
        claims: &DelegationClaims,
        candidates: usize,
    ) -> Option<Box<Observation>> {
        // Consume the attempt before checking completeness. Never combine
        // observations across requests, even on the same delegation tree.
        if !self.armed.swap(false, Ordering::Relaxed)
            || roots.custody() != KeyCustody::Evaluation
            || claims.client_id.as_str() != "edge-web"
            || claims.act.is_some()
            || claims.approval.is_some()
            || claims.operation.is_some()
            || candidates != 2
        {
            return None;
        }
        Some(Box::new(Observation {
            publish: self.publish,
            txn_sha256: sha256(claims.txn.as_str().as_bytes()),
            read: None,
            annotation: None,
        }))
    }
}

#[derive(serde::Serialize)]
struct Outcome {
    input_sha256: Sha256Digest,
    decision: &'static str,
}

pub(super) struct Observation {
    publish: fn(&str),
    txn_sha256: Sha256Digest,
    read: Option<Outcome>,
    annotation: Option<Outcome>,
}

impl Observation {
    pub(super) fn observe(&mut self, input: &DecisionInput, decision: &Decision) {
        let tool = &input.resource;
        if input.principal.entry.as_str() != "refund-agent"
            || tool.namespace.as_str() != "finance"
            || tool.backend.as_str() != "records-connector"
        {
            return;
        }
        let slot = match tool.name.as_str() {
            "get_record" => &mut self.read,
            "annotate_record" if tool.classes.contains(ActionClass::CodeExecution) => {
                &mut self.annotation
            }
            _ => return,
        };
        // A hidden tool alone is insufficient. Require a real permit or
        // explicit forbid, excluding holds, missing permits and policy errors.
        let decision = match decision {
            Decision::Allow(_) => "allow",
            Decision::Deny(d) if matches!(d.detail(), DenialDetail::Forbidden) => "deny",
            Decision::Deny(_) | Decision::RequireApproval(_) => return,
        };
        *slot = input.canonical_document().map(|bytes| Outcome {
            input_sha256: sha256(&bytes),
            decision,
        });
    }

    pub(super) fn publish(&self) {
        if let (Some(read), Some(annotation)) = (&self.read, &self.annotation) {
            let data = serde_json::json!({
                "txn_sha256": self.txn_sha256,
                "get_record": read,
                "annotate_record": annotation,
            });
            if let Ok(line) = serde_json::to_string(&data)
                && line.len() <= MAX_OBSERVATION_BYTES
            {
                (self.publish)(&line);
            }
        }
    }
}

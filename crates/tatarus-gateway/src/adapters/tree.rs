//! The Token Service's tree-state lookup, answered from the gateway's own
//! revocation copy and the signed Registry.
//!
//! The Token Service asks, before every exchange, whether the tree is
//! revoked, how tainted it is, and which of the callee's scopes are
//! destructive or reach outside the trust domain. The gateway answers:
//!
//! - **revoked** from the same [`ReplicaRevocation`] gate 3 reads, with the
//!   tree, the subject, the actor, the callee and the tool as selectors. A
//!   copy whose freshness is past `Warning` does not answer at all: a child
//!   token is new authority, and the ladder allows none past that rung.
//! - **taint** as [`TaintView::Unknown`]: the gateway holds no signed taint
//!   record, and unknown counts as fully tainted, so an exchange toward an
//!   external sink is refused.
//! - **destructive** as the scopes of the callee's tools the Registry marks
//!   [`Effect::Destructive`], and **external sink** from the named tool's
//!   action classes (any tool's, when the request names none).

use std::collections::BTreeSet;
use std::sync::Arc;

use tatarus_core::{ActionClass, Effect, ScopeName, Subject, TaintView};
use tatarus_pep::{Caller, TokenFacts};
use tatarus_revocation::Freshness;
use tatarus_token_service::{TreeState, TreeStateLookup, TreeStateQuery, TreeStateUnavailable};

use super::registry::RegistryCatalog;
use super::revocation::ReplicaRevocation;
use crate::ports::{RevocationQuery, RevocationSource};

/// A [`TreeStateLookup`] over the gateway's revocation copy and Registry.
#[derive(Debug, Clone)]
pub struct ReplicaTreeState {
    revocation: ReplicaRevocation,
    catalog: Arc<RegistryCatalog>,
}

impl ReplicaTreeState {
    /// A lookup over `revocation` and `catalog`.
    #[must_use]
    pub const fn new(revocation: ReplicaRevocation, catalog: Arc<RegistryCatalog>) -> Self {
        Self {
            revocation,
            catalog,
        }
    }
}

impl TreeStateLookup for ReplicaTreeState {
    fn read(&self, query: &TreeStateQuery<'_>) -> Result<TreeState, TreeStateUnavailable> {
        let subject: Subject = query.sub.clone();
        let token = TokenFacts::new(query.txn.clone(), subject);
        let caller = Caller::Workload {
            id: query.caller.clone(),
            instance: None,
        };
        let view = self
            .revocation
            .view(&RevocationQuery {
                caller: Some(&caller),
                token: Some(&token),
                backend: Some(query.callee),
                tool: query.tool,
            })
            .map_err(|_| TreeStateUnavailable)?;
        if !matches!(view.freshness, Freshness::Fresh | Freshness::Warning) {
            return Err(TreeStateUnavailable);
        }
        let backend = self
            .catalog
            .registry()
            .backend_by_name(query.callee)
            .ok_or(TreeStateUnavailable)?;
        let destructive: BTreeSet<ScopeName> = backend
            .tools
            .iter()
            .filter(|tool| tool.effect() == Effect::Destructive)
            .map(|tool| tool.scope.clone())
            .collect();
        let external_sink = backend
            .tools
            .iter()
            .filter(|tool| query.tool.is_none_or(|named| *named == tool.name))
            .any(|tool| tool.action_classes().contains(ActionClass::ExternalSink));
        Ok(TreeState {
            taint: TaintView::Unknown,
            revoked: view.listed,
            destructive,
            external_sink,
        })
    }
}

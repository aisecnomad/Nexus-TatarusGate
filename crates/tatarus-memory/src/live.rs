//! Bridge from authenticated memory operations to the live delegation tree.

use std::sync::atomic::{AtomicI64, Ordering};

use tatarus_core::{TaintFlags, TaintView, Txn};
use tatarus_state_store::live_taint::{Authority, CALL_DEADLINE, Exposure, Scope};

use crate::{
    Action, Enforcement, EntryKey, Error, PartitionTrust, ReadEntry, Session, Unavailable,
};

/// Trusted policy decision on the exact resource, including the registered
/// store, verified principal, route, group membership and action.
pub type EntryPolicy<'a> =
    dyn Fn(&Session<'_>, &EntryKey, Action) -> Result<bool, Unavailable> + Sync + 'a;

/// One authenticated delegation tree. Neither a request nor a storage
/// provider can select the authority, namespace or revision floor.
pub struct LiveEnforcement<'a> {
    authority: &'a Authority,
    scope: Scope,
    minimum: AtomicI64,
    policy: &'a EntryPolicy<'a>,
}

impl<'a> LiveEnforcement<'a> {
    /// Use the verified issuer scope or a trusted durable checkpoint.
    #[must_use]
    pub fn new(authority: &'a Authority, scope: Scope, policy: &'a EntryPolicy<'a>) -> Self {
        Self {
            authority,
            minimum: AtomicI64::new(scope.minimum),
            scope,
            policy,
        }
    }

    /// Latest confirmed revision for the next authenticated handoff.
    #[must_use]
    pub fn checkpoint(&self) -> Scope {
        Scope {
            minimum: self.minimum.load(Ordering::Acquire),
            ..self.scope.clone()
        }
    }

    fn bound(&self, session: &Session<'_>) -> bool {
        session.tenant == &self.scope.tenant && session.tree == &self.scope.tree
    }

    fn observe(&self, scope: &Scope) -> Result<(), Unavailable> {
        if scope.minimum < self.minimum.fetch_max(scope.minimum, Ordering::AcqRel) {
            return Err(Unavailable);
        }
        Ok(())
    }
}

impl Enforcement for LiveEnforcement<'_> {
    fn permits(
        &self,
        session: &Session<'_>,
        key: &EntryKey,
        action: Action,
    ) -> Result<bool, Unavailable> {
        if !self.bound(session) || key.partition.tenant != self.scope.tenant {
            return Ok(false);
        }
        (self.policy)(session, key, action)
    }

    async fn current_taint(&self, session: &Session<'_>) -> Result<TaintView, Unavailable> {
        if !self.bound(session) {
            return Err(Unavailable);
        }
        let Ok(snapshot) = self.authority.sink_snapshot(&self.checkpoint()).await else {
            return Ok(TaintView::Unknown);
        };
        self.observe(&snapshot.scope)?;
        // This route cannot clear compartment or data-class restrictions.
        if !snapshot.exposure.labels.is_empty() {
            return Ok(TaintView::Unknown);
        }
        Ok(snapshot.view())
    }

    async fn raise_taint(&self, tree: &Txn, flags: TaintFlags) -> Result<(), Unavailable> {
        if tree != &self.scope.tree {
            return Err(Unavailable);
        }
        let snapshot = self
            .authority
            .raise(
                &self.checkpoint(),
                &Exposure {
                    flags,
                    ..Exposure::default()
                },
            )
            .await
            .map_err(|_| Unavailable)?;
        self.observe(&snapshot.scope)
    }

    async fn mediate_read(
        &self,
        session: &Session<'_>,
        key: &EntryKey,
        read: impl Future<Output = Result<(ReadEntry, TaintFlags), Error>> + Send,
    ) -> Result<ReadEntry, Error> {
        if !self.bound(session) || key.partition.tenant != self.scope.tenant {
            return Err(Error::Hidden);
        }
        let mut source = Exposure::default();
        source.flags.untrusted_content = key.partition.trust == PartitionTrust::Scratchpad;
        let lease = self
            .authority
            .begin_read(&self.checkpoint(), CALL_DEADLINE, &source)
            .await
            .map_err(|_| Unavailable)?;
        self.observe(lease.scope())?;
        let outcome = read.await;
        // Finish even for a withheld entry. Losing this future instead leaves
        // the durable lease in force. Never release bytes on an ambiguous finish.
        let mut delta = Exposure::default();
        if let Ok((_, flags)) = &outcome {
            delta.flags = *flags;
        }
        let committed = self
            .authority
            .finish(lease, &delta)
            .await
            .map_err(|_| Unavailable)?;
        self.observe(&committed.scope)?;
        outcome.map(|(entry, _)| entry)
    }
}

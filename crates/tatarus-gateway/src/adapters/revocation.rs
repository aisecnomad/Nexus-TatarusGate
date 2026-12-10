//! Revocation: a `tatarus-revocation-state` [`Replica`] fed by the
//! `tatarus-revocation-api` [`DistributionClient`].
//!
//! The replica verifies every entry and heartbeat against the authority's
//! keys and computes the freshness ladder itself. The gateway only feeds it
//! and asks it: a replica that has not verified a heartbeat answers
//! `Unverified`, which `tatarus-pep` refuses, and one that cannot answer at
//! all is reported as unavailable, which is refused too.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tatarus_core::Subject;
use tatarus_pep::{Caller, Port, PortFailure};
use tatarus_revocation::RevocationView;
use tatarus_revocation_api::DistributionClient;
use tatarus_revocation_state::revocation::{Block, Kind, PullEnd, PullRequest, Replica, Selector};

use crate::ports::{RevocationQuery, RevocationSource};

/// The gateway's revocation copy.
#[derive(Clone)]
pub struct ReplicaRevocation {
    replica: Arc<Mutex<Replica>>,
    tenant: String,
}

impl std::fmt::Debug for ReplicaRevocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplicaRevocation")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

impl ReplicaRevocation {
    /// A copy over `replica`, answering for `tenant`.
    #[must_use]
    pub fn new(replica: Replica, tenant: String) -> Self {
        Self {
            replica: Arc::new(Mutex::new(replica)),
            tenant,
        }
    }

    /// The replica, for the feeder and for tests.
    #[must_use]
    pub fn replica(&self) -> Arc<Mutex<Replica>> {
        Arc::clone(&self.replica)
    }

    fn selectors(&self, query: &RevocationQuery<'_>) -> Vec<Selector> {
        let mut selectors = vec![self.selector(Kind::Tenant, &self.tenant)];
        if let Some(token) = query.token {
            selectors.push(self.selector(Kind::Transaction, token.txn.as_str()));
            if let Subject::User(user) = &token.subject {
                selectors.push(self.selector(Kind::User, user.as_str()));
            }
        }
        if let Some(Caller::Workload { id, instance }) = query.caller {
            selectors.push(self.selector(Kind::Workload, id.as_str()));
            if let Some(instance) = instance {
                selectors.push(self.selector(Kind::Instance, instance.as_str()));
            }
        }
        if let Some(backend) = query.backend {
            selectors.push(self.selector(Kind::Backend, backend.as_str()));
        }
        if let Some(tool) = query.tool {
            selectors.push(self.selector(Kind::Tool, tool.as_str()));
        }
        selectors
    }

    fn selector(&self, kind: Kind, value: &str) -> Selector {
        Selector {
            tenant: self.tenant.clone(),
            kind,
            value: value.to_owned(),
        }
    }
}

impl RevocationSource for ReplicaRevocation {
    fn view(&self, query: &RevocationQuery<'_>) -> Port<RevocationView> {
        let selectors = self.selectors(query);
        let started = query
            .token
            .and_then(|t| t.session_started_at)
            .and_then(|at| u64::try_from(at.as_millis()).ok());
        let replica = self.replica.lock().unwrap_or_else(PoisonError::into_inner);
        match replica.view(&selectors, started, Instant::now()) {
            Ok(view) => Ok(view),
            Err(Block::Revoked) => Ok(RevocationView {
                listed: true,
                freshness: replica.freshness(Instant::now()),
                tree_predates_heartbeat: false,
            }),
            Err(Block::Unavailable) => Err(PortFailure::Unavailable),
        }
    }
}

/// Keeps `revocation` current from the authority behind `client` until
/// `shutdown` resolves: pulls new entries and a challenged heartbeat every
/// `interval`, and installs a signed snapshot when the replica needs one.
///
/// A pull that fails leaves the replica as it was, so its freshness decays
/// by the ladder; a failure that invalidates the replica's proof makes it
/// require a fresh heartbeat before it answers `Fresh` again.
pub async fn feed(
    revocation: ReplicaRevocation,
    client: DistributionClient,
    interval: Duration,
    request_timeout: Duration,
    shutdown: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    loop {
        let more = pull_once(&revocation, &client, request_timeout).await;
        if more {
            continue;
        }
        tokio::select! {
            () = &mut shutdown => return,
            () = tokio::time::sleep(interval) => {}
        }
    }
}

/// One pull. Returns whether the authority has more entries waiting.
pub async fn pull_once(
    revocation: &ReplicaRevocation,
    client: &DistributionClient,
    request_timeout: Duration,
) -> bool {
    let now = tokio::time::Instant::now();
    let deadline = now.checked_add(request_timeout).unwrap_or(now);
    let needs_snapshot = revocation
        .replica
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .needs_snapshot();
    if needs_snapshot {
        match client.snapshot(deadline).await {
            Ok(snapshot) => {
                let mut replica = revocation
                    .replica
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if replica.install_snapshot(&snapshot).is_err() {
                    replica.require_fresh_heartbeat();
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    let Ok(challenge) = tatarus_crypto::random::random_array::<32>() else {
        return false;
    };
    let head = revocation
        .replica
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .head()
        .clone();
    let page = match client
        .pull(&PullRequest { head, challenge }, deadline)
        .await
    {
        Ok(page) => page,
        Err(error) => {
            if error.invalidates_proof() {
                revocation
                    .replica
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .require_fresh_heartbeat();
            }
            return false;
        }
    };
    let mut replica = revocation
        .replica
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    for entry in &page.entries {
        if replica.apply_entry(entry).is_err() {
            replica.require_fresh_heartbeat();
            return false;
        }
    }
    match page.end {
        PullEnd::More => true,
        PullEnd::Heartbeat(heartbeat) => {
            let local = tatarus_revocation_state::revocation::unix_ms().unwrap_or(0);
            if replica
                .apply_pull_heartbeat(&heartbeat, local, Instant::now(), challenge)
                .is_err()
            {
                replica.require_fresh_heartbeat();
            }
            false
        }
    }
}

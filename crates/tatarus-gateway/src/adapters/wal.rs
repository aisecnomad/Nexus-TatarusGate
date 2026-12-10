//! Dispatch intents in the Receipt WAL (`tatarus-wal`).
//!
//! The intent is a signed `DispatchIntent` statement naming the operation,
//! the tree, the caller, the backend and tool, the Registry audience and the
//! SHA-256 digest of the exact bytes the gateway will forward. It is
//! appended through a [`WalClient`], which answers only once the replication
//! policy's replicas have acknowledged it; each replica's `FramedLog` has
//! synced the record to disk (`fdatasync`) before it acknowledges. Until
//! then the call does not proceed, and a WAL that cannot take the record
//! refuses the call with `record_unavailable` (503).
//!
//! `tatarus-dispatch-record`'s `DispatchRecorder` is not used: its
//! `dispatch` takes the unbound `tatarus_pep::Forward` and dispatches it
//! itself, while `tatarus-envoy` writes the intent through
//! `DispatchIntentPort` before the token exchange and before the forward is
//! bound. The statement written here carries the same fields; the
//! difference is recorded in `docs/kernel/known-limits.md`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{Clock, SpiffeId, UnixMillis};
use tatarus_pep::{Caller, IntentSeq, Port, PortFailure};
use tatarus_trust::{NodeChain, TrustRoots};
use tatarus_wal::client::{BoxFuture, ReplicaAck, ReplicaSpec, Transport, TransportError};
use tatarus_wal::statement::{BundleVersions, DispatchIntent};
use tatarus_wal::{NodeSigner, Statement, WalClient, WalRecord, WalStore};

use crate::ports::{IntentLog, IntentRecord};

/// What every intent of this gateway carries besides the call's own facts.
#[derive(Debug, Clone)]
pub struct IntentDefaults {
    /// The version of the signed Registry the route was resolved from.
    pub registry_version: u64,
    /// The version of the signed platform policy bundle the Engine decides
    /// with. It carries the floor and every team's policy, so the intent
    /// names it against the route's namespace.
    pub policy_bundle_version: u64,
    /// How long after the intent the call may still be sent.
    pub call_window: Duration,
}

/// The [`IntentLog`] over a [`WalClient`].
pub struct WalIntentLog {
    wal: WalClient,
    signer: NodeSigner,
    clock: Arc<dyn Clock>,
    defaults: IntentDefaults,
    runtime: tokio::runtime::Handle,
}

impl std::fmt::Debug for WalIntentLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalIntentLog")
            .field("node", self.signer.subject())
            .field("defaults", &self.defaults)
            .finish_non_exhaustive()
    }
}

impl WalIntentLog {
    /// Intents signed by `signer` and appended through `wal`. The append
    /// runs on `runtime`, from the decision's blocking thread.
    #[must_use]
    pub fn new(
        wal: WalClient,
        signer: NodeSigner,
        clock: Arc<dyn Clock>,
        defaults: IntentDefaults,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            wal,
            signer,
            clock,
            defaults,
            runtime,
        }
    }
}

impl IntentLog for WalIntentLog {
    fn record(&self, intent: &IntentRecord<'_>) -> Port<IntentSeq> {
        // The intent names a tree and the workload that acts in it; a call
        // without both cannot be attributed, so it is not recorded.
        let (Some(token), Some(Caller::Workload { id: actor, .. })) = (intent.token, intent.caller)
        else {
            return Err(PortFailure::Malformed);
        };
        let policy_bundle_versions = BundleVersions::new(
            [(
                intent.route.namespace.clone(),
                self.defaults.policy_bundle_version,
            )]
            .into(),
        )
        .map_err(|_| PortFailure::Malformed)?;
        let now = self.clock.now();
        let statement = Statement::Intent(DispatchIntent {
            operation_id: intent.operation.clone(),
            node: self.signer.subject().clone(),
            time: now,
            txn: token.txn.clone(),
            sub: token.subject.clone(),
            actor: actor.clone(),
            backend: intent.route.backend.clone(),
            tool: intent.tool.name.clone(),
            target: intent.route.audience.clone(),
            request_digest: *intent.body_digest,
            idempotency_key_digest: None,
            tool_pin: intent.tool.pin,
            registry_version: self.defaults.registry_version,
            policy_bundle_versions,
            revocation_seq: 0,
            call_deadline: now.plus(self.defaults.call_window),
            high_impact: intent.tool.target.is_high_impact(),
            approval_h: None,
        });
        let record = self
            .signer
            .sign(&statement, self.clock.as_ref())
            .map_err(|_| PortFailure::Unavailable)?;
        let durable = self
            .runtime
            .block_on(self.wal.append(&record))
            .map_err(|_| PortFailure::Unavailable)?;
        let position = durable
            .acks()
            .first()
            .map(|ack| ack.position)
            .ok_or(PortFailure::Unavailable)?;
        Ok(IntentSeq(position))
    }
}

/// A WAL replica in the gateway's own process: a [`WalStore`] on a local
/// directory, which syncs each record before it acknowledges.
///
/// It checks each record's signer chain against the trust roots as a
/// replica server does. It is one replica: losing the disk loses the
/// intents, so a deployment that needs the WAL to outlive the node uses
/// networked replicas with a quorum instead (`known-limits.md`).
pub struct LocalReplica {
    store: WalStore,
    identity: SpiffeId,
    chain: NodeChain,
    roots: TrustRoots,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for LocalReplica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalReplica")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl LocalReplica {
    /// Opens (or creates) the store in `dir`.
    ///
    /// # Errors
    /// The store's error when the directory cannot be opened or its log is
    /// damaged.
    pub fn open(
        dir: &Path,
        identity: SpiffeId,
        chain: NodeChain,
        roots: TrustRoots,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, tatarus_wal::StoreError> {
        let (store, _report) = WalStore::open(dir, tatarus_wal::store::default_log_options())?;
        Ok(Self {
            store,
            identity,
            chain,
            roots,
            clock,
        })
    }

    /// The replica's identity, for its [`ReplicaSpec`].
    #[must_use]
    pub const fn identity(&self) -> &SpiffeId {
        &self.identity
    }
}

impl Transport for LocalReplica {
    fn append<'a>(
        &'a self,
        _replica: &'a ReplicaSpec,
        record: &'a WalRecord,
        deadline: tokio::time::Instant,
    ) -> BoxFuture<'a, Result<ReplicaAck, TransportError>> {
        Box::pin(async move {
            let as_of: UnixMillis = self.clock.now();
            let verified = record
                .verify_with_chain(&self.chain, &self.roots, as_of)
                .map_err(|_| TransportError::Refused(tatarus_core::Reason::RecordUnavailable))?;
            let appended = tokio::time::timeout_at(deadline, self.store.append(&verified))
                .await
                .map_err(|_| TransportError::Deadline)?
                .map_err(|_| TransportError::Refused(tatarus_core::Reason::RecordUnavailable))?;
            Ok(ReplicaAck {
                replica: self.identity.clone(),
                digest: verified.digest(),
                position: appended.position,
            })
        })
    }
}

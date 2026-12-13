//! The mint log: every token the service releases has its record on a Receipt WAL quorum first.
//!
//! The service signs a record for the token it minted with the node audit key it holds and
//! appends it to the Receipt WAL's replicas. The token leaves the process only when the quorum
//! has acknowledged. If the record cannot be made durable the token is dropped and the caller is
//! refused with [`Reason::RecordUnavailable`], or with
//! the signer's own reason where it has one (a key held in evaluation custody may not sign the
//! record of a high-impact mint: [`Reason::EvaluationKeyCustody`](tatarus_core::Reason)). A
//! token with no record is a token an auditor cannot account for, and one that was minted for a
//! call whose operation is then burnt is an outage the operator sees, not a credential nobody
//! knows about.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tatarus_core::{Clock, Reason};
use tatarus_wal::statement::{ApprovalUse, MintKind, MintRecord};
use tatarus_wal::{NodeSigner, Statement, WalClient};

/// A boxed future, so that a log can be a trait object.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The record could not be made durable. The caller is given [`MintLogUnavailable::reason`] and
/// nothing else; the detail is in the service's own log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the mint record could not be made durable")]
pub struct MintLogUnavailable {
    reason: Reason,
}

impl MintLogUnavailable {
    /// The log is down or did not answer in time: [`Reason::RecordUnavailable`].
    #[must_use]
    pub const fn outage() -> Self {
        Self {
            reason: Reason::RecordUnavailable,
        }
    }

    /// The record was refused for a reason the caller can act on.
    #[must_use]
    pub const fn because(reason: Reason) -> Self {
        Self { reason }
    }

    /// The reason the caller is refused with.
    #[must_use]
    pub const fn reason(self) -> Reason {
        self.reason
    }
}

/// Where mint records are kept.
pub trait MintLog: Send + Sync {
    /// Before releasing an approved credential, establish both WAL records
    /// for the same operation. A partial append withholds the token.
    fn record_mint<'a>(
        &'a self,
        record: &'a MintRecord,
        approval: Option<&'a ApprovalUse>,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        Box::pin(async move {
            match (record.approval_h, approval) {
                (None, None) => {}
                (Some(h), Some(used))
                    if used.h == h
                        && record.operation_id.as_ref() == Some(&used.operation_id)
                        && record.txn == used.txn
                        && record.time == used.time
                        && record.kind == MintKind::Exchange
                        && record.request_digest.is_some() =>
                {
                    self.record_approval(used).await?;
                }
                _ => return Err(MintLogUnavailable::outage()),
            }
            self.record(record).await
        })
    }

    /// A log with no support for approval evidence must withhold an
    /// approved token. Ordinary mints have no such requirement.
    fn record_approval<'a>(
        &'a self,
        _approval: &'a ApprovalUse,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        Box::pin(async { Err(MintLogUnavailable::outage()) })
    }

    /// Makes `record` durable, or says it could not.
    fn record<'a>(
        &'a self,
        record: &'a MintRecord,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>>;
}

/// The Receipt WAL as a mint log.
pub struct WalMintLog {
    signer: Arc<NodeSigner>,
    client: WalClient,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for WalMintLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalMintLog")
            .field("node", self.signer.subject())
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl WalMintLog {
    /// A log that signs with `signer`, whose certificate must name the service's own SPIFFE ID
    /// (a statement names its writer, and a replica refuses one that names another), and writes
    /// through `client`.
    #[must_use]
    pub fn new(signer: Arc<NodeSigner>, client: WalClient, clock: Arc<dyn Clock>) -> Self {
        Self {
            signer,
            client,
            clock,
        }
    }

    async fn append(&self, statement: Statement) -> Result<(), MintLogUnavailable> {
        let signed = self
            .signer
            .sign(&statement, self.clock.as_ref())
            .map_err(|error| {
                tracing::error!(%error, "could not sign a mint record");
                MintLogUnavailable::because(error.reason())
            })?;
        self.client
            .append(&signed)
            .await
            .map(|_| ())
            .map_err(|error| {
                tracing::error!(%error, "the Receipt WAL did not acknowledge a mint record");
                MintLogUnavailable::because(error.reason())
            })
    }
}

impl MintLog for WalMintLog {
    fn record<'a>(
        &'a self,
        record: &'a MintRecord,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        Box::pin(self.append(Statement::Mint(record.clone())))
    }

    fn record_approval<'a>(
        &'a self,
        approval: &'a ApprovalUse,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        Box::pin(self.append(Statement::ApprovalUse(approval.clone())))
    }
}

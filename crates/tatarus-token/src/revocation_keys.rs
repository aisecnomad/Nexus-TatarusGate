//! The identities a gate-2 revocation lookup checks for one request (spec:
//! *Revocation and kill switch*, "Revocable: txn; workload SPIFFE ID;
//! pod_uid; user sub; tool or backend; tenant namespace").
//!
//! A plain data type: the revocation crate consumes it without this crate
//! depending on the revocation list. Restrictive state wins, so a request is
//! refused if *any* listed subject is revoked — including every actor in the
//! token's chain, not only the presenting workload.

use crate::jws::VerifiedToken;

/// Kind of revocable subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RevocationSubject {
    /// A delegation tree.
    Txn,
    /// A workload SPIFFE ID (presenting peer or any actor in the chain).
    Workload,
    /// A pod instance.
    PodInstance,
    /// A user: all their trees.
    User,
    /// A tool or backend.
    ToolOrBackend,
    /// A tenant namespace.
    Tenant,
}

/// Every identity to check for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationKeys {
    /// `txn` claim.
    pub txn: String,
    /// Verified mTLS peer SPIFFE ID, then every actor in the `act` chain.
    pub workloads: Vec<String>,
    /// `pod_uid` claim.
    pub pod_uid: String,
    /// `sub` claim.
    pub user_sub: String,
    /// The tool or backend the request targets, when known at gate 2.
    pub tool_or_backend: Option<String>,
    /// Tenant namespace from the verified route (never from the token).
    pub tenant: String,
}

impl RevocationKeys {
    /// Collects the identities for a verified token presented by
    /// `peer_spiffe_id` on a route in `tenant`.
    #[must_use]
    pub fn for_request(
        token: &VerifiedToken,
        peer_spiffe_id: &str,
        tool_or_backend: Option<&str>,
        tenant: &str,
    ) -> Self {
        let c = token.claims();
        let mut workloads = vec![peer_spiffe_id.to_owned()];
        if let Some(act) = &c.act {
            for actor in act.chain() {
                if !workloads.contains(&actor.sub) {
                    workloads.push(actor.sub.clone());
                }
            }
        }
        Self {
            txn: c.txn.as_str().to_owned(),
            workloads,
            pod_uid: c.pod_uid.clone(),
            user_sub: c.sub.clone(),
            tool_or_backend: tool_or_backend.map(str::to_owned),
            tenant: tenant.to_owned(),
        }
    }

    /// Every `(kind, value)` pair to look up.
    pub fn subjects(&self) -> impl Iterator<Item = (RevocationSubject, &str)> {
        let fixed = [
            (RevocationSubject::Txn, self.txn.as_str()),
            (RevocationSubject::PodInstance, self.pod_uid.as_str()),
            (RevocationSubject::User, self.user_sub.as_str()),
            (RevocationSubject::Tenant, self.tenant.as_str()),
        ];
        fixed
            .into_iter()
            .chain(
                self.workloads
                    .iter()
                    .map(|w| (RevocationSubject::Workload, w.as_str())),
            )
            .chain(
                self.tool_or_backend
                    .iter()
                    .map(|t| (RevocationSubject::ToolOrBackend, t.as_str())),
            )
    }
}

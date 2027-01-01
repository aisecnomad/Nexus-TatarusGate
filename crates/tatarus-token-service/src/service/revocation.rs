//! Revocation selectors and the checks shared by mint, exchange and renewal.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_core::{BackendName, Namespace, PodUid, SpiffeId, Subject, ToolName, Txn, UnixMillis};
use tatarus_net::PeerIdentity;
use tatarus_token::ActorChain;

use super::{MintError, RevocationQuery};

/// The revocation selectors checked at mint and renewal (`REV-012..023`), and the authenticated
/// IdP session cutoff (`RMP-033`, `V23`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationSelector {
    /// `REV-015`: Revoke one delegation tree by `txn`.
    Txn(Txn),
    /// `REV-016`: Revoke every instance of a workload by `SpiffeId`.
    Workload(SpiffeId),
    /// `REV-017`: Revoke one pod replica by `PodUid`.
    PodInstance(PodUid),
    /// `REV-018`: Revoke a user or scheduled subject permanently until two-person lift (`REV-059`).
    Subject(Subject),
    /// `RMP-033` / `V23`: Session-ending IdP event invalidating trees whose `session_started_at <= cutoff`
    /// (and refusing fail-closed if a user tree lacks `session_started_at`).
    SessionCutoff {
        /// Originating user subject.
        sub: Subject,
        /// Authenticated session-end cutoff timestamp.
        cutoff: UnixMillis,
    },
    /// `REV-019`: Revoke an entire backend.
    Backend(BackendName),
    /// `REV-019`: Revoke a single tool on a backend.
    Tool {
        /// Backend name.
        backend: BackendName,
        /// Tool name.
        tool: ToolName,
    },
    /// `REV-020`, `REV-021`: Kill an entire tenant namespace (blocks both actors and audiences in it).
    TenantNamespace(Namespace),
    /// `REV-022`, `REV-023`: Revoke a logical agent label inside a shared runtime (recorded as advisory).
    AdvisoryAgentLabel(String),
}

/// Active in-memory revocation set consulted synchronously before every mint and renewal (`REV-012`, `REV-013`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevocationSet {
    txns: BTreeSet<Txn>,
    workloads: BTreeSet<SpiffeId>,
    pods: BTreeSet<PodUid>,
    subjects: BTreeSet<Subject>,
    session_cutoffs: BTreeMap<Subject, UnixMillis>,
    backends: BTreeSet<BackendName>,
    tools: BTreeSet<(BackendName, ToolName)>,
    namespaces: BTreeSet<Namespace>,
    advisory_labels: BTreeSet<String>,
}

impl RevocationSet {
    /// Creates an empty [`RevocationSet`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a [`RevocationSelector`] into the active set.
    pub fn insert(&mut self, selector: RevocationSelector) {
        match selector {
            RevocationSelector::Txn(t) => {
                self.txns.insert(t);
            }
            RevocationSelector::Workload(s) => {
                self.workloads.insert(s);
            }
            RevocationSelector::PodInstance(p) => {
                self.pods.insert(p);
            }
            RevocationSelector::Subject(s) => {
                self.subjects.insert(s);
            }
            RevocationSelector::SessionCutoff { sub, cutoff } => {
                self.session_cutoffs
                    .entry(sub)
                    .and_modify(|cur| {
                        if cutoff > *cur {
                            *cur = cutoff;
                        }
                    })
                    .or_insert(cutoff);
            }
            RevocationSelector::Backend(b) => {
                self.backends.insert(b);
            }
            RevocationSelector::Tool { backend, tool } => {
                self.tools.insert((backend, tool));
            }
            RevocationSelector::TenantNamespace(ns) => {
                self.namespaces.insert(ns);
            }
            RevocationSelector::AdvisoryAgentLabel(lbl) => {
                self.advisory_labels.insert(lbl);
            }
        }
    }

    pub(super) fn check_transport_peer(
        &self,
        peer: &PeerIdentity,
        pod: &PodUid,
    ) -> Result<(), MintError> {
        self.check_transport_identity(peer.spiffe_id(), pod)
    }

    pub(super) fn check_transport_identity(
        &self,
        spiffe_id: &SpiffeId,
        pod: &PodUid,
    ) -> Result<(), MintError> {
        let namespace = spiffe_id.namespace().ok_or(MintError::InvalidParameter(
            "authenticated peer has no platform namespace",
        ))?;
        let kind = if self.workloads.contains(spiffe_id) {
            "spiffe_id"
        } else if self.pods.contains(pod) {
            "pod_uid"
        } else if self.namespaces.contains(&namespace) {
            "tenant_namespace"
        } else {
            return Ok(());
        };
        Err(MintError::Revoked {
            kind,
            advisory: false,
        })
    }

    /// Refuses a workload that is revoked itself or whose tenant namespace is.
    pub(super) fn check_workload(&self, workload: &SpiffeId) -> Result<(), MintError> {
        let kind = if self.workloads.contains(workload) {
            "spiffe_id"
        } else if workload
            .namespace()
            .is_some_and(|namespace| self.namespaces.contains(&namespace))
        {
            "tenant_namespace"
        } else {
            return Ok(());
        };
        Err(MintError::Revoked {
            kind,
            advisory: false,
        })
    }

    /// Refuses an edge initiator that is revoked as a workload, as a tenant, or as the one pod
    /// instance its certificate names (`REV-017`). A kill of a compromised edge replica has to
    /// stop that replica opening trees while its healthy siblings go on.
    ///
    /// `pod` is `None` when the certificate names no pod instance. A pod-instance kill does not
    /// match that edge: there is no instance id to compare, and the kill is not applied to every
    /// replica of the workload. A workload kill and a tenant kill still match, so an edge that
    /// cannot be named as an instance is stopped by those. See TS6.
    pub(super) fn check_edge(
        &self,
        edge: &SpiffeId,
        pod: Option<&PodUid>,
    ) -> Result<(), MintError> {
        self.check_workload(edge)?;
        if pod.is_some_and(|pod| self.pods.contains(pod)) {
            return Err(MintError::Revoked {
                kind: "pod_uid",
                advisory: false,
            });
        }
        Ok(())
    }

    /// Refuses a token whose actor chain names a revoked workload or tenant (`REV-016`,
    /// `REV-020`). A delegation is only as good as every workload that passed it on, so the
    /// earlier actors are checked as well as the caller.
    pub(super) fn check_actor_chain(&self, chain: Option<&ActorChain>) -> Result<(), MintError> {
        chain
            .into_iter()
            .flat_map(ActorChain::actors)
            .try_for_each(|actor| self.check_workload(actor))
    }

    pub(super) fn check(&self, q: &RevocationQuery<'_>) -> Result<(), MintError> {
        if self.txns.contains(q.txn) {
            return Err(MintError::Revoked {
                kind: "txn",
                advisory: false,
            });
        }
        if self.subjects.contains(q.sub) {
            return Err(MintError::Revoked {
                kind: "sub",
                advisory: false,
            });
        }
        if let Some(&cutoff) = self.session_cutoffs.get(q.sub) {
            match q.session_started_at {
                Some(started) if started > cutoff => {}
                _ => {
                    return Err(MintError::Revoked {
                        kind: "idp_session_cutoff",
                        advisory: false,
                    });
                }
            }
        }
        if self.workloads.contains(q.actor_spiffe) || self.workloads.contains(q.target_spiffe) {
            return Err(MintError::Revoked {
                kind: "spiffe_id",
                advisory: false,
            });
        }
        if self.pods.contains(q.actor_pod) {
            return Err(MintError::Revoked {
                kind: "pod_uid",
                advisory: false,
            });
        }
        if self.backends.contains(q.target_backend) {
            return Err(MintError::Revoked {
                kind: "backend",
                advisory: false,
            });
        }
        // A token names its backend and scope, not a tool, so one minted without a tool is good
        // for every tool of the backend. While any tool of the backend is revoked, a request
        // that names no tool is refused with the revoked one (`REV-019`).
        let tool_revoked = match q.target_tool {
            Some(tool) => self
                .tools
                .contains(&(q.target_backend.clone(), tool.clone())),
            None => self
                .tools
                .iter()
                .any(|(backend, _)| backend == q.target_backend),
        };
        if tool_revoked {
            return Err(MintError::Revoked {
                kind: "tool",
                advisory: false,
            });
        }
        if self.namespaces.contains(q.actor_ns) || self.namespaces.contains(q.target_ns) {
            return Err(MintError::Revoked {
                kind: "tenant_namespace",
                advisory: false,
            });
        }
        if let Some(lbl) = q.advisory_label
            && self.advisory_labels.contains(lbl)
        {
            return Err(MintError::Revoked {
                kind: "agent_label",
                advisory: true,
            });
        }
        Ok(())
    }
}

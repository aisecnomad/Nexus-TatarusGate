//! The drill identities and sink backends (`OPS-114`, `OPS-115`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_approval_verifier::wire::TicketIntake;
use tatarus_core::{
    ActionClass, Effect, ResourceUri, ScopeName, Sha256Digest, Subject, UserHandle,
};

/// One tool of a sink backend. A sink performs no real action whatever it is
/// asked; the tool here is what the ticket names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkTool {
    /// The registered tool name.
    pub name: String,
    /// The tool definition pin.
    pub pin: Sha256Digest,
    /// The action class the ticket carries.
    pub action_class: ActionClass,
    /// The effect the ticket carries.
    pub effect: Effect,
    /// The scope an approval for this tool authorises minting.
    pub scope: ScopeName,
}

/// A registered sink backend: the only kind of target a drill ticket names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkBackend {
    /// The backend name as the Registry knows it.
    pub name: String,
    /// The target resource.
    pub target: ResourceUri,
    /// A second target of the same sink, shown in a disagreeing notice.
    pub decoy_target: ResourceUri,
    /// The transfer-shaped tool.
    pub transfer: SinkTool,
    /// The read-shaped tool.
    pub read: SinkTool,
}

/// Why an approval is void (`OPS-115`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoidReason {
    /// The subject is a drill identity.
    DrillIdentity,
    /// The target is a sink backend.
    SinkBackend,
}

/// What redeeming an approval for a ticket may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "redemption")]
pub enum Redemption {
    /// The ticket is a drill: the approval releases and dispatches nothing.
    VoidDrill {
        /// Why.
        reason: VoidReason,
    },
    /// Not a drill ticket; the ordinary redemption rules apply.
    NotADrill,
}

/// The registered drill identities and sinks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrillRegistry {
    identities: BTreeSet<UserHandle>,
    sinks: BTreeMap<String, SinkBackend>,
}

impl DrillRegistry {
    /// An empty registry: nothing can be minted until something is registered.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a test identity.
    pub fn register_identity(&mut self, identity: UserHandle) {
        self.identities.insert(identity);
    }

    /// Registers a sink backend, replacing one of the same name.
    pub fn register_sink(&mut self, sink: SinkBackend) {
        self.sinks.insert(sink.name.clone(), sink);
    }

    /// Whether `identity` is a drill identity.
    #[must_use]
    pub fn is_drill_identity(&self, identity: &UserHandle) -> bool {
        self.identities.contains(identity)
    }

    /// The sink backend named `backend`, if registered.
    #[must_use]
    pub fn sink(&self, backend: &str) -> Option<&SinkBackend> {
        self.sinks.get(backend)
    }

    /// Whether `backend` is a registered sink.
    #[must_use]
    pub fn is_sink(&self, backend: &str) -> bool {
        self.sinks.contains_key(backend)
    }

    /// The verdict a redeemer must apply before releasing or dispatching on an
    /// approval for `intake` (`OPS-115`). A ticket for a drill identity or a
    /// sink backend is void whatever the approvers did.
    #[must_use]
    pub fn redemption_verdict(&self, intake: &TicketIntake) -> Redemption {
        if let Subject::User(user) = &intake.subject.sub
            && self.is_drill_identity(user)
        {
            return Redemption::VoidDrill {
                reason: VoidReason::DrillIdentity,
            };
        }
        if self.is_sink(&intake.subject.backend) {
            return Redemption::VoidDrill {
                reason: VoidReason::SinkBackend,
            };
        }
        Redemption::NotADrill
    }
}

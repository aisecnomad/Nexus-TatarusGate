//! Data zones (spec: *Inspection*, zones; principle 5).
//!
//! Z1 may instruct (pinned system prompts, verified internal documents, pinned
//! tool/skill definitions). Z2 may direct the task within policy (the
//! authenticated user's own prompts, internal agents acting for that user).
//! Z3 may only inform (everything else). A zone is decided by who *wrote* the
//! content, from signed grants, never by the content or the agent: an agent
//! process can only lower a zone.

use std::fmt;

/// A data zone. Ordered by trust: `Z1 < Z2 < Z3` means Z1 is most trusted,
/// so [`Zone::least_trusted`] is `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Zone {
    /// May instruct.
    Z1,
    /// May direct the task within policy.
    Z2,
    /// May only inform.
    Z3,
}

impl Zone {
    /// The less trusted of two zones.
    #[must_use]
    pub fn least_trusted(self, other: Self) -> Self {
        self.max(other)
    }

    /// Least trusted of many; an empty input is Z3 (nothing attests it).
    pub fn least_trusted_of(zones: impl IntoIterator<Item = Self>) -> Self {
        zones.into_iter().max().unwrap_or(Self::Z3)
    }

    /// Whether content in this zone may ask for an action.
    #[must_use]
    pub fn may_direct(self) -> bool {
        self != Self::Z3
    }

    /// Wire label (`Z1`, `Z2`, `Z3`).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Z1 => "Z1",
            Self::Z2 => "Z2",
            Self::Z3 => "Z3",
        }
    }
}

impl fmt::Display for Zone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Registry trust tier of a source (0, 1 internal; 2 partner; 3 untrusted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustTier {
    /// Tier 0.
    T0,
    /// Tier 1.
    T1,
    /// Tier 2 (partner).
    T2,
    /// Tier 3 (untrusted).
    T3,
}

/// Zone of content from a registered source.
///
/// * No signed grant, or tier 2/3 ⇒ Z3.
/// * Otherwise the less trusted of the grant and what the AgentBOM requested.
/// * Z1 is never granted to a tool result here: Z1 is earned by digest
///   match ([`earn_z1`]), so a grant naming Z1 yields Z2 for tool output.
#[must_use]
pub fn source_zone(granted: Option<Zone>, requested: Option<Zone>, tier: TrustTier) -> Zone {
    let Some(granted) = granted else {
        return Zone::Z3;
    };
    if tier >= TrustTier::T2 {
        return Zone::Z3;
    }
    let zone = granted.least_trusted(requested.unwrap_or(granted));
    zone.max(Zone::Z2)
}

/// Z1 is earned: content is Z1 only when its digest equals a pinned digest
/// (hardened system prompt, verified document). Anything else is Z3.
#[must_use]
pub fn earn_z1(
    content_digest: &tatarus_crypto::Sha256Digest,
    pinned: &[tatarus_crypto::Sha256Digest],
) -> Zone {
    if pinned
        .iter()
        .any(|p| tatarus_crypto::constant_time_eq(&p.0, &content_digest.0))
    {
        Zone::Z1
    } else {
        Zone::Z3
    }
}

/// How a user turn entered the edge (recorded with the goal turn).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMethod {
    /// Typed.
    Typed,
    /// Pasted.
    Pasted,
    /// Dictated.
    Dictated,
    /// Attached file.
    Attached,
    /// The client sent no input-method metadata.
    Unattested,
}

/// Route option `pastedContent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PastedContent {
    /// Pasted text stays Z2 (the specification's default and a known gap).
    #[default]
    Keep,
    /// Pasted and unattested blocks are Z3.
    Demote,
}

/// Zone of one block of an authenticated user's turn.
#[must_use]
pub fn user_block_zone(method: InputMethod, route: PastedContent) -> Zone {
    match (method, route) {
        (InputMethod::Attached, _) => Zone::Z3, // uploads are Z3 unless they match a verified document
        (InputMethod::Pasted | InputMethod::Unattested, PastedContent::Demote) => Zone::Z3,
        _ => Zone::Z2,
    }
}

/// Zone of a memory entry written by a tree: the least trusted zone the tree
/// had taken in, never Z1, never more trusted than the store's grant.
#[must_use]
pub fn memory_write_zone(tree_least_trusted: Zone, store_grant: Zone) -> Zone {
    tree_least_trusted.least_trusted(store_grant).max(Zone::Z2)
}

/// Zone of a message from an internal agent: the less trusted of the agent's
/// grant and the least trusted zone its tree has taken in.
#[must_use]
pub fn agent_message_zone(agent_grant: Zone, tree_least_trusted: Zone) -> Zone {
    agent_grant.least_trusted(tree_least_trusted)
}

/// Applies a label proposed by a cooperative component (middleware): it may
/// lower trust, never raise it.
#[must_use]
pub fn apply_cooperative_label(verified: Zone, proposed: Zone) -> Zone {
    verified.least_trusted(proposed)
}

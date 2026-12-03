//! The protocol revisions this crate mediates, and the era of each.
//!
//! The list is closed and lives only here. A revision that is not in it is
//! refused wherever it appears: in a header, in per-request metadata or in an
//! `initialize` answer.

/// One of the two protocol families.
///
/// The families are not wire-compatible, and this crate never converts a
/// message of one into the other. A client's request is served in the era it
/// opened in, toward a tool server of the same era.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Era {
    /// Revisions 2025-06-18 and 2025-11-25: an `initialize` handshake, an
    /// optional session header, `ping`, and server-to-client requests on
    /// event streams.
    Legacy,
    /// Revision 2026-07-28: stateless, POST only, mirrored headers,
    /// per-request metadata and "input required" results.
    Modern,
}

/// A protocol revision that this crate supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Revision {
    /// Revision 2025-06-18.
    V2025_06_18,
    /// Revision 2025-11-25.
    V2025_11_25,
    /// Revision 2026-07-28.
    V2026_07_28,
}

impl Revision {
    /// Every supported revision, oldest first.
    pub const SUPPORTED: [Self; 3] = [Self::V2025_06_18, Self::V2025_11_25, Self::V2026_07_28];

    /// The text a peer writes: a header value, a `protocolVersion` member.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2025_06_18 => "2025-06-18",
            Self::V2025_11_25 => "2025-11-25",
            Self::V2026_07_28 => "2026-07-28",
        }
    }

    /// The era this revision belongs to.
    #[must_use]
    pub const fn era(self) -> Era {
        match self {
            Self::V2025_06_18 | Self::V2025_11_25 => Era::Legacy,
            Self::V2026_07_28 => Era::Modern,
        }
    }

    /// Reads a revision from its exact text. Returns `None` for anything
    /// that is not in the closed list, including a different letter case and
    /// surrounding whitespace: two spellings of one version would let a gateway
    /// and a server disagree about which revision a request is in.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::SUPPORTED
            .into_iter()
            .find(|revision| revision.as_str() == text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_revision_round_trips_through_its_text() {
        for revision in Revision::SUPPORTED {
            assert_eq!(Revision::parse(revision.as_str()), Some(revision));
        }
    }

    #[test]
    fn only_the_exact_text_of_a_listed_revision_parses() {
        for bad in [
            "",
            "2024-11-05",
            "2025-03-26",
            "2026-07-29",
            " 2026-07-28",
            "2026-07-28 ",
            "2026-07-28\n",
            "2026_07_28",
            "draft",
            "latest",
        ] {
            assert_eq!(Revision::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn eras_follow_the_specification() {
        assert_eq!(Revision::V2025_06_18.era(), Era::Legacy);
        assert_eq!(Revision::V2025_11_25.era(), Era::Legacy);
        assert_eq!(Revision::V2026_07_28.era(), Era::Modern);
    }
}

//! Data zones: how far a piece of content may be trusted to instruct.
//!
//! Every input carries a zone. Only Zones 1 and 2 may instruct an agent.
//! Zone 3 content is data: it may be read, summarised and quoted, and an
//! instruction found inside it has no authority.

use serde::{Deserialize, Serialize};

/// The zone of a piece of content. The order is by distrust:
/// `Zone1 < Zone2 < Zone3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum DataZone {
    /// Pinned system prompts, verified documents and pinned tool definitions.
    Zone1,
    /// Authenticated user prompts, and approved internal agents and tools.
    Zone2,
    /// Everything else.
    Zone3,
}

impl DataZone {
    /// The zone of content whose origin is not known.
    pub const LEAST_TRUSTED: Self = Self::Zone3;

    /// Reads a recorded zone, taking "not recorded" as Zone 3.
    #[must_use]
    pub fn from_recorded(recorded: Option<Self>) -> Self {
        recorded.unwrap_or(Self::LEAST_TRUSTED)
    }

    /// Whether content in this zone may instruct an agent.
    ///
    /// # Examples
    ///
    /// ```
    /// use tatarus_core::DataZone;
    ///
    /// assert!(DataZone::Zone1.may_instruct());   // pinned system prompt
    /// assert!(DataZone::Zone2.may_instruct());   // authenticated user
    /// assert!(!DataZone::Zone3.may_instruct());  // web page — data only
    /// ```
    #[must_use]
    pub const fn may_instruct(self) -> bool {
        matches!(self, Self::Zone1 | Self::Zone2)
    }

    /// The zone of a value assembled from two sources: the less trusted one.
    #[must_use]
    pub fn combine(self, other: Self) -> Self {
        self.max(other)
    }

    /// The zone number, 1 to 3.
    #[must_use]
    pub const fn as_number(self) -> u8 {
        match self {
            Self::Zone1 => 1,
            Self::Zone2 => 2,
            Self::Zone3 => 3,
        }
    }
}

impl TryFrom<u8> for DataZone {
    type Error = &'static str;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::Zone1),
            2 => Ok(Self::Zone2),
            3 => Ok(Self::Zone3),
            _ => Err("data zone must be 1, 2 or 3"),
        }
    }
}

impl From<DataZone> for u8 {
    fn from(v: DataZone) -> u8 {
        v.as_number()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_zones_one_and_two_may_instruct() {
        assert!(DataZone::Zone1.may_instruct());
        assert!(DataZone::Zone2.may_instruct());
        assert!(!DataZone::Zone3.may_instruct());
        assert!(!DataZone::from_recorded(None).may_instruct());
    }

    #[test]
    fn combining_takes_the_less_trusted_zone() {
        assert_eq!(DataZone::Zone1.combine(DataZone::Zone3), DataZone::Zone3);
        assert_eq!(DataZone::Zone2.combine(DataZone::Zone1), DataZone::Zone2);
        assert!(DataZone::try_from(0).is_err());
        assert!(DataZone::try_from(4).is_err());
    }
}

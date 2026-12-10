//! Scanner findings and their severity.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};

/// The surface on which the scanner found something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Surface {
    /// Source code and build artifacts.
    Code,
    /// Identity providers and federation.
    Identity,
    /// Gateway and proxy configurations.
    Gateway,
    /// Low-code and no-code integrations.
    LowCode,
    /// SaaS grants and configurations.
    Saas,
    /// Cloud provider resources.
    Cloud,
    /// Endpoint (workstation/runner) configurations.
    Endpoint,
    /// Network flow analysis.
    Network,
    /// Runtime observations.
    Runtime,
}

/// How confident the scanner is in the finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Confidence {
    /// The scanner could not classify the observation.
    Unclassified,
    /// Heuristic match, may be a false positive.
    Low,
    /// Pattern match with corroborating signals.
    Medium,
    /// Cryptographic or identity-based evidence.
    High,
}

/// Whether the finding is inside or outside the mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Boundary {
    /// Inside the mesh: the identity was attested by the mesh itself.
    InsideMesh,
    /// Outside the mesh: IDE config, SaaS grant, cloud bot, etc.
    OutsideMesh,
}

/// A single finding from a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Which surface the finding came from.
    pub surface: Surface,
    /// Identity of the workload, if the scanner could resolve one.
    pub identity: Option<SpiffeId>,
    /// The inventory generation the finding was compared against.
    pub inventory_generation: u64,
    /// Whether the finding is inside or outside the mesh.
    pub boundary: Boundary,
    /// How confident the scanner is.
    pub confidence: Confidence,
    /// A human-readable description.
    pub description: String,
    /// When the scanner observed this.
    pub observed_at: UnixMillis,
    /// Digest of the evidence (e.g. the scan report).
    pub evidence_digest: Option<Sha256Digest>,
}

impl Finding {
    /// Whether the scanner could not classify this observation.
    #[must_use]
    pub fn is_unclassified(&self) -> bool {
        self.confidence == Confidence::Unclassified
    }

    /// Whether automated holds are eligible for this finding.
    /// Unclassified findings hold nothing. Outside-mesh findings alert
    /// only. Only inside-mesh findings with at least low confidence
    /// qualify.
    #[must_use]
    pub fn eligible_for_auto_hold(&self) -> bool {
        self.boundary == Boundary::InsideMesh
            && self.confidence > Confidence::Unclassified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(boundary: Boundary, confidence: Confidence) -> Finding {
        Finding {
            surface: Surface::Runtime,
            identity: None,
            inventory_generation: 1,
            boundary,
            confidence,
            description: String::new(),
            observed_at: UnixMillis(100_000),
            evidence_digest: None,
        }
    }

    #[test]
    fn unclassified_is_not_eligible() {
        let f = finding(Boundary::InsideMesh, Confidence::Unclassified);
        assert!(!f.eligible_for_auto_hold());
    }

    #[test]
    fn outside_mesh_is_not_eligible() {
        let f = finding(Boundary::OutsideMesh, Confidence::High);
        assert!(!f.eligible_for_auto_hold());
    }

    #[test]
    fn inside_mesh_low_confidence_is_eligible() {
        let f = finding(Boundary::InsideMesh, Confidence::Low);
        assert!(f.eligible_for_auto_hold());
    }

    #[test]
    fn inside_mesh_high_confidence_is_eligible() {
        let f = finding(Boundary::InsideMesh, Confidence::High);
        assert!(f.eligible_for_auto_hold());
    }
}

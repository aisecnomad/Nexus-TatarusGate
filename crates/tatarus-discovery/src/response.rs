//! Response table: what the scanner does with each finding category.

use crate::finding::{Boundary, Confidence, Finding};

/// The scanner's response to a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Response {
    /// Issue an automatic hold (inside mesh, classified).
    AutoHold,
    /// Alert the owner and propose manual action (outside mesh).
    AlertOwner,
    /// Alert only, finding too weak to act on.
    AlertOnly,
    /// Ignore (unclassified inside-mesh finding holds nothing).
    Ignore,
    /// Page the scanner's owner (incomplete scan).
    PageScannerOwner,
}

/// Determines the response for a given finding.
#[must_use]
pub fn classify_response(finding: &Finding) -> Response {
    if finding.is_unclassified() {
        return Response::Ignore;
    }

    match finding.boundary {
        Boundary::InsideMesh => {
            if finding.confidence >= Confidence::Low {
                Response::AutoHold
            } else {
                Response::AlertOnly
            }
        }
        Boundary::OutsideMesh => Response::AlertOwner,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Surface;
    use tatarus_core::UnixMillis;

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
    fn inside_mesh_classified_gets_auto_hold() {
        assert_eq!(
            classify_response(&finding(Boundary::InsideMesh, Confidence::High)),
            Response::AutoHold
        );
        assert_eq!(
            classify_response(&finding(Boundary::InsideMesh, Confidence::Medium)),
            Response::AutoHold
        );
        assert_eq!(
            classify_response(&finding(Boundary::InsideMesh, Confidence::Low)),
            Response::AutoHold
        );
    }

    #[test]
    fn inside_mesh_unclassified_ignored() {
        assert_eq!(
            classify_response(&finding(Boundary::InsideMesh, Confidence::Unclassified)),
            Response::Ignore
        );
    }

    #[test]
    fn outside_mesh_alerts_owner() {
        assert_eq!(
            classify_response(&finding(Boundary::OutsideMesh, Confidence::High)),
            Response::AlertOwner
        );
        assert_eq!(
            classify_response(&finding(Boundary::OutsideMesh, Confidence::Low)),
            Response::AlertOwner
        );
    }

    #[test]
    fn outside_mesh_unclassified_ignored() {
        assert_eq!(
            classify_response(&finding(Boundary::OutsideMesh, Confidence::Unclassified)),
            Response::Ignore
        );
    }
}

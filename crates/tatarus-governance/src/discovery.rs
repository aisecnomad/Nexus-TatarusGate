//! Authenticate scanner reports and derive a bounded response from independent mesh evidence.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Namespace, ScopeName, SpiffeId, TrustTier, UnixMillis};

use crate::{EvidenceError, SigningPin, verify_envelope};

pub mod mesh;
mod postgres;
pub mod webhook;
pub use postgres::{
    AdmissionState, AppliedReport, LedgerError, POSTGRES_PROMOTION_MIGRATION, POSTGRES_SCHEMA,
    PostgresAdmission, PostgresLedger,
};

/// Signed findings media type for the gateway's findings endpoint.
pub const PAYLOAD_TYPE: &str = "application/vnd.tatarusgate.findings.v1+json";
/// A stale scanner result may not change fleet state.
pub const MAX_REPORT_AGE: Duration = Duration::from_secs(300);
/// Automatic holds expire unless a human confirms them.
pub const HOLD_LIFETIME: Duration = Duration::from_secs(3_600);
const BURST_WINDOW: Duration = Duration::from_secs(600);
const MAX_BURST_HOLDS: usize = 3;
const MAX_FINDINGS: usize = 512;

/// Dedicated scanner identity and attestation key pinned to one inventory scope.
pub struct ScannerPin {
    /// Workload identity required on the authenticated request.
    pub identity: SpiffeId,
    /// Configured inventory scope, such as `cluster:eu-west-1`.
    pub scope: ScopeName,
    /// Pinned report key and its active interval.
    pub signer: SigningPin,
}

/// Scanner-side finding. The workload reference is merely a candidate until matched with mesh evidence.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// Stable opaque finding ID from the scanner.
    pub finding_id: ScopeName,
    /// The scanner matched the workload with its input inventory.
    pub in_inventory: bool,
    /// The scanner classified the workload as being in the mesh.
    pub inside_mesh: bool,
    /// True only when the scanner has positively classified this finding.
    pub classified: bool,
    /// Candidate SPIFFE identity. Empty means no identity was resolved.
    pub mesh_attested_id: String,
    /// Human-readable scanner explanation. This never enters an outcome or a log.
    pub description: String,
}

/// Canonical findings document signed by the scanner for one inventory generation.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// Tenant whose approved inventory the report used.
    pub tenant: Namespace,
    /// Exact scope the scanner was authorized to evaluate.
    pub scope: ScopeName,
    /// Generation which provided the inventory against which the scanner compared.
    pub inventory_generation: u64,
    /// Scanner-owned monotonic report number. Persisted by the producer across restarts.
    pub sequence: u64,
    /// Time when this result was signed.
    pub issued_at: UnixMillis,
    /// ShadowScan outcome `0` clean, `1` setup error, `2` finding, `3` incomplete.
    pub exit_code: u8,
    /// Findings from this scan, including observations from incomplete scans.
    pub findings: Vec<Finding>,
}

/// A verified report bound to the authenticated scanner and its scope.
pub struct VerifiedReport {
    scanner: SpiffeId,
    report: Report,
    signer_expires_at: UnixMillis,
}

/// Checks that the authenticated workload, pinned signer and report scope agree.
///
/// # Errors
/// Refuses an unauthenticated, stale or malformed report, including repeated
/// finding identifiers and findings attached to a clean or failed scan.
pub fn verify(
    encoded: &[u8],
    peer: &SpiffeId,
    pin: &ScannerPin,
    now: UnixMillis,
) -> Result<VerifiedReport, EvidenceError> {
    if peer != &pin.identity {
        return Err(EvidenceError::Scope);
    }
    let verified = verify_envelope(encoded, &pin.signer, PAYLOAD_TYPE, now)?;
    let report: Report = parse_as(
        verified.payload(),
        &Limits::new(crate::MAX_PAYLOAD, 16, 20_000),
    )
    .map_err(|_| EvidenceError::Format)?;
    if peer.namespace().as_ref() != Some(&report.tenant)
        || report.scope != pin.scope
        || !fresh(report.issued_at, now)
    {
        return Err(EvidenceError::Scope);
    }
    let mut identifiers = BTreeSet::new();
    if report.sequence == 0
        || report.inventory_generation == 0
        || report.exit_code > 3
        || (report.exit_code < 2 && !report.findings.is_empty())
        || report.findings.len() > MAX_FINDINGS
        || report.findings.iter().any(|finding| {
            !identifiers.insert(&finding.finding_id)
                || finding.mesh_attested_id.len() > 2_048
                || finding.description.len() > 2_048
                || (!finding.mesh_attested_id.is_empty()
                    && SpiffeId::parse(&finding.mesh_attested_id).is_err())
        })
    {
        return Err(EvidenceError::Format);
    }
    Ok(VerifiedReport {
        scanner: peer.clone(),
        report,
        signer_expires_at: pin.signer.valid_until,
    })
}

/// Configured response mode for a discovery rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    /// Explain the proposed response without issuing an automatic hold.
    #[default]
    Audit,
    /// Produce holds after the inventory, mesh and automation checks pass.
    Enforce,
}

/// Current, authenticated controller view supplied independently of the scanner.
pub struct Snapshot<'a> {
    /// Tenant of this view.
    pub tenant: &'a Namespace,
    /// Exact scope of the mesh observations and inventory records.
    pub scope: &'a ScopeName,
    /// Current approved inventory generation at the controller.
    pub generation: u64,
    /// Time at which mesh attestations were refreshed.
    pub mesh_sampled_at: UnixMillis,
    /// Registered workload identities and trust tiers from a verified Registry snapshot.
    pub approved: &'a BTreeMap<SpiffeId, TrustTier>,
    /// Explicit set of platform identities excluded from automated holds.
    pub platform: &'a BTreeSet<SpiffeId>,
    /// Identities independently attested as currently present by this mesh.
    pub mesh: &'a BTreeSet<SpiffeId>,
    /// Number of approved backends in this scope, used as the 5% budget base.
    pub backend_count: usize,
}

/// A hold for exactly one independently attested identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    /// Identity whose calls must wait or fail during the hold.
    pub identity: SpiffeId,
    /// Exclusive expiry of the hold.
    pub expires_at: UnixMillis,
}

/// Human review reasons that never initiate a revocation or an egress change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewReason {
    /// Insufficient independent evidence for an automatic response.
    Evidence,
    /// Registered workload drift requires an operator decision.
    RegisteredDrift,
    /// An outside-mesh finding requires its owner's investigation.
    OutsideMesh,
    /// The proposed hold would exceed an automation limit.
    Budget,
    /// The rule currently runs in audit mode.
    Audit,
}

/// Decisions for a single scan. The controller owns their application and receipts.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Response {
    /// Proposed automatic holds with an issuance time equal to the current operation time.
    pub holds: Vec<Hold>,
    /// Review items identified by opaque finding ID.
    pub review: BTreeMap<ScopeName, ReviewReason>,
    /// An incomplete report requires paging and a promotion freeze for this scope.
    pub freeze_promotions: bool,
    /// Scanner initialization failed. No workload action is justified.
    pub scanner_error: bool,
}

/// Serial discovery decisions for a single authenticated scanner and scope.
///
/// The service must persist and serialize this state at the scope boundary
/// before applying holds across process restarts or replicas.
pub struct Discovery {
    scanner: SpiffeId,
    scope: ScopeName,
    last_sequence: u64,
    last_time: Option<UnixMillis>,
    issued: VecDeque<(UnixMillis, SpiffeId)>,
}

impl Discovery {
    /// Starts an empty response state for a newly commissioned scanner scope.
    #[must_use]
    pub fn new(pin: &ScannerPin) -> Self {
        Self {
            scanner: pin.identity.clone(),
            scope: pin.scope.clone(),
            last_sequence: 0,
            last_time: None,
            issued: VecDeque::new(),
        }
    }

    /// Consumes a verified report once and computes review and hold decisions.
    ///
    /// # Errors
    /// Refuses an out-of-scope, expired, replayed or out-of-order report, and a
    /// clock rollback that would make a hold last longer.
    pub fn apply(
        &mut self,
        verified: VerifiedReport,
        view: &Snapshot<'_>,
        mode: Mode,
        now: UnixMillis,
    ) -> Result<Response, EvidenceError> {
        let report = verified.report;
        if verified.scanner != self.scanner
            || report.scope != self.scope
            || view.scope != &self.scope
            || &report.tenant != view.tenant
            || !fresh(report.issued_at, now)
            || now >= verified.signer_expires_at
            || report.sequence <= self.last_sequence
            || self.last_time.is_some_and(|last| now < last)
        {
            return Err(EvidenceError::Scope);
        }
        self.last_sequence = report.sequence;
        self.last_time = Some(now);
        self.issued.retain(|(at, _)| now < at.plus(HOLD_LIFETIME));
        let mut outcome = Response::default();
        match report.exit_code {
            0 => return Ok(outcome),
            1 => {
                outcome.scanner_error = true;
                return Ok(outcome);
            }
            3 => {
                outcome.freeze_promotions = true;
                return Ok(outcome);
            }
            2 => {}
            _ => return Err(EvidenceError::Format),
        }

        let current_mesh =
            report.inventory_generation == view.generation && fresh(view.mesh_sampled_at, now);
        for finding in report.findings {
            let result = eligible(&self.scanner, &finding, view, current_mesh);
            let id = match result {
                Ok(id) => id,
                Err(reason) => {
                    outcome.review.insert(finding.finding_id, reason);
                    continue;
                }
            };
            if mode == Mode::Audit {
                outcome
                    .review
                    .insert(finding.finding_id, ReviewReason::Audit);
            } else if self.issued.iter().any(|(_, known)| known == &id) {
                outcome
                    .review
                    .insert(finding.finding_id, ReviewReason::Evidence);
            } else if !self.within_budget(view.backend_count, now) {
                outcome
                    .review
                    .insert(finding.finding_id, ReviewReason::Budget);
            } else {
                self.issued.push_back((now, id.clone()));
                outcome.holds.push(Hold {
                    identity: id,
                    expires_at: now.plus(HOLD_LIFETIME),
                });
                if finding.in_inventory {
                    outcome
                        .review
                        .insert(finding.finding_id, ReviewReason::RegisteredDrift);
                }
            }
        }
        Ok(outcome)
    }

    fn within_budget(&self, backend_count: usize, now: UnixMillis) -> bool {
        self.issued.len() < backend_count.checked_div(20).unwrap_or(0)
            && self
                .issued
                .iter()
                .filter(|(at, _)| now < at.plus(BURST_WINDOW))
                .count()
                < MAX_BURST_HOLDS
    }
}

fn eligible(
    scanner: &SpiffeId,
    finding: &Finding,
    view: &Snapshot<'_>,
    current_mesh: bool,
) -> Result<SpiffeId, ReviewReason> {
    if !finding.classified {
        return Err(ReviewReason::Evidence);
    }
    if !finding.inside_mesh {
        return Err(ReviewReason::OutsideMesh);
    }
    let id = SpiffeId::parse(&finding.mesh_attested_id).map_err(|_| ReviewReason::Evidence)?;
    if id.trust_domain() != scanner.trust_domain()
        || id.namespace().as_ref() != Some(view.tenant)
        || &id == scanner
        || view.platform.contains(&id)
    {
        return Err(ReviewReason::Evidence);
    }
    match view.approved.get(&id) {
        Some(tier) if !finding.in_inventory || tier.get() < 2 => {
            return Err(ReviewReason::RegisteredDrift);
        }
        None if finding.in_inventory => return Err(ReviewReason::Evidence),
        Some(_) | None => {}
    }
    if !current_mesh || !view.mesh.contains(&id) {
        return Err(ReviewReason::Evidence);
    }
    Ok(id)
}

fn fresh(observed_at: UnixMillis, now: UnixMillis) -> bool {
    observed_at <= now && now < observed_at.plus(MAX_REPORT_AGE)
}

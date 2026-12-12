//! Bounded, authenticated workload surveys for the discovery ingress.
//!
//! Collect independent views at the scanner and at the controller. Only the
//! controller's own mTLS observations can corroborate a reported identity.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::{Clock, Namespace, ScopeName, SpiffeId, TrustDomain, TrustTier, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_net::PeerIdentity;

use super::webhook::{MeshEvidence, MeshSource};
use super::{Finding, LedgerError, MAX_FINDINGS, MAX_REPORT_AGE, Report, fresh};
use crate::{EvidenceError, MAX_PAYLOAD};

const MAX_SAMPLE: usize = 4096;

/// Security-owned inventory projection for exactly one observation scope.
/// In particular, a scanner cannot set the quota denominator or exemptions.
pub struct MeshCatalog {
    /// Tenant named by the reviewed Registry.
    pub tenant: Namespace,
    /// Scope of the observer that collected these connections.
    pub scope: ScopeName,
    /// Exact Registry inventory generation, representable in a signed report.
    pub generation: u64,
    /// Workload trust domain enrolled for this scope.
    pub trust_domain: TrustDomain,
    /// Enrolled identities and security-granted trust tiers.
    pub approved: BTreeMap<SpiffeId, TrustTier>,
    /// Platform services outside automatic remediation.
    pub platform: BTreeSet<SpiffeId>,
    /// Count of approved backends, distinct from observed peers.
    pub backend_count: usize,
}

/// Immutable sample of verified peers. Replace the whole sample on scope,
/// generation or enrollment changes. Re-reading it never refreshes its age.
pub struct AttestedMesh<C> {
    catalog: MeshCatalog,
    mesh: BTreeSet<SpiffeId>,
    sampled_at: UnixMillis,
    expires: UnixMillis,
    clock: C,
}

impl<C: Clock> AttestedMesh<C> {
    /// Capture a complete sweep from the trusted observer's own listener.
    /// Supply the start time of this sweep, never a scanner's timestamp.
    /// Bound traffic at collection. This limit counts distinct identities,
    /// while every observation still contributes to the expiry deadline.
    ///
    /// # Errors
    /// Refuses empty, oversized, expired, foreign or malformed samples.
    pub fn capture(
        catalog: MeshCatalog,
        sampled_at: UnixMillis,
        peers: &[PeerIdentity],
        clock: C,
    ) -> Result<Self, EvidenceError> {
        let now = clock.now();
        let belongs = |id: &SpiffeId| {
            id.trust_domain() == catalog.trust_domain.as_str()
                && id.namespace().as_ref() == Some(&catalog.tenant)
        };
        if catalog.generation == 0
            || tatarus_canon::Number::from_u64(catalog.generation).is_err()
            || peers.is_empty()
            || !fresh(sampled_at, now)
            || !catalog
                .approved
                .keys()
                .chain(&catalog.platform)
                .all(belongs)
        {
            return Err(EvidenceError::Scope);
        }
        let mut mesh = BTreeSet::new();
        let mut expires = sampled_at.plus(MAX_REPORT_AGE);
        for peer in peers {
            if !belongs(peer.spiffe_id()) || now < peer.not_before() || now >= peer.not_after() {
                return Err(EvidenceError::Scope);
            }
            expires = expires.min(peer.not_after());
            if !mesh.contains(peer.spiffe_id()) {
                if mesh.len() == MAX_SAMPLE {
                    return Err(EvidenceError::Scope);
                }
                mesh.insert(peer.spiffe_id().clone());
            }
        }
        Ok(Self {
            catalog,
            mesh,
            sampled_at,
            expires,
            clock,
        })
    }

    fn current(&self) -> Result<UnixMillis, EvidenceError> {
        let now = self.clock.now();
        if now < self.sampled_at || now >= self.expires {
            return Err(EvidenceError::Scope);
        }
        Ok(now)
    }

    /// Scanner-side inventory difference. Sign the returned report under the
    /// scanner's own key and deliver through the findings API. Pass false for
    /// any missing coverage. An overfull report is incomplete, never truncated
    /// into an apparently complete result.
    ///
    /// # Errors
    /// Refuses stale observations, invalid sequence numbers and encoding errors.
    pub fn scan(&self, sequence: u64, complete: bool) -> Result<Report, EvidenceError> {
        let issued_at = self.current()?;
        if sequence == 0 {
            return Err(EvidenceError::Format);
        }
        let mut report = Report {
            tenant: self.catalog.tenant.clone(),
            scope: self.catalog.scope.clone(),
            inventory_generation: self.catalog.generation,
            sequence,
            issued_at,
            exit_code: if complete { 0 } else { 3 },
            findings: Vec::new(),
        };
        for id in &self.mesh {
            if self.catalog.approved.contains_key(id) || self.catalog.platform.contains(id) {
                continue;
            }
            if report.findings.len() == MAX_FINDINGS {
                report.findings.clear();
                report.exit_code = 3;
                break;
            }
            let digest = sha256(id.as_str().as_bytes()).to_hex();
            report.findings.push(Finding {
                finding_id: ScopeName::parse(&digest).map_err(|_| EvidenceError::Format)?,
                in_inventory: false,
                inside_mesh: true,
                classified: true,
                mesh_attested_id: id.as_str().to_owned(),
                description: String::new(),
            });
        }
        if complete && !report.findings.is_empty() {
            report.exit_code = 2;
        }
        // Check the exact encoding used for signing, even on incomplete reports.
        if tatarus_canon::canonical_bytes_of(&report)
            .map_err(|_| EvidenceError::Format)?
            .len()
            > MAX_PAYLOAD
        {
            report.findings.clear();
            report.exit_code = 3;
        }
        Ok(report)
    }
}

impl<C: Clock> MeshSource for AttestedMesh<C> {
    async fn load(
        &self,
        tenant: &Namespace,
        scope: &ScopeName,
    ) -> Result<MeshEvidence, LedgerError> {
        if tenant != &self.catalog.tenant || scope != &self.catalog.scope {
            return Err(EvidenceError::Scope.into());
        }
        // A matching scanner cannot correct an expired controller sample.
        self.current().map_err(|_| LedgerError::Unavailable)?;
        Ok(MeshEvidence {
            tenant: tenant.clone(),
            scope: scope.clone(),
            generation: self.catalog.generation,
            sampled_at: self.sampled_at,
            approved: self.catalog.approved.clone(),
            platform: self.catalog.platform.clone(),
            mesh: self.mesh.clone(),
            backend_count: self.catalog.backend_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_canon::{Limits, Number, canonical_bytes_of, parse_as};
    use tatarus_core::ManualClock;

    #[allow(clippy::unwrap_used)]
    fn overfull_survey() -> AttestedMesh<ManualClock> {
        let sampled_at = UnixMillis(1_000);
        AttestedMesh {
            catalog: MeshCatalog {
                tenant: Namespace::parse("finance").unwrap(),
                scope: ScopeName::parse("runtime").unwrap(),
                generation: 1,
                trust_domain: TrustDomain::parse("discovery.test").unwrap(),
                approved: BTreeMap::new(),
                platform: BTreeSet::new(),
                backend_count: 40,
            },
            mesh: (0..=MAX_FINDINGS)
                .map(|n| {
                    SpiffeId::parse(&format!("spiffe://discovery.test/ns/finance/sa/a{n}")).unwrap()
                })
                .collect(),
            sampled_at,
            expires: sampled_at.plus(MAX_REPORT_AGE),
            clock: ManualClock::new(sampled_at),
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn scan_metadata_must_round_trip_through_the_signed_report_format() {
        let max = u64::try_from(Number::MAX_SAFE_INTEGER).unwrap();
        let mut survey = overfull_survey();
        // An incomplete report and a clean one both carry the same counters.
        for exit in [3, 0] {
            survey.catalog.generation = max;
            let report = survey.scan(max, true).unwrap();
            let payload = canonical_bytes_of(&report).unwrap();
            let read: Report = parse_as(&payload, &Limits::new(MAX_PAYLOAD, 16, 20_000)).unwrap();
            assert_eq!(read.exit_code, exit);
            assert_eq!((read.sequence, read.inventory_generation), (max, max));
            for invalid in [max.saturating_add(1), u64::MAX] {
                survey.catalog.generation = max;
                assert!(matches!(
                    survey.scan(invalid, true),
                    Err(EvidenceError::Format)
                ));
                survey.catalog.generation = invalid;
                assert!(matches!(survey.scan(max, true), Err(EvidenceError::Format)));
            }
            survey.catalog.platform.clone_from(&survey.mesh);
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn scan_never_truncates_into_a_complete_report_or_refreshes_evidence() {
        let mut survey = overfull_survey();
        let overflow = survey.scan(1, true).unwrap();
        assert_eq!(overflow.exit_code, 3);
        assert!(overflow.findings.is_empty());
        survey.mesh.pop_last();
        let exact = survey.scan(2, true).unwrap();
        assert_eq!(exact.exit_code, 2);
        assert_eq!(exact.findings.len(), MAX_FINDINGS);
        survey.clock.advance(MAX_REPORT_AGE);
        assert!(survey.scan(3, true).is_err());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn stale_observer_is_an_outage_only_for_the_bound_scope() {
        let survey = overfull_survey();
        let tenant = &survey.catalog.tenant;
        let scope = &survey.catalog.scope;
        assert!(survey.load(tenant, scope).await.is_ok());
        for time in [survey.sampled_at.minus(MAX_REPORT_AGE), survey.expires] {
            survey.clock.set(time);
            assert!(matches!(
                survey.load(tenant, scope).await,
                Err(LedgerError::Unavailable)
            ));
            assert!(matches!(
                survey
                    .load(tenant, &ScopeName::parse("other").unwrap())
                    .await,
                Err(LedgerError::Evidence(EvidenceError::Scope))
            ));
        }
    }
}

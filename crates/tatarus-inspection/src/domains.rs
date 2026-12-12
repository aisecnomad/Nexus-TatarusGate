//! Processing domains, default-deny routing matrix, MNPI compliance lists and information barriers.
//!
//! Sensitive data is controlled by **where it may go**, not only by what its
//! bytes look like (`DAT-001`). Every backend, model, cloud guardrail
//! connector (`INS-129`), multimodal conversion worker (`INS-225`) and deep-path
//! auditor runs in a declared [`ProcessingDomain`]. Failover targets are
//! re-checked against the same matrix before traffic moves.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{Clock, UnixMillis};
use thiserror::Error;

use crate::normalize::normalize_for_screening;

/// Data sensitivity classes carried monotonically on a delegation tree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    /// Publicly releasable information.
    Public,
    /// Internal business data.
    Internal,
    /// Personal / regulated privacy data (PII).
    PersonalData,
    /// Credentials, private keys or API secrets.
    Secret,
    /// Material non-public information (MNPI).
    Mnpi,
    /// Regulated healthcare or financial records (custom named class).
    Custom(String),
}

/// Provider hosting model of a processing domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderClass {
    /// Self-hosted inside the organisation's own infrastructure.
    SelfHosted,
    /// Single-tenant / dedicated cloud enclave.
    Dedicated,
    /// Multi-tenant managed cloud API.
    SharedCloud,
}

/// Data-retention commitment of a processing domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionPolicy {
    /// Zero data retention (no prompt/response logging or training).
    ZeroRetention,
    /// Bounded operational retention with contractual deletion.
    BoundedRetention,
    /// Standard or unspecified provider retention.
    Standard,
}

/// Hardware/network isolation tier of a processing domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationTier {
    /// Standard cloud or cluster network isolation.
    Standard,
    /// Confidential computing / hardware-attested TEE enclave.
    Confidential,
    /// Air-gapped / no external internet egress.
    AirGapped,
}

/// A declared processing domain with the specification's four attributes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessingDomain {
    /// Unique identifier in the domain catalogue (e.g. `eu-self-hosted-tee`).
    pub id: String,
    /// Legal jurisdiction (e.g. `EU`, `US`, `CH`).
    pub jurisdiction: String,
    /// Hosting model.
    pub provider_class: ProviderClass,
    /// Retention guarantee.
    pub retention_policy: RetentionPolicy,
    /// Isolation tier.
    pub isolation_tier: IsolationTier,
}

/// Reason a processing-domain routing check failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainViolation {
    /// The target processing domain is not registered in the catalogue.
    #[error("unknown processing domain `{domain_id}`")]
    UnknownDomain {
        /// Missing domain identifier.
        domain_id: String,
    },
    /// At least one data class carried by the request is not allowed in the
    /// target processing domain.
    #[error("data class `{data_class:?}` is not permitted in processing domain `{domain_id}`")]
    ClassNotAllowed {
        /// Forbidden data class.
        data_class: DataClass,
        /// Target domain identifier.
        domain_id: String,
    },
    /// A multimodal conversion worker runs in a different processing domain
    /// from the request it serves (`INS-225`).
    #[error(
        "conversion worker domain `{worker_domain}` does not match request domain `{request_domain}`"
    )]
    ConversionDomainMismatch {
        /// Request's processing domain.
        request_domain: String,
        /// Conversion worker's processing domain.
        worker_domain: String,
    },
}

/// Default-deny routing matrix mapping each [`DataClass`] to the set of
/// [`ProcessingDomain`] IDs permitted to process it.
#[derive(Debug, Clone, Default)]
pub struct DomainMatrix {
    domains: BTreeMap<String, ProcessingDomain>,
    allowed: BTreeMap<DataClass, BTreeSet<String>>,
}

impl DomainMatrix {
    /// Creates an empty default-deny matrix.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a processing domain. Changed attributes suspend previous
    /// permissions for that identifier until policy explicitly grants them again.
    pub fn register_domain(&mut self, domain: ProcessingDomain) {
        if self
            .domains
            .get(&domain.id)
            .is_some_and(|current| current != &domain)
        {
            self.allowed.retain(|_, domains| {
                domains.remove(&domain.id);
                !domains.is_empty()
            });
        }
        self.domains.insert(domain.id.clone(), domain);
    }

    /// Returns the active catalogue entry so a pinned route can check all
    /// attributes, including jurisdiction, before releasing a copy.
    #[must_use]
    pub fn domain(&self, id: &str) -> Option<&ProcessingDomain> {
        self.domains.get(id)
    }

    /// Explicitly permits `class` to be processed in `domain_id`.
    ///
    /// Returns `false` if `domain_id` is not registered in the catalogue.
    pub fn allow(&mut self, class: DataClass, domain_id: &str) -> bool {
        if !self.domains.contains_key(domain_id) {
            return false;
        }
        self.allowed
            .entry(class)
            .or_default()
            .insert(domain_id.to_owned());
        true
    }

    /// Checks whether every data class in `classes` is allowed in `domain_id`.
    ///
    /// Default-deny: an unknown domain or any unlisted `(class, domain_id)`
    /// pair returns an error.
    ///
    /// # Errors
    /// Returns [`DomainViolation`] on an unknown domain or forbidden class.
    pub fn check_allowed(
        &self,
        classes: &BTreeSet<DataClass>,
        domain_id: &str,
    ) -> Result<(), DomainViolation> {
        if !self.domains.contains_key(domain_id) {
            return Err(DomainViolation::UnknownDomain {
                domain_id: domain_id.to_owned(),
            });
        }
        for class in classes {
            let permitted = self
                .allowed
                .get(class)
                .is_some_and(|set| set.contains(domain_id));
            if !permitted {
                return Err(DomainViolation::ClassNotAllowed {
                    data_class: class.clone(),
                    domain_id: domain_id.to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Re-checks a failover domain against the exact same data classes before
    /// traffic moves (`failover re-checks`).
    ///
    /// # Errors
    /// Returns [`DomainViolation`] if the failover target is unknown or
    /// disallows any data class in `classes`.
    pub fn check_failover(
        &self,
        classes: &BTreeSet<DataClass>,
        failover_domain_id: &str,
    ) -> Result<(), DomainViolation> {
        self.check_allowed(classes, failover_domain_id)
    }

    /// Enforces `INS-225`: a multimodal conversion worker MUST execute in the
    /// same processing domain as the request whose content it converts, and
    /// that domain MUST be allowed for all carried data classes.
    ///
    /// # Errors
    /// Returns [`DomainViolation`] on mismatch or disallowed class.
    pub fn check_conversion_worker(
        &self,
        classes: &BTreeSet<DataClass>,
        request_domain_id: &str,
        worker_domain_id: &str,
    ) -> Result<(), DomainViolation> {
        if request_domain_id != worker_domain_id {
            return Err(DomainViolation::ConversionDomainMismatch {
                request_domain: request_domain_id.to_owned(),
                worker_domain: worker_domain_id.to_owned(),
            });
        }
        self.check_allowed(classes, worker_domain_id)
    }
}

/// Information-barrier side (e.g. public vs private side of a Chinese wall).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BarrierSide {
    /// Public-side personnel and workflows.
    Public,
    /// Private-side / deal-team personnel holding MNPI.
    Private,
    /// Named isolated compartment (e.g. a specific M&A deal code).
    Compartment(String),
}

/// Result of checking whether a delegation tree may access a target under an
/// information barrier.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BarrierViolation {
    /// A tree carrying one barrier side attempted to cross to an incompatible
    /// barrier side.
    #[error(
        "information barrier crossed: tree carries `{tree_side:?}`, target is `{target_side:?}`"
    )]
    CrossedBarrier {
        /// Barrier side already accumulated on the tree.
        tree_side: BarrierSide,
        /// Incompatible target barrier side.
        target_side: BarrierSide,
    },
}

/// Checks whether a tree that has accumulated `tree_sides` may interact with a
/// target belonging to `target_side`.
///
/// * A tree with no barrier side yet may enter any single side.
/// * A tree carrying `Private` or a named `Compartment(x)` cannot cross to
///   `Public` or to a different `Compartment(y)`.
/// * A tree carrying `Public` cannot cross to `Private` or a named
///   `Compartment`.
///
/// # Errors
/// Returns [`BarrierViolation::CrossedBarrier`] if any existing tree side
/// conflicts with `target_side`.
pub fn check_information_barrier(
    tree_sides: &BTreeSet<BarrierSide>,
    target_side: &BarrierSide,
) -> Result<(), BarrierViolation> {
    for existing in tree_sides {
        if existing != target_side {
            return Err(BarrierViolation::CrossedBarrier {
                tree_side: existing.clone(),
                target_side: target_side.clone(),
            });
        }
    }
    Ok(())
}

/// Compliance list error when checking freshness.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ComplianceListError {
    /// The compliance list is older than its permitted staleness window.
    #[error("compliance list is stale: age {age_ms}ms exceeds limit {max_age_ms}ms")]
    StaleList {
        /// Measured age in milliseconds.
        age_ms: u64,
        /// Configured maximum age in milliseconds.
        max_age_ms: u64,
    },
    /// The list's sync timestamp lies in the future relative to the local
    /// clock beyond permitted skew.
    #[error("compliance list timestamp is in the future by {skew_ms}ms")]
    FutureTimestamp {
        /// Skew ahead of local clock in milliseconds.
        skew_ms: u64,
    },
}

/// Outcome of matching text against compliance MNPI lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceMatchOutcome {
    /// Whether any hard restricted-list term matched (must block).
    pub restricted_hit: bool,
    /// Whether any ambiguous term matched (must escalate to approval).
    pub ambiguous_hit: bool,
}

/// Restricted and ambiguous lists used by the request decision path.
#[derive(Debug, Clone)]
pub struct ComplianceList {
    freshness: ListFreshness,
    restricted_terms: Vec<String>,
    ambiguous_terms: Vec<String>,
}

impl ComplianceList {
    /// Constructs a new compliance list synchronised at `synced_at` with
    /// maximum acceptable age `max_age`.
    #[must_use]
    pub fn new(synced_at: UnixMillis, max_age: Duration) -> Self {
        Self {
            freshness: ListFreshness::new(synced_at, max_age),
            restricted_terms: Vec::new(),
            ambiguous_terms: Vec::new(),
        }
    }

    /// Adds a restricted-list term (normalised for deterministic matching).
    pub fn add_restricted(&mut self, term: &str) {
        let norm = normalize_for_screening(term).text;
        if !norm.is_empty() {
            self.restricted_terms.push(norm);
        }
    }

    /// Adds an ambiguous-list term (triggers approval escalation).
    pub fn add_ambiguous(&mut self, term: &str) {
        let norm = normalize_for_screening(term).text;
        if !norm.is_empty() {
            self.ambiguous_terms.push(norm);
        }
    }

    /// Verifies that the list is fresh relative to `clock`.
    ///
    /// # Errors
    /// Returns [`ComplianceListError::StaleList`] if age exceeds `max_age` or
    /// [`ComplianceListError::FutureTimestamp`] if `synced_at` is too far ahead
    /// of `clock`.
    pub fn check_freshness(&self, clock: &dyn Clock) -> Result<(), ComplianceListError> {
        self.freshness.check_at(clock.now())
    }

    /// Deterministically screens `normalized_text` on token boundaries after
    /// verifying list freshness.
    ///
    /// # Errors
    /// Fails closed with [`ComplianceListError`] when the list is stale.
    pub fn screen(
        &self,
        clock: &dyn Clock,
        normalized_text: &str,
    ) -> Result<ComplianceMatchOutcome, ComplianceListError> {
        self.check_freshness(clock)?;
        Ok(ComplianceMatchOutcome {
            restricted_hit: self
                .restricted_terms
                .iter()
                .any(|term| contains_word_boundary(normalized_text, term)),
            ambiguous_hit: self
                .ambiguous_terms
                .iter()
                .any(|term| contains_word_boundary(normalized_text, term)),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ListFreshness {
    synced_at: UnixMillis,
    max_age: Duration,
}

impl ListFreshness {
    pub(crate) const fn new(synced_at: UnixMillis, max_age: Duration) -> Self {
        Self { synced_at, max_age }
    }

    pub(crate) fn check_at(self, now: UnixMillis) -> Result<(), ComplianceListError> {
        if self.synced_at > now {
            let skew = self.synced_at.since(now);
            if skew > Duration::from_secs(60) {
                return Err(ComplianceListError::FutureTimestamp {
                    skew_ms: u64::try_from(skew.as_millis()).unwrap_or(u64::MAX),
                });
            }
            return Ok(());
        }
        let age = now.since(self.synced_at);
        if age > self.max_age {
            return Err(ComplianceListError::StaleList {
                age_ms: u64::try_from(age.as_millis()).unwrap_or(u64::MAX),
                max_age_ms: u64::try_from(self.max_age.as_millis()).unwrap_or(u64::MAX),
            });
        }
        Ok(())
    }
}

/// Checks whether `needle` occurs in `haystack` bounded on both sides by
/// non-alphanumeric characters (or string edges), preventing accidental
/// substring false positives while remaining linear time.
#[must_use]
pub fn contains_word_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let mut search_from = 0usize;
    while let Some(slice) = haystack.get(search_from..) {
        let Some(rel_pos) = slice.find(needle) else {
            return false;
        };
        let abs_start = search_from.saturating_add(rel_pos);
        let abs_end = abs_start.saturating_add(needle.len());

        let left_ok = match haystack
            .get(..abs_start)
            .and_then(|s| s.chars().next_back())
        {
            None => true,
            Some(c) => !c.is_alphanumeric(),
        };
        let right_ok = match haystack.get(abs_end..).and_then(|s| s.chars().next()) {
            None => true,
            Some(c) => !c.is_alphanumeric(),
        };

        if left_ok && right_ok {
            return true;
        }
        // Advance past the first character of this match to stay UTF-8 aligned.
        let step = haystack
            .get(abs_start..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        search_from = abs_start.saturating_add(step);
    }
    false
}

#[cfg(test)]
mod tests {
    use tatarus_core::ManualClock;

    use super::*;

    fn eu_self_hosted() -> ProcessingDomain {
        ProcessingDomain {
            id: "eu-self-hosted".to_owned(),
            jurisdiction: "EU".to_owned(),
            provider_class: ProviderClass::SelfHosted,
            retention_policy: RetentionPolicy::ZeroRetention,
            isolation_tier: IsolationTier::Confidential,
        }
    }

    fn us_cloud() -> ProcessingDomain {
        ProcessingDomain {
            id: "us-shared-cloud".to_owned(),
            jurisdiction: "US".to_owned(),
            provider_class: ProviderClass::SharedCloud,
            retention_policy: RetentionPolicy::Standard,
            isolation_tier: IsolationTier::Standard,
        }
    }

    #[test]
    fn domain_matrix_is_default_deny_and_rechecks_failover_and_conversion() {
        let mut matrix = DomainMatrix::new();
        matrix.register_domain(eu_self_hosted());
        matrix.register_domain(us_cloud());
        assert!(matrix.allow(DataClass::PersonalData, "eu-self-hosted"));
        assert!(matrix.allow(DataClass::Public, "us-shared-cloud"));

        let mut classes = BTreeSet::new();
        classes.insert(DataClass::PersonalData);

        assert!(matrix.check_allowed(&classes, "eu-self-hosted").is_ok());
        assert!(matches!(
            matrix.check_failover(&classes, "us-shared-cloud"),
            Err(DomainViolation::ClassNotAllowed { .. })
        ));
        assert!(matches!(
            matrix.check_conversion_worker(&classes, "eu-self-hosted", "us-shared-cloud"),
            Err(DomainViolation::ConversionDomainMismatch { .. })
        ));
        assert!(
            matrix
                .check_conversion_worker(&classes, "eu-self-hosted", "eu-self-hosted")
                .is_ok()
        );
    }

    #[test]
    fn remapped_domains_lose_old_permissions_but_identical_reloads_preserve_them() {
        let mut matrix = DomainMatrix::new();
        let original = eu_self_hosted();
        let unrelated = us_cloud();
        matrix.register_domain(original.clone());
        matrix.register_domain(unrelated.clone());
        assert!(matrix.allow(DataClass::Mnpi, &original.id));
        assert!(matrix.allow(DataClass::PersonalData, &original.id));
        assert!(matrix.allow(DataClass::Public, &unrelated.id));

        let mnpi = [DataClass::Mnpi].into();
        let personal = [DataClass::PersonalData].into();
        let public = [DataClass::Public].into();
        matrix.register_domain(original.clone());
        assert!(matrix.check_allowed(&mnpi, &original.id).is_ok());

        let moved = ProcessingDomain {
            id: original.id.clone(),
            ..unrelated.clone()
        };
        matrix.register_domain(moved);
        assert!(matrix.check_allowed(&personal, &original.id).is_err());
        assert!(matrix.check_failover(&mnpi, &original.id).is_err());
        assert!(
            matrix
                .check_conversion_worker(&mnpi, &original.id, &original.id)
                .is_err()
        );
        assert!(matrix.check_allowed(&public, &unrelated.id).is_ok());
        matrix.register_domain(original.clone());
        assert!(matrix.check_allowed(&mnpi, &original.id).is_err());
    }

    #[test]
    fn information_barrier_blocks_cross_side_and_cross_compartment_flows() {
        let mut sides = BTreeSet::new();
        sides.insert(BarrierSide::Private);
        assert!(check_information_barrier(&sides, &BarrierSide::Private).is_ok());
        assert!(check_information_barrier(&sides, &BarrierSide::Public).is_err());
        assert!(
            check_information_barrier(&sides, &BarrierSide::Compartment("deal-a".to_owned()))
                .is_err()
        );
    }

    #[test]
    fn compliance_list_fails_closed_when_stale_and_preserves_block_and_approval_hits() {
        let clock = ManualClock::new(UnixMillis(1_000_000));
        let mut list = ComplianceList::new(UnixMillis(1_000_000), Duration::from_secs(300));
        list.add_restricted("Project Orion");
        list.add_ambiguous("Orion");
        let ok = list
            .screen(&clock, "discussing project orion acquisition")
            .unwrap();
        assert!(ok.restricted_hit);
        assert!(ok.ambiguous_hit);

        // Advance past max_age -> fails closed.
        clock.advance(Duration::from_secs(301));
        assert!(matches!(
            list.screen(&clock, "innocent message"),
            Err(ComplianceListError::StaleList { .. })
        ));
    }
}

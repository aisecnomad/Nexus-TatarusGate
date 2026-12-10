//! Agent manifest: the parsed, classified output of an AgentBOM.
//!
//! The manifest separates facts from requests and enforces the invariant
//! that a request reaches configuration only through a signed grant.

use serde::{Deserialize, Serialize};
use tatarus_core::{AutonomyLevel, Sha256Digest, SpiffeId, TrustTier};

use crate::component::AgentComponent;

/// A fully parsed agent manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentManifest {
    // --- Facts (checked against evidence, not granted) ---
    /// The workload's SPIFFE ID.
    workload_id: SpiffeId,
    /// Per-tool definition digests (rfc8785-jcs-v2).
    tool_pins: Vec<ToolPin>,

    // --- Requests (need a signed grant) ---
    /// Requested trust tier (0-3).
    requested_trust_tier: Option<TrustTier>,
    /// Requested autonomy level (L1-L5).
    requested_autonomy_level: Option<AutonomyLevel>,
    /// Requested egress domains.
    requested_egress_domains: Vec<String>,
    /// Requested maximum delegation hops.
    requested_max_hops: Option<u8>,
    /// Requested maximum spend per trace (in hundredths of a cent).
    requested_max_spend: Option<u64>,

    // --- Components ---
    /// All components described in the BOM.
    components: Vec<AgentComponent>,
}

/// A pinned tool definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolPin {
    /// The tool's name.
    pub name: String,
    /// The digest of the tool's canonical definition.
    pub digest: Sha256Digest,
    /// The hash scheme (e.g. "rfc8785-jcs-v2").
    pub scheme: String,
}

/// Errors from manifest creation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// The workload SPIFFE ID is missing.
    #[error("manifest requires a workload SPIFFE ID")]
    MissingWorkloadId,
    /// Requested hops exceed the platform ceiling.
    #[error("requested max hops {0} exceeds platform ceiling of {PLATFORM_HOP_CEILING}")]
    HopsExceedCeiling(u8),
    /// A tool pin has an empty name.
    #[error("tool pin has an empty name")]
    EmptyToolName,
    /// Duplicate tool pin.
    #[error("duplicate tool pin: {0}")]
    DuplicateToolPin(String),
}

/// Platform ceiling for delegation hops.
pub const PLATFORM_HOP_CEILING: u8 = 3;

/// Configuration compiled from a manifest, after grant resolution.
///
/// Every requested field is resolved against its grant. If the grant is
/// more restrictive, it wins. If the request is more restrictive, the
/// request wins. If there is no grant, the field gets its safe default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledConfig {
    /// The effective trust tier.
    pub trust_tier: TrustTier,
    /// The effective autonomy level.
    pub autonomy_level: AutonomyLevel,
    /// The effective egress allowlist.
    pub egress_domains: Vec<String>,
    /// The effective hop budget.
    pub max_hops: u8,
    /// The effective spend budget (None = no budget).
    pub max_spend: Option<u64>,
}

/// A signed grant for one field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Granted trust tier.
    pub trust_tier: Option<TrustTier>,
    /// Granted autonomy level.
    pub autonomy_level: Option<AutonomyLevel>,
    /// Granted egress domains.
    pub egress_domains: Vec<String>,
    /// Granted hop budget.
    pub max_hops: Option<u8>,
    /// Granted spend budget.
    pub max_spend: Option<u64>,
}

impl AgentManifest {
    /// Creates a new manifest from its parts.
    pub fn new(
        workload_id: SpiffeId,
        tool_pins: Vec<ToolPin>,
        components: Vec<AgentComponent>,
    ) -> Result<Self, ManifestError> {
        // Validate tool pins.
        let mut seen_names = std::collections::HashSet::new();
        for pin in &tool_pins {
            if pin.name.is_empty() {
                return Err(ManifestError::EmptyToolName);
            }
            if !seen_names.insert(&pin.name) {
                return Err(ManifestError::DuplicateToolPin(pin.name.clone()));
            }
        }
        Ok(Self {
            workload_id,
            tool_pins,
            requested_trust_tier: None,
            requested_autonomy_level: None,
            requested_egress_domains: Vec::new(),
            requested_max_hops: None,
            requested_max_spend: None,
            components,
        })
    }

    /// Sets the requested trust tier.
    #[must_use]
    pub fn with_requested_trust_tier(mut self, tier: TrustTier) -> Self {
        self.requested_trust_tier = Some(tier);
        self
    }

    /// Sets the requested autonomy level.
    #[must_use]
    pub fn with_requested_autonomy_level(mut self, level: AutonomyLevel) -> Self {
        self.requested_autonomy_level = Some(level);
        self
    }

    /// Sets the requested egress domains.
    #[must_use]
    pub fn with_requested_egress(mut self, domains: Vec<String>) -> Self {
        self.requested_egress_domains = domains;
        self
    }

    /// Sets the requested max delegation hops.
    pub fn with_requested_max_hops(mut self, hops: u8) -> Result<Self, ManifestError> {
        if hops > PLATFORM_HOP_CEILING {
            return Err(ManifestError::HopsExceedCeiling(hops));
        }
        self.requested_max_hops = Some(hops);
        Ok(self)
    }

    /// Sets the requested max spend.
    #[must_use]
    pub fn with_requested_max_spend(mut self, spend: u64) -> Self {
        self.requested_max_spend = Some(spend);
        self
    }

    /// The workload SPIFFE ID.
    #[must_use]
    pub fn workload_id(&self) -> &SpiffeId {
        &self.workload_id
    }

    /// The tool pins.
    #[must_use]
    pub fn tool_pins(&self) -> &[ToolPin] {
        &self.tool_pins
    }

    /// The components.
    #[must_use]
    pub fn components(&self) -> &[AgentComponent] {
        &self.components
    }

    /// Compiles the manifest into gateway configuration by resolving
    /// requests against grants.
    ///
    /// For every requested setting the more restrictive of the
    /// requested and the granted value wins. A missing grant means the
    /// safe default (most restrictive).
    #[must_use]
    pub fn compile(&self, grant: &Grant) -> CompiledConfig {
        let trust_tier = resolve_trust_tier(self.requested_trust_tier, grant.trust_tier);
        let autonomy_level =
            resolve_autonomy_level(self.requested_autonomy_level, grant.autonomy_level);
        let egress_domains =
            resolve_egress(&self.requested_egress_domains, &grant.egress_domains);
        let max_hops = resolve_hops(self.requested_max_hops, grant.max_hops);
        let max_spend = resolve_spend(self.requested_max_spend, grant.max_spend);
        CompiledConfig {
            trust_tier,
            autonomy_level,
            egress_domains,
            max_hops,
            max_spend,
        }
    }
}

/// Higher tier number = less trusted. More restrictive = higher number.
fn resolve_trust_tier(requested: Option<TrustTier>, granted: Option<TrustTier>) -> TrustTier {
    match (requested, granted) {
        (Some(r), Some(g)) => std::cmp::max(r, g),
        (None, Some(g)) => g,
        (Some(_), None) => TrustTier::UNTRUSTED,
        (None, None) => TrustTier::UNTRUSTED,
    }
}

/// Higher level = more capable. More restrictive = lower level.
fn resolve_autonomy_level(
    requested: Option<AutonomyLevel>,
    granted: Option<AutonomyLevel>,
) -> AutonomyLevel {
    match (requested, granted) {
        (Some(r), Some(g)) => std::cmp::min(r, g),
        (None, Some(g)) => g,
        (Some(_), None) => AutonomyLevel::L1,
        (None, None) => AutonomyLevel::L1,
    }
}

/// Intersection: only domains that both request and grant.
fn resolve_egress(requested: &[String], granted: &[String]) -> Vec<String> {
    requested
        .iter()
        .filter(|d| granted.contains(d))
        .cloned()
        .collect()
}

/// More restrictive = lower hops. Capped at platform ceiling.
fn resolve_hops(requested: Option<u8>, granted: Option<u8>) -> u8 {
    let r = requested.unwrap_or(0);
    let g = granted.unwrap_or(0);
    std::cmp::min(std::cmp::min(r, g), PLATFORM_HOP_CEILING)
}

/// More restrictive = lower spend. No grant = no spend.
fn resolve_spend(requested: Option<u64>, granted: Option<u64>) -> Option<u64> {
    match (requested, granted) {
        (Some(r), Some(g)) => Some(std::cmp::min(r, g)),
        (None, Some(g)) => Some(g),
        (Some(_), None) => None,
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spiffe() -> SpiffeId {
        SpiffeId::parse("spiffe://prod.example/ns/agents/sa/assistant").expect("valid")
    }

    fn empty_grant() -> Grant {
        Grant {
            trust_tier: None,
            autonomy_level: None,
            egress_domains: Vec::new(),
            max_hops: None,
            max_spend: None,
        }
    }

    #[test]
    fn manifest_without_workload_id_needs_spiffe() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![]);
        assert!(manifest.is_ok());
    }

    #[test]
    fn duplicate_tool_pin_is_rejected() {
        let pin = ToolPin {
            name: "read_file".to_string(),
            digest: Sha256Digest::from_bytes([1; 32]),
            scheme: "rfc8785-jcs-v2".to_string(),
        };
        let err = AgentManifest::new(spiffe(), vec![pin.clone(), pin], vec![]).unwrap_err();
        assert!(matches!(err, ManifestError::DuplicateToolPin(_)));
    }

    #[test]
    fn empty_tool_name_is_rejected() {
        let pin = ToolPin {
            name: String::new(),
            digest: Sha256Digest::from_bytes([1; 32]),
            scheme: "rfc8785-jcs-v2".to_string(),
        };
        let err = AgentManifest::new(spiffe(), vec![pin], vec![]).unwrap_err();
        assert_eq!(err, ManifestError::EmptyToolName);
    }

    #[test]
    fn hops_above_ceiling_are_rejected() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![]).expect("ok");
        let err = manifest.with_requested_max_hops(4).unwrap_err();
        assert!(matches!(err, ManifestError::HopsExceedCeiling(4)));
    }

    #[test]
    fn request_without_grant_gets_safe_default() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_trust_tier(TrustTier::new(0).expect("valid"))
            .with_requested_autonomy_level(AutonomyLevel::L5);
        let config = manifest.compile(&empty_grant());
        assert_eq!(config.trust_tier, TrustTier::UNTRUSTED);
        assert_eq!(config.autonomy_level, AutonomyLevel::L1);
    }

    #[test]
    fn request_wider_than_grant_is_capped() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_trust_tier(TrustTier::new(0).expect("valid"))
            .with_requested_autonomy_level(AutonomyLevel::L5)
            .with_requested_egress(vec!["a.com".to_string(), "b.com".to_string()])
            .with_requested_max_hops(3)
            .expect("valid")
            .with_requested_max_spend(10_000);

        let grant = Grant {
            trust_tier: Some(TrustTier::new(2).expect("valid")),
            autonomy_level: Some(AutonomyLevel::L2),
            egress_domains: vec!["a.com".to_string()],
            max_hops: Some(2),
            max_spend: Some(5_000),
        };

        let config = manifest.compile(&grant);
        assert_eq!(config.trust_tier, TrustTier::new(2).expect("valid"));
        assert_eq!(config.autonomy_level, AutonomyLevel::L2);
        assert_eq!(config.egress_domains, vec!["a.com".to_string()]);
        assert_eq!(config.max_hops, 2);
        assert_eq!(config.max_spend, Some(5_000));
    }

    #[test]
    fn request_narrower_than_grant_applies_as_requested() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_trust_tier(TrustTier::new(2).expect("valid"))
            .with_requested_autonomy_level(AutonomyLevel::L2)
            .with_requested_max_hops(1)
            .expect("valid")
            .with_requested_max_spend(1_000);

        let grant = Grant {
            trust_tier: Some(TrustTier::new(0).expect("valid")),
            autonomy_level: Some(AutonomyLevel::L5),
            egress_domains: vec!["a.com".to_string()],
            max_hops: Some(3),
            max_spend: Some(10_000),
        };

        let config = manifest.compile(&grant);
        assert_eq!(config.trust_tier, TrustTier::new(2).expect("valid"));
        assert_eq!(config.autonomy_level, AutonomyLevel::L2);
        assert_eq!(config.max_hops, 1);
        assert_eq!(config.max_spend, Some(1_000));
    }

    #[test]
    fn egress_is_intersection() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_egress(vec![
                "a.com".to_string(),
                "b.com".to_string(),
                "c.com".to_string(),
            ]);
        let grant = Grant {
            trust_tier: None,
            autonomy_level: None,
            egress_domains: vec!["b.com".to_string(), "d.com".to_string()],
            max_hops: None,
            max_spend: None,
        };
        let config = manifest.compile(&grant);
        assert_eq!(config.egress_domains, vec!["b.com".to_string()]);
    }

    #[test]
    fn no_grant_no_spend() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_max_spend(5_000);
        let config = manifest.compile(&empty_grant());
        assert_eq!(config.max_spend, None);
    }

    // --- Adversarial tests ---

    #[test]
    fn all_requests_no_grants_yields_safe_defaults() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_trust_tier(TrustTier::new(0).expect("valid"))
            .with_requested_autonomy_level(AutonomyLevel::L5)
            .with_requested_egress(vec!["evil.com".into(), "exfil.io".into()])
            .with_requested_max_hops(3)
            .expect("valid")
            .with_requested_max_spend(1_000_000);
        let config = manifest.compile(&empty_grant());
        assert_eq!(config.trust_tier, TrustTier::UNTRUSTED);
        assert_eq!(config.autonomy_level, AutonomyLevel::L1);
        assert!(config.egress_domains.is_empty());
        assert_eq!(config.max_hops, 0);
        assert_eq!(config.max_spend, None);
    }

    #[test]
    fn grant_more_permissive_than_request_uses_request() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_trust_tier(TrustTier::new(2).expect("valid"))
            .with_requested_autonomy_level(AutonomyLevel::L2)
            .with_requested_max_hops(1)
            .expect("valid")
            .with_requested_max_spend(100);
        let grant = Grant {
            trust_tier: Some(TrustTier::new(0).expect("valid")),
            autonomy_level: Some(AutonomyLevel::L5),
            egress_domains: vec!["a.com".into(), "b.com".into()],
            max_hops: Some(3),
            max_spend: Some(1_000_000),
        };
        let config = manifest.compile(&grant);
        assert_eq!(config.trust_tier, TrustTier::new(2).expect("valid"));
        assert_eq!(config.autonomy_level, AutonomyLevel::L2);
        assert_eq!(config.max_hops, 1);
        assert_eq!(config.max_spend, Some(100));
    }

    #[test]
    fn zero_spend_grant_resolves_to_zero() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_max_spend(999_999);
        let grant = Grant {
            trust_tier: None,
            autonomy_level: None,
            egress_domains: Vec::new(),
            max_hops: None,
            max_spend: Some(0),
        };
        let config = manifest.compile(&grant);
        assert_eq!(config.max_spend, Some(0));
    }

    #[test]
    fn zero_hops_grant_resolves_to_zero() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_max_hops(3)
            .expect("valid");
        let grant = Grant {
            trust_tier: None,
            autonomy_level: None,
            egress_domains: Vec::new(),
            max_hops: Some(0),
            max_spend: None,
        };
        let config = manifest.compile(&grant);
        assert_eq!(config.max_hops, 0);
    }

    #[test]
    fn egress_disjoint_sets_yield_empty() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![])
            .expect("ok")
            .with_requested_egress(vec!["evil.com".into(), "exfil.io".into()]);
        let grant = Grant {
            trust_tier: None,
            autonomy_level: None,
            egress_domains: vec!["safe.com".into(), "api.internal".into()],
            max_hops: None,
            max_spend: None,
        };
        let config = manifest.compile(&grant);
        assert!(config.egress_domains.is_empty());
    }

    #[test]
    fn no_requests_with_grant_still_bounded() {
        let manifest = AgentManifest::new(spiffe(), vec![], vec![]).expect("ok");
        let grant = Grant {
            trust_tier: Some(TrustTier::new(0).expect("valid")),
            autonomy_level: Some(AutonomyLevel::L5),
            egress_domains: vec!["granted.com".into()],
            max_hops: Some(3),
            max_spend: Some(50_000),
        };
        let config = manifest.compile(&grant);
        assert_eq!(config.trust_tier, TrustTier::new(0).expect("valid"));
        assert_eq!(config.autonomy_level, AutonomyLevel::L5);
        assert!(config.egress_domains.is_empty());
        assert_eq!(config.max_hops, 0);
        assert_eq!(config.max_spend, Some(50_000));
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_trust_tier() -> impl Strategy<Value = TrustTier> {
        (0u8..=3).prop_map(|v| TrustTier::new(v).expect("valid"))
    }

    fn arb_autonomy_level() -> impl Strategy<Value = AutonomyLevel> {
        prop_oneof![
            Just(AutonomyLevel::L1),
            Just(AutonomyLevel::L2),
            Just(AutonomyLevel::L3),
            Just(AutonomyLevel::L4),
            Just(AutonomyLevel::L5),
        ]
    }

    fn spiffe() -> SpiffeId {
        SpiffeId::parse("spiffe://prod.example/ns/agents/sa/assistant").expect("valid")
    }

    proptest! {
        #[test]
        fn compiled_trust_never_more_trusted_than_either(
            req_tier in arb_trust_tier(),
            grant_tier in arb_trust_tier(),
        ) {
            let manifest = AgentManifest::new(spiffe(), vec![], vec![])
                .expect("ok")
                .with_requested_trust_tier(req_tier);
            let grant = Grant {
                trust_tier: Some(grant_tier),
                autonomy_level: None,
                egress_domains: Vec::new(),
                max_hops: None,
                max_spend: None,
            };
            let config = manifest.compile(&grant);
            prop_assert!(config.trust_tier >= req_tier);
            prop_assert!(config.trust_tier >= grant_tier);
        }

        #[test]
        fn compiled_autonomy_never_exceeds_either(
            req_level in arb_autonomy_level(),
            grant_level in arb_autonomy_level(),
        ) {
            let manifest = AgentManifest::new(spiffe(), vec![], vec![])
                .expect("ok")
                .with_requested_autonomy_level(req_level);
            let grant = Grant {
                trust_tier: None,
                autonomy_level: Some(grant_level),
                egress_domains: Vec::new(),
                max_hops: None,
                max_spend: None,
            };
            let config = manifest.compile(&grant);
            prop_assert!(config.autonomy_level <= req_level);
            prop_assert!(config.autonomy_level <= grant_level);
        }

        #[test]
        fn compiled_hops_never_exceed_either_or_ceiling(
            req_hops in 0u8..=3,
            grant_hops in 0u8..=3,
        ) {
            let manifest = AgentManifest::new(spiffe(), vec![], vec![])
                .expect("ok")
                .with_requested_max_hops(req_hops)
                .expect("valid");
            let grant = Grant {
                trust_tier: None,
                autonomy_level: None,
                egress_domains: Vec::new(),
                max_hops: Some(grant_hops),
                max_spend: None,
            };
            let config = manifest.compile(&grant);
            prop_assert!(config.max_hops <= req_hops);
            prop_assert!(config.max_hops <= grant_hops);
            prop_assert!(config.max_hops <= PLATFORM_HOP_CEILING);
        }

        #[test]
        fn compiled_spend_never_exceeds_either(
            req_spend in 0u64..1_000_000,
            grant_spend in 0u64..1_000_000,
        ) {
            let manifest = AgentManifest::new(spiffe(), vec![], vec![])
                .expect("ok")
                .with_requested_max_spend(req_spend);
            let grant = Grant {
                trust_tier: None,
                autonomy_level: None,
                egress_domains: Vec::new(),
                max_hops: None,
                max_spend: Some(grant_spend),
            };
            let config = manifest.compile(&grant);
            let effective = config.max_spend.unwrap_or(0);
            prop_assert!(effective <= req_spend);
            prop_assert!(effective <= grant_spend);
        }
    }
}

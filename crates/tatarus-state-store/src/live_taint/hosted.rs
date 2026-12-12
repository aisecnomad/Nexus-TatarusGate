//! Buffered text reads through registered provider-hosted tools. The tool
//! output itself is invisible. Count all enabled tools as Zone 3, even when
//! a provider omits its usage metadata. Never infer a tool from model output.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::{ActionClass, Clock, DataZone, Effect, Sha256Digest, ToolName};
use tatarus_inspection::{
    ComplianceList, DataClass, DetectorPin, FastPathInput, InspectionAction, ReadSourceSummary,
    WindowCache, WindowConfig, screen_fast_path,
};
use zeroize::Zeroizing;

use super::{Authority, Exposure, Label, ReadLease, Scope, Snapshot, Unavailable, step};
use super::{Duration, IO_BUDGET, Secret, timeout};

/// Registered capabilities from the trusted model route. Exclude remote MCP
/// backends, which must traverse ordinary per-call enforcement.
pub struct RegisteredRead {
    /// Pinned definition.
    pub pin: Sha256Digest,
    /// Registry effect. A missing effect must be resolved to destructive.
    pub effect: Effect,
    /// Complete action classification.
    pub classes: BTreeSet<ActionClass>,
    /// Labels known at dispatch. Each sensitive source needs its own class.
    pub source: Exposure,
}

/// An exact authorized tool set and a committed read lease. Serialize only
/// these names and the matching pinned Registry definitions to the provider.
#[must_use]
pub struct HostedRead {
    tools: BTreeMap<ToolName, Sha256Digest>,
    lease: ReadLease,
    bundle: Sha256Digest,
}

/// The trusted route's scanner configuration at gate 8.
pub struct Scanner<'a> {
    /// Current detector, including its approved thresholds.
    pub detector: &'a DetectorPin,
    /// Live policy digest. A policy change invalidates a pending response.
    pub bundle: Sha256Digest,
    /// Active restricted list, when applicable.
    pub compliance: Option<&'a ComplianceList>,
    /// Bounded, tenant-keyed verdict cache.
    pub cache: Option<&'a mut WindowCache>,
    /// Trusted time for list and cache expiry.
    pub clock: &'a dyn Clock,
}

/// Released only after a confirmed gate 8 commit. No raw content in Debug.
pub struct Screened {
    /// Exact bytes scanned as Zone 3.
    pub text: Zeroizing<String>,
    /// One entry per enabled tool for the next auditor view.
    pub sources: Vec<ReadSourceSummary>,
    /// Latest authoritative state, including any newly discovered data classes.
    pub snapshot: Snapshot,
}

impl Authority {
    /// Admit a model request for registered, read-only capabilities only.
    /// The trusted Engine must authorize the model on its initial state and
    /// the complete tool set after joining all sources, including labels.
    /// Strip unsupported tools before this call or the whole request fails.
    ///
    /// # Errors
    /// Refuses unregistered, duplicated, mutating or executable capabilities,
    /// incomplete evidence, open reads, failed policy or a possible disclosure
    /// to a hosted sink. Requests requiring approval use another route.
    pub async fn begin_hosted(
        &mut self,
        scope: &Scope,
        bundle: Sha256Digest,
        registry: &BTreeMap<ToolName, RegisteredRead>,
        enabled: &[ToolName],
        deadline: Duration,
        authorize: impl FnOnce(&Snapshot, &Exposure, &BTreeMap<ToolName, Sha256Digest>) -> bool,
    ) -> Result<HostedRead, Unavailable> {
        if enabled.is_empty() || enabled.len() > 64 {
            return Err(Unavailable);
        }
        let mut source = Exposure::default();
        source.flags.untrusted_content = true;
        let mut tools = BTreeMap::new();
        let mut external = false;
        for name in enabled {
            let entry = registry.get(name).ok_or(Unavailable)?;
            // A prior read or a sibling tool cannot classify this source.
            // Refuse incomplete registrations before authorizing dispatch.
            let mut sensitive_class = false;
            for label in &entry.source.labels {
                match label {
                    Label::Class(DataClass::Custom(name)) if name.trim().is_empty() => {
                        return Err(Unavailable);
                    }
                    Label::Class(
                        DataClass::PersonalData
                        | DataClass::Secret
                        | DataClass::Mnpi
                        | DataClass::Custom(_),
                    ) => sensitive_class = true,
                    Label::Class(DataClass::Public | DataClass::Internal)
                    | Label::Compartment(_) => {}
                }
            }
            if entry.source.flags.sensitive_data != sensitive_class {
                return Err(Unavailable);
            }
            if entry.effect != Effect::ReadOnly
                || entry.classes.is_empty()
                || entry.classes.contains(&ActionClass::CodeExecution)
                || entry.classes.contains(&ActionClass::FinancialTransaction)
                || tools.insert(name.clone(), entry.pin).is_some()
            {
                return Err(Unavailable);
            }
            external |= entry.classes.contains(&ActionClass::ExternalSink);
            source.flags = source.flags.join(entry.source.flags);
            source.labels.extend(entry.source.labels.iter().cloned());
        }
        let ms = i64::try_from(deadline.as_nanos().div_ceil(1_000_000)).map_err(|_| Unavailable)?;
        let nonce = Secret::random().map_err(|_| Unavailable)?;
        let run = async {
            self.check()?;
            let tx = self.client.transaction().await.map_err(|_| Unavailable)?;
            let prior = step(&tx, scope, "observe", None, 0, &Exposure::default()).await?;
            if prior.pending {
                return Err(Unavailable);
            }
            // Policy sees the entire tree. Only this dispatch's delta
            // enters the database, which already holds the prior labels.
            let combined = Exposure {
                flags: source.flags.join(prior.exposure.flags),
                labels: source
                    .labels
                    .union(&prior.exposure.labels)
                    .cloned()
                    .collect(),
            };
            if (external && combined.flags.is_exfiltration_risk())
                || !authorize(&prior, &combined, &tools)
            {
                return Err(Unavailable);
            }
            let state = step(&tx, scope, "begin", Some(&nonce), ms, &source).await?;
            tx.commit().await.map_err(|_| Unavailable)?;
            self.check()?;
            Ok(HostedRead {
                tools,
                lease: ReadLease {
                    scope: state.scope,
                    nonce,
                },
                bundle,
            })
        };
        timeout(IO_BUDGET, run).await.map_err(|_| Unavailable)?
    }
}

impl HostedRead {
    /// Exact approved names and pins for the provider request.
    #[must_use]
    pub fn tools(&self) -> &BTreeMap<ToolName, Sha256Digest> {
        &self.tools
    }

    /// Consume the whole buffered model response. All enabled tools count
    /// even if provider-reported usage is absent or inconsistent.
    ///
    /// # Errors
    /// Withholds all bytes on screening error, escalation, changed policy or
    /// an unconfirmed taint write. A lost lease expires conservatively.
    pub async fn screen(
        self,
        authority: &Authority,
        scanner: Scanner<'_>,
        text: Zeroizing<String>,
    ) -> Result<Screened, Unavailable> {
        if scanner.bundle != self.bundle || text.len() > tatarus_inspection::MAX_NORMALIZE_BYTES {
            return Err(Unavailable);
        }
        let result = screen_fast_path(
            scanner.clock,
            scanner.detector,
            WindowConfig::default(),
            scanner.compliance,
            scanner.cache,
            &FastPathInput {
                tenant: self.lease.scope.tenant.as_str(),
                policy_bundle_digest: self.bundle,
                zone: DataZone::Zone3,
                is_pinned_system_prompt: false,
                content: &text,
            },
        )
        .map_err(|_| Unavailable)?;
        let delta = Exposure {
            flags: result.taint_delta,
            labels: result
                .detected_classes
                .into_iter()
                .map(Label::Class)
                .collect(),
        };
        let snapshot = authority.finish(self.lease, &delta).await?;
        if result.has_uncertain_score
            || result.action >= InspectionAction::RequireApproval
            || result.taint_delta.sensitive_data
        {
            return Err(Unavailable);
        }
        let sources = self
            .tools
            .into_keys()
            .map(|name| ReadSourceSummary {
                source: name.as_str().to_owned(),
                zone: DataZone::Zone3,
            })
            .collect();
        Ok(Screened {
            text,
            sources,
            snapshot,
        })
    }
}

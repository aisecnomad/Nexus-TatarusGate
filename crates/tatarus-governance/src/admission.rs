//! Read-only Kubernetes admission for reviewed workloads and tool/shim pairs.

mod sandbox;

use sandbox::Release;
pub use sandbox::SandboxRule;

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header::CONTENT_TYPE};
use http_body_util::Full;
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Clock, Namespace, ScopeName, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_net::{PeerIdentity, empty_response, json_response, read_limited_within};
use tokio::sync::RwLock;
use tokio::time::{Instant, timeout};

use crate::discovery::{AdmissionState, LedgerError, PostgresAdmission};
use crate::{
    EvidenceError,
    inventory::VerifiedInventory,
    provenance::{BuildLevel, BuilderPin, Candidate, authorize_image},
};

const API_VERSION: &str = "admission.k8s.io/v1";
const REVIEW_KIND: &str = "AdmissionReview";
const PATH: &str = "/admit/pods";
const LIMITS: Limits = Limits::new(1024 * 1024, 48, 20_000);
const IO_DEADLINE: Duration = Duration::from_millis(500);
const MAX_RULES: usize = 1024;

/// Trusted release input. Populate it from the verified Registry and
/// security-owned builder configuration. Request JSON cannot supply it.
#[derive(Clone, PartialEq, Eq)]
pub struct Rule {
    /// Nonzero version of the verified Registry authorizing this release.
    pub registry_version: u64,
    /// Tenant and namespace assigned by the Registry to this release.
    pub namespace: Namespace,
    /// Exact Kubernetes service account bound to the workload registration.
    pub service_account: String,
    /// Kubernetes username of the trusted template publisher.
    pub publisher: String,
    /// Registered workload SPIFFE identity.
    pub identity: SpiffeId,
    /// Exact repository name in the provenance subject and digest-qualified Pod image.
    pub image_name: String,
    /// Exact digest required by both the reviewed inventory and build evidence.
    pub image_digest: Sha256Digest,
    /// Digest of the reviewed defaulted Pod spec, labels and annotations.
    pub template_digest: Sha256Digest,
    /// Minimum builder assurance assigned for this namespace.
    pub minimum_level: BuildLevel,
    /// Independently authenticated native inventory.
    pub inventory: Arc<VerifiedInventory>,
    /// Signed build attestation checked under the builder pin.
    pub provenance: Vec<u8>,
    /// Trusted builder and source revision.
    pub builder: BuilderPin,
    /// Scope of the authorized discovery ledger.
    pub discovery_scope: ScopeName,
    /// Exact deployed inventory generation for this scope.
    pub discovery_generation: u64,
}

impl Rule {
    fn verify(&self, now: UnixMillis) -> Result<(), EvidenceError> {
        if self.registry_version == 0
            || self.inventory.tenant() != &self.namespace
            || self.discovery_generation == 0
            || self.publisher.is_empty()
            || self.publisher.len() > 512
            || self.service_account.is_empty()
            || self.service_account.len() > 253
            || !self
                .service_account
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
            || self.identity.namespace().as_ref() != Some(&self.namespace)
            || self.identity.service_account() != Some(self.service_account.as_str())
            || self.image_name.is_empty()
            || self.image_name.len() > 256
            || self.image_name.contains('@')
        {
            return Err(EvidenceError::Scope);
        }
        let candidate = Candidate {
            identity: &self.identity,
            image_name: &self.image_name,
            image_digest: self.image_digest,
            minimum_level: self.minimum_level,
        };
        authorize_image(
            &self.inventory,
            &candidate,
            &self.provenance,
            &self.builder,
            now,
        )?;
        Ok(())
    }
}

/// Live, generation-scoped read of durable discovery state.
pub trait HoldReader: Send + Sync {
    /// The response must come from the authoritative primary in one snapshot.
    fn admission_state(
        &self,
        rule: &Rule,
        now: UnixMillis,
    ) -> impl Future<Output = Result<AdmissionState, LedgerError>> + Send;
}

impl HoldReader for PostgresAdmission {
    async fn admission_state(
        &self,
        rule: &Rule,
        now: UnixMillis,
    ) -> Result<AdmissionState, LedgerError> {
        self.state(
            &rule.namespace,
            &rule.discovery_scope,
            rule.discovery_generation,
            &rule.identity,
            now,
        )
        .await
    }
}

impl<H: HoldReader> HoldReader for Arc<H> {
    async fn admission_state(
        &self,
        rule: &Rule,
        now: UnixMillis,
    ) -> Result<AdmissionState, LedgerError> {
        self.as_ref().admission_state(rule, now).await
    }
}

/// Handler for the repository's authenticated HTTP server.
pub struct Webhook<H, C> {
    api_server: SpiffeId,
    catalog: BTreeMap<(Namespace, String), RwLock<Release>>,
    holds: H,
    clock: C,
}

impl<H: HoldReader, C: Clock> Webhook<H, C> {
    /// Restore an already approved catalog before the handler starts. Evidence
    /// is verified again at admission to enforce its exclusive expiry.
    /// Use [`Self::promote`] for changes to an enrolled workload.
    ///
    /// # Errors
    /// Refuses duplicate, empty or invalid configuration.
    pub fn new(
        api_server: SpiffeId,
        rules: Vec<Rule>,
        holds: H,
        clock: C,
    ) -> Result<Self, EvidenceError> {
        Self::with_sandboxes(api_server, rules, Vec::new(), holds, clock)
    }

    /// Restore single-image releases and paired sandbox releases. A workload
    /// has exactly one profile. Every role needs its own verified evidence.
    ///
    /// # Errors
    /// Refuses an empty, duplicate, oversized or inconsistent catalog.
    pub fn with_sandboxes(
        api_server: SpiffeId,
        rules: Vec<Rule>,
        sandboxes: Vec<SandboxRule>,
        holds: H,
        clock: C,
    ) -> Result<Self, EvidenceError> {
        let count = rules.len().saturating_add(sandboxes.len());
        if count == 0 || count > MAX_RULES {
            return Err(EvidenceError::Scope);
        }
        let mut catalog = BTreeMap::new();
        for rule in rules
            .into_iter()
            .map(Release::from)
            .chain(sandboxes.into_iter().map(Release::from))
        {
            rule.verify(clock.now())?;
            let key = (
                rule.primary.namespace.clone(),
                rule.primary.service_account.clone(),
            );
            if catalog.insert(key, RwLock::new(rule)).is_some() {
                return Err(EvidenceError::Scope);
            }
        }
        Ok(Self {
            api_server,
            catalog,
            holds,
            clock,
        })
    }

    /// Replace one reviewed workload from trusted Registry and builder inputs.
    /// The primary's single admission snapshot is the decision point. The
    /// workload lock orders that read with admissions and competing releases.
    /// An identical retry rechecks live authority without changing the catalog.
    ///
    /// # Errors
    /// Refuses stale or conflicting releases, identity or scope changes, weaker
    /// assurance, invalid evidence and any absent or negative discovery decision.
    pub async fn promote(
        &self,
        expected_version: u64,
        expected_template: Sha256Digest,
        next: Rule,
    ) -> Result<(), LedgerError> {
        self.promote_release(expected_version, expected_template, next.into())
            .await
    }

    /// Promote both image attestations and their shared template in one step.
    /// An identical retry rechecks both images and the live discovery state.
    ///
    /// # Errors
    /// Refuses a change of profile or any failure of the checks in [`Self::promote`].
    pub async fn promote_sandbox(
        &self,
        expected_version: u64,
        expected_template: Sha256Digest,
        next: SandboxRule,
    ) -> Result<(), LedgerError> {
        self.promote_release(expected_version, expected_template, next.into())
            .await
    }

    async fn promote_release(
        &self,
        expected_version: u64,
        expected_template: Sha256Digest,
        release: Release,
    ) -> Result<(), LedgerError> {
        let next = &release.primary;
        let entry = self
            .catalog
            .get(&(next.namespace.clone(), next.service_account.clone()))
            .ok_or(EvidenceError::Scope)?;
        release.verify(self.clock.now())?;
        let mut installed = timeout(IO_DEADLINE, entry.write())
            .await
            .map_err(|_| LedgerError::Unavailable)?;
        let retry = *installed == release;
        let current = &installed.primary;
        if !retry
            && (!installed.preserves_profile(&release)
                || current.registry_version != expected_version
                || current.template_digest != expected_template
                || next.registry_version <= current.registry_version
                || next.identity != current.identity
                || next.publisher != current.publisher
                || next.discovery_scope != current.discovery_scope
                || next.discovery_generation < current.discovery_generation
                || next.minimum_level < current.minimum_level)
        {
            return Err(EvidenceError::Scope.into());
        }
        let state = self.discovery_state(next).await?;
        if state.held || !state.promotions_open {
            return Err(EvidenceError::Scope.into());
        }
        release.verify(self.clock.now())?;
        if !retry {
            *installed = release;
        }
        Ok(())
    }

    async fn discovery_state(&self, rule: &Rule) -> Result<AdmissionState, LedgerError> {
        timeout(
            IO_DEADLINE,
            self.holds.admission_state(rule, self.clock.now()),
        )
        .await
        .map_err(|_| LedgerError::Unavailable)?
    }

    /// Require the exact enrolled API server peer before reading or trusting JSON.
    pub async fn handle(
        &self,
        request: Request<Incoming>,
        peer: &PeerIdentity,
    ) -> Response<Full<Bytes>> {
        if peer.spiffe_id() != &self.api_server || peer.is_expired_at(self.clock.now()) {
            return empty_response(StatusCode::FORBIDDEN);
        }
        // The Kubernetes REST client adds a timeout query parameter. Only the
        // server's configured deadline controls local work.
        if request.method() != Method::POST || request.uri().path() != PATH {
            return empty_response(StatusCode::NOT_FOUND);
        }
        if request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
        {
            return empty_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let Some(deadline) = Instant::now().checked_add(IO_DEADLINE) else {
            return empty_response(StatusCode::SERVICE_UNAVAILABLE);
        };
        let Ok(body) = read_limited_within(request.into_body(), LIMITS.max_bytes, deadline).await
        else {
            return empty_response(StatusCode::BAD_REQUEST);
        };
        let Ok(review) = parse_as::<AdmissionReview>(&body, &LIMITS) else {
            return empty_response(StatusCode::BAD_REQUEST);
        };
        if review.kind != REVIEW_KIND
            || review.api_version != API_VERSION
            || !valid_uid(&review.request.uid)
        {
            return empty_response(StatusCode::BAD_REQUEST);
        }
        let result = match self.evaluate(&review.request).await {
            Ok(result) => result,
            Err(_) => return empty_response(StatusCode::SERVICE_UNAVAILABLE),
        };
        if peer.is_expired_at(self.clock.now()) {
            return empty_response(StatusCode::FORBIDDEN);
        }
        let response = ReviewReply {
            api_version: API_VERSION,
            kind: REVIEW_KIND,
            response: ReviewDecision {
                uid: &review.request.uid,
                allowed: result.is_none(),
                status: result.map(|reason| ReviewStatus { code: 403, reason }),
            },
        };
        serde_json::to_vec(&response).map_or_else(
            |_| empty_response(StatusCode::SERVICE_UNAVAILABLE),
            |body| json_response(StatusCode::OK, body),
        )
    }

    async fn evaluate(
        &self,
        request: &AdmissionRequest,
    ) -> Result<Option<&'static str>, LedgerError> {
        let profile = request.kind.group.is_empty()
            && request.kind.version == "v1"
            && request.kind.kind == "Pod"
            && request.resource.group.is_empty()
            && request.resource.version == "v1"
            && request.resource.resource == "pods"
            && request.sub_resource.is_empty()
            && matches!(request.operation.as_str(), "CREATE" | "UPDATE");
        if !profile {
            return Ok(Some("UnsupportedAdmissionOperation"));
        }
        let Ok(namespace) = Namespace::parse(&request.namespace) else {
            return Ok(Some("InvalidNamespace"));
        };
        if request.object.api_version != "v1"
            || request.object.kind != "Pod"
            || request
                .object
                .metadata
                .namespace
                .as_ref()
                .is_some_and(|value| value != &request.namespace)
        {
            return Ok(Some("InvalidWorkload"));
        }
        let Ok(spec) = PodSpec::deserialize(&request.object.spec) else {
            return Ok(Some("InvalidWorkload"));
        };
        if !matches!(spec.containers.len(), 1 | 2)
            || !spec.init_containers.is_empty()
            || !spec.ephemeral_containers.is_empty()
            || spec
                .service_account
                .as_ref()
                .is_some_and(|value| value != &spec.service_account_name)
        {
            return Ok(Some("UnsupportedPodProfile"));
        }
        let Some(rule) = self
            .catalog
            .get(&(namespace, spec.service_account_name.clone()))
        else {
            return Ok(Some("UnreviewedWorkload"));
        };
        // Keep this rule stable through the live ledger read and final decision.
        let rule = timeout(IO_DEADLINE, rule.read())
            .await
            .map_err(|_| LedgerError::Unavailable)?;
        if request.user_info.username != rule.primary.publisher
            || !rule.matches(&spec, &request.object.spec)
            || request.object.template_digest().ok() != Some(rule.primary.template_digest)
            || rule.verify(self.clock.now()).is_err()
        {
            return Ok(Some("UnreviewedWorkload"));
        }
        let state = self.discovery_state(&rule.primary).await?;
        // An incomplete scan blocks promotion, never an already approved Pod.
        if state.held {
            return Ok(Some("DiscoveryHold"));
        }
        if rule.verify(self.clock.now()).is_err() {
            return Ok(Some("UnreviewedWorkload"));
        }
        Ok(None)
    }
}

/// Computes the deployment pin from a reviewed post-mutation Pod object.
/// Labels, annotations and the complete Pod spec are covered. Runtime
/// metadata such as the generated name and resource version is excluded.
///
/// # Errors
/// Refuses a malformed, oversized or non-Pod object.
pub fn pod_template_digest(object: &[u8]) -> Result<Sha256Digest, EvidenceError> {
    let pod: Pod = parse_as(object, &LIMITS).map_err(|_| EvidenceError::Format)?;
    if pod.api_version != "v1" || pod.kind != "Pod" || !pod.spec.is_object() {
        return Err(EvidenceError::Format);
    }
    pod.template_digest()
}

fn valid_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= 128
        && uid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdmissionReview {
    api_version: String,
    kind: String,
    request: AdmissionRequest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdmissionRequest {
    uid: String,
    kind: ResourceKind,
    resource: ResourceName,
    #[serde(default)]
    sub_resource: String,
    namespace: String,
    operation: String,
    user_info: User,
    object: Pod,
}

#[derive(Deserialize)]
struct ResourceKind {
    #[serde(default)]
    group: String,
    version: String,
    kind: String,
}

#[derive(Deserialize)]
struct ResourceName {
    #[serde(default)]
    group: String,
    version: String,
    resource: String,
}

#[derive(Deserialize)]
struct User {
    username: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pod {
    api_version: String,
    kind: String,
    metadata: PodMetadata,
    spec: Value,
}

impl Pod {
    fn template_digest(&self) -> Result<Sha256Digest, EvidenceError> {
        let body = canonical_bytes_of(&(
            "tatarus/admission/pod-template/v1",
            &self.metadata.labels,
            &self.metadata.annotations,
            &self.spec,
        ))
        .map_err(|_| EvidenceError::Format)?;
        Ok(sha256(&body))
    }
}

#[derive(Deserialize)]
struct PodMetadata {
    namespace: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodSpec {
    service_account_name: String,
    service_account: Option<String>,
    containers: Vec<Container>,
    #[serde(default)]
    init_containers: Vec<Container>,
    #[serde(default)]
    ephemeral_containers: Vec<Container>,
}

#[derive(Deserialize)]
struct Container {
    #[serde(default)]
    name: String,
    image: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewReply<'a> {
    api_version: &'static str,
    kind: &'static str,
    response: ReviewDecision<'a>,
}

#[derive(Serialize)]
struct ReviewDecision<'a> {
    uid: &'a str,
    allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<ReviewStatus>,
}

#[derive(Serialize)]
struct ReviewStatus {
    code: u16,
    reason: &'static str,
}

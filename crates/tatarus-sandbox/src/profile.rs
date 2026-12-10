//! Admission rules for a sandbox pod (`SBX-007` to `SBX-023`, `SBX-026` to
//! `SBX-029`, `SBX-034`).
//!
//! [`admit_pod`] reads a Kubernetes `Pod` object as an admission webhook
//! receives it and answers whether it may be scheduled as a sandbox for one
//! MCP server.
//!
//! # An allow-list over the pod
//!
//! The pod specification is read into types that name every field a sandbox
//! pod may have. A field that is not named is refused, whatever it holds.
//! The list of ways a pod can weaken its own isolation grows with every
//! Kubernetes release: a rule that names the dangerous fields is out of date
//! the day a new one ships, and a rule that names the permitted fields is
//! not. The cost is that a field added upstream is refused until someone
//! reads what it does and adds it here.
//!
//! Metadata is the exception: the API server adds members there that say
//! nothing about isolation, so only labels and annotations are read.
//! Annotations are themselves an allow-list ([`SandboxProfile::allowed_annotations`]),
//! because container runtimes read configuration from them.
//!
//! # What this does not see
//!
//! The function reads one object. It does not see the `NetworkPolicy` that
//! makes the pod's network default-deny, the runtime class's handler, the
//! node's kubelet configuration or the seccomp profile's content. Those are
//! facts of the deployment, recorded in [`SandboxProfile`] by whoever owns
//! it and not checked here.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::Deserialize;
use serde::de::IgnoredAny;
use tatarus_canon::Limits;

/// Who wrote the code a sandbox runs, as its Registry entry records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeOrigin {
    /// Written and built by the operating organisation.
    FirstParty,
    /// Anything else.
    ThirdParty,
}

/// What kind of code a sandbox runs, as its Registry entry records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeKind {
    /// Source run by an interpreter that ships in the image.
    Interpreted,
    /// A compiled binary.
    NativeBinary,
}

/// How a call handle reaches the egress enforcement point (`SBX-066`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CallHandlePropagation {
    /// A trusted shim in the pod presents the handle. One call at a time.
    #[default]
    ProxyShim,
    /// The handle is the server's inbound bearer token, and the server
    /// passes it on.
    BearerSwap,
    /// The server attaches the handle itself through the SDK.
    Native,
}

/// What the Registry entry says about the server a pod is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerFacts {
    /// Who wrote the code.
    pub origin: CodeOrigin,
    /// What kind of code it is.
    pub code: CodeKind,
    /// How its call handles travel.
    pub propagation: CallHandlePropagation,
    /// The digest the entry pins for the server's image. The pod's server
    /// container must run exactly this image: the isolation is chosen from
    /// what the entry says about this code, so another image, however well
    /// signed, is not the code the entry describes.
    pub image: ImageDigest,
}

/// The isolation a server must run under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// Kata Containers: a microVM (`SBX-008`).
    Kata,
    /// gVisor: a user-space kernel (`SBX-009`).
    Gvisor,
    /// gVisor with user namespaces, AppArmor and seccomp on dedicated nodes,
    /// where no microVM is available (`SBX-011`).
    GvisorFallback,
}

/// An image digest: `sha256:` and 64 lowercase hexadecimal characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImageDigest(String);

impl ImageDigest {
    /// Parses a digest.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let hex = text.strip_prefix("sha256:")?;
        (hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| Self(text.to_owned()))
    }

    /// The digest of an image reference pinned by digest (`name@sha256:…`).
    /// A reference with only a tag has none (`SBX-026`).
    #[must_use]
    pub fn of_reference(reference: &str) -> Option<Self> {
        let (name, digest) = reference.rsplit_once('@')?;
        if name.is_empty() {
            return None;
        }
        Self::parse(digest)
    }

    /// The digest text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What has been verified about an image before scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImageEvidence {
    /// A Sigstore signature over this digest verified against the pinned
    /// identity (`SBX-027`).
    pub signature_verified: bool,
    /// Build provenance for this digest verified against the pinned builder
    /// (`SBX-028`).
    pub provenance_verified: bool,
}

/// The verifier of image signatures and provenance. An implementation
/// answers with both fields `false` for a digest it has not verified.
pub trait ImageTrust {
    /// What has been verified for `digest`.
    fn evidence(&self, digest: &ImageDigest) -> ImageEvidence;
}

/// The reference profile of one deployment: the names and addresses a
/// sandbox pod must use. The deployment's owner records these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxProfile {
    /// The runtime class that runs Kata Containers, or `None` where the
    /// cluster has no nodes with nested virtualisation.
    pub kata_runtime_class: Option<String>,
    /// The runtime class that runs gVisor.
    pub gvisor_runtime_class: String,
    /// The node label that selects the dedicated, tainted nodes of the
    /// fallback profile.
    pub fallback_node_selector: (String, String),
    /// The namespace sandbox pods run in, where the default-deny network
    /// policy is installed. A pod in any other namespace is refused.
    pub namespace: String,
    /// The label every sandbox pod carries, which the default-deny network
    /// policy selects on.
    pub sandbox_label: (String, String),
    /// The other label keys a sandbox pod may carry. Network policies and
    /// Services select pods by label, so a label nobody reviewed can put a
    /// sandbox behind another server's Service or under a policy that
    /// allows more.
    pub allowed_labels: BTreeSet<String>,
    /// The addresses of the egress enforcement point's resolver, the only
    /// DNS a sandbox pod may use (`SBX-023`).
    pub egress_resolvers: BTreeSet<IpAddr>,
    /// The name of the shim container.
    pub shim_container: String,
    /// The digest of the shim image.
    pub shim_image: ImageDigest,
    /// The shim container's whole environment: each name and its literal
    /// value. The shim is the trusted half of the pod, so the pod's author
    /// does not configure it.
    pub shim_env: BTreeMap<String, String>,
    /// The names of the node-local seccomp and AppArmor profiles that count
    /// as confining. A `Localhost` profile not listed here is refused: a
    /// profile that only logs is also a local profile.
    pub local_profiles: BTreeSet<String>,
    /// The taint keys a sandbox pod may tolerate, beside the two the API
    /// server adds to every pod. The dedicated nodes' taint belongs here.
    pub tolerated_taints: BTreeSet<String>,
    /// The CSI driver that delivers the pod's SVID.
    pub spiffe_csi_driver: String,
    /// The annotation keys a sandbox pod may carry.
    pub allowed_annotations: BTreeSet<String>,
    /// The process limit the nodes' kubelets apply to each pod (`SBX-019`).
    /// A pod cannot state this itself; the profile records what the node
    /// pool is configured with.
    pub pod_pids_limit: u32,
}

impl SandboxProfile {
    fn fault(&self) -> Option<&'static str> {
        if self.gvisor_runtime_class.is_empty() {
            return Some("the gVisor runtime class is not named");
        }
        if self.kata_runtime_class.as_deref() == Some("") {
            return Some("the Kata runtime class is named with an empty string");
        }
        if self.kata_runtime_class.as_deref() == Some(self.gvisor_runtime_class.as_str()) {
            return Some("one runtime class is named for both Kata and gVisor");
        }
        if self.fallback_node_selector.0.is_empty() || self.sandbox_label.0.is_empty() {
            return Some("a label key is empty");
        }
        if self.namespace.is_empty() {
            return Some("the sandbox namespace is not named");
        }
        if self.egress_resolvers.is_empty() {
            return Some("no egress resolver address is recorded");
        }
        if self.shim_container.is_empty() || self.spiffe_csi_driver.is_empty() {
            return Some("the shim container or the identity driver is not named");
        }
        if self.pod_pids_limit == 0 {
            return Some("no process limit is recorded for the node pool");
        }
        None
    }
}

/// One reason a pod is not a sandbox pod.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Violation {
    /// The profile itself is unusable. Nothing is admitted under it.
    #[error("the sandbox profile is invalid: {0}")]
    Profile(&'static str),
    /// The object is not strict JSON, is not a `v1` `Pod`, or has a field a
    /// sandbox pod may not have. The text names the field.
    #[error("the pod is not readable as a sandbox pod: {0}")]
    Unreadable(String),
    /// Third-party native code where no Kata pool exists (`SBX-013`).
    #[error("third-party native code needs a Kata pool, and the profile has none")]
    NativeCodeNeedsKata,
    /// The pod does not name the runtime class its code needs (`SBX-007`).
    #[error("the runtime class is {found:?}, and this server needs {expected:?}")]
    WrongRuntimeClass {
        /// The class the server needs.
        expected: String,
        /// The class the pod names.
        found: Option<String>,
    },
    /// The pod lacks the label the default-deny network policy selects on
    /// (`SBX-021`).
    #[error("the pod does not carry the sandbox label")]
    MissingSandboxLabel,
    /// The pod is not in the profile's sandbox namespace.
    #[error("the pod is not in the sandbox namespace")]
    WrongNamespace,
    /// A label outside the profile's list.
    #[error("the label {0:?} is not allowed on a sandbox pod")]
    Label(String),
    /// A scheduling setting that takes the pod where a sandbox may not go.
    #[error("the pod's scheduling is not a sandbox's: {0}")]
    Scheduling(&'static str),
    /// An annotation outside the profile's list.
    #[error("the annotation {0:?} is not allowed on a sandbox pod")]
    Annotation(String),
    /// `automountServiceAccountToken` is not `false` (`SBX-017`).
    #[error("the service-account token is not switched off")]
    ServiceAccountToken,
    /// The pod shares a host namespace or its containers' process namespace.
    #[error("the pod sets {0}")]
    SharedNamespace(&'static str),
    /// The fallback profile needs `hostUsers: false` (`SBX-011`).
    #[error("the fallback profile needs a user namespace (hostUsers: false)")]
    NoUserNamespace,
    /// The pod names its node, which bypasses the scheduler.
    #[error("the pod names its own node")]
    NodeNamed,
    /// The fallback profile needs the dedicated nodes (`SBX-011`).
    #[error("the pod does not select the dedicated sandbox nodes")]
    NotOnDedicatedNodes,
    /// The pod is not a Linux pod.
    #[error("the pod is not a Linux pod")]
    NotLinux,
    /// The pod's resolver is not exactly the egress enforcement point
    /// (`SBX-023`, `SBX-034`).
    #[error("the pod's DNS is not the egress enforcement point alone")]
    Dns,
    /// The pod has init or ephemeral containers.
    #[error("the pod has {0}")]
    ExtraContainers(&'static str),
    /// The pod has no container, or under `proxy_shim` has no shim or no
    /// server.
    #[error("the pod's containers are not a sandbox's: {0}")]
    Containers(&'static str),
    /// A volume of a kind a sandbox may not have (`SBX-029`).
    #[error("volume {volume:?}: {problem}")]
    Volume {
        /// The volume's name.
        volume: String,
        /// What is wrong with it.
        problem: &'static str,
    },
    /// The pod's security context sets something a sandbox may not.
    #[error("the pod security context sets {0}")]
    PodSecurityContext(&'static str),
    /// A container breaks a rule.
    #[error("container {container:?}: {problem}")]
    Container {
        /// The container's name.
        container: String,
        /// What is wrong with it.
        problem: &'static str,
    },
}

/// Every reason a pod was refused. Never empty.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the pod is not admitted as a sandbox ({} violation(s))", violations.len())]
pub struct AdmissionRefusal {
    /// The violations, in the order the checks ran.
    pub violations: Vec<Violation>,
}

/// Evidence that a pod passed [`admit_pod`]. The fields are private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedSandbox {
    isolation: Isolation,
    images: BTreeSet<ImageDigest>,
}

impl AdmittedSandbox {
    /// The isolation the pod runs under.
    #[must_use]
    pub const fn isolation(&self) -> Isolation {
        self.isolation
    }

    /// The digests of the images the pod runs, each with a verified
    /// signature and verified provenance.
    #[must_use]
    pub const fn images(&self) -> &BTreeSet<ImageDigest> {
        &self.images
    }
}

/// The isolation a server needs under a profile (`SBX-008`, `SBX-009`,
/// `SBX-011` to `SBX-013`).
///
/// # Errors
/// [`Violation::NativeCodeNeedsKata`] for third-party native code under a
/// profile with no Kata pool: the fallback is accepted for interpreted code
/// only.
pub fn required_isolation(
    facts: &ServerFacts,
    profile: &SandboxProfile,
) -> Result<Isolation, Violation> {
    match (
        facts.origin,
        profile.kata_runtime_class.is_some(),
        facts.code,
    ) {
        (CodeOrigin::FirstParty, _, _) => Ok(Isolation::Gvisor),
        (CodeOrigin::ThirdParty, true, _) => Ok(Isolation::Kata),
        (CodeOrigin::ThirdParty, false, CodeKind::Interpreted) => Ok(Isolation::GvisorFallback),
        (CodeOrigin::ThirdParty, false, CodeKind::NativeBinary) => {
            Err(Violation::NativeCodeNeedsKata)
        }
    }
}

// ---- The pod, as far as a sandbox pod may go --------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodDoc {
    api_version: String,
    kind: String,
    #[serde(default)]
    metadata: Metadata,
    spec: PodSpec,
}

#[derive(Deserialize, Default)]
struct Metadata {
    namespace: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct PodSpec {
    runtime_class_name: Option<String>,
    automount_service_account_token: Option<bool>,
    host_network: Option<bool>,
    #[serde(rename = "hostPID")]
    host_pid: Option<bool>,
    #[serde(rename = "hostIPC")]
    host_ipc: Option<bool>,
    share_process_namespace: Option<bool>,
    host_users: Option<bool>,
    node_name: Option<String>,
    #[serde(default)]
    node_selector: BTreeMap<String, String>,
    os: Option<PodOs>,
    dns_policy: Option<String>,
    dns_config: Option<DnsConfig>,
    #[serde(default)]
    volumes: Vec<Volume>,
    #[serde(default)]
    containers: Vec<Container>,
    #[serde(default)]
    init_containers: Vec<IgnoredAny>,
    #[serde(default)]
    ephemeral_containers: Vec<IgnoredAny>,
    security_context: Option<PodSecurityContext>,
    // Read by the scheduler or the kubelet, with no bearing on isolation.
    restart_policy: Option<IgnoredAny>,
    termination_grace_period_seconds: Option<IgnoredAny>,
    active_deadline_seconds: Option<IgnoredAny>,
    scheduler_name: Option<IgnoredAny>,
    priority_class_name: Option<String>,
    priority: Option<IgnoredAny>,
    preemption_policy: Option<IgnoredAny>,
    enable_service_links: Option<IgnoredAny>,
    image_pull_secrets: Option<IgnoredAny>,
    hostname: Option<IgnoredAny>,
    subdomain: Option<IgnoredAny>,
    #[serde(rename = "setHostnameAsFQDN")]
    set_hostname_as_fqdn: Option<IgnoredAny>,
    affinity: Option<IgnoredAny>,
    topology_spread_constraints: Option<IgnoredAny>,
    #[serde(default)]
    tolerations: Vec<Toleration>,
    overhead: Option<IgnoredAny>,
    scheduling_gates: Option<IgnoredAny>,
    readiness_gates: Option<IgnoredAny>,
    service_account_name: Option<IgnoredAny>,
    service_account: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct Toleration {
    key: Option<String>,
    operator: Option<IgnoredAny>,
    value: Option<IgnoredAny>,
    effect: Option<IgnoredAny>,
    toleration_seconds: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PodOs {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct DnsConfig {
    #[serde(default)]
    nameservers: Vec<String>,
    searches: Option<IgnoredAny>,
    options: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Volume {
    name: String,
    empty_dir: Option<EmptyDir>,
    config_map: Option<IgnoredAny>,
    csi: Option<CsiVolume>,
    // Named so that the refusal can say which kind it was. Every other kind
    // is refused as an unknown field.
    secret: Option<IgnoredAny>,
    projected: Option<IgnoredAny>,
    host_path: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct EmptyDir {
    medium: Option<IgnoredAny>,
    size_limit: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CsiVolume {
    driver: String,
    read_only: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct PodSecurityContext {
    run_as_non_root: Option<bool>,
    run_as_user: Option<i64>,
    seccomp_profile: Option<TypedProfile>,
    app_armor_profile: Option<TypedProfile>,
    #[serde(default)]
    sysctls: Vec<IgnoredAny>,
    run_as_group: Option<i64>,
    fs_group: Option<i64>,
    fs_group_change_policy: Option<IgnoredAny>,
    #[serde(default)]
    supplemental_groups: Vec<i64>,
    supplemental_groups_policy: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TypedProfile {
    #[serde(rename = "type")]
    kind: String,
    localhost_profile: Option<String>,
}

impl TypedProfile {
    /// Whether the profile confines: the runtime's default, or a local
    /// profile the deployment lists by name. `Unconfined`, a local profile
    /// nobody listed, and any value this code does not know, do not.
    fn confines(&self, listed: &BTreeSet<String>) -> bool {
        match self.kind.as_str() {
            "RuntimeDefault" => true,
            "Localhost" => self
                .localhost_profile
                .as_ref()
                .is_some_and(|name| listed.contains(name)),
            _ => false,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct Container {
    name: String,
    image: String,
    security_context: Option<ContainerSecurityContext>,
    resources: Option<Resources>,
    #[serde(default)]
    env: Vec<EnvVar>,
    #[serde(default)]
    env_from: Vec<EnvFrom>,
    #[serde(default)]
    volume_mounts: Vec<VolumeMount>,
    #[serde(default)]
    ports: Vec<Port>,
    stdin: Option<bool>,
    stdin_once: Option<bool>,
    tty: Option<bool>,
    liveness_probe: Option<Handler>,
    readiness_probe: Option<Handler>,
    startup_probe: Option<Handler>,
    lifecycle: Option<Lifecycle>,
    command: Option<IgnoredAny>,
    args: Option<IgnoredAny>,
    working_dir: Option<IgnoredAny>,
    termination_message_path: Option<IgnoredAny>,
    termination_message_policy: Option<IgnoredAny>,
    image_pull_policy: Option<IgnoredAny>,
    resize_policy: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ContainerSecurityContext {
    read_only_root_filesystem: Option<bool>,
    allow_privilege_escalation: Option<bool>,
    privileged: Option<bool>,
    capabilities: Option<Capabilities>,
    run_as_non_root: Option<bool>,
    run_as_user: Option<i64>,
    run_as_group: Option<i64>,
    seccomp_profile: Option<TypedProfile>,
    app_armor_profile: Option<TypedProfile>,
    proc_mount: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capabilities {
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    drop: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resources {
    #[serde(default)]
    limits: BTreeMap<String, String>,
    #[serde(default)]
    requests: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct EnvVar {
    name: String,
    value: Option<String>,
    value_from: Option<EnvSource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct EnvSource {
    field_ref: Option<IgnoredAny>,
    resource_field_ref: Option<IgnoredAny>,
    config_map_key_ref: Option<IgnoredAny>,
    secret_key_ref: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct EnvFrom {
    prefix: Option<IgnoredAny>,
    config_map_ref: Option<IgnoredAny>,
    secret_ref: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct VolumeMount {
    name: String,
    #[serde(rename = "mountPath")]
    _mount_path: IgnoredAny,
    read_only: Option<bool>,
    sub_path: Option<String>,
    mount_propagation: Option<String>,
    recursive_read_only: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct Port {
    #[serde(rename = "containerPort")]
    _container_port: IgnoredAny,
    name: Option<IgnoredAny>,
    protocol: Option<IgnoredAny>,
    host_port: Option<i64>,
}

/// A probe or a lifecycle hook. The kubelet runs `exec` inside the
/// container, and makes `httpGet` and `tcpSocket` requests itself from the
/// node: to the pod unless `host` says otherwise, which is why `host` is
/// read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct Handler {
    exec: Option<IgnoredAny>,
    grpc: Option<IgnoredAny>,
    sleep: Option<IgnoredAny>,
    http_get: Option<NetworkAction>,
    tcp_socket: Option<NetworkAction>,
    initial_delay_seconds: Option<IgnoredAny>,
    timeout_seconds: Option<IgnoredAny>,
    period_seconds: Option<IgnoredAny>,
    success_threshold: Option<IgnoredAny>,
    failure_threshold: Option<IgnoredAny>,
    termination_grace_period_seconds: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct NetworkAction {
    host: Option<String>,
    #[serde(rename = "port")]
    _port: IgnoredAny,
    path: Option<IgnoredAny>,
    scheme: Option<IgnoredAny>,
    http_headers: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "some fields are named only so that a pod may have them; their values are not read"
)]
struct Lifecycle {
    post_start: Option<Handler>,
    pre_stop: Option<Handler>,
    stop_signal: Option<IgnoredAny>,
}

impl Handler {
    const fn runs_a_command(&self) -> bool {
        self.exec.is_some()
    }

    fn names_a_host(&self) -> bool {
        [&self.http_get, &self.tcp_socket]
            .into_iter()
            .flatten()
            .any(|action| action.host.as_deref().is_some_and(|host| !host.is_empty()))
    }
}

/// Whether `text` is a Kubernetes quantity greater than zero, in the plain
/// forms a limit is written in: digits, an optional fraction and an optional
/// suffix. The exponent forms are refused; nothing needs them.
fn is_positive_quantity(text: &str) -> bool {
    const SUFFIXES: [&str; 13] = [
        "", "m", "k", "M", "G", "T", "P", "E", "Ki", "Mi", "Gi", "Ti", "Pi",
    ];
    let digits_end = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let (number, suffix) = text.split_at(digits_end);
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    !whole.is_empty()
        && !(number.contains('.') && fraction.is_empty())
        && !fraction.contains('.')
        && number.bytes().any(|b| (b'1'..=b'9').contains(&b))
        && SUFFIXES.contains(&suffix)
}

/// Decides whether `pod_json`, a `v1` `Pod` object, may be scheduled as the
/// sandbox of the server `facts` describes.
///
/// # Errors
/// [`AdmissionRefusal`] listing every rule the pod breaks. A pod that cannot
/// be read is refused with the one violation that says why.
pub fn admit_pod(
    pod_json: &[u8],
    facts: &ServerFacts,
    profile: &SandboxProfile,
    images: &dyn ImageTrust,
) -> Result<AdmittedSandbox, AdmissionRefusal> {
    let refuse = |violation| AdmissionRefusal {
        violations: vec![violation],
    };
    if let Some(fault) = profile.fault() {
        return Err(refuse(Violation::Profile(fault)));
    }
    let isolation = required_isolation(facts, profile).map_err(refuse)?;
    let pod: PodDoc = tatarus_canon::parse_as(pod_json, &Limits::DEFAULT)
        .map_err(|error| refuse(Violation::Unreadable(error.to_string())))?;
    if pod.api_version != "v1" || pod.kind != "Pod" {
        return Err(refuse(Violation::Unreadable(
            "the object is not a v1 Pod".to_owned(),
        )));
    }

    let mut found = Vec::new();
    check_metadata(&pod.metadata, profile, &mut found);
    check_pod_level(&pod.spec, isolation, profile, &mut found);
    let volumes = check_volumes(&pod.spec, profile, &mut found);
    let admitted_images = check_containers(
        &pod.spec, facts, isolation, profile, &volumes, images, &mut found,
    );
    if found.is_empty() {
        Ok(AdmittedSandbox {
            isolation,
            images: admitted_images,
        })
    } else {
        Err(AdmissionRefusal { violations: found })
    }
}

fn check_metadata(metadata: &Metadata, profile: &SandboxProfile, found: &mut Vec<Violation>) {
    if metadata.namespace.as_deref() != Some(profile.namespace.as_str()) {
        found.push(Violation::WrongNamespace);
    }
    let (key, value) = &profile.sandbox_label;
    if metadata.labels.get(key) != Some(value) {
        found.push(Violation::MissingSandboxLabel);
    }
    for label in metadata.labels.keys() {
        if label != key && !profile.allowed_labels.contains(label) {
            found.push(Violation::Label(label.clone()));
        }
    }
    for key in metadata.annotations.keys() {
        if !profile.allowed_annotations.contains(key) {
            found.push(Violation::Annotation(key.clone()));
        }
    }
}

fn check_pod_level(
    spec: &PodSpec,
    isolation: Isolation,
    profile: &SandboxProfile,
    found: &mut Vec<Violation>,
) {
    let expected = match isolation {
        Isolation::Kata => profile.kata_runtime_class.as_deref(),
        Isolation::Gvisor | Isolation::GvisorFallback => {
            Some(profile.gvisor_runtime_class.as_str())
        }
    };
    if expected.is_none() || spec.runtime_class_name.as_deref() != expected {
        found.push(Violation::WrongRuntimeClass {
            expected: expected.unwrap_or_default().to_owned(),
            found: spec.runtime_class_name.clone(),
        });
    }
    if spec.automount_service_account_token != Some(false) {
        found.push(Violation::ServiceAccountToken);
    }
    for (set, name) in [
        (spec.host_network, "hostNetwork"),
        (spec.host_pid, "hostPID"),
        (spec.host_ipc, "hostIPC"),
        (spec.share_process_namespace, "shareProcessNamespace"),
    ] {
        if set == Some(true) {
            found.push(Violation::SharedNamespace(name));
        }
    }
    if spec
        .node_name
        .as_deref()
        .is_some_and(|name| !name.is_empty())
    {
        found.push(Violation::NodeNamed);
    }
    if spec.os.as_ref().is_some_and(|os| os.name != "linux") {
        found.push(Violation::NotLinux);
    }
    if isolation == Isolation::GvisorFallback {
        if spec.host_users != Some(false) {
            found.push(Violation::NoUserNamespace);
        }
        let (key, value) = &profile.fallback_node_selector;
        if spec.node_selector.get(key) != Some(value) {
            found.push(Violation::NotOnDedicatedNodes);
        }
    }
    let resolvers: Option<BTreeSet<IpAddr>> = spec.dns_config.as_ref().and_then(|dns| {
        dns.nameservers
            .iter()
            .map(|address| address.parse().ok())
            .collect()
    });
    if spec.dns_policy.as_deref() != Some("None")
        || resolvers.as_ref() != Some(&profile.egress_resolvers)
    {
        found.push(Violation::Dns);
    }
    if !spec.init_containers.is_empty() {
        found.push(Violation::ExtraContainers("init containers"));
    }
    if !spec.ephemeral_containers.is_empty() {
        found.push(Violation::ExtraContainers("ephemeral containers"));
    }
    if let Some(context) = &spec.security_context {
        if !context.sysctls.is_empty() {
            found.push(Violation::PodSecurityContext("sysctls"));
        }
        if context.run_as_group == Some(0)
            || context.fs_group == Some(0)
            || context.supplemental_groups.contains(&0)
        {
            found.push(Violation::PodSecurityContext("the root group"));
        }
    }
    // Kubernetes keeps the `system-` prefix for the classes of its own
    // critical components, which are never preempted or evicted.
    if spec
        .priority_class_name
        .as_deref()
        .is_some_and(|class| class.starts_with("system-"))
    {
        found.push(Violation::Scheduling("a system priority class"));
    }
    let tolerated =
        |key: &str| API_SERVER_TOLERATIONS.contains(&key) || profile.tolerated_taints.contains(key);
    // A toleration with no key tolerates every taint.
    if spec
        .tolerations
        .iter()
        .any(|toleration| !toleration.key.as_deref().is_some_and(tolerated))
    {
        found.push(Violation::Scheduling(
            "a toleration for a taint the profile does not list",
        ));
    }
}

/// The tolerations the API server adds to every pod.
const API_SERVER_TOLERATIONS: [&str; 2] = [
    "node.kubernetes.io/not-ready",
    "node.kubernetes.io/unreachable",
];

/// The resources a sandbox container may ask for. Anything else is an
/// extended resource: a device, huge pages or whatever a plugin offers.
const PLAIN_RESOURCES: [&str; 3] = ["cpu", "memory", "ephemeral-storage"];

/// What a volume is, for the mount checks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VolumeKind {
    Scratch,
    Config,
    Identity,
}

fn check_volumes(
    spec: &PodSpec,
    profile: &SandboxProfile,
    found: &mut Vec<Violation>,
) -> BTreeMap<String, VolumeKind> {
    let mut kinds = BTreeMap::new();
    for volume in &spec.volumes {
        let mut problem = |problem| {
            found.push(Violation::Volume {
                volume: volume.name.clone(),
                problem,
            });
        };
        let sources = [
            volume.empty_dir.is_some(),
            volume.config_map.is_some(),
            volume.csi.is_some(),
            volume.secret.is_some(),
            volume.projected.is_some(),
            volume.host_path.is_some(),
        ];
        if sources.iter().filter(|&&set| set).count() != 1 {
            problem("a volume has exactly one source");
            continue;
        }
        let kind = if let Some(scratch) = &volume.empty_dir {
            if !scratch
                .size_limit
                .as_deref()
                .is_some_and(is_positive_quantity)
            {
                problem("an emptyDir needs a size limit");
            }
            VolumeKind::Scratch
        } else if let Some(csi) = &volume.csi {
            if csi.driver != profile.spiffe_csi_driver {
                problem("the only CSI volume a sandbox may have is its SVID");
            }
            if csi.read_only != Some(true) {
                problem("the SVID volume must be read-only");
            }
            VolumeKind::Identity
        } else if volume.config_map.is_some() {
            VolumeKind::Config
        } else {
            problem(if volume.secret.is_some() {
                "a secret volume puts a credential in the sandbox"
            } else if volume.projected.is_some() {
                "a projected volume can carry a service-account token"
            } else {
                "a hostPath volume reaches the node's filesystem"
            });
            continue;
        };
        if kinds.insert(volume.name.clone(), kind).is_some() {
            problem("two volumes share a name");
        }
    }
    kinds
}

#[allow(clippy::too_many_arguments)]
fn check_containers(
    spec: &PodSpec,
    facts: &ServerFacts,
    isolation: Isolation,
    profile: &SandboxProfile,
    volumes: &BTreeMap<String, VolumeKind>,
    images: &dyn ImageTrust,
    found: &mut Vec<Violation>,
) -> BTreeSet<ImageDigest> {
    let mut admitted = BTreeSet::new();
    let needs_shim = facts.propagation == CallHandlePropagation::ProxyShim;
    let shims = spec
        .containers
        .iter()
        .filter(|container| container.name == profile.shim_container)
        .count();
    let servers = spec.containers.len().saturating_sub(shims);
    if spec.containers.is_empty() {
        found.push(Violation::Containers("the pod has no container"));
    } else if servers != 1 {
        found.push(Violation::Containers(
            "a sandbox pod runs exactly one server",
        ));
    }
    if needs_shim && shims == 0 {
        found.push(Violation::Containers(
            "proxy_shim needs the profile's shim container",
        ));
    }
    if shims > 1 {
        found.push(Violation::Containers(
            "two containers share the shim's name",
        ));
    }
    let mut names = BTreeSet::new();
    for container in &spec.containers {
        let is_shim = container.name == profile.shim_container;
        let mut problem = |problem| {
            found.push(Violation::Container {
                container: container.name.clone(),
                problem,
            });
        };
        if !names.insert(container.name.as_str()) {
            problem("two containers share this name");
        }

        match ImageDigest::of_reference(&container.image) {
            None => problem("the image is not pinned by digest"),
            Some(digest) => {
                let evidence = images.evidence(&digest);
                if !evidence.signature_verified {
                    problem("the image's signature has not been verified");
                }
                if !evidence.provenance_verified {
                    problem("the image's build provenance has not been verified");
                }
                if is_shim && digest != profile.shim_image {
                    problem("the shim container does not run the profile's shim image");
                }
                if !is_shim && digest != facts.image {
                    problem("the image is not the one the Registry entry pins");
                }
                admitted.insert(digest);
            }
        }

        let pod_context = spec.security_context.as_ref();
        let context = container.security_context.as_ref();
        if context.and_then(|c| c.read_only_root_filesystem) != Some(true) {
            problem("the root filesystem is not read-only");
        }
        if context.and_then(|c| c.allow_privilege_escalation) != Some(false) {
            problem("privilege escalation is not switched off");
        }
        if context.and_then(|c| c.privileged) == Some(true) {
            problem("the container is privileged");
        }
        let capabilities = context.and_then(|c| c.capabilities.as_ref());
        if !capabilities.is_some_and(|caps| caps.drop.iter().any(|name| name == "ALL")) {
            problem("capabilities are not all dropped");
        }
        if capabilities.is_some_and(|caps| !caps.add.is_empty()) {
            problem("a capability is added");
        }
        let non_root = context
            .and_then(|c| c.run_as_non_root)
            .or_else(|| pod_context.and_then(|c| c.run_as_non_root));
        let user = context
            .and_then(|c| c.run_as_user)
            .or_else(|| pod_context.and_then(|c| c.run_as_user));
        if non_root != Some(true) || user == Some(0) {
            problem("the container may run as root");
        }
        if context.and_then(|c| c.run_as_group) == Some(0) {
            problem("the container runs in the root group");
        }
        let seccomp = context
            .and_then(|c| c.seccomp_profile.as_ref())
            .or_else(|| pod_context.and_then(|c| c.seccomp_profile.as_ref()));
        if !seccomp.is_some_and(|seccomp| seccomp.confines(&profile.local_profiles)) {
            problem("no seccomp profile confines the container");
        }
        let app_armor = context
            .and_then(|c| c.app_armor_profile.as_ref())
            .or_else(|| pod_context.and_then(|c| c.app_armor_profile.as_ref()));
        let app_armor_ok = match (app_armor, isolation) {
            (Some(app_armor), _) => app_armor.confines(&profile.local_profiles),
            (None, Isolation::GvisorFallback) => false,
            (None, Isolation::Kata | Isolation::Gvisor) => true,
        };
        if !app_armor_ok {
            problem("no AppArmor profile confines the container");
        }
        if context
            .and_then(|c| c.proc_mount.as_deref())
            .is_some_and(|mount| mount != "Default")
        {
            problem("the proc mount is not the default");
        }

        if container.resources.as_ref().is_some_and(|resources| {
            resources
                .limits
                .keys()
                .chain(resources.requests.keys())
                .any(|name| !PLAIN_RESOURCES.contains(&name.as_str()))
        }) {
            problem("a resource other than CPU, memory and storage is asked for");
        }
        let limits = container.resources.as_ref().map(|r| &r.limits);
        for resource in ["cpu", "memory"] {
            if !limits
                .and_then(|limits| limits.get(resource))
                .is_some_and(|quantity| is_positive_quantity(quantity))
            {
                problem(if resource == "cpu" {
                    "no CPU limit is set"
                } else {
                    "no memory limit is set"
                });
            }
        }

        let secret_in_env = container
            .env
            .iter()
            .filter_map(|var| var.value_from.as_ref())
            .any(|source| source.secret_key_ref.is_some())
            || container
                .env_from
                .iter()
                .any(|from| from.secret_ref.is_some());
        if secret_in_env {
            problem("the environment is filled from a secret");
        }
        if container
            .ports
            .iter()
            .any(|port| port.host_port.is_some_and(|p| p != 0))
        {
            problem("a port is bound on the host");
        }
        if [container.stdin, container.stdin_once, container.tty].contains(&Some(true)) {
            problem("the container can be attached to");
        }
        let handlers = [
            container.liveness_probe.as_ref(),
            container.readiness_probe.as_ref(),
            container.startup_probe.as_ref(),
            container
                .lifecycle
                .as_ref()
                .and_then(|l| l.post_start.as_ref()),
            container
                .lifecycle
                .as_ref()
                .and_then(|l| l.pre_stop.as_ref()),
        ];
        if handlers.into_iter().flatten().any(Handler::names_a_host) {
            problem("a probe or hook names a host for the kubelet to call");
        }
        if is_shim {
            // The shim is the trusted half of the pod. What it runs and how
            // it is configured come from its image and the profile, and from
            // nowhere the server or the pod's author can reach.
            if container.command.is_some()
                || container.args.is_some()
                || container.working_dir.is_some()
            {
                problem("the shim's command, arguments or working directory are overridden");
            }
            let literal: Option<BTreeMap<&str, &str>> = container
                .env
                .iter()
                .map(|var| match (&var.value, &var.value_from) {
                    (Some(value), None) => Some((var.name.as_str(), value.as_str())),
                    _ => None,
                })
                .collect();
            let expected: BTreeMap<&str, &str> = profile
                .shim_env
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            if literal.as_ref() != Some(&expected)
                || container.env.len() != expected.len()
                || !container.env_from.is_empty()
            {
                problem("the shim's environment is not the profile's");
            }
            if container.lifecycle.is_some()
                || handlers.into_iter().flatten().any(Handler::runs_a_command)
            {
                problem("the shim has a lifecycle hook or a probe that runs a command");
            }
        }

        for mount in &container.volume_mounts {
            if mount
                .mount_propagation
                .as_deref()
                .is_some_and(|mode| mode != "None")
            {
                problem("a mount propagates");
            }
            if mount
                .sub_path
                .as_deref()
                .is_some_and(|path| !path.is_empty())
            {
                problem("a mount uses a sub-path");
            }
            let kind = volumes.get(&mount.name).copied();
            if is_shim && kind.is_some_and(|kind| kind != VolumeKind::Identity) {
                // A volume the server can also mount is a way to put a file
                // in front of the shim.
                problem("the shim mounts a volume other than its SVID");
            }
            match kind {
                None => problem("a mount names no admitted volume"),
                Some(VolumeKind::Scratch) => {}
                Some(VolumeKind::Config) => {
                    if mount.read_only != Some(true) {
                        problem("a configuration volume is mounted writable");
                    }
                }
                Some(VolumeKind::Identity) => {
                    if mount.read_only != Some(true) {
                        problem("the SVID volume is mounted writable");
                    }
                    if needs_shim && !is_shim {
                        problem("under proxy_shim only the shim mounts the SVID");
                    }
                }
            }
        }
    }
    admitted
}

#[cfg(test)]
mod tests {
    use super::is_positive_quantity;

    #[test]
    fn a_limit_is_a_plain_quantity_greater_than_zero() {
        for good in [
            "1", "500m", "0.5", "1.5Gi", "256Mi", "64Ki", "2G", "100k", "10", "0.001",
        ] {
            assert!(is_positive_quantity(good), "{good}");
        }
        for bad in [
            "", "0", "0m", "0.0", "000", ".5", "5.", "1.2.3", "1e3", "1E3", "-1", "+1", "1 Gi",
            "Gi", "1gi", "1Mib", "lots", "1m1", "0x10", "١٢",
        ] {
            assert!(!is_positive_quantity(bad), "{bad}");
        }
    }
}

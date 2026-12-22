//! The configuration file: one JSON document, strict.
//!
//! A member the process does not know is an error, so a misspelt setting
//! cannot be ignored. [`Config::load`] reads and parses; [`Config::check`]
//! verifies everything that needs no network: the pins, the model families,
//! the shares, the callers against the tenants and the trust domains, and the
//! identity files, which must load and whose private key must be readable by
//! its owner alone.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use tatarus_core::{Namespace, SpiffeId, TrustDomain};
use tatarus_inference::ModelPin;
use tatarus_inspection::admission::Unavailable;
use tatarus_inspection::{
    DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_MAX_WINDOWS, DEFAULT_PENDING_TICKET_TTL,
    DEFAULT_WINDOW_BYTES, DetectorPin, FastPathError, RouterError, verify_distinct_model_family,
};
use tatarus_net::{
    Address, AddressError, Destination, ExpectedServer, IdentityError, IdentityPaths, ServerLimits,
    ServerTlsPolicy, WorkloadIdentity,
};
use thiserror::Error;

use crate::deep_path::{
    AdmissionShares, DEFAULT_HOLD_CONTINUATION, DEFAULT_MAX_DEADLINE, DEFAULT_MAX_UPSTREAM_CALL,
    DEFAULT_UPSTREAM_MARGIN, DeepPathConfig, TenantShare, check_upstream_model,
};
use crate::fast_path::{
    DEFAULT_CLASSIFIER_UPSTREAM_MARGIN, DEFAULT_MAX_CLASSIFIER_UPSTREAM_CALL, FastPathLimits,
};
use crate::server::BodyLimits;

/// The largest configuration file.
const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// Why the configuration cannot be used.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// A file could not be read.
    #[error("cannot read {path}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The cause.
        #[source]
        source: std::io::Error,
    },
    /// The configuration file is over the bound.
    #[error("{path} is larger than {max} bytes")]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The bound.
        max: usize,
    },
    /// The configuration is not the schema.
    #[error("the configuration is not the schema: {0}")]
    Parse(String),
    /// A member has a value the service cannot serve.
    #[error("{0}")]
    Invalid(String),
    /// The private key is readable by others.
    #[error("{path} is readable by group or others; make it mode 0600")]
    PrivateKeyMode {
        /// The key file.
        path: PathBuf,
    },
    /// The identity files do not load.
    #[error("workload identity")]
    Identity(#[source] IdentityError),
    /// The detector pin is not a valid pin.
    #[error("detector_pin")]
    DetectorPin(#[source] FastPathError),
    /// A model family is not distinct from the proposer's, or unknown.
    #[error("{which} model family")]
    Family {
        /// Which pin.
        which: &'static str,
        /// The cause.
        #[source]
        source: RouterError,
    },
    /// The shares cannot be served.
    #[error("admission")]
    Admission(#[source] Unavailable),
    /// The upstream address is not usable.
    #[error("upstream address")]
    Address(#[source] AddressError),
}

/// The configuration file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The address to listen on.
    pub listen: SocketAddr,
    /// This workload's identity files.
    pub identity: IdentityFiles,
    /// The trust domains callers may be in. Never empty.
    pub allowed_trust_domains: BTreeSet<TrustDomain>,
    /// Whether a caller's certificate must carry a pod instance.
    #[serde(default)]
    pub require_pod_uid: bool,
    /// The SPIFFE IDs that may post to `/v1/classify`.
    #[serde(default)]
    pub classify_callers: BTreeSet<SpiffeId>,
    /// The SPIFFE IDs that may post to `/v1/audit`, each with the tenant
    /// whose share it is admitted under.
    #[serde(default)]
    pub audit_callers: BTreeMap<SpiffeId, Namespace>,
    /// The detector bundle the fast path serves.
    pub detector_pin: DetectorPinConfig,
    /// Optional pinned upstream ML classifier combined restrict-only on `/v1/classify`.
    #[serde(default)]
    pub upstream_classifier: Option<UpstreamClassifierConfig>,
    /// The model pin the deep path answers under.
    pub model_pin: ModelPin,
    /// The model family of the agents whose actions are audited.
    pub proposer_family: String,
    /// The upstream auditor model, when the deep path is model-backed.
    #[serde(default)]
    pub upstream_auditor: Option<UpstreamConfig>,
    /// Admission capacity and the tenants' shares.
    pub admission: AdmissionConfig,
    /// Bounds. Every member has a default.
    #[serde(default)]
    pub limits: LimitsConfig,
}

/// PEM files that a sidecar rotates.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityFiles {
    /// The certificate chain, leaf first.
    pub certificate_chain: PathBuf,
    /// The private key. Must be mode 0600 or 0400.
    pub private_key: PathBuf,
    /// The trust bundle peers are verified against.
    pub trust_bundle: PathBuf,
}

/// The served detector pin, as the client configures its own.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectorPinConfig {
    /// The detector bundle's name.
    pub model_id: String,
    /// Its version.
    pub version: String,
    /// The normaliser or tokenizer version.
    pub tokenizer_id: String,
    /// Scores at or above this and below the block threshold are uncertain.
    pub uncertain_low_bps: u16,
    /// Scores at or above this block.
    pub block_threshold_bps: u16,
}

/// Where the upstream fast-path classifier is and what it must prove.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamClassifierConfig {
    /// Its host.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The exact SPIFFE ID it must prove over mutual TLS.
    pub spiffe_id: SpiffeId,
    /// Must match the served detector pin, including both thresholds.
    pub pin: DetectorPinConfig,
}

/// Where the upstream auditor is and what it must prove.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Its host.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The SPIFFE ID it must prove.
    pub spiffe_id: SpiffeId,
    /// The pin it must echo. Only its model identifier may differ from `model_pin`.
    pub pin: ModelPin,
}

/// Admission capacity and shares.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionConfig {
    /// Workers per pool.
    pub workers: NonZeroU16,
    /// A conservative estimate of one audit end to end, in milliseconds. The
    /// queue sheds an inline request that would finish after its deadline
    /// at this rate, so it must be well under the callers' inline deadline.
    pub service_time_ms: u64,
    /// Each tenant's share. Every audit caller's tenant must be here.
    pub tenants: BTreeMap<Namespace, ShareConfig>,
}

/// One tenant's share.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareConfig {
    /// Concurrent audits guaranteed when the tenant has work ready.
    pub reserved: NonZeroU16,
    /// Relative weight for surplus worker time.
    pub weight: NonZeroU16,
    /// Most outstanding audits, queued and running.
    pub limit: NonZeroU16,
}

/// Bounds. Every member has a default.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// The largest classification request body.
    pub max_classify_body_bytes: usize,
    /// The largest audit request body.
    pub max_audit_body_bytes: usize,
    /// The most windows in one classification request.
    pub max_windows: usize,
    /// The longest window, in bytes.
    pub max_window_bytes: usize,
    /// The most verdicts the window cache retains.
    pub cache_max_entries: usize,
    /// The safety margin taken off the caller's deadline for the upstream.
    pub upstream_margin_ms: u64,
    /// The safety margin taken off a classify caller's deadline for the
    /// upstream classifier.
    pub classifier_upstream_margin_ms: u64,
    /// Hard ceiling on one exchange with an upstream classifier. When
    /// omitted, use the smaller of 500 ms and the listener timeout.
    #[serde(deserialize_with = "explicit_timeout_ms")]
    pub max_classifier_upstream_call_ms: Option<u64>,
    /// How long a hold-mode audit may run past the caller's hold deadline.
    pub hold_continuation_ms: u64,
    /// The longest `deadline_ms` an audit request may carry. A longer one is
    /// refused as `bad_deadline`. From 1 to the lifetime of a pending ticket
    /// (900000), 10000 by default.
    pub max_deadline_ms: u64,
    /// The longest one exchange with the upstream auditor may run, whatever
    /// deadline the request carried. It bounds how long a worker is held. From
    /// 1 to the lifetime of a pending ticket (900000), 10000 by default.
    pub max_upstream_call_ms: u64,
    /// How long a request body may take to arrive once its head has. From 1 to
    /// `request_timeout_ms`, 10000 by default.
    pub body_read_timeout_ms: u64,
    /// How many connections are served at once.
    pub max_connections: usize,
    /// How many connections one caller may hold.
    pub max_connections_per_peer: usize,
    /// The listener's own deadline for a whole request.
    pub request_timeout_ms: u64,
}

// An omitted member inherits the default. An explicit null is a schema error.
fn explicit_timeout_ms<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(d).map(Some)
}

impl Default for LimitsConfig {
    fn default() -> Self {
        let body = BodyLimits::default();
        let server = ServerLimits::default();
        Self {
            max_classify_body_bytes: body.max_classify_body_bytes,
            max_audit_body_bytes: body.max_audit_body_bytes,
            max_windows: DEFAULT_MAX_WINDOWS,
            max_window_bytes: DEFAULT_WINDOW_BYTES,
            cache_max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            upstream_margin_ms: u64::try_from(DEFAULT_UPSTREAM_MARGIN.as_millis())
                .unwrap_or(u64::MAX),
            classifier_upstream_margin_ms: millis(DEFAULT_CLASSIFIER_UPSTREAM_MARGIN),
            max_classifier_upstream_call_ms: None,
            hold_continuation_ms: u64::try_from(DEFAULT_HOLD_CONTINUATION.as_millis())
                .unwrap_or(u64::MAX),
            max_deadline_ms: millis(DEFAULT_MAX_DEADLINE),
            max_upstream_call_ms: millis(DEFAULT_MAX_UPSTREAM_CALL),
            body_read_timeout_ms: millis(body.read_timeout),
            max_connections: server.max_connections,
            max_connections_per_peer: server.max_connections_per_peer,
            request_timeout_ms: u64::try_from(server.request_timeout.as_millis())
                .unwrap_or(u64::MAX),
        }
    }
}

/// The upstream auditor as the deep path reaches it.
#[derive(Debug, Clone)]
pub struct UpstreamTarget {
    /// Where, and who must answer.
    pub destination: Destination,
    /// The pin it must echo.
    pub pin: ModelPin,
}

/// A configuration whose every input that needs no network has been verified.
#[derive(Debug)]
pub struct Checked {
    /// The address to listen on.
    pub listen: SocketAddr,
    /// The identity files.
    pub identity: IdentityPaths,
    /// This workload's own SPIFFE ID, from its certificate.
    pub spiffe_id: SpiffeId,
    /// Which callers the listener admits.
    pub tls_policy: ServerTlsPolicy,
    /// The classify callers.
    pub classify_callers: BTreeSet<SpiffeId>,
    /// The audit callers and their tenants.
    pub audit_callers: BTreeMap<SpiffeId, Namespace>,
    /// The served detector pin.
    pub detector_pin: DetectorPin,
    /// The fast path's bounds.
    pub fast_path_limits: FastPathLimits,
    /// The upstream fast-path classifier, when configured.
    pub upstream_classifier: Option<Destination>,
    /// The deep path.
    pub deep_path: DeepPathConfig,
    /// The upstream auditor, when configured.
    pub upstream: Option<UpstreamTarget>,
    /// The body bounds.
    pub body_limits: BodyLimits,
    /// The listener's bounds.
    pub server_limits: ServerLimits,
}

impl Config {
    /// Reads and parses the configuration at `path`.
    ///
    /// # Errors
    /// Returns [`ConfigError`] when the file cannot be read, is over the
    /// bound, or is not the schema.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let read = |source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        };
        let file = open_regular_nonblocking(path).map_err(read)?;
        let mut bytes = Vec::new();
        file.take(u64::try_from(MAX_CONFIG_BYTES.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut bytes)
            .map_err(read)?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge {
                path: path.to_path_buf(),
                max: MAX_CONFIG_BYTES,
            });
        }
        tatarus_canon::parse_as::<Self>(
            &bytes,
            &tatarus_canon::Limits {
                max_bytes: MAX_CONFIG_BYTES,
                ..tatarus_canon::Limits::DEFAULT
            },
        )
        .map_err(|error| ConfigError::Parse(error.to_string()))
    }

    /// Verifies everything that needs no network and loads the identity.
    ///
    /// # Errors
    /// Returns [`ConfigError`] naming the member that cannot be served.
    pub fn check(self) -> Result<Checked, ConfigError> {
        if self.allowed_trust_domains.is_empty() {
            return Err(invalid(
                "allowed_trust_domains must name at least one trust domain",
            ));
        }
        for caller in self
            .classify_callers
            .iter()
            .chain(self.audit_callers.keys())
        {
            if !self
                .allowed_trust_domains
                .iter()
                .any(|domain| domain.as_str() == caller.trust_domain())
            {
                return Err(invalid(format!(
                    "caller {caller} is outside allowed_trust_domains and could never connect"
                )));
            }
        }
        for (caller, tenant) in &self.audit_callers {
            if !self.admission.tenants.contains_key(tenant) {
                return Err(invalid(format!(
                    "audit caller {caller} is mapped to tenant {} which has no share under admission.tenants",
                    tenant.as_str()
                )));
            }
        }
        let upstream_classifier = match self.upstream_classifier {
            None => None,
            Some(upstream) => {
                // The gateway caches by the served pin and interprets every
                // score under that pin. Both hops must agree on the bundle.
                if upstream.pin != self.detector_pin {
                    return Err(invalid("upstream_classifier.pin must match detector_pin"));
                }
                Some(Destination {
                    address: Address::new(&upstream.host, upstream.port)
                        .map_err(ConfigError::Address)?,
                    expected: ExpectedServer::Exact(upstream.spiffe_id),
                })
            }
        };
        let detector_pin = DetectorPin::new(
            self.detector_pin.model_id,
            self.detector_pin.version,
            self.detector_pin.tokenizer_id,
            self.detector_pin.uncertain_low_bps,
            self.detector_pin.block_threshold_bps,
        )
        .map_err(ConfigError::DetectorPin)?;
        verify_distinct_model_family(&self.proposer_family, self.model_pin.model_family())
            .map_err(|source| ConfigError::Family {
                which: "model_pin",
                source,
            })?;
        let upstream = match self.upstream_auditor {
            None => None,
            Some(upstream) => {
                verify_distinct_model_family(&self.proposer_family, upstream.pin.model_family())
                    .map_err(|source| ConfigError::Family {
                        which: "upstream_auditor.pin",
                        source,
                    })?;
                check_upstream_model(&self.model_pin, &upstream.pin)
                    .map_err(|error| invalid(error.to_string()))?;
                Some(UpstreamTarget {
                    destination: Destination {
                        address: Address::new(&upstream.host, upstream.port)
                            .map_err(ConfigError::Address)?,
                        expected: ExpectedServer::Exact(upstream.spiffe_id),
                    },
                    pin: upstream.pin,
                })
            }
        };
        if self.admission.service_time_ms == 0 {
            return Err(invalid("admission.service_time_ms must be positive"));
        }
        let admission = AdmissionShares {
            workers: self.admission.workers,
            service_time: Duration::from_millis(self.admission.service_time_ms),
            tenants: self
                .admission
                .tenants
                .iter()
                .map(|(tenant, share)| {
                    (
                        tenant.clone(),
                        TenantShare {
                            reserved: share.reserved,
                            weight: share.weight,
                            limit: share.limit,
                        },
                    )
                })
                .collect(),
        };
        admission.validate().map_err(ConfigError::Admission)?;
        let limits = self.limits;
        if limits.max_windows == 0 || limits.max_window_bytes == 0 || limits.cache_max_entries == 0
        {
            return Err(invalid(
                "limits.max_windows, max_window_bytes and cache_max_entries must be positive",
            ));
        }
        if limits.max_connections == 0 || limits.max_connections_per_peer == 0 {
            return Err(invalid(
                "limits.max_connections and max_connections_per_peer must be positive",
            ));
        }
        if limits.request_timeout_ms == 0 {
            return Err(invalid("limits.request_timeout_ms must be positive"));
        }
        let ticket_lifetime = millis(DEFAULT_PENDING_TICKET_TTL);
        let max_deadline = within(
            "max_deadline_ms",
            limits.max_deadline_ms,
            ticket_lifetime,
            "the lifetime of a pending ticket",
        )?;
        let max_upstream_call = within(
            "max_upstream_call_ms",
            limits.max_upstream_call_ms,
            ticket_lifetime,
            "the lifetime of a pending ticket",
        )?;
        let max_classifier_upstream_call = within(
            "max_classifier_upstream_call_ms",
            limits.max_classifier_upstream_call_ms.unwrap_or_else(|| {
                millis(DEFAULT_MAX_CLASSIFIER_UPSTREAM_CALL).min(limits.request_timeout_ms)
            }),
            limits.request_timeout_ms,
            "limits.request_timeout_ms",
        )?;
        let body_read_timeout = within(
            "body_read_timeout_ms",
            limits.body_read_timeout_ms,
            limits.request_timeout_ms,
            "limits.request_timeout_ms",
        )?;

        let identity = IdentityPaths {
            certificate_chain: self.identity.certificate_chain,
            private_key: self.identity.private_key,
            trust_bundle: self.identity.trust_bundle,
        };
        check_private(&identity.private_key)?;
        let workload = WorkloadIdentity::from_files(&identity).map_err(ConfigError::Identity)?;

        Ok(Checked {
            listen: self.listen,
            spiffe_id: workload.spiffe_id().clone(),
            identity,
            tls_policy: ServerTlsPolicy {
                allowed_trust_domains: self.allowed_trust_domains,
                require_pod_uid: self.require_pod_uid,
            },
            classify_callers: self.classify_callers,
            audit_callers: self.audit_callers,
            detector_pin,
            fast_path_limits: FastPathLimits {
                max_windows: limits.max_windows,
                max_window_bytes: limits.max_window_bytes,
                cache_max_entries: limits.cache_max_entries,
                upstream_margin: Duration::from_millis(limits.classifier_upstream_margin_ms),
                max_upstream_call: max_classifier_upstream_call,
            },
            upstream_classifier,
            deep_path: DeepPathConfig {
                pin: self.model_pin,
                proposer_family: self.proposer_family,
                admission,
                upstream_margin: Duration::from_millis(limits.upstream_margin_ms),
                hold_continuation: Duration::from_millis(limits.hold_continuation_ms),
                max_deadline,
                max_upstream_call,
            },
            upstream,
            body_limits: BodyLimits {
                max_classify_body_bytes: limits.max_classify_body_bytes,
                max_audit_body_bytes: limits.max_audit_body_bytes,
                read_timeout: body_read_timeout,
            },
            server_limits: ServerLimits {
                max_connections: limits.max_connections,
                max_connections_per_peer: limits.max_connections_per_peer,
                request_timeout: Duration::from_millis(limits.request_timeout_ms),
                ..ServerLimits::default()
            },
        })
    }
}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

/// A duration in whole milliseconds, saturating.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The limit `name`, in milliseconds, as a duration: at least 1 and at most
/// `max`, which `bound` names.
fn within(name: &str, value: u64, max: u64, bound: &str) -> Result<Duration, ConfigError> {
    if value == 0 || value > max {
        return Err(invalid(format!(
            "limits.{name} must be between 1 and {max} ({bound}), not {value}"
        )));
    }
    Ok(Duration::from_millis(value))
}

const fn nonblock_open_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "sparc",
            target_arch = "sparc64",
            target_arch = "mips",
            target_arch = "mips64"
        ))
    ))]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        all(
            any(target_os = "linux", target_os = "android"),
            not(any(
                target_arch = "sparc",
                target_arch = "sparc64",
                target_arch = "mips",
                target_arch = "mips64"
            ))
        )
    )))]
    {
        0
    }
}

/// Opens a regular file without blocking on FIFOs while still following
/// Kubernetes Secret `..data` symlinks (`N7`).
fn open_regular_nonblocking(path: &Path) -> std::io::Result<File> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nonblock_open_flag())
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    Ok(file)
}

fn current_process_uid() -> std::io::Result<u32> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Ok(tatarus_net::PeerCredPolicy::current_process()?.uid);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    Ok(rt
        .block_on(async { tatarus_net::PeerCredPolicy::current_process() })?
        .uid)
}

/// A file that holds private material must be a regular file owned by this
/// account (or root) and readable by its owner alone.
fn check_private(path: &Path) -> Result<(), ConfigError> {
    let read = |source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    };
    let file = open_regular_nonblocking(path).map_err(read)?;
    let metadata = file.metadata().map_err(read)?;
    let own_uid = current_process_uid().map_err(read)?;
    if metadata.uid() != own_uid && metadata.uid() != 0 {
        return Err(read(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "private key is owned by uid {}, expected uid {own_uid} or 0",
                metadata.uid()
            ),
        )));
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(ConfigError::PrivateKeyMode {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_the_crates_defaults() {
        let limits = LimitsConfig::default();
        assert_eq!(limits.max_windows, DEFAULT_MAX_WINDOWS);
        assert_eq!(limits.max_window_bytes, DEFAULT_WINDOW_BYTES);
        assert_eq!(limits.upstream_margin_ms, 100);
        assert_eq!(limits.hold_continuation_ms, 30_000);
    }

    #[test]
    fn the_new_limits_default_to_ten_seconds() {
        let limits = LimitsConfig::default();
        assert_eq!(limits.max_deadline_ms, 10_000);
        assert_eq!(limits.max_upstream_call_ms, 10_000);
        assert_eq!(limits.body_read_timeout_ms, 10_000);
        assert!(limits.body_read_timeout_ms <= limits.request_timeout_ms);
    }

    #[test]
    fn a_limit_is_inside_its_bounds_or_refused_by_name() {
        let bound = "the lifetime of a pending ticket";
        for ok in [1, 10_000, 900_000] {
            assert_eq!(
                within("max_deadline_ms", ok, 900_000, bound).unwrap(),
                Duration::from_millis(ok)
            );
        }
        for bad in [0, 900_001, u64::MAX] {
            let message = within("max_deadline_ms", bad, 900_000, bound)
                .unwrap_err()
                .to_string();
            assert!(message.contains("limits.max_deadline_ms"), "{message}");
            assert!(message.contains("900000"), "{message}");
            assert!(message.contains(bound), "{message}");
        }
    }

    #[test]
    fn an_unknown_member_is_not_the_schema() {
        let text = br#"{"listen": "127.0.0.1:1", "surprise": true}"#;
        let error = tatarus_canon::parse_as::<Config>(text, &tatarus_canon::Limits::DEFAULT);
        assert!(error.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn check_private_accepts_owner_0600_via_symlink_and_refuses_group_readable_or_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("svid.key");
        std::fs::write(&key_path, "PRIVATE KEY").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            check_private(&key_path),
            Err(ConfigError::PrivateKeyMode { .. })
        ));

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        check_private(&key_path).unwrap();

        // Kubernetes `..data` Secret symlink mounts must continue to work when target is 0600.
        let k8s_link = dir.path().join("tls.key");
        std::os::unix::fs::symlink(&key_path, &k8s_link).unwrap();
        check_private(&k8s_link).unwrap();

        // Non-regular files (e.g. directories) are refused cleanly.
        assert!(matches!(
            check_private(dir.path()),
            Err(ConfigError::Read { .. })
        ));
    }
}

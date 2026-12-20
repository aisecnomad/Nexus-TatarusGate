//! The configuration file `tatarus-sidecar` reads: one JSON document that
//! names everything the three subcommands need.
//!
//! ```json
//! {
//!   "listen_port": 15001,
//!   "engine_socket": "/run/tatarus/engine.sock",
//!   "sidecar_identity": "spiffe://example.org/ns/agents/sa/sidecar",
//!   "exclusive_credentials": true,
//!   "agent_uid": 20001,
//!   "sidecar_uid": 20002,
//!   "engine_uid": 20002,
//!   "credential_dir": "/var/run/tatarus/credentials",
//!   "ruleset_path": "/run/tatarus/ruleset.nft",
//!   "rules": [
//!     { "domain": "api.example.com", "port": 443 },
//!     { "domain": "registry.internal.example", "port": 443, "internal": true }
//!   ],
//!   "limits": { "max_connections": 256 }
//! }
//! ```
//!
//! Unknown fields are refused, so a misspelt limit cannot silently leave the
//! default in force. Domains must be lowercase DNS names, because the proxy
//! lowercases what the agent sends and compares exactly.
//!
//! A limit that is left out keeps its default, and a limit of zero is
//! refused. `limits.reauthorize_interval_ms` is how often the Engine is asked
//! again about a stream that is still open. It defaults to 60000 and must be
//! at least [`MIN_REAUTHORIZE_INTERVAL_MS`], so a typing slip cannot make
//! every open stream ask the Engine many times a second, and at most
//! [`MAX_REAUTHORIZE_INTERVAL_MS`], because `REV-116` has every open stream
//! put to the Engine every 60 seconds and a slip of extra zeros would leave a
//! killed workload's stream open for an hour.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::config::{SIDECAR_DEFAULT_LISTEN_PORT, SidecarConfig, SidecarConfigError};
use crate::head::{HeadLimits, validate_host};
use crate::netfilter::EgressRule;
use crate::proxy::{ProxyLimits, is_localhost_domain};
use crate::ruleset::RulesetSpec;

/// The largest configuration file read.
pub const MAX_SPEC_BYTES: usize = 1 << 20;

/// The least `limits.reauthorize_interval_ms` the configuration accepts, in
/// milliseconds. A shorter interval would put every open stream to the Engine
/// many times a second.
pub const MIN_REAUTHORIZE_INTERVAL_MS: u64 = 1_000;

/// The greatest `limits.reauthorize_interval_ms` the configuration accepts, in
/// milliseconds. `REV-116` has a node re-authorize every open stream every 60
/// seconds, so a longer interval is refused and the default is also the
/// ceiling.
pub const MAX_REAUTHORIZE_INTERVAL_MS: u64 = 60_000;

/// Why a configuration file was refused.
#[derive(Debug, thiserror::Error)]
pub enum SpecError {
    /// The file is over [`MAX_SPEC_BYTES`].
    #[error("the configuration is larger than {MAX_SPEC_BYTES} bytes")]
    TooLarge,
    /// The file is not the expected JSON document.
    #[error("the configuration does not parse: {0}")]
    Json(#[source] serde_json::Error),
    /// The core fields do not make a [`SidecarConfig`].
    #[error("the configuration is invalid: {0}")]
    Config(#[source] SidecarConfigError),
    /// The agent and the sidecar are the same user.
    #[error(
        "agent_uid and sidecar_uid are both {uid}; the sidecar must run as a user the agent cannot become"
    )]
    SameUid {
        /// The shared uid.
        uid: u32,
    },
    /// A rule's domain is not a lowercase DNS name.
    #[error("rule {index}: {domain:?} is not a lowercase DNS name")]
    BadDomain {
        /// The rule's position in the list.
        index: usize,
        /// The domain as written.
        domain: String,
    },
    /// A rule names port zero.
    #[error("rule {index}: port 0 is not a destination")]
    ZeroPort {
        /// The rule's position in the list.
        index: usize,
    },
    /// An internal localhost rule targets the sidecar's own listening port (`R2-L3`).
    #[error("rule {index}: internal localhost rule cannot target the sidecar listen port {port}")]
    SelfLoopPort {
        /// The rule's position in the list.
        index: usize,
        /// The sidecar's own listening port.
        port: u16,
    },
    /// A limit is zero or otherwise unusable.
    #[error("limits.{field} must be greater than zero")]
    ZeroLimit {
        /// The limit's name.
        field: &'static str,
    },
    /// A limit is below the least value the proxy accepts for it.
    #[error("limits.{field} must be at least {minimum}")]
    BelowMinimum {
        /// The limit's name.
        field: &'static str,
        /// The least accepted value, in the unit the name ends with.
        minimum: u64,
    },
    /// A limit is above the greatest value the proxy accepts for it.
    #[error("limits.{field} must be at most {maximum}")]
    AboveMaximum {
        /// The limit's name.
        field: &'static str,
        /// The greatest accepted value, in the unit the name ends with.
        maximum: u64,
    },
    /// A path is empty.
    #[error("{field} must not be empty")]
    EmptyPath {
        /// The field's name.
        field: &'static str,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleEntry {
    domain: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    internal: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct LimitsEntry {
    #[serde(default)]
    max_connections: Option<usize>,
    #[serde(default)]
    connection_lifetime_secs: Option<u64>,
    #[serde(default)]
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    authority_timeout_ms: Option<u64>,
    #[serde(default)]
    reauthorize_interval_ms: Option<u64>,
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    #[serde(default)]
    shutdown_grace_secs: Option<u64>,
    #[serde(default)]
    max_head_bytes: Option<usize>,
    #[serde(default)]
    max_body_bytes: Option<u64>,
    #[serde(default)]
    head_read_timeout_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecFile {
    #[serde(default)]
    listen_port: Option<u16>,
    engine_socket: String,
    sidecar_identity: String,
    exclusive_credentials: bool,
    agent_uid: u32,
    sidecar_uid: u32,
    #[serde(default)]
    engine_uid: Option<u32>,
    credential_dir: PathBuf,
    ruleset_path: PathBuf,
    #[serde(default)]
    rules: Vec<RuleEntry>,
    #[serde(default)]
    limits: LimitsEntry,
}

/// A validated configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarSpec {
    config: SidecarConfig,
    agent_uid: u32,
    sidecar_uid: u32,
    engine_uid: u32,
    credential_dir: PathBuf,
    ruleset_path: PathBuf,
    rules: Vec<EgressRule>,
    limits: ProxyLimits,
}

impl SidecarSpec {
    /// Parses and validates a configuration document.
    ///
    /// # Errors
    /// [`SpecError`] naming the first problem.
    pub fn parse(bytes: &[u8]) -> Result<Self, SpecError> {
        if bytes.len() > MAX_SPEC_BYTES {
            return Err(SpecError::TooLarge);
        }
        let file: SpecFile = serde_json::from_slice(bytes).map_err(SpecError::Json)?;
        let config = SidecarConfig::new(
            file.listen_port.unwrap_or(SIDECAR_DEFAULT_LISTEN_PORT),
            file.engine_socket,
            file.sidecar_identity,
            file.exclusive_credentials,
        )
        .map_err(SpecError::Config)?;
        if file.agent_uid == file.sidecar_uid {
            return Err(SpecError::SameUid {
                uid: file.agent_uid,
            });
        }
        if file.credential_dir.as_os_str().is_empty() {
            return Err(SpecError::EmptyPath {
                field: "credential_dir",
            });
        }
        if file.ruleset_path.as_os_str().is_empty() {
            return Err(SpecError::EmptyPath {
                field: "ruleset_path",
            });
        }
        let mut rules = Vec::with_capacity(file.rules.len());
        for (index, entry) in file.rules.into_iter().enumerate() {
            let valid = validate_host(&entry.domain).ok();
            if valid.as_deref() != Some(entry.domain.as_str()) {
                return Err(SpecError::BadDomain {
                    index,
                    domain: entry.domain,
                });
            }
            if entry.port == Some(0) {
                return Err(SpecError::ZeroPort { index });
            }
            // `validate_host` above has already refused every non-canonical
            // spelling (uppercase, trailing dot), so `entry.domain` is
            // lowercase here. Asking the shared predicate keeps the spec-time
            // refusal answering exactly the question the connect-time
            // loopback decision asks, whatever a later grammar change admits.
            if entry.internal
                && is_localhost_domain(&entry.domain)
                && entry.port == Some(config.listen_port())
            {
                return Err(SpecError::SelfLoopPort {
                    index,
                    port: config.listen_port(),
                });
            }
            rules.push(EgressRule::new(entry.domain, entry.port).with_internal(entry.internal));
        }
        let limits = limits_from(&file.limits)?;
        Ok(Self {
            config,
            agent_uid: file.agent_uid,
            sidecar_uid: file.sidecar_uid,
            engine_uid: file.engine_uid.unwrap_or(file.sidecar_uid),
            credential_dir: file.credential_dir,
            ruleset_path: file.ruleset_path,
            rules,
            limits,
        })
    }

    /// The core configuration.
    #[must_use]
    pub fn config(&self) -> &SidecarConfig {
        &self.config
    }

    /// The user the agent runs as.
    #[must_use]
    pub fn agent_uid(&self) -> u32 {
        self.agent_uid
    }

    /// The user the sidecar runs as.
    #[must_use]
    pub fn sidecar_uid(&self) -> u32 {
        self.sidecar_uid
    }

    /// The user the Engine's socket must be served by.
    #[must_use]
    pub fn engine_uid(&self) -> u32 {
        self.engine_uid
    }

    /// The directory the sidecar's credentials live in.
    #[must_use]
    pub fn credential_dir(&self) -> &Path {
        &self.credential_dir
    }

    /// The ruleset file the init container applied.
    #[must_use]
    pub fn ruleset_path(&self) -> &Path {
        &self.ruleset_path
    }

    /// The egress allowlist.
    #[must_use]
    pub fn rules(&self) -> &[EgressRule] {
        &self.rules
    }

    /// The proxy limits.
    #[must_use]
    pub fn limits(&self) -> &ProxyLimits {
        &self.limits
    }

    /// What the ruleset is rendered from.
    #[must_use]
    pub fn ruleset_spec(&self) -> RulesetSpec<'_> {
        RulesetSpec {
            agent_uid: self.agent_uid,
            sidecar_uid: self.sidecar_uid,
            listen_port: self.config.listen_port(),
            rules: &self.rules,
        }
    }
}

fn limits_from(entry: &LimitsEntry) -> Result<ProxyLimits, SpecError> {
    let mut limits = ProxyLimits::default();
    let mut head = HeadLimits::default();
    fn positive<T: PartialEq + Default>(
        value: Option<T>,
        field: &'static str,
    ) -> Result<Option<T>, SpecError> {
        match value {
            Some(value) if value == T::default() => Err(SpecError::ZeroLimit { field }),
            other => Ok(other),
        }
    }
    if let Some(value) = positive(entry.max_connections, "max_connections")? {
        limits.max_connections = value;
    }
    if let Some(value) = positive(entry.connection_lifetime_secs, "connection_lifetime_secs")? {
        limits.connection_lifetime = Duration::from_secs(value);
    }
    if let Some(value) = positive(entry.idle_timeout_secs, "idle_timeout_secs")? {
        limits.idle_timeout = Duration::from_secs(value);
    }
    if let Some(value) = positive(entry.authority_timeout_ms, "authority_timeout_ms")? {
        limits.authority_timeout = Duration::from_millis(value);
    }
    if let Some(value) = positive(entry.reauthorize_interval_ms, "reauthorize_interval_ms")? {
        if value < MIN_REAUTHORIZE_INTERVAL_MS {
            return Err(SpecError::BelowMinimum {
                field: "reauthorize_interval_ms",
                minimum: MIN_REAUTHORIZE_INTERVAL_MS,
            });
        }
        if value > MAX_REAUTHORIZE_INTERVAL_MS {
            return Err(SpecError::AboveMaximum {
                field: "reauthorize_interval_ms",
                maximum: MAX_REAUTHORIZE_INTERVAL_MS,
            });
        }
        limits.reauthorize_interval = Duration::from_millis(value);
    }
    if let Some(value) = positive(entry.connect_timeout_ms, "connect_timeout_ms")? {
        limits.connect_timeout = Duration::from_millis(value);
    }
    if let Some(value) = positive(entry.shutdown_grace_secs, "shutdown_grace_secs")? {
        limits.shutdown_grace = Duration::from_secs(value);
    }
    if let Some(value) = positive(entry.max_head_bytes, "max_head_bytes")? {
        head.max_head_bytes = value;
        head.max_request_line_bytes = head.max_request_line_bytes.min(value);
    }
    if let Some(value) = positive(entry.max_body_bytes, "max_body_bytes")? {
        head.max_body_bytes = value;
    }
    if let Some(value) = positive(entry.head_read_timeout_secs, "head_read_timeout_secs")? {
        head.read_timeout = Duration::from_secs(value);
    }
    limits.head = head;
    Ok(limits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::DEFAULT_REAUTHORIZE_INTERVAL;

    const MINIMAL: &str = r#"{
        "engine_socket": "/run/tatarus/engine.sock",
        "sidecar_identity": "spiffe://example.org/ns/a/sa/sidecar",
        "exclusive_credentials": true,
        "agent_uid": 20001,
        "sidecar_uid": 20002,
        "credential_dir": "/var/run/tatarus/credentials",
        "ruleset_path": "/run/tatarus/ruleset.nft",
        "rules": [{"domain": "api.example.com", "port": 443}]
    }"#;

    #[test]
    fn minimal_parses_with_defaults() {
        let spec = SidecarSpec::parse(MINIMAL.as_bytes()).unwrap();
        assert_eq!(spec.config().listen_port(), SIDECAR_DEFAULT_LISTEN_PORT);
        assert_eq!(spec.engine_uid(), 20_002);
        assert_eq!(spec.limits(), &ProxyLimits::default());
        assert_eq!(spec.rules().len(), 1);
        assert!(!spec.rules()[0].internal());
        assert_eq!(spec.ruleset_spec().listen_port, SIDECAR_DEFAULT_LISTEN_PORT);
    }

    #[test]
    fn refusals() {
        let same_uid = MINIMAL.replace("20002", "20001");
        assert!(matches!(
            SidecarSpec::parse(same_uid.as_bytes()),
            Err(SpecError::SameUid { uid: 20_001 })
        ));
        let upper = MINIMAL.replace("api.example.com", "API.example.com");
        assert!(matches!(
            SidecarSpec::parse(upper.as_bytes()),
            Err(SpecError::BadDomain { index: 0, .. })
        ));
        let literal = MINIMAL.replace("api.example.com", "10.0.0.1");
        assert!(matches!(
            SidecarSpec::parse(literal.as_bytes()),
            Err(SpecError::BadDomain { index: 0, .. })
        ));
        let zero = MINIMAL.replace("\"port\": 443", "\"port\": 0");
        assert!(matches!(
            SidecarSpec::parse(zero.as_bytes()),
            Err(SpecError::ZeroPort { index: 0 })
        ));
        let unknown = MINIMAL.replace("\"rules\"", "\"rulez\": [], \"rules\"");
        assert!(matches!(
            SidecarSpec::parse(unknown.as_bytes()),
            Err(SpecError::Json(_))
        ));
        let zero_limit = MINIMAL.replace(
            "\"rules\"",
            "\"limits\": {\"max_connections\": 0}, \"rules\"",
        );
        assert!(matches!(
            SidecarSpec::parse(zero_limit.as_bytes()),
            Err(SpecError::ZeroLimit {
                field: "max_connections"
            })
        ));
        assert!(matches!(
            SidecarSpec::parse(&vec![b' '; MAX_SPEC_BYTES + 1]),
            Err(SpecError::TooLarge)
        ));
    }

    fn with_limits(limits: &str) -> String {
        MINIMAL.replace("\"rules\"", &format!("\"limits\": {{{limits}}}, \"rules\""))
    }

    #[test]
    fn the_reauthorization_interval_defaults_to_sixty_seconds() {
        let spec = SidecarSpec::parse(MINIMAL.as_bytes()).unwrap();
        assert_eq!(spec.limits().reauthorize_interval, Duration::from_secs(60));
        assert_eq!(
            spec.limits().reauthorize_interval,
            DEFAULT_REAUTHORIZE_INTERVAL
        );
        // An empty `limits` object and an unrelated limit leave it alone.
        for text in [with_limits(""), with_limits("\"max_connections\": 3")] {
            let spec = SidecarSpec::parse(text.as_bytes()).unwrap();
            assert_eq!(spec.limits().reauthorize_interval, Duration::from_secs(60));
        }
    }

    #[test]
    fn a_valid_reauthorization_interval_applies() {
        let spec = SidecarSpec::parse(with_limits("\"reauthorize_interval_ms\": 15000").as_bytes())
            .unwrap();
        assert_eq!(
            spec.limits().reauthorize_interval,
            Duration::from_millis(15_000)
        );
        // The lower bound itself is accepted.
        let text = with_limits(&format!(
            "\"reauthorize_interval_ms\": {MIN_REAUTHORIZE_INTERVAL_MS}"
        ));
        let spec = SidecarSpec::parse(text.as_bytes()).unwrap();
        assert_eq!(spec.limits().reauthorize_interval, Duration::from_secs(1));
        // So is the upper bound, which is also the default.
        let text = with_limits(&format!(
            "\"reauthorize_interval_ms\": {MAX_REAUTHORIZE_INTERVAL_MS}"
        ));
        let spec = SidecarSpec::parse(text.as_bytes()).unwrap();
        assert_eq!(spec.limits().reauthorize_interval, Duration::from_secs(60));
        // Nothing else moved.
        let defaults = ProxyLimits::default();
        assert_eq!(spec.limits().max_connections, defaults.max_connections);
        assert_eq!(spec.limits().authority_timeout, defaults.authority_timeout);
    }

    #[test]
    fn a_reauthorization_interval_above_the_bound_is_refused() {
        for above in [MAX_REAUTHORIZE_INTERVAL_MS + 1, 3_600_000, u64::MAX] {
            let text = with_limits(&format!("\"reauthorize_interval_ms\": {above}"));
            match SidecarSpec::parse(text.as_bytes()) {
                Err(SpecError::AboveMaximum { field, maximum }) => {
                    assert_eq!(field, "reauthorize_interval_ms");
                    assert_eq!(maximum, 60_000);
                }
                other => panic!("expected AboveMaximum for {above}, got {other:?}"),
            }
        }
        let error =
            SidecarSpec::parse(with_limits("\"reauthorize_interval_ms\": 60001").as_bytes())
                .unwrap_err();
        assert_eq!(
            error.to_string(),
            "limits.reauthorize_interval_ms must be at most 60000"
        );
    }

    #[test]
    fn a_reauthorization_interval_below_the_bound_is_refused() {
        let below = MIN_REAUTHORIZE_INTERVAL_MS - 1;
        let text = with_limits(&format!("\"reauthorize_interval_ms\": {below}"));
        match SidecarSpec::parse(text.as_bytes()) {
            Err(SpecError::BelowMinimum { field, minimum }) => {
                assert_eq!(field, "reauthorize_interval_ms");
                assert_eq!(minimum, 1_000);
            }
            other => panic!("expected BelowMinimum, got {other:?}"),
        }
        let error = SidecarSpec::parse(text.as_bytes()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "limits.reauthorize_interval_ms must be at least 1000"
        );
        // Zero is refused as every other zero limit is.
        assert!(matches!(
            SidecarSpec::parse(with_limits("\"reauthorize_interval_ms\": 0").as_bytes()),
            Err(SpecError::ZeroLimit {
                field: "reauthorize_interval_ms"
            })
        ));
        // So is a value that is not a non-negative whole number.
        for bad in ["-1", "1.5", "\"60000\"", "true", "[60000]"] {
            let text = with_limits(&format!("\"reauthorize_interval_ms\": {bad}"));
            assert!(
                matches!(SidecarSpec::parse(text.as_bytes()), Err(SpecError::Json(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn an_unknown_limit_is_still_refused() {
        // The seconds spelling, a plural and a near miss are not members.
        for name in [
            "reauthorize_interval_secs",
            "reauthorize_intervals_ms",
            "reauthorise_interval_ms",
            "reauthorize_interval",
        ] {
            let text = with_limits(&format!("\"{name}\": 60000"));
            assert!(
                matches!(SidecarSpec::parse(text.as_bytes()), Err(SpecError::Json(_))),
                "{name}"
            );
        }
        // The member beside a good one does not make the document pass.
        let text = with_limits("\"reauthorize_interval_ms\": 60000, \"nope_ms\": 1");
        assert!(matches!(
            SidecarSpec::parse(text.as_bytes()),
            Err(SpecError::Json(_))
        ));
    }

    #[test]
    fn limits_apply() {
        let with_limits = MINIMAL.replace(
            "\"rules\"",
            "\"limits\": {\"max_connections\": 3, \"authority_timeout_ms\": 250, \"max_head_bytes\": 2048}, \"rules\"",
        );
        let spec = SidecarSpec::parse(with_limits.as_bytes()).unwrap();
        assert_eq!(spec.limits().max_connections, 3);
        assert_eq!(spec.limits().authority_timeout, Duration::from_millis(250));
        assert_eq!(spec.limits().head.max_head_bytes, 2048);
        assert_eq!(spec.limits().head.max_request_line_bytes, 2048);
    }

    #[test]
    fn internal_localhost_rule_targeting_listen_port_is_refused() {
        let self_loop = MINIMAL.replace(
            "\"rules\": [{\"domain\": \"api.example.com\", \"port\": 443}]",
            "\"rules\": [{\"domain\": \"localhost\", \"port\": 15001, \"internal\": true}]",
        );
        assert!(matches!(
            SidecarSpec::parse(self_loop.as_bytes()),
            Err(SpecError::SelfLoopPort {
                index: 0,
                port: 15001
            })
        ));
    }

    #[test]
    fn internal_localhost_subdomain_rule_targeting_listen_port_is_refused() {
        // The shared predicate must cover `*.localhost`, not only the bare
        // name, so an internal rule cannot reach the listener through a
        // subdomain of the RFC 6761 domain.
        let self_loop = MINIMAL.replace(
            "\"rules\": [{\"domain\": \"api.example.com\", \"port\": 443}]",
            "\"rules\": [{\"domain\": \"sidecar.localhost\", \"port\": 15001, \"internal\": true}]",
        );
        assert!(matches!(
            SidecarSpec::parse(self_loop.as_bytes()),
            Err(SpecError::SelfLoopPort {
                index: 0,
                port: 15001
            })
        ));
    }

    #[test]
    fn non_canonical_localhost_spellings_never_reach_the_self_loop_guard() {
        // A case-sensitive `localhost` comparison in the guard would be
        // bypassable by `LocalHost` or a trailing dot; `validate_host`
        // refuses those spellings as `BadDomain` first. This pins that
        // invariant: if the domain grammar ever admits mixed case or
        // trailing dots, this test fails before the guard can be reached
        // with a spelling it does not recognise.
        for domain in ["LocalHost", "LOCALHOST", "localhost.", "svc.localhost.."] {
            let text = MINIMAL.replace(
                "\"rules\": [{\"domain\": \"api.example.com\", \"port\": 443}]",
                format!(
                    "\"rules\": [{{\"domain\": \"{domain}\", \"port\": 15001, \"internal\": true}}]"
                )
                .as_str(),
            );
            assert!(
                matches!(
                    SidecarSpec::parse(text.as_bytes()),
                    Err(SpecError::BadDomain { index: 0, .. })
                ),
                "{domain} must be refused as a non-canonical DNS name"
            );
        }
    }

    #[test]
    fn plain_localhost_rule_on_listen_port_parses() {
        // The spec-time `R2-L3` guard refuses the internal path, the only one
        // a loopback address could be connected through; a plain rule for the
        // same port parses, and the connect-time `is_self_loop` filter
        // refuses the address instead, so neither path loops.
        let plain = MINIMAL.replace(
            "\"rules\": [{\"domain\": \"api.example.com\", \"port\": 443}]",
            "\"rules\": [{\"domain\": \"localhost\", \"port\": 15001}]",
        );
        let spec = SidecarSpec::parse(plain.as_bytes()).unwrap();
        assert_eq!(spec.rules().len(), 1);
    }
}

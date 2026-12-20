//! The configuration file both subcommands read.
//!
//! One JSON object. A member this version does not know is an error, so a
//! misspelt setting cannot be ignored, and a duplicate member is refused.
//!
//! ```json
//! {
//!   "socket": { "path": "/run/tatarus-engine/engine.sock", "mode": "owner_only" },
//!   "sidecar_uid": 20002,
//!   "destinations": [
//!     { "suffix": "records.internal", "port": 443, "class": "internal_record" },
//!     { "suffix": "api.example.com", "port": 443, "class": "external_sink" }
//!   ],
//!   "state": {
//!     "path": "/run/tatarus-state/state.json",
//!     "verify_key": "<64 lowercase hex characters: the Ed25519 public key>",
//!     "refresh_ms": 1000,
//!     "max_future_skew_ms": 500
//!   },
//!   "limits": { "max_connections": 256, "request_timeout_ms": 2000, "shutdown_grace_ms": 5000 },
//!   "log_level": "info"
//! }
//! ```
//!
//! `state` names either `verify_key` or `"unsigned": true`, never both and
//! never neither. `sidecar_gid` may restrict the peer's group as well.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use tatarus_canon::{Limits, parse_as};
use tatarus_engine::egress::{DestinationRule, DestinationTable};
use tatarus_net::{PeerCredPolicy, ServerLimits};

use crate::state::{FileEgressState, MAX_FUTURE_SKEW, StateSummary, Verifier};

/// The largest configuration file read.
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;

/// How the configuration is parsed: its size, a shallow nesting and enough
/// values for the largest destination table.
const CONFIG_LIMITS: Limits = Limits::new(MAX_CONFIG_BYTES, 8, 1 << 16);

/// The whole configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where the socket is created.
    pub socket: SocketConfig,
    /// The uid the sidecar runs as: the only peer admitted on the socket.
    pub sidecar_uid: u32,
    /// The gid the sidecar runs as, when the peer's group is to be checked
    /// too.
    #[serde(default)]
    pub sidecar_gid: Option<u32>,
    /// The destination table. A destination not listed here is denied.
    pub destinations: Vec<DestinationRule>,
    /// Where the state document is and what vouches for it.
    pub state: StateConfig,
    /// The limits of the socket server.
    #[serde(default)]
    pub limits: ServeLimits,
    /// The lowest level of event written to standard error.
    #[serde(default)]
    pub log_level: LogLevel,
}

/// The socket.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketConfig {
    /// The path of the socket file. Its directory must exist and be writable
    /// by this process, and by nobody who is not trusted to replace the
    /// socket.
    pub path: PathBuf,
    /// Who may connect, as file permissions. The peer check applies on top.
    #[serde(default)]
    pub mode: SocketMode,
}

/// Who may connect to the socket, as file permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketMode {
    /// Only the owner: mode `0600`. The default, for a sidecar that runs as
    /// the same uid as this process.
    #[default]
    OwnerOnly,
    /// The owner and the socket's group: mode `0660`.
    OwnerAndGroup,
}

impl From<SocketMode> for tatarus_net::SocketMode {
    fn from(mode: SocketMode) -> Self {
        match mode {
            SocketMode::OwnerOnly => Self::OwnerOnly,
            SocketMode::OwnerAndGroup => Self::OwnerAndGroup,
        }
    }
}

/// The state document.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateConfig {
    /// The path of the document.
    pub path: PathBuf,
    /// The Ed25519 public key that signs the document, as 64 lowercase hex
    /// characters. Required unless `unsigned` is true.
    #[serde(default)]
    pub verify_key: Option<String>,
    /// Read the document without a signature, trusting the file's owner and
    /// mode instead. For a pilot on one host; see the how-to.
    #[serde(default)]
    pub unsigned: bool,
    /// How often the document is reread, in milliseconds. Zero disables the
    /// timer; `SIGHUP` always rereads it.
    #[serde(default = "default_refresh_ms")]
    pub refresh_ms: u64,
    /// How far ahead of this process's clock the document's heartbeat may be
    /// before it counts as unverified: at most 500 ms (`REV-115`), which is
    /// also the default. A larger value is refused.
    #[serde(default = "default_max_future_skew_ms")]
    pub max_future_skew_ms: u64,
}

const fn default_refresh_ms() -> u64 {
    1_000
}

const fn default_max_future_skew_ms() -> u64 {
    500
}

/// The limits of the socket server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeLimits {
    /// How many connections are served at once. The sidecar opens one per
    /// question.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// How long one question may take to answer, in milliseconds.
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    /// How long open questions may finish after shutdown is requested, in
    /// milliseconds.
    #[serde(default = "default_shutdown_grace_ms")]
    pub shutdown_grace_ms: u64,
}

const fn default_max_connections() -> usize {
    256
}

const fn default_request_timeout_ms() -> u64 {
    2_000
}

const fn default_shutdown_grace_ms() -> u64 {
    5_000
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            max_connections: default_max_connections(),
            request_timeout_ms: default_request_timeout_ms(),
            shutdown_grace_ms: default_shutdown_grace_ms(),
        }
    }
}

/// The lowest level of event written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Denials by reason code, refusals, reloads and lifecycle. No destination
    /// host of an allowed request.
    #[default]
    Info,
    /// Also every decision with its destination.
    Debug,
}

impl LogLevel {
    /// The `tracing` level.
    #[must_use]
    pub const fn to_tracing(self) -> tracing::Level {
        match self {
            Self::Info => tracing::Level::INFO,
            Self::Debug => tracing::Level::DEBUG,
        }
    }
}

/// What `check-config` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checked {
    /// How many destination rules the table holds.
    pub destinations: usize,
    /// The state document as loaded.
    pub state: StateSummary,
}

impl Config {
    /// Reads and validates the configuration at `path`.
    ///
    /// # Errors
    /// Returns an error naming the file and the member when the file cannot
    /// be read, is larger than [`MAX_CONFIG_BYTES`], does not parse, or fails
    /// [`Config::parse`]'s checks.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_bounded(path)?;
        Self::parse(&bytes).with_context(|| format!("configuration {}", path.display()))
    }

    /// Parses and validates configuration text.
    ///
    /// # Errors
    /// Returns an error when the text is not a configuration, when the
    /// destination table cannot be built, when the state section names both
    /// or neither of `verify_key` and `unsigned`, when the key is not an
    /// Ed25519 public key, or when a limit is zero.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let config: Self = parse_as(bytes, &CONFIG_LIMITS).context("parse the configuration")?;
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.socket.path.file_name().is_some(),
            "socket.path does not name a file"
        );
        self.table().context("destinations")?;
        self.verifier().context("state.verify_key")?;
        ensure!(
            self.limits.max_connections > 0,
            "limits.max_connections is 0"
        );
        ensure!(
            self.limits.request_timeout_ms > 0,
            "limits.request_timeout_ms is 0"
        );
        ensure!(
            u128::from(self.state.max_future_skew_ms) <= MAX_FUTURE_SKEW.as_millis(),
            "state.max_future_skew_ms is above {} (REV-115)",
            MAX_FUTURE_SKEW.as_millis()
        );
        Ok(())
    }

    /// The destination table.
    ///
    /// # Errors
    /// Returns the table's error when the rules are invalid.
    pub fn table(&self) -> Result<DestinationTable> {
        Ok(DestinationTable::new(self.destinations.clone())?)
    }

    /// What vouches for the state document.
    ///
    /// # Errors
    /// Returns an error when `verify_key` is not an Ed25519 public key.
    pub fn verifier(&self) -> Result<Verifier> {
        match (&self.state.verify_key, self.state.unsigned) {
            (Some(_), true) => bail!("state names both verify_key and unsigned; choose one"),
            (None, false) => bail!("state names neither verify_key nor unsigned; choose one"),
            (Some(key), false) => Ok(Verifier::from_hex_key(key)?),
            (None, true) => Ok(Verifier::Unsigned),
        }
    }

    /// The peer the socket admits.
    #[must_use]
    pub const fn policy(&self) -> PeerCredPolicy {
        PeerCredPolicy {
            uid: self.sidecar_uid,
            gid: self.sidecar_gid,
        }
    }

    /// The server limits. One peer is admitted, so the per-peer cap is the
    /// whole listener; the TLS settings do not apply to a Unix socket.
    #[must_use]
    pub fn server_limits(&self) -> ServerLimits {
        ServerLimits {
            header_read_timeout: Duration::from_secs(2),
            max_header_bytes: 8 * 1024,
            max_connections: self.limits.max_connections,
            max_connections_per_peer: self.limits.max_connections,
            request_timeout: Duration::from_millis(self.limits.request_timeout_ms),
            first_request_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(10),
            shutdown_grace: Duration::from_millis(self.limits.shutdown_grace_ms),
            ..ServerLimits::default()
        }
    }

    /// The state, not yet loaded.
    ///
    /// # Errors
    /// Returns an error when `verify_key` is not an Ed25519 public key.
    pub fn state(&self) -> Result<FileEgressState> {
        Ok(FileEgressState::new(
            &self.state.path,
            self.verifier()?,
            Duration::from_millis(self.state.max_future_skew_ms),
        ))
    }

    /// Builds the table and loads the state document once, opening no
    /// socket.
    ///
    /// # Errors
    /// Returns an error when the table cannot be built or the document cannot
    /// be read or does not verify.
    pub fn check(&self) -> Result<Checked> {
        self.validate()?;
        let table = self.table().context("destinations")?;
        let state = self.state()?;
        let summary = state
            .reload()
            .with_context(|| format!("state document {}", self.state.path.display()))?;
        Ok(Checked {
            destinations: table.len(),
            state: summary,
        })
    }
}

/// Reads a regular file of at most [`MAX_CONFIG_BYTES`], checking the handle
/// and not the path.
fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(File::from)
    .map_err(std::io::Error::from)
    .with_context(|| format!("open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "{} is not a regular file",
        path.display()
    );
    let limit = u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX);
    ensure!(
        metadata.len() <= limit,
        "{} is larger than {MAX_CONFIG_BYTES} bytes",
        path.display()
    );
    let mut contents = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut contents)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        contents.len() <= MAX_CONFIG_BYTES,
        "{} is larger than {MAX_CONFIG_BYTES} bytes",
        path.display()
    );
    Ok(contents)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(state: &str) -> String {
        format!(
            r#"{{
              "socket": {{ "path": "/run/tatarus-engine/engine.sock" }},
              "sidecar_uid": 20002,
              "destinations": [
                {{ "suffix": "records.internal", "port": 443, "class": "internal_record" }},
                {{ "suffix": "api.example.com", "port": 443, "class": "external_sink" }}
              ],
              "state": {state}
            }}"#
        )
    }

    const UNSIGNED: &str = r#"{ "path": "/run/tatarus-engine/state.json", "unsigned": true }"#;

    #[test]
    fn a_minimal_configuration_parses_with_defaults() {
        let config = Config::parse(text(UNSIGNED).as_bytes()).unwrap();
        assert_eq!(config.socket.mode, SocketMode::OwnerOnly);
        assert_eq!(config.sidecar_gid, None);
        assert_eq!(config.limits, ServeLimits::default());
        assert_eq!(config.log_level, LogLevel::Info);
        assert_eq!(config.state.refresh_ms, 1_000);
        assert_eq!(config.state.max_future_skew_ms, 500);
        assert_eq!(
            config.policy(),
            PeerCredPolicy {
                uid: 20_002,
                gid: None
            }
        );
        assert!(matches!(config.verifier().unwrap(), Verifier::Unsigned));
        assert_eq!(config.table().unwrap().len(), 2);
        let limits = config.server_limits();
        assert_eq!(limits.max_connections, 256);
        assert_eq!(limits.max_connections_per_peer, 256);
        assert_eq!(limits.request_timeout, Duration::from_secs(2));
        assert_eq!(limits.shutdown_grace, Duration::from_secs(5));
    }

    #[test]
    fn the_future_skew_is_at_most_500_ms() {
        let with_skew = |ms: u64| {
            format!(r#"{{ "path": "/s.json", "unsigned": true, "max_future_skew_ms": {ms} }}"#)
        };
        for ms in [0, 400, 500] {
            let config = Config::parse(text(&with_skew(ms)).as_bytes()).unwrap();
            assert_eq!(config.state.max_future_skew_ms, ms);
        }
        for ms in [501, 5_000, 300_000] {
            let error = Config::parse(text(&with_skew(ms)).as_bytes()).unwrap_err();
            assert!(format!("{error:#}").contains("REV-115"), "{error:#}");
        }
    }

    #[test]
    fn a_signed_state_needs_an_ed25519_key_in_hex() {
        let key = tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519)
            .unwrap();
        let hex_key = hex::encode(key.public_key().as_bytes());
        let signed = format!(r#"{{ "path": "/s.json", "verify_key": "{hex_key}" }}"#);
        let config = Config::parse(text(&signed).as_bytes()).unwrap();
        assert!(matches!(config.verifier().unwrap(), Verifier::Signed(_)));

        let short = r#"{ "path": "/s.json", "verify_key": "abcd" }"#;
        let error = Config::parse(text(short).as_bytes()).unwrap_err();
        assert!(format!("{error:#}").contains("verify_key"), "{error:#}");
    }

    #[test]
    fn the_state_section_names_exactly_one_way_to_trust_the_document() {
        let both = r#"{ "path": "/s.json", "verify_key": "ab", "unsigned": true }"#;
        let error = Config::parse(text(both).as_bytes()).unwrap_err();
        assert!(format!("{error:#}").contains("both"), "{error:#}");
        let neither = r#"{ "path": "/s.json" }"#;
        let error = Config::parse(text(neither).as_bytes()).unwrap_err();
        assert!(format!("{error:#}").contains("neither"), "{error:#}");
    }

    #[test]
    fn unknown_members_duplicates_and_bad_tables_are_refused() {
        let unknown = text(UNSIGNED).replace("\"sidecar_uid\"", "\"sidecar_user\"");
        assert!(Config::parse(unknown.as_bytes()).is_err());
        let extra = text(UNSIGNED).replacen(
            "\"sidecar_uid\": 20002,",
            "\"sidecar_uid\": 20002, \"debug\": true,",
            1,
        );
        assert!(Config::parse(extra.as_bytes()).is_err());
        let duplicated = text(UNSIGNED).replacen(
            "\"sidecar_uid\": 20002,",
            "\"sidecar_uid\": 20002, \"sidecar_uid\": 1,",
            1,
        );
        assert!(Config::parse(duplicated.as_bytes()).is_err());
        let bad_suffix = text(UNSIGNED).replace("records.internal", "Records.Internal");
        let error = Config::parse(bad_suffix.as_bytes()).unwrap_err();
        assert!(format!("{error:#}").contains("destinations"), "{error:#}");
        let zero_port = text(UNSIGNED).replacen("\"port\": 443", "\"port\": 0", 1);
        assert!(Config::parse(zero_port.as_bytes()).is_err());
        let zero_connections = text(UNSIGNED).replacen(
            "\"state\":",
            "\"limits\": { \"max_connections\": 0 }, \"state\":",
            1,
        );
        assert!(Config::parse(zero_connections.as_bytes()).is_err());
        assert!(Config::parse(b"").is_err());
        assert!(Config::parse(b"[]").is_err());
    }

    #[test]
    fn modes_and_levels_map() {
        assert_eq!(
            tatarus_net::SocketMode::from(SocketMode::OwnerOnly),
            tatarus_net::SocketMode::OwnerOnly
        );
        assert_eq!(
            tatarus_net::SocketMode::from(SocketMode::OwnerAndGroup),
            tatarus_net::SocketMode::OwnerAndGroup
        );
        assert_eq!(LogLevel::Info.to_tracing(), tracing::Level::INFO);
        assert_eq!(LogLevel::Debug.to_tracing(), tracing::Level::DEBUG);
        let with_group = text(UNSIGNED)
            .replacen(
                "\"sidecar_uid\": 20002,",
                "\"sidecar_uid\": 20002, \"sidecar_gid\": 7, \"log_level\": \"debug\",",
                1,
            )
            .replace(
                "{ \"path\": \"/run/tatarus-engine/engine.sock\" }",
                "{ \"path\": \"/run/tatarus-engine/engine.sock\", \"mode\": \"owner_and_group\" }",
            );
        let config = Config::parse(with_group.as_bytes()).unwrap();
        assert_eq!(config.policy().gid, Some(7));
        assert_eq!(config.socket.mode, SocketMode::OwnerAndGroup);
        assert_eq!(config.log_level, LogLevel::Debug);
    }

    #[test]
    fn load_is_bounded_and_wants_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("engined.json");
        std::fs::write(&path, text(UNSIGNED)).unwrap();
        assert!(Config::load(&path).is_ok());
        assert!(Config::load(dir.path()).is_err());
        assert!(Config::load(&dir.path().join("absent.json")).is_err());
        std::fs::write(&path, vec![b' '; MAX_CONFIG_BYTES.saturating_add(1)]).unwrap();
        let error = Config::load(&path).unwrap_err();
        assert!(format!("{error:#}").contains("larger"), "{error:#}");
    }
}

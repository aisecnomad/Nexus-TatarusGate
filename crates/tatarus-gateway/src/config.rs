//! The gateway's configuration file.
//!
//! One JSON document, read once at start-up. Every object rejects unknown
//! members, so a misspelt setting is an error, never a silent default.
//! Paths name files the gateway reads; nothing in the file is a secret
//! itself (private keys are separate files).
//!
//! ```json
//! {
//!   "listen": "0.0.0.0:9443",
//!   "tls": {
//!     "certificate_chain": "/run/tatarus/gateway/svid.pem",
//!     "private_key": "/run/tatarus/gateway/svid-key.pem",
//!     "trust_bundle": "/run/tatarus/gateway/bundle.pem",
//!     "trust_domains": ["corp.example"]
//!   },
//!   "envoy": {
//!     "spiffe_id": "spiffe://corp.example/ns/edge/sa/envoy",
//!     "egress_certificate_sha256": "3f1c…64 hex digits",
//!     "forward_client_cert_details": "sanitize_set",
//!     "runtime": { "version": { "major": 1, "minor": 40, "patch": 2 }, "ext_authz": {…}, "ext_proc": {…} }
//!   },
//!   "trust_roots": { "path": "/etc/tatarus/roots.json", "sha256": "…" },
//!   "policy_bundle": { "path": "/etc/tatarus/policy.dsse.json", "version_state": "/var/lib/tatarus/policy-version" },
//!   "registry": { "path": "/etc/tatarus/registry.dsse.json", "version_state": "/var/lib/tatarus/registry-version" },
//!   "wal": {
//!     "directory": "/var/lib/tatarus/wal",
//!     "node_spiffe_id": "spiffe://corp.example/ns/tatarus-system/sa/gateway",
//!     "node_key_pkcs8": "/run/tatarus/gateway/audit-key.p8",
//!     "node_chain": "/run/tatarus/gateway/audit-chain.json"
//!   },
//!   "token_service": {
//!     "spiffe_id": "spiffe://corp.example/ns/tatarus-system/sa/token-service",
//!     "issuer": "https://tokens.corp.example",
//!     "key_store": "/var/lib/tatarus/token-keys",
//!     "entry_catalog": "/etc/tatarus/entries.dsse.json"
//!   },
//!   "revocation": {
//!     "authority": "revocation.tatarus-system.svc:8443",
//!     "authority_spiffe_id": "spiffe://corp.example/ns/tatarus-system/sa/revocation",
//!     "cluster": "local",
//!     "tenant": "corp",
//!     "entry_key_jwk": "/etc/tatarus/revocation-entry.jwk",
//!     "freshness_key_jwk": "/etc/tatarus/revocation-freshness.jwk"
//!   },
//!   "engine": { "tenant": "corp", "trust_tier": 1, "autonomy_level": "L3" },
//!   "limits": {}
//! }
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;
use tatarus_core::AutonomyLevel;
use tatarus_envoy::{EnvoyRuntimeConfig, StreamSettings};

use crate::forwarded::ForwardClientCert;

/// The whole file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// The address the gRPC listener binds.
    pub listen: SocketAddr,
    /// The gateway's own X.509-SVID and trust bundle.
    pub tls: TlsFiles,
    /// The one Envoy this gateway serves.
    pub envoy: EnvoyPeer,
    /// The pinned trust roots document that signs bundles and the Registry.
    pub trust_roots: PinnedFile,
    /// The signed platform policy bundle.
    pub policy_bundle: SignedFile,
    /// The signed Registry.
    pub registry: SignedFile,
    /// The Receipt WAL.
    pub wal: WalFiles,
    /// The in-process Token Service.
    pub token_service: TokenServiceFiles,
    /// The revocation authority this gateway's copy is fed from.
    pub revocation: RevocationAuthority,
    /// Engine facts the Registry does not record per agent.
    pub engine: EngineSettings,
    /// Limits; every member has a default.
    #[serde(default)]
    pub limits: Limits,
}

/// The gateway's own mutual-TLS identity.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    /// PEM certificate chain, leaf first.
    pub certificate_chain: PathBuf,
    /// PEM PKCS#8 private key.
    pub private_key: PathBuf,
    /// PEM trust bundle client certificates are checked against.
    pub trust_bundle: PathBuf,
    /// Trust domains a client may be in.
    pub trust_domains: Vec<String>,
}

/// The Envoy that calls the gateway.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvoyPeer {
    /// Envoy's SPIFFE ID: the only client identity served.
    pub spiffe_id: String,
    /// SHA-256 thumbprint (64 hex digits) of the client certificate Envoy
    /// presents to backends, bound into exchanged credentials as `cnf`.
    /// The Token Service binds them to the gateway's own X.509-SVID (the
    /// forwarder), so this must be that certificate's thumbprint, and Envoy
    /// must present that certificate upstream; the gateway does not start
    /// otherwise ([`StartupError::Identity`]).
    pub egress_certificate_sha256: String,
    /// The `forward_client_cert_details` of Envoy's HTTP connection
    /// manager: `"sanitize"` (the caller's leaf alone, from
    /// `source.certificate`) or `"sanitize_set"` with
    /// `set_current_client_cert_details: { chain: true }` (the chain Envoy
    /// writes into `x-forwarded-client-cert`). See [`crate::forwarded`].
    pub forward_client_cert_details: ForwardClientCert,
    /// The Envoy configuration as deployed, in `tatarus-envoy`'s model. The
    /// gateway audits it with `audit_envoy_config` and refuses to start on
    /// any violation; the `ext_proc` stream settings it enforces on every
    /// stream are derived from it.
    pub runtime: EnvoyRuntimeConfig,
}

impl EnvoyPeer {
    /// The per-stream settings the declared configuration gives every
    /// governed `ext_proc` stream.
    #[must_use]
    pub fn stream_settings(&self) -> StreamSettings {
        let ext_proc = &self.runtime.ext_proc;
        StreamSettings {
            processing_mode: ext_proc.processing_mode,
            observability_mode: ext_proc.observability_mode,
            allow_mode_override: ext_proc.allow_mode_override,
            failure_mode_allow: ext_proc.failure_mode_allow,
            message_timeout: ext_proc.message_timeout,
            route_uses_inline_deep_path: ext_proc.route_uses_inline_deep_path,
            route_uses_hold_mode: ext_proc.route_uses_hold_mode,
            inbound_authorization_stripped: ext_proc.envoy_strips_inbound_authorization,
            route_bypass_detected: !ext_proc.disabled_route_overrides.is_empty()
                || !self.runtime.ext_authz.disabled_route_overrides.is_empty(),
        }
    }
}

/// A file pinned by digest.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile {
    /// The file.
    pub path: PathBuf,
    /// Its SHA-256 digest, 64 hex digits.
    pub sha256: String,
}

/// A signed document with a rollback guard.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedFile {
    /// The DSSE envelope.
    pub path: PathBuf,
    /// The file recording the highest version accepted, so an older signed
    /// document is refused.
    pub version_state: PathBuf,
}

/// The Receipt WAL replica and the key intents are signed with.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalFiles {
    /// Directory of the local, synced replica (created mode 0700).
    pub directory: PathBuf,
    /// The node identity the audit key is certified for.
    pub node_spiffe_id: String,
    /// The Ed25519 audit key, PKCS#8 DER.
    pub node_key_pkcs8: PathBuf,
    /// The audit key's node certificate chain, JSON: the enrolment output
    /// as written, including its `custody_attestation`. A chain without one,
    /// or with one that does not verify, attributes the key at evaluation
    /// custody, and the gateway does not start when the Registry has
    /// high-impact tools ([`StartupError::WalCustody`]).
    pub node_chain: PathBuf,
}

/// The in-process Token Service.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenServiceFiles {
    /// The Token Service's SPIFFE ID (the `iss` key binding).
    pub spiffe_id: String,
    /// The issuer URI tokens carry.
    pub issuer: String,
    /// The software key store directory holding the issuer keys.
    pub key_store: PathBuf,
    /// The signed entry catalog.
    pub entry_catalog: PathBuf,
}

/// The revocation authority.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationAuthority {
    /// `host:port` of the distribution endpoint.
    pub authority: String,
    /// The SPIFFE ID the authority must prove.
    pub authority_spiffe_id: String,
    /// The revocation cluster name.
    pub cluster: String,
    /// The tenant this gateway enforces for.
    pub tenant: String,
    /// The authority's entry-signing public key, JWK.
    pub entry_key_jwk: PathBuf,
    /// The authority's freshness-signing public key, JWK.
    pub freshness_key_jwk: PathBuf,
    /// How often to pull, in milliseconds.
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
}

const fn default_poll_ms() -> u64 {
    1_000
}

/// Engine facts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineSettings {
    /// The tenant the Engine decides for.
    pub tenant: String,
    /// Trust tier of every calling agent, 0 (most trusted) to 3.
    pub trust_tier: u8,
    /// Autonomy level of every calling agent, `L1` to `L5`.
    pub autonomy_level: AutonomyLevel,
}

/// Limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Largest gRPC message, bytes.
    pub max_message_bytes: usize,
    /// Longest `ext_authz` check, milliseconds.
    pub check_deadline_ms: u64,
    /// Longest body decision, milliseconds. Must stay below Envoy's
    /// `ext_proc` `message_timeout`.
    pub decision_deadline_ms: u64,
    /// How long an `ext_authz` handle waits, milliseconds.
    pub handle_ttl_ms: u64,
    /// Most handles held at once.
    pub max_handles: usize,
    /// Most calls in flight.
    pub max_in_flight: u64,
    /// Most connections.
    pub max_connections: usize,
    /// Most HTTP/2 streams per connection.
    pub max_concurrent_streams: u32,
    /// Largest HTTP/2 header list, bytes.
    pub max_header_list_bytes: u32,
    /// Longest TLS handshake, milliseconds.
    pub handshake_timeout_ms: u64,
    /// How long open calls may finish after `SIGTERM`, milliseconds.
    pub drain_timeout_ms: u64,
    /// Longest wait for the WAL to acknowledge an intent, milliseconds. Must
    /// be below `decision_deadline_ms`.
    pub wal_deadline_ms: u64,
    /// How long a dispatch intent leaves for the call, milliseconds.
    pub call_window_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_bytes: 1 << 20,
            check_deadline_ms: 200,
            decision_deadline_ms: 1_500,
            handle_ttl_ms: 30_000,
            max_handles: 4_096,
            max_in_flight: 1_024,
            max_connections: 64,
            max_concurrent_streams: 1_024,
            max_header_list_bytes: 64 * 1_024,
            handshake_timeout_ms: 5_000,
            drain_timeout_ms: 10_000,
            wal_deadline_ms: 500,
            call_window_ms: 60_000,
        }
    }
}

/// Why the gateway did not start. Each message is fixed and names no path,
/// key or value from the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StartupError {
    /// The command line was not `tatarus-gateway <config.json>`.
    #[error("usage: tatarus-gateway <config.json>")]
    Usage,
    /// The configuration file could not be read or parsed.
    #[error("the configuration file could not be read or is not valid")]
    Config,
    /// A value in the configuration file is out of range or malformed.
    #[error("a configuration value is not valid")]
    Value,
    /// The gateway's TLS identity could not be loaded, cannot complete
    /// mutual TLS with itself, names no pod instance (the Token Service
    /// admits a forwarder only with one), or is not the egress certificate
    /// the configuration declares (`envoy.egress_certificate_sha256`).
    #[error("the gateway TLS identity could not be loaded")]
    Identity,
    /// The trust roots did not match their pin or did not load.
    #[error("the pinned trust roots could not be loaded")]
    TrustRoots,
    /// The policy bundle did not verify.
    #[error("the policy bundle did not verify")]
    PolicyBundle,
    /// The Registry did not verify.
    #[error("the registry did not verify")]
    Registry,
    /// The WAL replica or the audit key could not be opened.
    #[error("the dispatch-intent WAL could not be opened")]
    Wal,
    /// The audit key's node chain does not prove hardware custody (it
    /// carries no custody attestation, or one that does not verify under the
    /// trust roots), and the Registry has high-impact tools, whose dispatch
    /// intents only a hardware-custody key may sign.
    #[error("the dispatch-intent WAL key is not attested hardware custody")]
    WalCustody,
    /// The Token Service could not be started.
    #[error("the token service could not be started")]
    TokenService,
    /// The revocation authority keys could not be loaded.
    #[error("the revocation authority settings are not valid")]
    Revocation,
    /// The declared Envoy configuration fails the conformance audit.
    #[error("the declared Envoy configuration is not conformant")]
    EnvoyConfig,
    /// The listener could not be bound.
    #[error("the listen address could not be bound")]
    Listen,
}

impl GatewayConfig {
    /// Parses the file's bytes.
    ///
    /// # Errors
    /// [`StartupError::Config`] for anything but one valid document.
    pub fn parse(bytes: &[u8]) -> Result<Self, StartupError> {
        serde_json::from_slice(bytes).map_err(|_| StartupError::Config)
    }
}

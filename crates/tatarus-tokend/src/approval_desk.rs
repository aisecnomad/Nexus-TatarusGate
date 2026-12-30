//! Opt-in Token Service–hosted Approval Desk (`APR-007`, `APR-009`, `APR-011`,
//! `APR-012`, `APR-015`).
//!
//! When configured in `tokend.json`, the Token Service itself hosts the mTLS
//! [`DeskApi`] on a dedicated listener separate from `/v1/token/exchange`,
//! handles requests from the separate `tatarus-approval-verifier` signing
//! page, enforces WebAuthn `signCount` monotonicity through either a dedicated
//! PostgreSQL counter writer or explicit single-replica memory, and transfers
//! each fully approved [`tatarus_approval::Ticket`] strictly in-process into
//! [`TokenEndpoint::hold_approval_ticket`]. Approved tickets never cross a
//! network serialization boundary.

use std::collections::BTreeSet;
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use tatarus_approval::RelyingParty;
use tatarus_approval_verifier::{
    ApprovalHandoff, AuthenticatorCounterStore, DeskApi, DeskLimits, HandoffRefused, LocalDesk,
    PostgresAuthenticatorCounter, PostgresAuthenticatorCounterConfig, WebhookNotifier,
};
use tatarus_core::{Clock, SpiffeId, UnixMillis};
use tatarus_crypto::{Secret, Zeroizing};
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, ServerLimits, ServerTls,
    ServerTlsPolicy, ShutdownReport, serve, server_config,
};
use tatarus_registry::{MAX_ENVELOPE_BYTES, Registry};
use tatarus_revocation_state::local_file;
use tatarus_trust::{ObservedVersions, TrustRoots, VersionGuard};
use tokio::net::TcpListener;

use crate::replay::Database;
use crate::server::TokenEndpoint;

const MAX_TICKETS: usize = 65_536;
const MAX_SECRET_BYTES: u64 = 256;
const DEFAULT_NOTIFIER_TIMEOUT_MS: u64 = 5_000;
const MAX_NOTIFIER_TIMEOUT_MS: u64 = 5_000;

fn default_notifier_path() -> String {
    "/v1/approval-notices".to_owned()
}

/// Pinned mTLS notification delivery service for independent approval notices.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NotifierFiles {
    host: String,
    port: u16,
    identity: SpiffeId,
    #[serde(default = "default_notifier_path")]
    path: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

/// How the Token Service–hosted desk enforces WebAuthn `signCount` monotonicity.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum AuthenticatorCounterMode {
    /// Process-local memory only. Forgets counters on restart and must only be
    /// selected explicitly for single-replica testing.
    SingleReplicaMemory,
    /// Shared PostgreSQL 17+ writer granted `EXECUTE` solely on
    /// `tatarus_proof.advance_authenticator_counter`.
    Postgres(PostgresAuthenticatorCounterConfig),
}

/// Opt-in configuration for hosting the Approval Desk inside `tatarus-tokend`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovalDeskFiles {
    bind: SocketAddr,
    origin: String,
    #[serde(default)]
    rp_id: Option<String>,
    registry: PathBuf,
    code_master_secret: PathBuf,
    intake_callers: Vec<SpiffeId>,
    ceremony_callers: Vec<SpiffeId>,
    notifier: NotifierFiles,
    authenticator_counter: AuthenticatorCounterMode,
    #[serde(default)]
    max_tickets: Option<usize>,
}

/// Verified approval desk inputs staged before committing durable version state.
pub(crate) struct StagedApprovalDesk {
    pub(crate) token_registry: Registry,
    prepared: PreparedApprovalDesk,
}

impl StagedApprovalDesk {
    pub(crate) fn into_parts(self) -> (Registry, PreparedApprovalDesk) {
        (self.token_registry, self.prepared)
    }
}

/// Verified approval desk inputs ready to bind once `TokenEndpoint` is constructed.
pub(crate) struct PreparedApprovalDesk {
    desk_registry: Registry,
    rp: RelyingParty,
    code_master: Secret<32>,
    intake_callers: BTreeSet<SpiffeId>,
    ceremony_callers: BTreeSet<SpiffeId>,
    notifier_destination: Destination,
    notifier_path: String,
    notifier_timeout: Duration,
    max_tickets: usize,
    bind: SocketAddr,
    counter: AuthenticatorCounterMode,
}

/// Running mTLS server for the Token Service–hosted Approval Desk.
pub(crate) struct ApprovalDeskServer {
    listener: TcpListener,
    tls: ServerTls,
    api: Arc<DeskApi>,
}

impl ApprovalDeskServer {
    pub(crate) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub(crate) async fn run(
        self,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> ShutdownReport {
        let api = self.api;
        serve(
            self.listener,
            self.tls,
            ServerLimits::default(),
            move |request, peer| {
                let api = Arc::clone(&api);
                async move { api.handle(request, &peer).await }
            },
            shutdown,
        )
        .await
    }
}

struct EndpointApprovalHandoff {
    endpoint: Arc<TokenEndpoint>,
}

impl ApprovalHandoff for EndpointApprovalHandoff {
    fn accept(&self, ticket: tatarus_approval::Ticket) -> Result<(), HandoffRefused> {
        self.endpoint
            .hold_approval_ticket(ticket)
            .map_err(|_| HandoffRefused)
    }

    fn handed_off_state(
        &self,
        ticket: &tatarus_core::TicketId,
        _now: tatarus_core::UnixMillis,
    ) -> tatarus_approval_verifier::HandoffTicketState {
        use tatarus_approval::TicketState;
        use tatarus_approval_verifier::{HandoffTicketState, StateWire};

        match self.endpoint.approval_ticket_state(ticket) {
            Some(TicketState::Pending) => HandoffTicketState::Known(StateWire::Pending),
            Some(TicketState::Approved) => HandoffTicketState::Known(StateWire::Approved),
            Some(TicketState::Denied { .. }) => HandoffTicketState::Known(StateWire::Denied),
            Some(TicketState::Expired) => HandoffTicketState::Known(StateWire::Expired),
            Some(TicketState::Void(_)) => HandoffTicketState::Known(StateWire::Void),
            Some(TicketState::Redeemed { .. }) => HandoffTicketState::Known(StateWire::Redeemed),
            None => HandoffTicketState::EvictedOrUnavailable,
        }
    }
}

impl ApprovalDeskFiles {
    pub(crate) fn port(&self) -> u16 {
        self.bind.port()
    }

    /// Static structural validation executed during `Config::load`.
    pub(crate) fn validate(
        &self,
        token_bind: SocketAddr,
        replay_db: Option<&Database>,
    ) -> Result<()> {
        ensure!(
            !self.bind.ip().is_multicast(),
            "approval_desk.bind must not be a multicast address"
        );
        ensure!(
            self.bind.port() == 0 || self.bind.port() != token_bind.port(),
            "approval_desk.bind port must differ from the token service port"
        );
        let _ = rp_for(&self.origin, self.rp_id.as_deref())?;
        let (intake, ceremony) = parse_caller_sets(&self.intake_callers, &self.ceremony_callers)?;
        ensure!(
            self.notifier.port != 0,
            "approval_desk.notifier.port must be nonzero"
        );
        Address::new(&self.notifier.host, self.notifier.port)
            .context("invalid approval_desk.notifier address")?;
        ensure!(
            self.notifier.path.starts_with('/')
                && !self.notifier.path.starts_with("//")
                && !self.notifier.path.contains(char::is_whitespace)
                && self
                    .notifier
                    .path
                    .parse::<http::Uri>()
                    .is_ok_and(|uri| uri.path() == self.notifier.path),
            "approval_desk.notifier.path must be an absolute HTTP path without query or fragment"
        );
        let timeout_ms = self
            .notifier
            .timeout_ms
            .unwrap_or(DEFAULT_NOTIFIER_TIMEOUT_MS);
        ensure!(
            (1..=MAX_NOTIFIER_TIMEOUT_MS).contains(&timeout_ms),
            "approval_desk.notifier.timeout_ms must be between 1 and {MAX_NOTIFIER_TIMEOUT_MS}"
        );
        ensure!(
            !intake.contains(&self.notifier.identity)
                && !ceremony.contains(&self.notifier.identity),
            "approval_desk.notifier.identity must be distinct from intake and ceremony callers"
        );
        if let Some(max_tickets) = self.max_tickets {
            ensure!(
                (1..=MAX_TICKETS).contains(&max_tickets),
                "approval_desk.max_tickets must be between 1 and {MAX_TICKETS}"
            );
        }
        match &self.authenticator_counter {
            AuthenticatorCounterMode::SingleReplicaMemory => {
                ensure!(
                    replay_db.is_none(),
                    "approval_desk.authenticator_counter must use postgres when replay.postgres is configured"
                );
            }
            AuthenticatorCounterMode::Postgres(pg) => {
                pg.validate()
                    .map_err(anyhow::Error::msg)
                    .context("approval_desk.authenticator_counter.postgres")?;
                if let Some(replay) = replay_db {
                    ensure!(
                        !replay.shares_writer_with(&pg.writer),
                        "approval_desk.authenticator_counter.postgres.writer must be distinct from replay.postgres.writer"
                    );
                }
            }
        }
        Ok(())
    }

    /// Non-mutating preflight verification used by `tatarus-tokend check-config`.
    pub(crate) fn check_preflight(
        &self,
        roots: &TrustRoots,
        observed: &ObservedVersions,
        own_subject: &SpiffeId,
        now: UnixMillis,
    ) -> Result<()> {
        let (intake, ceremony) = parse_caller_sets(&self.intake_callers, &self.ceremony_callers)?;
        verify_identities(
            roots,
            own_subject,
            &intake,
            &ceremony,
            &self.notifier.identity,
        )?;
        let _ = read_code_master(&self.code_master_secret)?;
        let bytes = read_registry_bytes(&self.registry)?;
        let active = Registry::check_observed_approvers(&bytes, roots, observed, now)
            .context("verify approval_desk.registry")?;
        ensure!(active, "approval_desk.registry has no active approver");
        Ok(())
    }

    /// Loads and validates all signed and private approval desk inputs against
    /// `guard` without yet advancing durable version state.
    pub(crate) fn stage(
        &self,
        roots: &TrustRoots,
        guard: &VersionGuard,
        own_subject: &SpiffeId,
        now: UnixMillis,
    ) -> Result<StagedApprovalDesk> {
        let rp = rp_for(&self.origin, self.rp_id.as_deref())?;
        let (intake_callers, ceremony_callers) =
            parse_caller_sets(&self.intake_callers, &self.ceremony_callers)?;
        verify_identities(
            roots,
            own_subject,
            &intake_callers,
            &ceremony_callers,
            &self.notifier.identity,
        )?;
        let code_master = read_code_master(&self.code_master_secret)?;
        let bytes = read_registry_bytes(&self.registry)?;
        let token_registry = Registry::load_staged(&bytes, roots, guard, now)
            .context("verify approval_desk.registry")?;
        ensure!(
            token_registry.has_active_approver(),
            "approval_desk.registry has no active approver"
        );
        // Parse the exact same in-memory verified bytes for the desk so both
        // TokenService redemption and LocalDesk ceremony share one snapshot.
        let desk_registry = Registry::load_staged(&bytes, roots, guard, now)
            .context("verify approval_desk.registry for desk")?;
        let notifier_destination = Destination {
            address: Address::new(&self.notifier.host, self.notifier.port)
                .context("invalid approval_desk.notifier address")?,
            expected: ExpectedServer::Exact(self.notifier.identity.clone()),
        };
        let counter = match &self.authenticator_counter {
            AuthenticatorCounterMode::SingleReplicaMemory => {
                AuthenticatorCounterMode::SingleReplicaMemory
            }
            AuthenticatorCounterMode::Postgres(pg) => {
                AuthenticatorCounterMode::Postgres(pg.clone())
            }
        };
        Ok(StagedApprovalDesk {
            token_registry,
            prepared: PreparedApprovalDesk {
                desk_registry,
                rp,
                code_master,
                intake_callers,
                ceremony_callers,
                notifier_destination,
                notifier_path: self.notifier.path.clone(),
                notifier_timeout: Duration::from_millis(
                    self.notifier
                        .timeout_ms
                        .unwrap_or(DEFAULT_NOTIFIER_TIMEOUT_MS),
                ),
                max_tickets: self.max_tickets.unwrap_or(MAX_TICKETS),
                bind: self.bind,
                counter,
            },
        })
    }
}

impl PreparedApprovalDesk {
    /// Connects the configured counter store (if PostgreSQL), binds the
    /// dedicated mTLS listener, and wires atomic in-process ticket handoff into
    /// `endpoint`.
    pub(crate) async fn bind_and_wire(
        self,
        roots: &TrustRoots,
        identity: Arc<IdentitySource>,
        clock: Arc<dyn Clock>,
        endpoint: Arc<TokenEndpoint>,
        token_local_addr: SocketAddr,
    ) -> Result<ApprovalDeskServer> {
        let mut desk = LocalDesk::new(
            self.desk_registry,
            self.rp,
            self.code_master,
            clock.clone(),
            DeskLimits {
                max_tickets: self.max_tickets,
                ..DeskLimits::default()
            },
        );
        if let AuthenticatorCounterMode::Postgres(pg) = self.counter {
            let store = PostgresAuthenticatorCounter::connect(&pg, identity.clone(), clock)
                .await
                .map_err(anyhow::Error::msg)
                .context("connect approval_desk.authenticator_counter.postgres")?;
            let store: Arc<dyn AuthenticatorCounterStore> = Arc::new(store);
            desk = desk.with_authenticator_counter(store);
        }
        let notifier = Arc::new(WebhookNotifier::new(
            Client::new(identity.clone()),
            self.notifier_destination,
            self.notifier_path,
            self.notifier_timeout,
        ));
        let api = Arc::new(DeskApi::new(
            Arc::new(desk),
            notifier,
            self.intake_callers,
            self.ceremony_callers,
        ));
        ensure!(
            api.attach_handoff(Arc::new(EndpointApprovalHandoff { endpoint })),
            "approval desk handoff already attached"
        );
        let tls = server_config(
            identity,
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([roots.trust_domain().clone()]),
                require_pod_uid: false,
            },
        )
        .context("configure approval desk mutual TLS")?;
        let listener = TcpListener::bind(self.bind)
            .await
            .context("bind the approval desk listener")?;
        ensure!(
            listener.local_addr()? != token_local_addr,
            "approval desk listener must not share the token endpoint socket"
        );
        Ok(ApprovalDeskServer { listener, tls, api })
    }
}

fn rp_for(origin: &str, rp_id: Option<&str>) -> Result<RelyingParty> {
    let host = origin
        .strip_prefix("https://")
        .context("approval_desk.origin must start with https://")?;
    let host = host.split(':').next().unwrap_or(host);
    ensure!(!host.is_empty(), "approval_desk.origin has no host");
    ensure!(
        rp_id.is_none_or(|id| id == host),
        "approval_desk.rp_id must equal the approval_desk.origin host"
    );
    RelyingParty::new(origin, rp_id.unwrap_or(host))
        .context("approval_desk.origin / approval_desk.rp_id")
}

fn parse_caller_sets(
    intake: &[SpiffeId],
    ceremony: &[SpiffeId],
) -> Result<(BTreeSet<SpiffeId>, BTreeSet<SpiffeId>)> {
    ensure!(
        !intake.is_empty(),
        "approval_desk.intake_callers must list at least one caller"
    );
    ensure!(
        !ceremony.is_empty(),
        "approval_desk.ceremony_callers must list at least one caller"
    );
    let mut intake_set = BTreeSet::new();
    for id in intake {
        ensure!(
            intake_set.insert(id.clone()),
            "duplicate SPIFFE ID in approval_desk.intake_callers"
        );
    }
    let mut ceremony_set = BTreeSet::new();
    for id in ceremony {
        ensure!(
            ceremony_set.insert(id.clone()),
            "duplicate SPIFFE ID in approval_desk.ceremony_callers"
        );
    }
    ensure!(
        intake_set.is_disjoint(&ceremony_set),
        "approval_desk.intake_callers and approval_desk.ceremony_callers must be disjoint"
    );
    Ok((intake_set, ceremony_set))
}

fn verify_identities(
    roots: &TrustRoots,
    own_subject: &SpiffeId,
    intake: &BTreeSet<SpiffeId>,
    ceremony: &BTreeSet<SpiffeId>,
    notifier: &SpiffeId,
) -> Result<()> {
    let domain = roots.trust_domain().as_str();
    for id in intake
        .iter()
        .chain(ceremony.iter())
        .chain(std::iter::once(notifier))
    {
        ensure!(
            id.trust_domain() == domain,
            "approval_desk peer SPIFFE ID is outside the pinned trust domain"
        );
        ensure!(
            id != own_subject,
            "approval_desk peer SPIFFE ID must differ from the Token Service identity"
        );
    }
    ensure!(
        !intake.contains(notifier) && !ceremony.contains(notifier),
        "approval_desk.notifier.identity must differ from intake_callers and ceremony_callers"
    );
    Ok(())
}

fn read_registry_bytes(path: &Path) -> Result<Vec<u8>> {
    let limit = u64::try_from(MAX_ENVELOPE_BYTES)?;
    let mut bytes = Vec::new();
    local_file::open_trusted_read(path)
        .context("open approval_desk.registry")?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .context("read approval_desk.registry")?;
    ensure!(
        bytes.len() <= MAX_ENVELOPE_BYTES,
        "approval_desk.registry exceeds the maximum envelope size"
    );
    Ok(bytes)
}

fn read_code_master(path: &Path) -> Result<Secret<32>> {
    let file =
        local_file::open_private_read(path).context("open approval_desk.code_master_secret")?;
    ensure!(
        matches!(
            file.metadata()?.permissions().mode() & 0o7777,
            0o400 | 0o600
        ),
        "approval_desk.code_master_secret must have mode 0400 or 0600"
    );
    // Reserve before the first read so growing the buffer cannot free
    // unzeroized copies of the secret.
    let limit = MAX_SECRET_BYTES.saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(usize::try_from(limit)?));
    file.take(limit)
        .read_to_end(&mut bytes)
        .context("read approval_desk.code_master_secret")?;
    ensure!(
        u64::try_from(bytes.len())? <= MAX_SECRET_BYTES,
        "approval_desk.code_master_secret is too large"
    );
    if bytes.len() == 32 {
        return Secret::from_slice(&bytes).context("approval_desk.code_master_secret");
    }
    let text = std::str::from_utf8(&bytes)
        .context("approval_desk.code_master_secret must be 32 raw bytes or 64 hex characters")?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let Some(raw) = decode_hex_32(text) else {
        bail!("approval_desk.code_master_secret must be 32 raw bytes or 64 hex characters");
    };
    Ok(Secret::new(&raw))
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

fn decode_hex_32(hex: &str) -> Option<Zeroizing<[u8; 32]>> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let mut iter = bytes.iter().copied();
    for slot in out.iter_mut() {
        let hi = hex_nibble(iter.next()?)?;
        let lo = hex_nibble(iter.next()?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

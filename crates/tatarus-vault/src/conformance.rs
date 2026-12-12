//! The broker conformance suite (`IDN-113`, `IDN-114`).
//!
//! [`run`] makes one fixed set of requests through one fixed [`VaultBroker`]
//! configuration against any [`ExternalVaultPort`], and checks what the
//! broker answers. Only the [`ConformanceBackend`] changes from one vault to
//! the next: it plants the secrets and stops the vault. The broker, the
//! requests and the outcomes expected of them do not change, so an adapter
//! that passes can take another's place with no change to the egress
//! gateway that calls the broker.
//!
//! The suite sees only what the port returns. How an adapter reaches its
//! vault, which identity it proves, and whether the vault really ends a
//! credential when its lease ends are for each adapter's own tests. The
//! native vault ([`crate::native`]) is not a port of this kind: it releases
//! through the broker's verified path, with consent and key custody, and has
//! tests of its own.
//!
//! The suite is part of the library so that an adapter in another crate can
//! run it from its tests. Nothing in the gateway calls it.

use std::fmt;
use std::time::{Duration, Instant};

use tatarus_core::{BackendName, Subject, UnixMillis};

use crate::auth::{CallHandleProof, CallerRole, ReleaseProof, VaultSecretRef};
use crate::broker::{
    CredentialReleaseRequest, ExternalVaultPort, RawVaultReply, ReleaseOutcome, RouteKind,
    VAULT_DEADLINE, VaultBroker, VaultDenyReason, VaultError,
};
use crate::credential::DEFAULT_MAX_CREDENTIAL_TTL;

/// The backend every request of the suite is for. A backend binds nothing
/// to it: the suite binds each reference it is given.
pub const TARGET_BACKEND: &str = "conformance-target";

/// How much longer than [`VAULT_DEADLINE`] one release may take: the
/// broker's own work, on a loaded machine.
pub const RELEASE_SLACK: Duration = Duration::from_millis(100);

/// How long each call handle of the suite lives.
const PROOF_LIFE: Duration = Duration::from_secs(30);

/// The subject every call handle of the suite names.
const SUBJECT: &str = "usr_c0f0a0b0c0d0e0f0";

/// The backend planted what the suite asked for.
pub const SETUP: &str = "the backend planted what the suite asked for";
/// An agent workload is refused, and the vault is not asked.
pub const AGENT_REFUSED: &str = "an agent workload is refused and the vault is not asked";
/// A short-lived credential is released to the egress gateway on a tool
/// route, in the header the vault names, and the vault is asked once.
pub const RELEASED: &str = "a short-lived credential is released to the egress gateway";
/// A released credential lives no longer than the vault gives it.
pub const LIFE: &str = "a released credential lives no longer than the vault gives it";
/// A reference the vault has no secret for is an outage, `SecretNotFound`.
pub const MISSING: &str = "a reference the vault does not have is an outage";
/// A value that does not end, or ends too late, is refused as
/// non-compliant and is not released.
pub const LONG_LIVED: &str = "a long-lived value is refused";
/// Every release answers inside [`VAULT_DEADLINE`] and [`RELEASE_SLACK`].
pub const DEADLINE: &str = "every release answers inside the deadline";
/// A stopped vault is an outage on a tool route, `Unavailable` or `Timeout`.
pub const STOPPED: &str = "a stopped vault is an outage on a tool route";
/// A model route continues on the lease of its last release while the
/// vault is stopped.
pub const LEASE: &str = "a model route continues on its lease while the vault is stopped";

/// The checks [`run`] makes, in the order it makes them. [`DEADLINE`] holds
/// for every release of the others.
pub const CHECKS: [&str; 8] = [
    AGENT_REFUSED,
    RELEASED,
    LIFE,
    MISSING,
    LONG_LIVED,
    STOPPED,
    LEASE,
    DEADLINE,
];

/// A short-lived secret a [`ConformanceBackend`] planted.
#[derive(Debug, Clone)]
pub struct Planted {
    /// Where the broker asks for it.
    pub reference: VaultSecretRef,
    /// The header the credential is sent in, lower case.
    pub header_name: String,
    /// The longest life the vault gives the credential: more than zero and
    /// at most [`DEFAULT_MAX_CREDENTIAL_TTL`].
    pub life: Duration,
}

/// A vault and its adapter, as the suite drives them.
pub trait ConformanceBackend {
    /// The adapter under test.
    type Port: ExternalVaultPort;

    /// The adapter. The broker calls it with [`VAULT_DEADLINE`].
    fn port(&mut self) -> &mut Self::Port;

    /// The time the adapter counts a credential's life from.
    fn now(&self) -> UnixMillis;

    /// A secret the vault issues as a short-lived credential.
    fn short_lived(&mut self) -> Planted;

    /// A secret the vault holds as a value that does not end, or ends later
    /// than [`DEFAULT_MAX_CREDENTIAL_TTL`] from now.
    fn long_lived(&mut self) -> VaultSecretRef;

    /// A reference to a secret the vault does not have, or may not read.
    fn missing(&mut self) -> VaultSecretRef;

    /// Stops the vault answering. The suite does not ask it to start again.
    fn stop(&mut self);
}

/// What [`run`] saw of an adapter that passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// How many releases the suite asked the broker for.
    pub releases: usize,
    /// The longest of them.
    pub slowest: Duration,
}

/// A check an adapter did not pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nonconformance {
    /// The check, one of [`CHECKS`] or [`SETUP`].
    pub check: &'static str,
    /// What happened instead.
    pub found: String,
}

impl fmt::Display for Nonconformance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.check, self.found)
    }
}

impl std::error::Error for Nonconformance {}

/// Runs every check of [`CHECKS`] against `backend`, in order, and stops at
/// the first that does not hold.
///
/// # Errors
/// Returns the [`Nonconformance`] of the first check that does not hold.
pub fn run<B: ConformanceBackend>(backend: &mut B) -> Result<Report, Nonconformance> {
    let target = BackendName::parse(TARGET_BACKEND).map_err(|err| failed(SETUP, &err))?;
    let subject = Subject::parse(SUBJECT).map_err(|err| failed(SETUP, &err))?;
    let mut suite = Suite {
        backend,
        broker: VaultBroker::default(),
        target,
        subject,
        handles: 0,
        report: Report {
            releases: 0,
            slowest: Duration::ZERO,
        },
    };
    suite.check_all()?;
    Ok(suite.report)
}

struct Suite<'a, B> {
    backend: &'a mut B,
    broker: VaultBroker,
    target: BackendName,
    subject: Subject,
    handles: u64,
    report: Report,
}

/// One release: what the broker answered, how many times it asked the
/// vault, and the time it counted the life from.
struct Release {
    outcome: ReleaseOutcome,
    calls: usize,
    asked_at: UnixMillis,
    answered_at: UnixMillis,
    proof_expires_at: UnixMillis,
}

impl<B: ConformanceBackend> Suite<'_, B> {
    fn check_all(&mut self) -> Result<(), Nonconformance> {
        let planted = self.backend.short_lived();
        if planted.life.is_zero() || planted.life > DEFAULT_MAX_CREDENTIAL_TTL {
            return Err(failed(
                SETUP,
                &format!(
                    "a short-lived secret's life is {:?}, not in (0, {DEFAULT_MAX_CREDENTIAL_TTL:?}]",
                    planted.life
                ),
            ));
        }

        let refused = self.release(
            AGENT_REFUSED,
            CallerRole::AgentWorkload,
            RouteKind::ToolBackend,
            &planted.reference,
        )?;
        let agent_refused = refused.calls == 0
            && matches!(
                &refused.outcome,
                ReleaseOutcome::Denied {
                    http_status: 403,
                    detail: VaultDenyReason::DirectAgentReadForbidden,
                    ..
                }
            );
        if !agent_refused {
            return Err(unexpected(AGENT_REFUSED, &refused));
        }

        let tool = self.release(
            RELEASED,
            CallerRole::EgressGateway,
            RouteKind::ToolBackend,
            &planted.reference,
        )?;
        let released = tool.calls == 1
            && matches!(
                &tool.outcome,
                ReleaseOutcome::Released {
                    credential,
                    served_from_model_lease: false,
                } if credential.header_name() == planted.header_name
                    && credential.expires_at() > tool.asked_at
                    && credential.expires_at() <= tool.proof_expires_at
            );
        if !released {
            return Err(unexpected(RELEASED, &tool));
        }

        // A model route is not held to the call handle's life, so the
        // credential's own life shows here.
        let model = self.release(
            LIFE,
            CallerRole::EgressGateway,
            RouteKind::ModelProvider,
            &planted.reference,
        )?;
        let within_life = model.calls == 1
            && matches!(
                &model.outcome,
                ReleaseOutcome::Released {
                    credential,
                    served_from_model_lease: false,
                } if credential.expires_at() > model.asked_at
                    && credential.expires_at() <= model.answered_at.plus(planted.life)
            );
        if !within_life {
            return Err(unexpected(LIFE, &model));
        }

        let missing = self.backend.missing();
        self.expect_outage(MISSING, RouteKind::ToolBackend, &missing, |err| {
            matches!(err, VaultError::SecretNotFound)
        })?;

        let long_lived = self.backend.long_lived();
        self.expect_outage(LONG_LIVED, RouteKind::ToolBackend, &long_lived, |err| {
            matches!(err, VaultError::NonCompliantCredential(_))
        })?;

        self.backend.stop();
        self.expect_outage(STOPPED, RouteKind::ToolBackend, &planted.reference, |err| {
            matches!(err, VaultError::Unavailable | VaultError::Timeout)
        })?;

        let leased = self.release(
            LEASE,
            CallerRole::EgressGateway,
            RouteKind::ModelProvider,
            &planted.reference,
        )?;
        let on_lease = matches!(
            &leased.outcome,
            ReleaseOutcome::Released {
                credential,
                served_from_model_lease: true,
            } if credential.header_name() == planted.header_name
        );
        if on_lease {
            Ok(())
        } else {
            Err(unexpected(LEASE, &leased))
        }
    }

    fn expect_outage(
        &mut self,
        check: &'static str,
        route: RouteKind,
        reference: &VaultSecretRef,
        expected: impl Fn(&VaultError) -> bool,
    ) -> Result<(), Nonconformance> {
        let release = self.release(check, CallerRole::EgressGateway, route, reference)?;
        let outage = release.calls == 1
            && matches!(
                &release.outcome,
                ReleaseOutcome::Outage(outage)
                    if outage.http_status == 503 && expected(&outage.detail)
            );
        if outage {
            Ok(())
        } else {
            Err(unexpected(check, &release))
        }
    }

    /// Asks the broker for `reference` with a fresh call handle, counting
    /// the calls to the vault and timing the release.
    fn release(
        &mut self,
        check: &'static str,
        role: CallerRole,
        route: RouteKind,
        reference: &VaultSecretRef,
    ) -> Result<Release, Nonconformance> {
        self.broker
            .bind_secret_to_backend(reference, self.target.clone());
        self.handles = self.handles.saturating_add(1);
        let asked_at = self.backend.now();
        let proof_expires_at = asked_at.plus(PROOF_LIFE);
        let proof = ReleaseProof::CallHandle(CallHandleProof {
            handle_id: format!("conformance-{}", self.handles),
            subject: self.subject.clone(),
            tenant_id: reference.tenant_id().to_owned(),
            target_backend: self.target.clone(),
            expires_at: proof_expires_at,
            revoked: false,
            already_consumed: false,
            approval_digest: None,
        });
        let request = CredentialReleaseRequest {
            caller_role: role,
            route_kind: route,
            target_backend: &self.target,
            requires_brokered_credential: true,
            secret_ref: Some(reference),
            proof: Some(&proof),
            required_approval_digest: None,
            action_digest: None,
        };
        let mut port = Counting {
            inner: self.backend.port(),
            calls: 0,
        };
        let started = Instant::now();
        let outcome = self
            .broker
            .release_for_egress(&request, &mut port, asked_at);
        let took = started.elapsed();
        let calls = port.calls;
        let answered_at = self.backend.now();
        self.report.releases = self.report.releases.saturating_add(1);
        self.report.slowest = self.report.slowest.max(took);
        if took > VAULT_DEADLINE.saturating_add(RELEASE_SLACK) {
            return Err(failed(
                DEADLINE,
                &format!("the release for \"{check}\" took {took:?}"),
            ));
        }
        Ok(Release {
            outcome,
            calls,
            asked_at,
            answered_at,
            proof_expires_at,
        })
    }
}

/// The port as the broker sees it, counting the calls it makes.
struct Counting<'a, P: ?Sized> {
    inner: &'a mut P,
    calls: usize,
}

impl<P: ExternalVaultPort + ?Sized> ExternalVaultPort for Counting<'_, P> {
    fn fetch_short_lived_credential(
        &mut self,
        secret_ref: &VaultSecretRef,
        deadline: Duration,
    ) -> Result<RawVaultReply, VaultError> {
        self.calls = self.calls.saturating_add(1);
        self.inner
            .fetch_short_lived_credential(secret_ref, deadline)
    }
}

fn failed(check: &'static str, found: &dyn fmt::Display) -> Nonconformance {
    Nonconformance {
        check,
        found: found.to_string(),
    }
}

/// A release a check did not expect. A released credential prints
/// redacted.
fn unexpected(check: &'static str, release: &Release) -> Nonconformance {
    Nonconformance {
        check,
        found: format!(
            "{:?} after {} call(s) to the vault",
            release.outcome, release.calls
        ),
    }
}

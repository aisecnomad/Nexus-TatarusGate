//! The broker conformance suite (`IDN-113`, `IDN-114`).
//!
//! [`run`] makes one fixed set of requests through one fixed [`VaultBroker`]
//! configuration against any [`ExternalVaultPort`], and checks what the
//! broker answers. Only the [`ConformanceBackend`] changes from one vault to
//! the next: it plants the secrets, withdraws access, and silences and stops
//! the vault. The broker, the requests and the outcomes expected of them do
//! not change, so an adapter that passes can take another's place with no
//! change to the egress gateway that calls the broker.
//!
//! # What binds the adapter and what binds the broker
//!
//! Some checks hold whatever the adapter does, because the broker enforces
//! them itself. They are in the suite to show that the broker's
//! configuration is the one the others assume:
//! - [`AGENT_REFUSED`]: the broker refuses an agent before it calls the port.
//! - The lower bound of [`RELEASED`] and [`LIFE`], and the call handle's
//!   ceiling on a tool route: the broker sets them.
//!
//! The others bind the adapter:
//! - [`RELEASED`]: one call from the broker to the adapter, the header the
//!   vault names, its prefix, and, where the backend can tell, the value the
//!   vault issued ([`ConformanceBackend::issued`]), on a tool route and again
//!   on a model route. How many requests the adapter makes to its vault for
//!   one call is for its own tests.
//! - [`TENANT`]: each of two tenants the vault holds a secret for at one
//!   path gets its own value ([`ConformanceBackend::issued`], where the
//!   backend can tell); the path asked for under a tenant the vault has
//!   nothing for, under either tenant's ID in another case or under another
//!   kind of vault, and a path only the first tenant has asked for under
//!   the second, are secrets the vault does not have. An adapter that found
//!   a secret by its path, once it knew the tenant, or that normalised the
//!   tenant's ID, would release one tenant's secret to the other.
//! - [`LONG_LIVED`]: a value the vault stores is refused. Where the vault
//!   gives it no end, or one more than five minutes away, the broker refuses
//!   it too, whatever an honest adapter answers, and the check catches an
//!   adapter that shortens the life it reports to pass it. Where the vault
//!   answers it with a short lease, as a key value mount with
//!   `leased_passthrough` does in HashiCorp Vault, only the adapter can tell
//!   that the value outlives the lease.
//! - [`LIFE`]: the upper bound is the life the backend says the vault gives.
//!   A rule of the adapter's own that shortens it further, such as the end of
//!   the token that read it, needs a test of the adapter's own.
//! - [`MISSING`] and [`WITHDRAWN`]: a secret the vault does not have, or no
//!   longer lets the adapter read, is `SecretNotFound`, which ends a model
//!   route's lease. Reported as an outage, it would let the lease go on.
//! - [`SILENT`], [`STOPPED`] and [`LEASE`]: a vault that does not answer, or
//!   answers that it cannot serve, is an outage, which a model route's lease
//!   covers and a tool route's does not.
//! - [`DEADLINE`]: every release, refusals and outages included, answers
//!   within [`VAULT_DEADLINE`] and [`RELEASE_SLACK`]. The slack is there for
//!   a loaded machine, so an adapter whose errors take up to 100 ms more than
//!   the deadline passes. The broker calls the port with [`VAULT_DEADLINE`]
//!   only, so a shorter deadline is not tried.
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

use crate::auth::{CallHandleProof, CallerRole, ExternalVaultKind, ReleaseProof, VaultSecretRef};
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

/// A tenant the suite asks for the planted path under, in [`TENANT`]. A
/// backend plants nothing for it.
pub const OTHER_TENANT: &str = "conformance-other-tenant";

/// How long each call handle of the suite lives.
const PROOF_LIFE: Duration = Duration::from_secs(30);

/// The subject every call handle of the suite names.
const SUBJECT: &str = "usr_c0f0a0b0c0d0e0f0";

/// The backend planted what the suite asked for.
pub const SETUP: &str = "the backend planted what the suite asked for";
/// An agent workload is refused, and the vault is not asked.
pub const AGENT_REFUSED: &str = "an agent workload is refused and the vault is not asked";
/// A short-lived credential is released to the egress gateway on a tool
/// route, in the header the vault names, with its prefix and the value the
/// vault issued, after one call from the broker to the adapter.
pub const RELEASED: &str = "a short-lived credential is released to the egress gateway";
/// Each tenant's secret is released for it, and its path, asked for under
/// the other tenant, a tenant with nothing planted or another kind of vault,
/// is a secret the vault does not have.
pub const TENANT: &str = "a secret is released only for the tenant and vault it was planted for";
/// A released credential lives no longer than the vault gives it.
pub const LIFE: &str = "a released credential lives no longer than the vault gives it";
/// A reference the vault has no secret for is an outage, `SecretNotFound`.
pub const MISSING: &str = "a reference the vault does not have is an outage";
/// A value that does not end, or ends too late, is refused as
/// non-compliant and is not released.
pub const LONG_LIVED: &str = "a long-lived value is refused";
/// Once the vault no longer lets the adapter read a secret, a model route
/// asking for it gets `SecretNotFound`, and not the lease of its last release.
pub const WITHDRAWN: &str = "access the vault withdrew is refused, and the model lease ends";
/// A vault that does not answer is an outage on a tool route, inside the
/// deadline.
pub const SILENT: &str = "a vault that does not answer is an outage inside the deadline";
/// A stopped vault is an outage on a tool route, `Unavailable` or `Timeout`.
pub const STOPPED: &str = "a stopped vault is an outage on a tool route";
/// A model route continues on the lease of its last release while the
/// vault is silent or stopped.
pub const LEASE: &str = "a model route continues on its lease while the vault is down";
/// Every release answers inside [`VAULT_DEADLINE`] and [`RELEASE_SLACK`].
pub const DEADLINE: &str = "every release answers inside the deadline";

/// The checks [`run`] makes, in the order it makes them. [`LEASE`] is made
/// after [`SILENT`] and again after [`STOPPED`]; [`DEADLINE`] holds for every
/// release of the others.
pub const CHECKS: [&str; 11] = [
    AGENT_REFUSED,
    RELEASED,
    LIFE,
    MISSING,
    TENANT,
    LONG_LIVED,
    WITHDRAWN,
    SILENT,
    STOPPED,
    LEASE,
    DEADLINE,
];

/// A short-lived secret a [`ConformanceBackend`] planted.
#[derive(Debug, Clone)]
pub struct Planted {
    /// Where the broker asks for it. Not of the tenant [`OTHER_TENANT`].
    pub reference: VaultSecretRef,
    /// The header the credential is sent in, lower case.
    pub header_name: String,
    /// The word sent before the credential in the header, or nothing.
    pub header_prefix: String,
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

    /// A secret the vault issues as a short-lived credential. The suite asks
    /// for its path under [`OTHER_TENANT`], under its own tenant's ID in
    /// another case and under another kind of vault too, and the backend
    /// plants nothing there.
    fn short_lived(&mut self) -> Planted;

    /// Whether `header_value`, the header the broker has just released for
    /// `planted` ([`ConformanceBackend::short_lived`] or
    /// [`ConformanceBackend::second_tenant`]), carries the value the vault
    /// issued for that secret at the read just made: `None` if the backend
    /// cannot tell. A backend that can tell for one secret and not the other
    /// answers `None` for the other.
    fn issued(&mut self, planted: &Planted, header_value: &str) -> Option<bool>;

    /// A short-lived secret of a second tenant, in the same kind of vault as
    /// [`ConformanceBackend::short_lived`] and at the same path, with a value
    /// of its own: the shape two tenants' configurations normally have. The
    /// suite asks for the path of [`ConformanceBackend::withdrawable`] under
    /// this tenant too, and the backend plants nothing there.
    fn second_tenant(&mut self) -> Planted;

    /// A secret the vault holds as a value that does not end, or ends later
    /// than [`DEFAULT_MAX_CREDENTIAL_TTL`] from now.
    fn long_lived(&mut self) -> VaultSecretRef;

    /// A reference to a secret the vault does not have, or may not read.
    fn missing(&mut self) -> VaultSecretRef;

    /// A second short-lived secret, not the one of
    /// [`ConformanceBackend::short_lived`], that the adapter may read until
    /// [`ConformanceBackend::withdraw`].
    fn withdrawable(&mut self) -> Planted;

    /// Takes away the adapter's access to the secret of
    /// [`ConformanceBackend::withdrawable`], as the vault's owner would: the
    /// vault goes on running and the other secrets stay readable.
    fn withdraw(&mut self);

    /// Makes the vault stop answering while it still accepts requests.
    fn silence(&mut self);

    /// Stops the vault answering, at once, after
    /// [`ConformanceBackend::silence`]. The suite does not ask it to start
    /// again.
    fn stop(&mut self);
}

/// What [`run`] saw of an adapter that passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// How many releases the suite asked the broker for.
    pub releases: usize,
    /// The longest of them.
    pub slowest: Duration,
    /// Whether the backend confirmed the released value
    /// ([`ConformanceBackend::issued`]).
    pub value_confirmed: bool,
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
            value_confirmed: false,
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
        check_planted(&planted)?;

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

        self.check_released(&planted)?;

        // A model route is not held to the call handle's life, so the
        // credential's own life shows here. Its lease is the one the model
        // route goes on with once the vault is down.
        let model = self.release(
            LIFE,
            CallerRole::EgressGateway,
            RouteKind::ModelProvider,
            &planted.reference,
        )?;
        let ReleaseOutcome::Released {
            credential,
            served_from_model_lease: false,
        } = &model.outcome
        else {
            return Err(unexpected(LIFE, &model));
        };
        let within_life = model.calls == 1
            && credential.expires_at() > model.asked_at
            && credential.expires_at() <= model.answered_at.plus(planted.life);
        if !within_life {
            return Err(unexpected(LIFE, &model));
        }
        // The value of a second read is the vault's too.
        self.confirm_issued(
            RELEASED,
            &planted,
            &credential.format_zeroizing_header_value(),
        )?;

        let missing = self.backend.missing();
        self.expect_outage(MISSING, RouteKind::ToolBackend, &missing, |err| {
            matches!(err, VaultError::SecretNotFound)
        })?;
        let withdrawable = self.backend.withdrawable();
        check_planted(&withdrawable)?;
        if withdrawable.reference.tenant_id() != planted.reference.tenant_id()
            || withdrawable.reference.vault_kind() != planted.reference.vault_kind()
            || withdrawable.reference.secret_path() == planted.reference.secret_path()
        {
            return Err(failed(
                SETUP,
                &"the secret to withdraw is not another path of the planted secret's tenant and kind of vault",
            ));
        }
        self.check_tenant(&planted, withdrawable.reference.secret_path())?;

        let long_lived = self.backend.long_lived();
        self.expect_outage(LONG_LIVED, RouteKind::ToolBackend, &long_lived, |err| {
            matches!(err, VaultError::NonCompliantCredential(_))
        })?;

        self.check_withdrawn(&withdrawable)?;

        self.backend.silence();
        self.expect_outage(SILENT, RouteKind::ToolBackend, &planted.reference, |err| {
            matches!(err, VaultError::Timeout | VaultError::Unavailable)
        })?;
        self.expect_lease(&planted)?;

        self.backend.stop();
        self.expect_outage(STOPPED, RouteKind::ToolBackend, &planted.reference, |err| {
            matches!(err, VaultError::Unavailable | VaultError::Timeout)
        })?;
        self.expect_lease(&planted)
    }

    /// The planted secret on a tool route: released after one call, in its
    /// header, with its prefix, for no longer than the call handle, and with
    /// the value the vault issued where the backend can tell.
    fn check_released(&mut self, planted: &Planted) -> Result<(), Nonconformance> {
        let tool = self.release(
            RELEASED,
            CallerRole::EgressGateway,
            RouteKind::ToolBackend,
            &planted.reference,
        )?;
        let ReleaseOutcome::Released {
            credential,
            served_from_model_lease: false,
        } = &tool.outcome
        else {
            return Err(unexpected(RELEASED, &tool));
        };
        let value = credential.format_zeroizing_header_value();
        let prefixed = planted.header_prefix.is_empty()
            || value
                .strip_prefix(planted.header_prefix.as_str())
                .is_some_and(|rest| rest.starts_with(' '));
        let released = tool.calls == 1
            && credential.header_name() == planted.header_name
            && prefixed
            && credential.expires_at() > tool.asked_at
            && credential.expires_at() <= tool.proof_expires_at;
        if !released {
            return Err(unexpected(RELEASED, &tool));
        }
        self.confirm_issued(RELEASED, planted, &value)
    }

    /// Whether `header_value`, just released for `planted` in `check`,
    /// carries the value the vault issued for it, where the backend can
    /// tell.
    fn confirm_issued(
        &mut self,
        check: &'static str,
        planted: &Planted,
        header_value: &str,
    ) -> Result<(), Nonconformance> {
        match self.backend.issued(planted, header_value) {
            Some(false) => Err(failed(
                check,
                &"the released header does not carry the value the vault issued for the secret",
            )),
            Some(true) => {
                self.report.value_confirmed = true;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// A second tenant's secret, at the planted path, is released for it
    /// with its own value. The path asked for under a tenant with nothing
    /// planted, under either tenant's ID in another case or under another
    /// kind of vault, and the first tenant's other path asked for under the
    /// second tenant, are secrets the vault does not have. The broker binds
    /// each reference to the backend, so it is the adapter that must refuse
    /// them. An adapter that found a secret by its path alone, or that
    /// normalised the tenant, would release one tenant's secret to the
    /// other.
    fn check_tenant(&mut self, planted: &Planted, other_path: &str) -> Result<(), Nonconformance> {
        let second = self.backend.second_tenant();
        check_planted(&second)?;
        let first = &planted.reference;
        let kind = first.vault_kind();
        if second.reference.vault_kind() != kind
            || second.reference.tenant_id() == first.tenant_id()
            || second.reference.secret_path() != first.secret_path()
            || second.reference.secret_path() == other_path
        {
            return Err(failed(
                SETUP,
                &"the second tenant's secret is not of another tenant, at the planted path, in the same kind of vault",
            ));
        }
        let own = self.release(
            TENANT,
            CallerRole::EgressGateway,
            RouteKind::ToolBackend,
            &second.reference,
        )?;
        let ReleaseOutcome::Released {
            credential,
            served_from_model_lease: false,
        } = &own.outcome
        else {
            return Err(unexpected(TENANT, &own));
        };
        let value = credential.format_zeroizing_header_value();
        let prefixed = second.header_prefix.is_empty()
            || value
                .strip_prefix(second.header_prefix.as_str())
                .is_some_and(|rest| rest.starts_with(' '));
        if own.calls != 1 || credential.header_name() != second.header_name || !prefixed {
            return Err(unexpected(TENANT, &own));
        }
        // The second tenant's own value, not the first's from the same path.
        self.confirm_issued(TENANT, &second, &value)?;

        let other_kind = if kind == ExternalVaultKind::CustomExternal {
            ExternalVaultKind::AwsSecretsManager
        } else {
            ExternalVaultKind::CustomExternal
        };
        let first_tenant = first.tenant_id();
        let second_tenant = second.reference.tenant_id();
        let path = first.secret_path();
        let mut foreign = vec![
            (kind, second_tenant.to_owned(), other_path),
            (kind, OTHER_TENANT.to_owned(), path),
            (other_kind, first_tenant.to_owned(), path),
        ];
        // A tenant's ID in another case is another tenant.
        for tenant in [first_tenant, second_tenant] {
            let recased = recase(tenant);
            if recased != tenant {
                foreign.push((kind, recased, path));
            }
        }
        for (kind, tenant, path) in foreign {
            let mut asked =
                VaultSecretRef::new(kind, &tenant, path).map_err(|err| failed(SETUP, &err))?;
            if let Some(bound) = first.bound_backend() {
                asked = asked.with_bound_backend(bound.clone());
            }
            self.expect_outage(TENANT, RouteKind::ToolBackend, &asked, |err| {
                matches!(err, VaultError::SecretNotFound)
            })?;
        }
        Ok(())
    }

    /// A second secret on a model route, before and after the vault
    /// withdraws the adapter's access to it: released, then
    /// `SecretNotFound`, which ends its lease.
    fn check_withdrawn(&mut self, withdrawable: &Planted) -> Result<(), Nonconformance> {
        let before = self.release(
            WITHDRAWN,
            CallerRole::EgressGateway,
            RouteKind::ModelProvider,
            &withdrawable.reference,
        )?;
        let released = before.calls == 1
            && matches!(
                &before.outcome,
                ReleaseOutcome::Released {
                    credential,
                    served_from_model_lease: false,
                } if credential.header_name() == withdrawable.header_name
            );
        if !released {
            return Err(unexpected(WITHDRAWN, &before));
        }
        self.backend.withdraw();
        self.expect_outage(
            WITHDRAWN,
            RouteKind::ModelProvider,
            &withdrawable.reference,
            |err| matches!(err, VaultError::SecretNotFound),
        )
    }

    /// The planted secret on a model route while the vault is down: the
    /// credential of its last release, on its lease, asking the vault once.
    fn expect_lease(&mut self, planted: &Planted) -> Result<(), Nonconformance> {
        let leased = self.release(
            LEASE,
            CallerRole::EgressGateway,
            RouteKind::ModelProvider,
            &planted.reference,
        )?;
        let on_lease = leased.calls == 1
            && matches!(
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

/// `tenant` with the case of its letters changed: another tenant, if it
/// has letters.
fn recase(tenant: &str) -> String {
    tenant
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

/// A planted secret the suite can use: of a tenant other than
/// [`OTHER_TENANT`], with a life in `(0, DEFAULT_MAX_CREDENTIAL_TTL]`.
fn check_planted(planted: &Planted) -> Result<(), Nonconformance> {
    if planted.life.is_zero() || planted.life > DEFAULT_MAX_CREDENTIAL_TTL {
        return Err(failed(
            SETUP,
            &format!(
                "a short-lived secret's life is {:?}, not in (0, {DEFAULT_MAX_CREDENTIAL_TTL:?}]",
                planted.life
            ),
        ));
    }
    if planted.reference.tenant_id() == OTHER_TENANT {
        return Err(failed(
            SETUP,
            &format!("a secret was planted for the tenant {OTHER_TENANT}"),
        ));
    }
    Ok(())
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

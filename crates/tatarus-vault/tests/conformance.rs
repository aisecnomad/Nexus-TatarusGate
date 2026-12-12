//! The broker conformance suite against the in-memory vault (`IDN-113`),
//! and against adapters that each break one rule, which it must catch.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::UnixMillis;
use tatarus_vault::conformance::{
    self, AGENT_REFUSED, CHECKS, ConformanceBackend, DEADLINE, LEASE, LIFE, LONG_LIVED, MISSING,
    Planted, RELEASED, SILENT, STOPPED, TENANT, WITHDRAWN,
};
use tatarus_vault::{
    CredentialKind, DEFAULT_MAX_CREDENTIAL_TTL, ExternalVaultKind, ExternalVaultPort,
    InMemoryExternalVault, RawVaultReply, StoredVaultSecret, VaultError, VaultSecretRef,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const LIFE_GIVEN: Duration = Duration::from_secs(120);
const TENANT_A: &str = "tenant-a";
/// The second tenant, whose secret is at the same path as tenant A's.
const TENANT_B: &str = "tenant-b";
/// The path of the short-lived secret, for each tenant.
const BILLING: &str = "billing/api-key";
/// The value the vault holds for the short-lived secret of tenant A, and
/// for tenant B's at the same path.
const VALUE: &str = "conformance-secret-0001";
const VALUE_B: &str = "conformance-secret-0003";
/// How many releases a run asks the broker for, and how many of them call
/// the vault: the agent's is refused before.
const RELEASES: usize = 17;
const CALLS: usize = 16;

type Answer = Result<RawVaultReply, VaultError>;
/// What an adapter does to the vault's answer.
type Alter = fn(Answer) -> Answer;

fn reference(path: &str) -> VaultSecretRef {
    VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, TENANT_A, path).unwrap()
}

fn of(tenant: &str, path: &str) -> VaultSecretRef {
    VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, tenant, path).unwrap()
}

fn stored(value: &str, life: Duration) -> StoredVaultSecret {
    StoredVaultSecret {
        header_name: "authorization".to_owned(),
        header_prefix: "Bearer".to_owned(),
        secret: value.to_owned(),
        kind: CredentialKind::ShortLivedAccessToken,
        expires_at: T0.plus(life),
    }
}

/// The in-memory vault behind an adapter that asks for `ask(reference)`
/// and passes the answer through `alter`. The faithful adapter changes
/// neither.
struct Altered {
    vault: InMemoryExternalVault,
    ask: fn(&VaultSecretRef) -> VaultSecretRef,
    alter: Alter,
    /// What the adapter does to the answer of one call, counted from one.
    on_call: Option<(usize, Alter)>,
    /// The secret whose access the vault took away, and what the adapter
    /// answers for it.
    withdrawn: Option<(VaultSecretRef, VaultError)>,
    /// Once the vault is silent: how long the adapter waits for it, and
    /// what it answers then.
    silent: Option<(Duration, VaultError)>,
    /// Calls the broker made.
    calls: usize,
}

impl ExternalVaultPort for Altered {
    fn fetch_short_lived_credential(
        &mut self,
        secret_ref: &VaultSecretRef,
        deadline: Duration,
    ) -> Answer {
        self.calls = self.calls.saturating_add(1);
        if let Some((wait, answer)) = &self.silent {
            std::thread::sleep(*wait);
            return Err(answer.clone());
        }
        let asked = (self.ask)(secret_ref);
        if let Some((withdrawn, answer)) = &self.withdrawn
            && withdrawn == &asked
        {
            return (self.alter)(Err(answer.clone()));
        }
        let answer = (self.alter)(self.vault.fetch_short_lived_credential(&asked, deadline));
        match self.on_call {
            Some((call, alter)) if call == self.calls => alter(answer),
            Some(_) | None => answer,
        }
    }
}

struct Backend {
    port: Altered,
    /// What the adapter answers for a secret whose access was withdrawn.
    withdrawn_answer: VaultError,
    /// How long it waits for a silent vault, and what it answers then.
    silent_wait: Duration,
    silent_answer: VaultError,
}

impl Backend {
    fn faithful() -> Self {
        Self {
            port: Altered {
                vault: InMemoryExternalVault::new(),
                ask: Clone::clone,
                alter: |answer| answer,
                on_call: None,
                withdrawn: None,
                silent: None,
                calls: 0,
            },
            withdrawn_answer: VaultError::SecretNotFound,
            silent_wait: tatarus_vault::VAULT_DEADLINE,
            silent_answer: VaultError::Timeout,
        }
    }

    fn altered(alter: Alter) -> Self {
        let mut backend = Self::faithful();
        backend.port.alter = alter;
        backend
    }

    fn asking(ask: fn(&VaultSecretRef) -> VaultSecretRef) -> Self {
        let mut backend = Self::faithful();
        backend.port.ask = ask;
        backend
    }
}

impl ConformanceBackend for Backend {
    type Port = Altered;

    fn port(&mut self) -> &mut Altered {
        &mut self.port
    }

    fn now(&self) -> UnixMillis {
        T0
    }

    fn short_lived(&mut self) -> Planted {
        let reference = reference(BILLING);
        self.port
            .vault
            .insert(reference.clone(), stored(VALUE, LIFE_GIVEN));
        Planted {
            reference,
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            life: LIFE_GIVEN,
        }
    }

    fn issued(&mut self, planted: &Planted, header_value: &str) -> Option<bool> {
        let value = if planted.reference.tenant_id() == TENANT_B {
            VALUE_B
        } else {
            VALUE
        };
        Some(header_value == format!("Bearer {value}"))
    }

    fn second_tenant(&mut self) -> Planted {
        let reference = of(TENANT_B, BILLING);
        self.port
            .vault
            .insert(reference.clone(), stored(VALUE_B, LIFE_GIVEN));
        Planted {
            reference,
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            life: LIFE_GIVEN,
        }
    }

    fn long_lived(&mut self) -> VaultSecretRef {
        let reference = reference("billing/static-key");
        self.port.vault.insert(
            reference.clone(),
            stored("conformance-static-0001", Duration::from_secs(3_600)),
        );
        reference
    }

    fn missing(&mut self) -> VaultSecretRef {
        reference("billing/no-such-key")
    }

    fn withdrawable(&mut self) -> Planted {
        let reference = reference("reports/api-key");
        self.port.vault.insert(
            reference.clone(),
            stored("conformance-secret-0002", LIFE_GIVEN),
        );
        Planted {
            reference,
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            life: LIFE_GIVEN,
        }
    }

    fn withdraw(&mut self) {
        self.port.withdrawn = Some((reference("reports/api-key"), self.withdrawn_answer.clone()));
    }

    fn silence(&mut self) {
        self.port.silent = Some((self.silent_wait, self.silent_answer.clone()));
    }

    fn stop(&mut self) {
        self.port.silent = None;
        self.port.vault.forced_error = Some(VaultError::Unavailable);
    }
}

fn failed_check(mut backend: Backend) -> &'static str {
    conformance::run(&mut backend).unwrap_err().check
}

#[test]
fn the_in_memory_vault_conforms() {
    let mut backend = Backend::faithful();
    let report = conformance::run(&mut backend).unwrap();
    assert_eq!(report.releases, RELEASES);
    assert_eq!(backend.port.calls, CALLS);
    assert!(report.value_confirmed);
    // The silent vault was waited for until the deadline.
    assert!(report.slowest >= tatarus_vault::VAULT_DEADLINE);
    assert_eq!(CHECKS.len(), 11);
}

#[test]
fn a_vault_that_answers_in_150_ms_conforms() {
    // Slow, and inside the deadline: every call that reached the vault took
    // 150 ms more, and the run passed.
    let mut backend = Backend::altered(|answer| {
        std::thread::sleep(Duration::from_millis(150));
        answer
    });
    let report = conformance::run(&mut backend).unwrap();
    assert_eq!(report.releases, RELEASES);
    assert_eq!(backend.port.calls, CALLS);
}

#[test]
fn an_adapter_that_ignores_the_tenant_fails() {
    // It finds a secret by its path alone, so another tenant's call gets
    // tenant A's credential.
    let backend = Backend::asking(|asked| of(TENANT_A, asked.secret_path()));
    assert_eq!(failed_check(backend), TENANT);
}

#[test]
fn an_adapter_that_finds_a_known_tenants_secret_by_its_path_fails() {
    // It refuses a tenant it holds nothing for, and once it knows the tenant
    // finds the first secret at the path: tenant B's call for the path both
    // tenants have gets tenant A's credential.
    let backend = Backend::asking(|asked| {
        if ![TENANT_A, TENANT_B].contains(&asked.tenant_id()) {
            return asked.clone();
        }
        of(TENANT_A, asked.secret_path())
    });
    // Tenant B's own release carries tenant A's value.
    let failure = conformance::run(&mut { backend }).unwrap_err();
    assert_eq!(failure.check, TENANT);
    assert!(failure.found.contains("value"), "{failure}");
}

#[test]
fn an_adapter_that_normalises_the_case_of_the_tenant_fails() {
    // It lower-cases the tenant's ID before it looks the secret up, so
    // `TENANT-A` gets tenant A's credential.
    let backend =
        Backend::asking(|asked| of(&asked.tenant_id().to_ascii_lowercase(), asked.secret_path()));
    let failure = conformance::run(&mut { backend }).unwrap_err();
    assert_eq!(failure.check, TENANT);
    assert!(failure.found.starts_with("Released"), "{failure}");
}

#[test]
fn an_adapter_that_swaps_two_tenants_fails() {
    // It maps each tenant to the other, so each gets the other's value at
    // the path they share: caught at the first release, with both planted.
    let mut backend = Backend::asking(|asked| {
        let owner = match asked.tenant_id() {
            TENANT_A => TENANT_B,
            TENANT_B => TENANT_A,
            other => other,
        };
        of(owner, asked.secret_path())
    });
    backend.second_tenant();
    let failure = conformance::run(&mut backend).unwrap_err();
    assert_eq!(failure.check, RELEASED);
    assert!(failure.found.contains("value"), "{failure}");
}

#[test]
fn an_adapter_that_releases_another_value_on_a_model_route_fails() {
    // The second call is the model route's: a cache of the adapter's own,
    // or another secret, in place of what the vault issues.
    let mut backend = Backend::faithful();
    backend.port.on_call = Some((2, |answer| {
        answer.map(|mut reply| {
            reply.secret = "conformance-secret-9999".to_owned();
            reply
        })
    }));
    let failure = conformance::run(&mut backend).unwrap_err();
    assert_eq!(failure.check, RELEASED);
    assert!(failure.found.contains("value"), "{failure}");
}

#[test]
fn an_adapter_that_reports_a_silent_vault_as_a_missing_secret_fails() {
    // The model route would then lose its lease while the vault is down
    // (`DEP-122`).
    let mut backend = Backend::faithful();
    backend.silent_answer = VaultError::SecretNotFound;
    assert_eq!(failed_check(backend), SILENT);
}

#[test]
fn an_adapter_that_ignores_the_kind_of_vault_fails() {
    let backend = Backend::asking(|asked| {
        VaultSecretRef::new(
            ExternalVaultKind::HashiCorpVault,
            asked.tenant_id(),
            asked.secret_path(),
        )
        .unwrap()
    });
    assert_eq!(failed_check(backend), TENANT);
}

#[test]
fn an_adapter_that_releases_another_value_fails() {
    let backend = Backend::altered(|answer| {
        answer.map(|mut reply| {
            reply.secret = "conformance-secret-9999".to_owned();
            reply
        })
    });
    assert_eq!(failed_check(backend), RELEASED);
}

#[test]
fn an_adapter_that_drops_the_prefix_fails() {
    let backend = Backend::altered(|answer| {
        answer.map(|mut reply| {
            reply.header_prefix = String::new();
            reply
        })
    });
    assert_eq!(failed_check(backend), RELEASED);
}

#[test]
fn an_adapter_that_reports_a_withdrawal_as_an_outage_fails() {
    // A refusal read as an outage lets the model route's lease go on after
    // the vault took the access away (`DEP-122`).
    let mut backend = Backend::faithful();
    backend.withdrawn_answer = VaultError::Unavailable;
    assert_eq!(failed_check(backend), WITHDRAWN);
}

#[test]
fn an_adapter_that_waits_for_a_silent_vault_past_the_deadline_fails() {
    let mut backend = Backend::faithful();
    backend.silent_wait = Duration::from_millis(400);
    assert_eq!(failed_check(backend), DEADLINE);
}

#[test]
fn an_adapter_that_reports_a_stopped_vault_as_a_missing_secret_fails() {
    // The model route would then lose its lease (`DEP-122`).
    let backend = Backend::altered(|answer| match answer {
        Err(VaultError::Unavailable) => Err(VaultError::SecretNotFound),
        other => other,
    });
    assert_eq!(failed_check(backend), STOPPED);
}

#[test]
fn an_adapter_that_lengthens_a_life_fails() {
    let backend = Backend::altered(|answer| {
        answer.map(|mut reply| {
            reply.expires_at = reply.expires_at.plus(Duration::from_secs(1));
            reply
        })
    });
    assert_eq!(failed_check(backend), LIFE);
}

#[test]
fn an_adapter_that_shortens_a_long_lived_value_to_pass_it_fails() {
    let backend = Backend::altered(|answer| {
        answer.map(|mut reply| {
            if reply.expires_at > T0.plus(DEFAULT_MAX_CREDENTIAL_TTL) {
                reply.expires_at = T0.plus(Duration::from_secs(60));
            }
            reply
        })
    });
    assert_eq!(failed_check(backend), LONG_LIVED);
}

#[test]
fn an_adapter_that_reports_a_missing_secret_as_an_outage_fails() {
    let backend = Backend::altered(|answer| match answer {
        Err(VaultError::SecretNotFound) => Err(VaultError::Unavailable),
        other => other,
    });
    assert_eq!(failed_check(backend), MISSING);
}

#[test]
fn an_adapter_that_changes_the_header_fails() {
    let backend = Backend::altered(|answer| {
        answer.map(|mut reply| {
            reply.header_name = "x-api-key".to_owned();
            reply
        })
    });
    assert_eq!(failed_check(backend), RELEASED);
}

#[test]
fn an_adapter_that_keeps_the_caller_waiting_past_the_deadline_fails() {
    let backend = Backend::altered(|answer| {
        std::thread::sleep(Duration::from_millis(400));
        answer
    });
    assert_eq!(failed_check(backend), DEADLINE);
}

#[test]
fn an_adapter_that_keeps_serving_a_stopped_vaults_secret_fails() {
    // A cache in the adapter that outlives the vault: once stopped, it still
    // answers with a credential, so the tool route is not an outage.
    let backend = Backend::altered(|answer| match answer {
        Err(VaultError::Unavailable) => Ok(RawVaultReply {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: VALUE.to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(LIFE_GIVEN),
            elapsed: Duration::ZERO,
        }),
        other => other,
    });
    assert_eq!(failed_check(backend), STOPPED);
}

#[test]
fn every_check_is_named_once() {
    let mut names = CHECKS.to_vec();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), CHECKS.len());
    for check in [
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
    ] {
        assert!(CHECKS.contains(&check));
    }
}

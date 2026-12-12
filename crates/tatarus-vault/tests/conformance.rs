//! The broker conformance suite against the in-memory vault (`IDN-113`),
//! and against adapters that each break one rule, which it must catch.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::UnixMillis;
use tatarus_vault::conformance::{
    self, AGENT_REFUSED, CHECKS, ConformanceBackend, DEADLINE, LEASE, LIFE, LONG_LIVED, MISSING,
    Planted, RELEASED, STOPPED,
};
use tatarus_vault::{
    CredentialKind, DEFAULT_MAX_CREDENTIAL_TTL, ExternalVaultKind, ExternalVaultPort,
    InMemoryExternalVault, RawVaultReply, StoredVaultSecret, VaultError, VaultSecretRef,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const LIFE_GIVEN: Duration = Duration::from_secs(120);

type Answer = Result<RawVaultReply, VaultError>;

fn reference(path: &str) -> VaultSecretRef {
    VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "tenant-a", path).unwrap()
}

fn stored(life: Duration) -> StoredVaultSecret {
    StoredVaultSecret {
        header_name: "authorization".to_owned(),
        header_prefix: "Bearer".to_owned(),
        secret: "conformance-secret-0001".to_owned(),
        kind: CredentialKind::ShortLivedAccessToken,
        expires_at: T0.plus(life),
    }
}

/// The in-memory vault, with its answers passed through `alter`.
struct Altered {
    vault: InMemoryExternalVault,
    alter: fn(Answer) -> Answer,
}

impl ExternalVaultPort for Altered {
    fn fetch_short_lived_credential(
        &mut self,
        secret_ref: &VaultSecretRef,
        deadline: Duration,
    ) -> Answer {
        (self.alter)(
            self.vault
                .fetch_short_lived_credential(secret_ref, deadline),
        )
    }
}

struct Backend {
    port: Altered,
}

impl Backend {
    fn altered(alter: fn(Answer) -> Answer) -> Self {
        Self {
            port: Altered {
                vault: InMemoryExternalVault::new(),
                alter,
            },
        }
    }

    fn faithful() -> Self {
        Self::altered(|answer| answer)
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
        let reference = reference("billing/api-key");
        self.port
            .vault
            .insert(reference.clone(), stored(LIFE_GIVEN));
        Planted {
            reference,
            header_name: "authorization".to_owned(),
            life: LIFE_GIVEN,
        }
    }

    fn long_lived(&mut self) -> VaultSecretRef {
        let reference = reference("billing/static-key");
        self.port
            .vault
            .insert(reference.clone(), stored(Duration::from_secs(3_600)));
        reference
    }

    fn missing(&mut self) -> VaultSecretRef {
        reference("billing/no-such-key")
    }

    fn stop(&mut self) {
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
    // Seven releases: the agent's is refused before the vault is asked.
    assert_eq!(report.releases, 7);
    assert_eq!(backend.port.vault.fetch_count, 6);
    assert_eq!(CHECKS.len(), 8);
}

#[test]
fn a_vault_that_answers_just_inside_the_deadline_conforms() {
    let mut backend = Backend::altered(|answer| {
        std::thread::sleep(Duration::from_millis(150));
        answer
    });
    let report = conformance::run(&mut backend).unwrap();
    assert!(report.slowest >= Duration::from_millis(150));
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
            secret: "conformance-secret-0001".to_owned(),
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
        LONG_LIVED,
        STOPPED,
        LEASE,
        DEADLINE,
    ] {
        assert!(CHECKS.contains(&check));
    }
}

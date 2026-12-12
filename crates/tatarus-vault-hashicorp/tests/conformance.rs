//! The broker conformance suite against the adapter and a scripted Vault
//! (`IDN-113`, `IDN-114`), as Vault 1.18.5 answers and as OpenBao 2.7.3
//! does, without `mount_type`. The same suite against a real server is in
//! `tests/live_vault.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{
    FakeVault, GLOBEX, GLOBEX_PATH, Script, Stored, T0, TENANT, VAULT_PATH, World, billing, globex,
    globex_reference, reference, spec,
};
use tatarus_core::UnixMillis;
use tatarus_vault::conformance::{self, ConformanceBackend, DEADLINE, Planted};
use tatarus_vault::{ExternalVaultKind, VaultSecretRef};
use tatarus_vault_hashicorp::HashiCorpVault;

/// A key value mount with `leased_passthrough`: it answers with a lease,
/// and the value outlives it.
const PASSTHROUGH: &str = "lkv/finance/api";
/// A path of the database engine where no role is.
const NO_ROLE: &str = "database/creds/nothing";
/// A second role of the database engine, whose access is withdrawn.
const REPORTS: &str = "database/creds/reports";
/// How many times a run is made when the only failures are timeouts: a
/// busy machine can miss 250 ms, as in `tests/vault.rs`.
const ATTEMPTS: usize = 3;

fn named(reference: &str) -> VaultSecretRef {
    VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, TENANT, reference).unwrap()
}

/// The adapter and the stand-in, which holds the billing credential: a
/// password from the database engine under a lease of four minutes, and a
/// second tenant's from another role, under the same reference.
struct Scripted {
    adapter: HashiCorpVault,
    vault: FakeVault,
    // Dropped last: its runtime serves the stand-in.
    _world: World,
}

impl Scripted {
    fn start(openbao: bool) -> Self {
        let world = World::new();
        let vault = FakeVault::start(&world);
        if openbao {
            vault.as_openbao();
        }
        vault.mount("lkv/", "kv");
        vault.store(
            PASSTHROUGH,
            Stored::Passthrough {
                lease_seconds: 120,
                value: "A1a-stored-value".to_owned(),
            },
        );
        vault.store(REPORTS, Stored::Leased { lease_seconds: 240 });
        vault.store(GLOBEX_PATH, Stored::Leased { lease_seconds: 240 });
        // The passthrough mount is configured as the database engine's, as a
        // mistake would.
        let mut adapter = world.vault_at(
            vault.address,
            vec![
                billing(),
                spec("finance/passthrough", PASSTHROUGH),
                spec("finance/missing", NO_ROLE),
                spec("finance/reports", REPORTS),
                globex(),
            ],
        );
        adapter.probe(Duration::from_secs(5)).unwrap();
        Self {
            adapter,
            vault,
            _world: world,
        }
    }
}

impl ConformanceBackend for Scripted {
    type Port = HashiCorpVault;

    fn port(&mut self) -> &mut HashiCorpVault {
        &mut self.adapter
    }

    fn now(&self) -> UnixMillis {
        T0
    }

    fn short_lived(&mut self) -> Planted {
        Planted {
            reference: reference(),
            header_name: "x-api-key".to_owned(),
            header_prefix: String::new(),
            life: Duration::from_secs(240),
        }
    }

    /// The credentials have no prefix: the header is the password the
    /// stand-in issued last from the role of the tenant asked for.
    fn issued(&mut self, planted: &Planted, header_value: &str) -> Option<bool> {
        let role = if planted.reference.tenant_id() == GLOBEX {
            GLOBEX_PATH
        } else {
            VAULT_PATH
        };
        Some(
            self.vault
                .issued_at(role)
                .is_some_and(|issued| issued == header_value),
        )
    }

    fn second_tenant(&mut self) -> Planted {
        Planted {
            reference: globex_reference(),
            header_name: "x-api-key".to_owned(),
            header_prefix: String::new(),
            life: Duration::from_secs(240),
        }
    }

    fn long_lived(&mut self) -> VaultSecretRef {
        named("finance/passthrough")
    }

    fn missing(&mut self) -> VaultSecretRef {
        named("finance/missing")
    }

    fn withdrawable(&mut self) -> Planted {
        Planted {
            reference: named("finance/reports"),
            header_name: "x-api-key".to_owned(),
            header_prefix: String::new(),
            life: Duration::from_secs(240),
        }
    }

    /// The token's policy no longer allows the reports role: Vault answers
    /// `403`, and so it does with the token of a new login.
    fn withdraw(&mut self) {
        self.vault.deny(REPORTS);
    }

    /// Every read waits half a minute. A question about a mount is still
    /// answered: the token the withdrawal's login brought asks one about the
    /// billing credential's path before its first read of it.
    fn silence(&mut self) {
        self.vault.hold(Script::Silence(Duration::from_secs(30)));
    }

    /// Seals it: every login and every read is answered `503`, as a sealed
    /// Vault answers.
    fn stop(&mut self) {
        self.vault.login_status(Some(503));
        self.vault
            .hold(Script::status(503, r#"{"errors":["Vault is sealed"]}"#));
    }
}

fn conforms(openbao: bool) {
    for attempt in 1..=ATTEMPTS {
        let mut backend = Scripted::start(openbao);
        let report = match conformance::run(&mut backend) {
            Ok(report) => report,
            Err(failure)
                if attempt < ATTEMPTS
                    && (failure.check == DEADLINE || failure.found.contains("Timeout")) =>
            {
                continue;
            }
            Err(failure) => panic!("{failure}"),
        };
        assert_eq!(report.releases, 17);
        assert!(report.value_confirmed);
        // Four credentials were issued, one for each release that got one
        // from the vault: the long-lived value was refused from what is
        // mounted at its path and never read, a reference asked for under a
        // tenant that has it not, or in another case, was not configured
        // and never read, and the silent vault issued nothing for the reads
        // it held.
        assert_eq!(backend.vault.issued().len(), 4);
        let passthrough = format!("/v1/{PASSTHROUGH}");
        assert!(
            backend
                .vault
                .secret_reads()
                .iter()
                .all(|seen| seen.path != passthrough)
        );
        // The first login, and the one the `403` on the withdrawn role
        // forced before the adapter took it as the policy's answer.
        assert_eq!(backend.vault.logins(), 2);
        return;
    }
}

#[test]
fn the_adapter_conforms_against_a_scripted_vault() {
    conforms(false);
}

#[test]
fn the_adapter_conforms_against_a_scripted_openbao() {
    conforms(true);
}

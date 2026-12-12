//! The broker conformance suite against the adapter and a scripted Vault
//! (`IDN-113`, `IDN-114`), as Vault 1.18.5 answers and as OpenBao 2.7.3
//! does, without `mount_type`. The same suite against a real server is in
//! `tests/live_vault.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{FakeVault, Script, Stored, T0, TENANT, World, billing, reference, spec};
use tatarus_core::UnixMillis;
use tatarus_vault::conformance::{self, ConformanceBackend, Planted};
use tatarus_vault::{ExternalVaultKind, VaultSecretRef};
use tatarus_vault_hashicorp::HashiCorpVault;

/// A key value mount with `leased_passthrough`: it answers with a lease,
/// and the value outlives it.
const PASSTHROUGH: &str = "lkv/finance/api";
/// A path of the database engine where no role is.
const NO_ROLE: &str = "database/creds/nothing";

fn named(reference: &str) -> VaultSecretRef {
    VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, TENANT, reference).unwrap()
}

/// The adapter and the stand-in, which holds the billing credential: a
/// password from the database engine under a lease of four minutes.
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
        // Both are configured as the database engine's, as a mistake would.
        let mut adapter = world.vault_at(
            vault.address,
            vec![
                billing(),
                spec("finance/passthrough", PASSTHROUGH),
                spec("finance/missing", NO_ROLE),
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
            life: Duration::from_secs(240),
        }
    }

    fn long_lived(&mut self) -> VaultSecretRef {
        named("finance/passthrough")
    }

    fn missing(&mut self) -> VaultSecretRef {
        named("finance/missing")
    }

    /// Seals it: every login and read is answered `503`, as a sealed Vault
    /// answers.
    fn stop(&mut self) {
        self.vault.login_status(Some(503));
        self.vault
            .hold(Script::status(503, r#"{"errors":["Vault is sealed"]}"#));
    }
}

fn conforms(openbao: bool) {
    let mut backend = Scripted::start(openbao);
    let report = conformance::run(&mut backend).unwrap();
    assert_eq!(report.releases, 7);
    // Two credentials were issued, one for each release that got one; the
    // long-lived value was refused from what is mounted at its path, and
    // never read.
    assert_eq!(backend.vault.issued().len(), 2);
    let passthrough = format!("/v1/{PASSTHROUGH}");
    assert!(
        backend
            .vault
            .secret_reads()
            .iter()
            .all(|seen| seen.path != passthrough)
    );
    assert_eq!(backend.vault.logins(), 1);
}

#[test]
fn the_adapter_conforms_against_a_scripted_vault() {
    conforms(false);
}

#[test]
fn the_adapter_conforms_against_a_scripted_openbao() {
    conforms(true);
}

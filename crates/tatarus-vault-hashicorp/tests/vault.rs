//! The adapter against a stand-in Vault: what is released, what is
//! refused, what each failure is, the logins, and the deadline.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use common::{
    FakeVault, GLOBEX, GLOBEX_PATH, MOUNTS, REFERENCE, Script, Stored, T0, TENANT, VAULT_PATH,
    World, billing, gateway, globex, globex_reference, reference, spec, spiffe,
};
use http::Method;
use tatarus_core::{BackendName, Subject, TrustDomain};
use tatarus_devpki::DevCa;
use tatarus_net::ExpectedServer;
use tatarus_vault::{
    CallerRole, CredentialError, CredentialKind, CredentialReleaseRequest, DelegationTokenProof,
    ExternalVaultKind, ExternalVaultPort, RawVaultReply, ReleaseOutcome, ReleaseProof, RouteKind,
    VAULT_DEADLINE, VaultBroker, VaultError, VaultSecretRef,
};
use tatarus_vault_hashicorp::{ConfigError, HashiCorpError, HashiCorpVault};

const PROBE: Duration = Duration::from_secs(5);

fn fetch(vault: &mut HashiCorpVault) -> Result<RawVaultReply, VaultError> {
    vault.fetch_short_lived_credential(&reference(), VAULT_DEADLINE)
}

/// [`fetch`], asked again after a timeout, a few times. The tests that use
/// it are about what an answer means, and a busy machine can miss 250 ms.
/// A test about the deadline itself does not use it.
fn settled(vault: &mut HashiCorpVault) -> Result<RawVaultReply, VaultError> {
    settled_ref(vault, &reference())
}

/// [`settled`], for another reference.
fn settled_ref(
    vault: &mut HashiCorpVault,
    secret_ref: &VaultSecretRef,
) -> Result<RawVaultReply, VaultError> {
    let mut last = Err(VaultError::Timeout);
    for _ in 0..8 {
        last = vault.fetch_short_lived_credential(secret_ref, VAULT_DEADLINE);
        if !matches!(last, Err(VaultError::Timeout)) {
            break;
        }
    }
    last
}

/// What a read that is refused says, for an assertion.
fn refusal(outcome: Result<RawVaultReply, VaultError>) -> VaultError {
    match outcome {
        Ok(reply) => panic!("released: {reply:?}"),
        Err(error) => error,
    }
}

/// A HashiCorp Vault reference of the test tenant.
fn named(reference: &str) -> VaultSecretRef {
    VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, TENANT, reference).unwrap()
}

/// Waits until the stand-in has received `logins` logins.
fn wait_for_logins(fake: &FakeVault, logins: usize) {
    let waited = Instant::now();
    while fake.logins() < logins {
        assert!(waited.elapsed() < Duration::from_secs(5), "no login");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Sleeps until `elapsed` after `start`.
fn sleep_until(start: Instant, elapsed: Duration) {
    std::thread::sleep(elapsed.saturating_sub(start.elapsed()));
}

const FORBIDDEN: VaultError =
    VaultError::NonCompliantCredential(CredentialError::ForbiddenCredentialKind);
const UNUSABLE: VaultError =
    VaultError::NonCompliantCredential(CredentialError::InvalidSecretValue);

#[test]
fn a_leased_secret_is_released_with_its_lease_as_its_life() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();

    let reply = settled(&mut vault).unwrap();
    assert_eq!(reply.header_name, "x-api-key");
    assert_eq!(reply.header_prefix, "");
    assert_eq!(reply.kind, CredentialKind::ShortLivedApiKey);
    assert!(reply.secret == fake.issued().last().unwrap().as_str());
    // The lease of the stand-in's database role, counted from when the read
    // was asked. The token lives five minutes, longer than the lease.
    assert_eq!(reply.expires_at, T0.plus(Duration::from_secs(240)));
    assert!(reply.elapsed <= VAULT_DEADLINE, "{:?}", reply.elapsed);
    // The secret is not printed.
    assert!(!format!("{reply:?}").contains(&reply.secret));

    // A new lease and a new value at each read, with the same token.
    let again = settled(&mut vault).unwrap();
    assert!(again.secret != reply.secret);
    let seen = fake.seen();
    let login = &seen[0];
    assert_eq!(login.method, Method::POST);
    assert_eq!(login.path, "/v1/auth/cert/login");
    assert_eq!(login.body, br#"{"name":"tatarus"}"#);
    assert_eq!(login.caller, gateway());
    assert_eq!(login.tokens, 0);
    // Before the first read with the token, one question about the mount.
    let mount = &seen[1];
    assert_eq!(mount.method, Method::GET);
    assert_eq!(mount.path, format!("{MOUNTS}{VAULT_PATH}"));
    assert!(mount.token.as_deref() == Some("hvs.CAESIstandin0000"));
    assert_eq!(fake.mount_checks(), 1);
    let reads = fake.secret_reads();
    assert_eq!(reads.len(), 2);
    for read in reads {
        assert_eq!(read.path, format!("/v1/{VAULT_PATH}"));
        assert_eq!(read.tokens, 1);
        assert!(read.token.as_deref() == Some("hvs.CAESIstandin0000"));
        assert!(read.body.is_empty());
    }
    assert_eq!(fake.logins(), 1);
    // Nothing secret in the adapter's own description.
    let printed = format!("{vault:?}");
    assert!(!printed.contains("hvs."));
    assert!(!printed.contains(&reply.secret));
}

#[test]
fn the_first_read_logs_in_when_no_probe_did() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    settled(&mut vault).unwrap();
    assert_eq!(fake.logins(), 1);
    assert_eq!(fake.reads(), 1);
}

#[test]
fn a_reference_that_is_not_configured_is_not_asked_about() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.store(GLOBEX_PATH, Stored::Leased { lease_seconds: 240 });
    // Two tenants, each with a credential of its own under the same
    // reference.
    let mut vault = world.vault_at(fake.address, vec![billing(), globex()]);
    vault.probe(PROBE).unwrap();
    for other in [
        // A reference neither tenant has, under each.
        named("billing/other"),
        VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, GLOBEX, "billing/other").unwrap(),
        // The reference under a tenant that has nothing configured, and
        // under each tenant's ID in another case.
        VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "initech", REFERENCE).unwrap(),
        VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "Acme", REFERENCE).unwrap(),
        VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "GLOBEX", REFERENCE).unwrap(),
        // The right tenant and path, in another kind of vault.
        VaultSecretRef::new(ExternalVaultKind::AwsSecretsManager, TENANT, REFERENCE).unwrap(),
        VaultSecretRef::new(ExternalVaultKind::CustomExternal, TENANT, REFERENCE).unwrap(),
    ] {
        assert_eq!(
            refusal(vault.fetch_short_lived_credential(&other, VAULT_DEADLINE)),
            VaultError::SecretNotFound,
            "{other:?}"
        );
    }
    assert_eq!(fake.reads(), 0);
    assert_eq!(fake.mount_checks(), 0);

    // Each tenant's own reference is read, from its own path.
    settled(&mut vault).unwrap();
    settled_ref(&mut vault, &globex_reference()).unwrap();
    let mut reads: Vec<String> = fake
        .secret_reads()
        .into_iter()
        .map(|seen| seen.path)
        .collect();
    reads.dedup();
    assert_eq!(
        reads,
        [format!("/v1/{VAULT_PATH}"), format!("/v1/{GLOBEX_PATH}")]
    );
}

#[test]
fn a_value_vault_stores_is_never_released_as_a_short_lived_one() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    for body in [
        // Key value version 1, with a `ttl` and without: a cache hint, and
        // no lease.
        r#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":60,"data":{"password":"A1a-stored-value","ttl":"60s"},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"kv"}"#,
        r#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":2764800,"data":{"password":"A1a-stored-value"},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"kv"}"#,
        // Key value version 2.
        r#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":{"data":{"password":"A1a-stored-value"},"metadata":{"version":1}},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"kv"}"#,
        // Key value version 1 with `leased_passthrough`: a lease, from the
        // key value engine. The mount was asked about with the token and
        // said `database`: Vault names the engine that answered.
        r#"{"request_id":"r","lease_id":"database/creds/billing/Wq3b","renewable":true,"lease_duration":120,"data":{"password":"A1a-stored-value","ttl":"2m"},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"kv"}"#,
        // A reply that holds a Vault token, or a response-wrapping token.
        r#"{"request_id":"r","lease_id":"x/1","renewable":true,"lease_duration":60,"data":{"password":"A1a-stored-value"},"wrap_info":null,"warnings":null,"auth":{"client_token":"hvs.other","lease_duration":60},"mount_type":""}"#,
        r#"{"request_id":"r","lease_id":"x/1","renewable":true,"lease_duration":60,"data":{"password":"A1a-stored-value"},"wrap_info":{"token":"hvs.wrap","ttl":60},"warnings":null,"auth":null,"mount_type":""}"#,
    ] {
        fake.next(Script::ok(body));
        assert_eq!(refusal(fetch(&mut vault)), FORBIDDEN, "{body}");
    }
}

#[test]
fn nothing_is_read_from_a_mount_of_another_engine() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    // A key value mount with `leased_passthrough` where the configuration
    // expects the database engine: by mistake, or because the mount was
    // replaced. It answers with a lease of a value that outlives it.
    fake.mount("database/", "kv");
    fake.store(
        VAULT_PATH,
        Stored::Passthrough {
            lease_seconds: 120,
            value: "A1a-stored-value".to_owned(),
        },
    );
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    for _ in 0..3 {
        assert_eq!(refusal(settled(&mut vault)), FORBIDDEN);
    }
    // Vault was asked once, with this token, what is mounted there, and
    // the value was never read.
    assert_eq!(fake.mount_checks(), 1);
    assert_eq!(fake.reads(), 0);

    // The answer holds for the token's life. The mount is put right; the
    // next token asks again, and reads.
    fake.mount("database/", "database");
    fake.store(VAULT_PATH, Stored::Leased { lease_seconds: 240 });
    assert_eq!(refusal(settled(&mut vault)), FORBIDDEN);
    assert_eq!(fake.mount_checks(), 1);
    vault.probe(PROBE).unwrap();
    settled(&mut vault).unwrap();
    assert_eq!(fake.mount_checks(), 2);
    assert_eq!(fake.reads(), 1);

    // OpenBao, which does not name the engine that answered: the question
    // about the mount is what refuses it.
    let bao = FakeVault::start(&world);
    bao.as_openbao();
    bao.mount("database/", "kv");
    bao.store(
        VAULT_PATH,
        Stored::Passthrough {
            lease_seconds: 120,
            value: "A1a-stored-value".to_owned(),
        },
    );
    let mut vault = world.vault_at(bao.address, vec![billing()]);
    assert_eq!(refusal(settled(&mut vault)), FORBIDDEN);
    assert_eq!(bao.reads(), 0);
    // A mount of the configured engine on OpenBao is read.
    bao.mount("database/", "database");
    bao.store(VAULT_PATH, Stored::Leased { lease_seconds: 240 });
    vault.probe(PROBE).unwrap();
    let reply = settled(&mut vault).unwrap();
    assert!(reply.secret == bao.issued().last().unwrap().as_str());
}

#[test]
fn what_each_answer_about_a_mount_means() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    for (script, expected) in [
        (
            Script::status(503, r#"{"errors":["Vault is sealed"]}"#),
            VaultError::Unavailable,
        ),
        (
            Script::status(404, r#"{"errors":[]}"#),
            VaultError::SecretNotFound,
        ),
        (Script::ok("[]"), UNUSABLE),
        (Script::ok(r#"{"data":["database","database/"]}"#), UNUSABLE),
        (Script::ok(r#"{"data":{"type":"database"}}"#), UNUSABLE),
        // Mounted above another path than the one read.
        (
            Script::ok(r#"{"data":{"type":"database","path":"other/"}}"#),
            FORBIDDEN,
        ),
    ] {
        fake.next_mount(script);
        assert_eq!(refusal(fetch(&mut vault)), expected);
    }
    // An answer that was not a type is not kept: each of those asked again.
    assert_eq!(fake.mount_checks(), 6);
    assert_eq!(fake.reads(), 0);

    // A policy that allows nothing under the mount: one new login to tell
    // a forgotten token from it, and not found.
    let fake = FakeVault::start(&world);
    fake.deny_mount(VAULT_PATH);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    assert_eq!(refusal(settled(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 2);
    assert_eq!(fake.mount_checks(), 2);
    assert_eq!(fake.reads(), 0);
}

#[test]
fn an_answer_that_is_not_a_leased_string_is_unusable() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let large = format!(
        r#"{{"lease_id":"x/1","lease_duration":60,"data":{{"password":"A1a-value","pad":"{}"}}}}"#,
        "a".repeat(64 * 1024)
    );
    for script in [
        Script::ok("[]"),
        Script::ok(r#"["x/1",60,{"password":"A1a-value"}]"#),
        Script::ok("{"),
        Script::ok(""),
        Script::ok(r#"{"lease_id":"x/1","lease_duration":60,"data":{"username":"v-1"}}"#),
        Script::ok(r#"{"lease_id":"x/1","lease_duration":60,"data":{"password":1234567890}}"#),
        Script::ok(r#"{"lease_id":"x/1","lease_duration":"60","data":{"password":"A1a-value"}}"#),
        Script::ok(r#"{"lease_id":"x/1","lease_duration":60,"data":["A1a-value"]}"#),
        Script::ok(&large),
        // A success that is not a read's answer.
        Script::status(204, ""),
        Script::status(
            202,
            r#"{"lease_id":"x/1","lease_duration":60,"data":{"password":"A1a-value"}}"#,
        ),
    ] {
        fake.next(script);
        assert_eq!(refusal(fetch(&mut vault)), UNUSABLE);
    }
}

#[test]
fn what_each_status_means() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    for (status, body, expected) in [
        (404, r#"{"errors":[]}"#, VaultError::SecretNotFound),
        (
            400,
            r#"{"errors":["missing role"]}"#,
            VaultError::SecretNotFound,
        ),
        (405, r#"{"errors":[]}"#, VaultError::SecretNotFound),
        (307, "", VaultError::Unavailable),
        (412, r#"{"errors":[]}"#, VaultError::Unavailable),
        (429, r#"{"errors":["rate limit"]}"#, VaultError::Unavailable),
        (
            500,
            r#"{"errors":["internal error"]}"#,
            VaultError::Unavailable,
        ),
        (502, "", VaultError::Unavailable),
        // What a sealed Vault answers.
        (
            503,
            r#"{"errors":["Vault is sealed"]}"#,
            VaultError::Unavailable,
        ),
    ] {
        fake.next(Script::status(status, body));
        assert_eq!(refusal(fetch(&mut vault)), expected, "{status}");
        // A refusal stands for the path until a read of it succeeds: an
        // outage after a `404` would be not found too.
        settled(&mut vault).unwrap();
    }
    // No status caused a new login.
    assert_eq!(fake.logins(), 1);
}

#[test]
fn a_revoked_token_is_replaced_by_one_new_login() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    settled(&mut vault).unwrap();
    fake.revoke_tokens();

    let reply = settled(&mut vault).unwrap();
    assert!(reply.secret == fake.issued().last().unwrap().as_str());
    assert_eq!(fake.logins(), 2);
    let tokens: Vec<_> = fake
        .secret_reads()
        .into_iter()
        .map(|s| s.token.unwrap())
        .collect();
    // Tokens are compared without printing them.
    assert!(
        tokens
            == [
                "hvs.CAESIstandin0000",
                "hvs.CAESIstandin0000",
                "hvs.CAESIstandin0002"
            ],
        "the reads did not use the first token and then the new one"
    );
}

#[test]
fn a_path_the_policy_does_not_allow_is_not_found_and_does_not_cause_a_login_each_time() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.deny(VAULT_PATH);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();

    // One new login tells a revoked token from a policy that refuses.
    assert_eq!(refusal(settled(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 2);
    assert_eq!(fake.reads(), 2);
    // Then, for ten seconds, a `403` on the path is the policy's answer.
    for _ in 0..5 {
        assert_eq!(refusal(settled(&mut vault)), VaultError::SecretNotFound);
    }
    assert_eq!(fake.logins(), 2);
    assert_eq!(fake.reads(), 7);

    // A `403` with a token the read has just logged in for is the policy's
    // answer too: no second login.
    let fake = FakeVault::start(&world);
    fake.deny(VAULT_PATH);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    assert_eq!(refusal(settled(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 1);
    assert_eq!(fake.reads(), 1);
}

#[test]
fn a_403_keeps_the_token_in_hand_and_each_path_has_its_own_budget() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    for path in ["database/creds/other", "database/creds/third"] {
        fake.store(path, Stored::Leased { lease_seconds: 240 });
        fake.deny(path);
    }
    let mut vault = world.vault_at(
        fake.address,
        vec![
            billing(),
            spec("billing/other", "database/creds/other"),
            spec("billing/third", "database/creds/third"),
        ],
    );
    vault.probe(PROBE).unwrap();

    // A path the policy refuses: one login to tell, then none.
    for _ in 0..2 {
        assert_eq!(
            refusal(settled_ref(&mut vault, &named("billing/other"))),
            VaultError::SecretNotFound
        );
        assert_eq!(fake.logins(), 2);
    }

    // Vault forgets the token. A `403` on another path has a login of its
    // own, and its read goes through.
    fake.revoke_tokens();
    settled(&mut vault).unwrap();
    assert_eq!(fake.logins(), 3);

    // A login that cannot be made after a `403` does not cost the token in
    // hand: the other path is still read with it.
    fake.login_status(Some(503));
    assert_eq!(
        refusal(settled_ref(&mut vault, &named("billing/third"))),
        VaultError::SecretNotFound
    );
    assert_eq!(fake.logins(), 4);
    let reply = settled(&mut vault).unwrap();
    assert!(reply.secret == fake.issued().last().unwrap().as_str());
    assert_eq!(fake.logins(), 4);
}

#[test]
fn a_refused_login_is_a_refusal_and_is_not_tried_again_at_once() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let other = spiffe("billing-agent");
    let mut vault = world.vault_as(&other, fake.address, vec![billing()]);

    // The probe says only that no login could be made.
    assert_eq!(vault.probe(PROBE), Err(VaultError::Unavailable));
    assert_eq!(fake.logins(), 1);
    // A read within a second of the refusal does not log in again. It is
    // not found: not an outage that a model route's lease would cover.
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 1);
    assert_eq!(fake.reads(), 0);
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 2);

    // A login that Vault could not answer leaves the refusal standing, as
    // one it refused again does: Vault has not admitted the workload since.
    for status in [503, 429, 403] {
        fake.login_status(Some(status));
        std::thread::sleep(Duration::from_millis(1_100));
        assert_eq!(
            refusal(fetch(&mut vault)),
            VaultError::SecretNotFound,
            "{status}"
        );
    }
    assert_eq!(fake.logins(), 5);
    assert_eq!(fake.reads(), 0);

    // Where no refusal stands, a login that Vault could not answer is an
    // outage, and one it refused is not.
    for (status, expected) in [
        (503, VaultError::Unavailable),
        (429, VaultError::Unavailable),
        (403, VaultError::SecretNotFound),
    ] {
        fake.login_status(Some(status));
        let mut fresh = world.vault_at(fake.address, vec![billing()]);
        assert_eq!(fresh.probe(PROBE), Err(VaultError::Unavailable));
        assert_eq!(refusal(fetch(&mut fresh)), expected, "{status}");
    }
    assert_eq!(fake.logins(), 8);
    assert_eq!(fake.reads(), 0);

    // The same Vault admits it once its role does.
    fake.login_status(None);
    fake.admit(&other, true);
    std::thread::sleep(Duration::from_millis(1_100));
    settled(&mut vault).unwrap();
    assert_eq!(fake.secret_reads()[0].caller, other);
}

#[test]
fn a_server_that_is_not_the_configured_vault_is_asked_nothing() {
    let world = World::new();
    // The right authority, another identity.
    let impostor = FakeVault::start_as(&world, &world.ca, &spiffe("vault-impostor"));
    let mut vault = world.vault_at(impostor.address, vec![billing()]);
    assert_eq!(vault.probe(PROBE), Err(VaultError::Unavailable));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Unavailable);
    assert!(impostor.seen().is_empty());

    // The right identity, from an authority the gateway does not trust.
    let foreign = DevCa::generate(&TrustDomain::parse(common::DOMAIN).unwrap()).unwrap();
    let forged = FakeVault::start_as(&world, &foreign, &common::vault_id());
    let mut vault = world.vault_at(forged.address, vec![billing()]);
    assert_eq!(vault.probe(PROBE), Err(VaultError::Unavailable));
    assert!(forged.seen().is_empty());
}

#[test]
fn the_deadline_holds_and_a_late_answer_is_not_used() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    settled(&mut vault).unwrap();

    fake.hold(Script::Silence(Duration::from_millis(400)));
    let started = Instant::now();
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Timeout);
    let waited = started.elapsed();
    assert!(waited >= VAULT_DEADLINE, "{waited:?}");
    assert!(waited < Duration::from_millis(350), "{waited:?}");

    // A caller that offers more time than the broker's deadline gets the
    // broker's deadline.
    let started = Instant::now();
    assert_eq!(
        refusal(vault.fetch_short_lived_credential(&reference(), Duration::from_secs(2))),
        VaultError::Timeout
    );
    assert!(
        started.elapsed() < Duration::from_millis(350),
        "{:?}",
        started.elapsed()
    );

    // The caller's own deadline, when it is shorter.
    let started = Instant::now();
    assert_eq!(
        refusal(vault.fetch_short_lived_credential(&reference(), Duration::from_millis(40))),
        VaultError::Timeout
    );
    assert!(started.elapsed() < Duration::from_millis(150));
    fake.release();
    // A probe runs in the same worker queue. Wait for earlier reads and
    // their cleanup to finish before measuring the next scripted lease.
    vault.probe(PROBE).unwrap();

    // No time at all: nothing is asked.
    let reads = fake.reads();
    assert_eq!(
        refusal(vault.fetch_short_lived_credential(&reference(), Duration::ZERO)),
        VaultError::Timeout
    );
    assert_eq!(fake.reads(), reads);

    // Vault issues a value and answers after the deadline. The answer is
    // not used: the read is a timeout, the authenticated revoke ends the
    // issued lease on the server, and the next read gets another value.
    let issued = fake.issued().len();
    let live_before = fake.live_leases();
    let revoked_before = fake.revoked_leases().len();
    fake.next(Script::Late(Duration::from_millis(400)));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Timeout);
    vault.probe(PROBE).unwrap();
    let late = fake.issued();
    assert_eq!(
        late.len().checked_sub(issued),
        Some(1),
        "the late value was not issued"
    );
    let revoked_after = fake.revoked_leases();
    assert_eq!(
        revoked_after.len().checked_sub(revoked_before),
        Some(1),
        "a credential issued after the deadline must be revoked with an authenticated Vault token"
    );
    assert_eq!(
        fake.live_leases(),
        live_before,
        "revoked late lease must not remain live"
    );

    // Without `update` on `sys/leases/revoke`, the server rejects the cleanup
    // with 403 and the late lease stays live until its TTL; re-allowing the
    // path restores synchronous cleanup on the next late lease.
    let revoke_attempts = || {
        fake.seen()
            .iter()
            .filter(|seen| seen.method == Method::PUT && seen.path == "/v1/sys/leases/revoke")
            .count()
    };
    let prior_attempts = revoke_attempts();
    fake.deny("sys/leases/revoke");
    fake.next(Script::Late(Duration::from_millis(400)));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Timeout);
    vault.probe(PROBE).unwrap();
    assert_eq!(revoke_attempts(), prior_attempts + 1);
    assert_eq!(
        fake.revoked_leases().len(),
        revoked_after.len(),
        "denied sys/leases/revoke policy must refuse cleanup"
    );
    assert_eq!(fake.live_leases().len(), live_before.len() + 1);
    fake.allow("sys/leases/revoke");

    let reply = settled(&mut vault).unwrap();
    assert!(&reply.secret != late.last().unwrap());
}

#[test]
fn the_token_is_replaced_before_it_runs_out() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.token_life(3);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    assert_eq!(fake.logins(), 1);

    // Only the first token has a three-second life. Give its replacement
    // the normal life so this smoke test observes one background renewal,
    // even if the test thread is delayed after the timer fires.
    fake.token_life(300);

    // Two thirds of three seconds, with no read in between.
    let waited = Instant::now();
    let handoff_by = waited.checked_add(PROBE).unwrap();
    wait_for_logins(&fake, 2);
    assert!(
        waited.elapsed() >= Duration::from_millis(1_800),
        "{:?}",
        waited.elapsed()
    );
    assert_eq!(fake.reads(), 0);

    // Receipt of the login request does not mean its response is installed.
    // A read may still use the old usable token while renewal is pending.
    // Observe a successful handoff inside the same bounded smoke-test budget;
    // each read still has the port's normal 250 ms deadline.
    loop {
        assert!(Instant::now() < handoff_by, "replacement was not installed");
        match fetch(&mut vault) {
            Ok(_) => {
                let reads = fake.secret_reads();
                if reads.last().unwrap().token.as_deref() == Some("hvs.CAESIstandin0001") {
                    assert!(Instant::now() < handoff_by, "replacement arrived too late");
                    break;
                }
            }
            // A snapshot of the old token can also become unusable during
            // discovery while the replacement finishes alongside this read.
            Err(VaultError::Timeout | VaultError::Unavailable) => {}
            Err(error) => panic!("replacement read failed: {error:?}"),
        }
    }
    assert_eq!(fake.logins(), 2);
}

#[test]
fn a_replacement_does_not_hold_up_the_reads() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.token_life(3);
    fake.login_delay(Duration::from_millis(700));
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    settled(&mut vault).unwrap();
    let first = fake.secret_reads().remove(0).token.unwrap();

    // The replacement starts two seconds after the first login was asked
    // for and takes 700 ms. A read while it goes on is answered at once,
    // with the token in hand.
    wait_for_logins(&fake, 2);
    let started = Instant::now();
    settled(&mut vault).unwrap();
    assert!(
        started.elapsed() < VAULT_DEADLINE,
        "{:?}",
        started.elapsed()
    );
    assert!(fake.secret_reads().pop().unwrap().token.unwrap() == first);

    // Once it has ended, its token is used.
    std::thread::sleep(Duration::from_millis(900));
    settled(&mut vault).unwrap();
    assert!(fake.secret_reads().pop().unwrap().token.unwrap() != first);
    assert_eq!(fake.logins(), 2);
}

#[test]
fn a_login_slower_than_a_read_goes_on_and_serves_the_next_read() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.login_delay(Duration::from_millis(700));
    let mut vault = world.vault_at(fake.address, vec![billing()]);

    // No probe. The first read starts a login, and gives up at its deadline.
    let started = Instant::now();
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Timeout);
    assert!(
        started.elapsed() < Duration::from_millis(350),
        "{:?}",
        started.elapsed()
    );
    // The next waits for the same login, and also gives up.
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Timeout);
    assert_eq!(fake.logins(), 1);
    // The login ends, and the read after it uses its token.
    std::thread::sleep(Duration::from_millis(500));
    settled(&mut vault).unwrap();
    assert_eq!(fake.logins(), 1);
    assert_eq!(fake.reads(), 1);
}

#[test]
fn a_replacement_vault_refused_ends_the_token_in_hand() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.token_life(3);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    let start = Instant::now();
    vault.probe(PROBE).unwrap();
    settled(&mut vault).unwrap();
    // The replacement, two seconds in, is refused: Vault no longer admits
    // the gateway.
    fake.admit(&gateway(), false);
    wait_for_logins(&fake, 2);
    std::thread::sleep(Duration::from_millis(100));
    // The token in hand has most of its life left, and is not used.
    assert!(
        start.elapsed() < Duration::from_millis(2_600),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.reads(), 1);
    assert_eq!(fake.logins(), 2);
}

#[test]
fn a_token_whose_replacement_could_not_be_made_is_used_until_its_last_tenth() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.token_life(3);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    let start = Instant::now();
    vault.probe(PROBE).unwrap();
    // The replacement, two seconds in, finds Vault sealed.
    fake.login_status(Some(503));
    wait_for_logins(&fake, 2);
    // Still inside nine tenths of the token's life: the token in hand is
    // used.
    assert!(
        start.elapsed() < Duration::from_millis(2_500),
        "{:?}",
        start.elapsed()
    );
    settled(&mut vault).unwrap();
    assert_eq!(fake.reads(), 1);
    // Past them, and less than a second after the failed replacement: no
    // login, and an outage.
    sleep_until(start, Duration::from_millis(2_800));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Unavailable);
    assert_eq!(fake.logins(), 2);
    // More than a second after it: a login, and Vault is still sealed.
    sleep_until(start, Duration::from_millis(3_300));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Unavailable);
    assert_eq!(fake.logins(), 3);
    assert_eq!(fake.reads(), 1);
}

#[test]
fn a_mount_check_cannot_carry_a_token_into_its_last_tenth() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    // Establish TLS before timing the second login. It leaves about
    // 120 ms of usable lifetime, less than the mount lookup. The first
    // replacement is at least 500 ms after the login completes.
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    fake.token_life(1);
    fake.login_delay(Duration::from_millis(780));
    vault.probe(PROBE).unwrap();
    fake.next_mount(Script::Silence(Duration::from_millis(160)));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Unavailable);
    assert_eq!(fake.mount_checks(), 1);
    assert_eq!(fake.reads(), 0);
}

#[test]
fn a_lease_that_expires_before_handoff_is_refused() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.token_life(20);
    let clock = std::sync::Arc::new(tatarus_core::ManualClock::new(T0));
    let mut vault = HashiCorpVault::start(
        common::config(fake.address, vec![billing()]),
        world.client(&gateway()),
        clock.clone(),
    )
    .unwrap();
    vault.probe(PROBE).unwrap();

    // The role's lease lasts four minutes. While the ordinary GET is in
    // flight the credential clock reaches the token's earlier expiry.
    fake.next(Script::Advance(clock, Duration::from_secs(20)));
    assert_eq!(
        refusal(fetch(&mut vault)),
        VaultError::NonCompliantCredential(CredentialError::AlreadyExpired)
    );
    vault.probe(PROBE).unwrap();
    assert_eq!(fake.reads(), 1);
    assert_eq!(fake.revoked_leases().len(), 1);
    assert!(fake.live_leases().is_empty());
}

#[test]
fn a_credential_does_not_outlive_the_token_that_read_it() {
    let world = World::new();
    // Vault revokes the leases a token read when the token ends: a lease of
    // four minutes read with a token of a hundred seconds ends with it.
    let fake = FakeVault::start(&world);
    fake.token_life(100);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let reply = settled(&mut vault).unwrap();
    assert!(
        reply.expires_at <= T0.plus(Duration::from_secs(100)),
        "{:?}",
        reply.expires_at
    );
    assert!(
        reply.expires_at >= T0.plus(Duration::from_secs(95)),
        "{:?}",
        reply.expires_at
    );

    // A token with no expiry does not shorten it.
    let fake = FakeVault::start(&world);
    fake.token_life(0);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    assert_eq!(
        settled(&mut vault).unwrap().expires_at,
        T0.plus(Duration::from_secs(240))
    );
}

/// A replacement login that settles while the mount is being looked up must
/// not change which token the credential is bounded by. The request goes out
/// with the token the read began with, and Vault ends the credential with
/// that token: the cap is that token's remaining life, and not the longer
/// life of the token that has since taken its place.
#[test]
fn a_replacement_that_settles_during_mount_discovery_does_not_lend_its_life_to_the_read() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.token_life(2);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    assert_eq!(fake.logins(), 1);

    // Wait for the refresh request, then start the read. Only the mount
    // lookup can release the login reply, so even a delayed test thread
    // begins discovery on the original token. Allow the worker to receive
    // the replacement before answering the mount request.
    fake.token_life(100);
    fake.hold_login_until_mount();
    wait_for_logins(&fake, 2);
    fake.next_mount(Script::Late(Duration::from_millis(100)));
    let reply = fetch(&mut vault).unwrap();

    assert_eq!(fake.logins(), 2);
    let reads = fake.secret_reads();
    assert_eq!(reads.len(), 1);
    assert!(reads[0].token.as_deref() == Some("hvs.CAESIstandin0000"));
    assert!(
        reply.expires_at <= T0.plus(Duration::from_secs(2)),
        "a credential read with a two-second token is held to {:?}",
        reply.expires_at
    );

    // What Vault said about the mount under the first token is not carried
    // into the second: the next read asks again, with the new token.
    let again = settled(&mut vault).unwrap();
    assert_eq!(fake.mount_checks(), 2);
    let reads = fake.secret_reads();
    assert!(reads[1].token.as_deref() == Some("hvs.CAESIstandin0001"));
    assert!(again.expires_at >= T0.plus(Duration::from_secs(95)));
}

/// A broker request from the egress gateway for the billing credential on
/// `route_kind`, under a delegation token for the billing API.
fn release(
    broker: &mut VaultBroker,
    vault: &mut HashiCorpVault,
    caller_role: CallerRole,
    route_kind: RouteKind,
) -> ReleaseOutcome {
    release_of(broker, vault, &reference(), caller_role, route_kind)
}

/// [`release`], of `secret_ref`.
fn release_of(
    broker: &mut VaultBroker,
    vault: &mut HashiCorpVault,
    secret_ref: &VaultSecretRef,
    caller_role: CallerRole,
    route_kind: RouteKind,
) -> ReleaseOutcome {
    let target = BackendName::parse("billing-api").unwrap();
    let secret = secret_ref.clone().with_bound_backend(target.clone());
    let proof = ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti_01".to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: TENANT.to_owned(),
        audience: target.clone(),
        expires_at: T0.plus(Duration::from_secs(600)),
        revoked: false,
        approval_digest: None,
    });
    broker.release_for_egress(
        &CredentialReleaseRequest {
            caller_role,
            route_kind,
            target_backend: &target,
            requires_brokered_credential: true,
            secret_ref: Some(&secret),
            proof: Some(&proof),
            required_approval_digest: None,
            action_digest: None,
        },
        vault,
        T0,
    )
}

/// [`release`], asked again after a timeout, a few times.
fn released(
    broker: &mut VaultBroker,
    vault: &mut HashiCorpVault,
    route_kind: RouteKind,
) -> ReleaseOutcome {
    released_of(broker, vault, &reference(), route_kind)
}

/// [`released`], of `secret_ref`.
fn released_of(
    broker: &mut VaultBroker,
    vault: &mut HashiCorpVault,
    secret_ref: &VaultSecretRef,
    route_kind: RouteKind,
) -> ReleaseOutcome {
    let mut last = release_of(
        broker,
        vault,
        secret_ref,
        CallerRole::EgressGateway,
        route_kind,
    );
    for _ in 0..8 {
        match &last {
            ReleaseOutcome::Outage(outage) if outage.detail == VaultError::Timeout => {}
            ReleaseOutcome::NotRequired
            | ReleaseOutcome::Denied { .. }
            | ReleaseOutcome::Released { .. }
            | ReleaseOutcome::Outage(_) => break,
        }
        last = release_of(
            broker,
            vault,
            secret_ref,
            CallerRole::EgressGateway,
            route_kind,
        );
    }
    last
}

#[test]
fn the_broker_releases_it_to_the_egress_gateway_and_never_to_an_agent() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let mut broker = VaultBroker::default();

    // An agent never gets it, and Vault is not asked.
    match release(
        &mut broker,
        &mut vault,
        CallerRole::AgentWorkload,
        RouteKind::ToolBackend,
    ) {
        ReleaseOutcome::Denied { detail, .. } => {
            assert_eq!(
                detail,
                tatarus_vault::VaultDenyReason::DirectAgentReadForbidden
            );
        }
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Released { .. }
        | ReleaseOutcome::Outage(_)) => panic!("{other:?}"),
    }
    assert_eq!(fake.reads(), 0);
    assert_eq!(fake.mount_checks(), 0);

    let credential = match released(&mut broker, &mut vault, RouteKind::ToolBackend) {
        ReleaseOutcome::Released {
            credential,
            served_from_model_lease,
        } => {
            assert!(!served_from_model_lease);
            credential
        }
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Denied { .. }
        | ReleaseOutcome::Outage(_)) => panic!("{other:?}"),
    };
    let value = fake.issued().last().unwrap().clone();
    assert_eq!(credential.header_name(), "x-api-key");
    assert!(credential.format_egress_header_value() == value);
    assert_eq!(credential.expires_at(), T0.plus(Duration::from_secs(240)));
    // What a tool echoes back to the agent is scrubbed of it.
    let echoed = credential.scrub_agent_visible_text(&format!("upstream said: key={value}"));
    assert!(!echoed.contains(&value), "credential scrubbing failed");

    // A value Vault stores is an outage for the tool route, not a release.
    fake.next(Script::ok(
        r#"{"lease_id":"","lease_duration":2764800,"data":{"password":"A1a-stored-value"},"wrap_info":null,"auth":null}"#,
    ));
    match release(
        &mut broker,
        &mut vault,
        CallerRole::EgressGateway,
        RouteKind::ToolBackend,
    ) {
        ReleaseOutcome::Outage(outage) => {
            assert_eq!(outage.http_status, 503);
            assert_eq!(outage.detail, FORBIDDEN);
        }
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Denied { .. }
        | ReleaseOutcome::Released { .. }) => panic!("{other:?}"),
    }
}

/// Whether a release was served from the model route's lease, or the
/// outage it was.
fn served(outcome: ReleaseOutcome) -> Result<bool, VaultError> {
    match outcome {
        ReleaseOutcome::Released {
            served_from_model_lease,
            ..
        } => Ok(served_from_model_lease),
        ReleaseOutcome::Outage(outage) => Err(outage.detail),
        other @ (ReleaseOutcome::NotRequired | ReleaseOutcome::Denied { .. }) => {
            panic!("{other:?}")
        }
    }
}

/// [`release`] on a model route.
fn on_model_route(broker: &mut VaultBroker, vault: &mut HashiCorpVault) -> ReleaseOutcome {
    release(
        broker,
        vault,
        CallerRole::EgressGateway,
        RouteKind::ModelProvider,
    )
}

#[test]
fn a_model_routes_lease_covers_an_outage_and_not_a_withdrawal() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let mut broker = VaultBroker::default();

    // A release on a model route keeps a lease of a minute.
    assert_eq!(
        served(released(&mut broker, &mut vault, RouteKind::ModelProvider)),
        Ok(false)
    );
    // A sealed Vault is an outage, and the lease covers it.
    fake.next(Script::status(503, r#"{"errors":["Vault is sealed"]}"#));
    assert_eq!(
        served(release(
            &mut broker,
            &mut vault,
            CallerRole::EgressGateway,
            RouteKind::ModelProvider
        )),
        Ok(true)
    );

    // Vault no longer admits the gateway and has revoked its tokens. The
    // read is refused, the new login is refused, and the lease ends.
    fake.admit(&gateway(), false);
    fake.revoke_tokens();
    assert_eq!(
        served(release(
            &mut broker,
            &mut vault,
            CallerRole::EgressGateway,
            RouteKind::ModelProvider
        )),
        Err(VaultError::SecretNotFound)
    );
    assert_eq!(fake.logins(), 2);
    // An outage after that finds no lease to serve, and does not undo the
    // refusal: the login it meets leaves it standing.
    fake.login_status(Some(503));
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        served(release(
            &mut broker,
            &mut vault,
            CallerRole::EgressGateway,
            RouteKind::ModelProvider
        )),
        Err(VaultError::SecretNotFound)
    );
    assert_eq!(fake.logins(), 3);
}

#[test]
fn a_withdrawal_stands_while_the_login_it_started_goes_on() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let mut broker = VaultBroker::default();
    assert_eq!(
        served(released(&mut broker, &mut vault, RouteKind::ModelProvider)),
        Ok(false)
    );

    // The policy no longer allows the path, and a login takes longer than
    // a read may wait. The `403` stands while the login it started goes
    // on: it is not an outage, and the lease is not served.
    fake.deny(VAULT_PATH);
    fake.login_delay(Duration::from_millis(700));
    assert_eq!(
        served(on_model_route(&mut broker, &mut vault)),
        Err(VaultError::SecretNotFound)
    );
    assert_eq!(fake.logins(), 2);
    // The adapter says the same to a read while the login goes on, and to
    // one with the token the login brings.
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 2);
    assert_eq!(fake.reads(), 4);
}

#[test]
fn a_403_blocks_the_model_cache_while_a_retry_drains_a_late_lease() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let mut broker = VaultBroker::default();
    assert_eq!(
        served(released(&mut broker, &mut vault, RouteKind::ModelProvider)),
        Ok(false)
    );
    let prior = fake.live_leases();
    fake.next(Script::status(403, r#"{"errors":["permission denied"]}"#));
    fake.next(Script::Late(Duration::from_millis(350)));
    assert_eq!(
        served(on_model_route(&mut broker, &mut vault)),
        Err(VaultError::SecretNotFound)
    );
    vault.probe(PROBE).unwrap();
    assert_eq!(fake.revoked_leases().len(), 1);
    assert_eq!(fake.live_leases(), prior);
}

#[test]
fn after_a_refused_login_one_that_has_not_ended_is_not_an_outage() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    settled(&mut vault).unwrap();

    // Vault no longer admits the gateway, and has revoked its tokens.
    fake.admit(&gateway(), false);
    fake.revoke_tokens();
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 2);

    // A second later a read logs in again, and the login is slower than
    // the read may wait. Vault's last word was a refusal: the read is not
    // found, and not an outage.
    fake.login_delay(Duration::from_millis(700));
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 3);

    // The slow login is refused too. Once the gateway is admitted again, a
    // read logs in once more: until that login has ended the refusal
    // stands, and its token serves the read after it.
    std::thread::sleep(Duration::from_millis(800));
    fake.admit(&gateway(), true);
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 4);
    std::thread::sleep(Duration::from_millis(800));
    settled(&mut vault).unwrap();
    assert_eq!(fake.logins(), 4);
}

#[test]
fn a_refusal_stands_through_an_outage_until_a_login_succeeds() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    settled(&mut vault).unwrap();

    // Vault no longer admits the gateway, and has revoked its tokens.
    fake.admit(&gateway(), false);
    fake.revoke_tokens();
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 2);

    // Vault is then sealed. A read a second later logs in, the login meets
    // the outage, and the refusal stands; it does too within a second of
    // that login, when a read does not log in.
    fake.login_status(Some(503));
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 3);
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 3);

    // Vault is unsealed and admits the gateway again, with tokens that are
    // replaced after two seconds. A login succeeds, and the refusal no
    // longer stands.
    fake.token_life(3);
    fake.login_status(None);
    fake.admit(&gateway(), true);
    std::thread::sleep(Duration::from_millis(1_100));
    let start = Instant::now();
    settled(&mut vault).unwrap();
    assert_eq!(fake.logins(), 4);
    // Vault is sealed again. The token's replacement meets the outage, and
    // once the token is in its last tenth, a read without one is an outage.
    fake.login_status(Some(503));
    sleep_until(start, Duration::from_millis(3_000));
    assert_eq!(refusal(settled(&mut vault)), VaultError::Unavailable);
    assert!(fake.logins() >= 5);
}

/// Vault stops admitting the gateway while its token is in use, and refuses
/// the token's replacement: no read has seen the refusal yet. A model
/// route's lease of the credential is there to serve.
fn refused_behind_a_lease(fake: &FakeVault, broker: &mut VaultBroker, vault: &mut HashiCorpVault) {
    assert_eq!(
        served(released(broker, vault, RouteKind::ModelProvider)),
        Ok(false)
    );
    fake.admit(&gateway(), false);
    wait_for_logins(fake, 2);
    // The worker takes the refusal in once the stand-in has answered it.
    std::thread::sleep(Duration::from_millis(300));
}

#[test]
fn a_refusal_only_the_tokens_replacement_met_is_not_undone_by_a_sealed_vault() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    // Tokens that live three seconds are replaced after two.
    fake.token_life(3);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let mut broker = VaultBroker::default();
    refused_behind_a_lease(&fake, &mut broker, &mut vault);
    let reads = fake.reads();

    // Vault is then sealed. A read logs in, the login meets the outage, and
    // the refusal stands: the lease is not served, and it ends.
    fake.login_status(Some(503));
    fake.hold(Script::status(503, r#"{"errors":["Vault is sealed"]}"#));
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        served(on_model_route(&mut broker, &mut vault)),
        Err(VaultError::SecretNotFound)
    );
    assert_eq!(fake.logins(), 3);
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        served(on_model_route(&mut broker, &mut vault)),
        Err(VaultError::SecretNotFound)
    );
    assert_eq!(fake.logins(), 4);
    // No read reached Vault after the refusal.
    assert_eq!(fake.reads(), reads);
}

#[test]
fn a_refusal_only_the_tokens_replacement_met_is_not_undone_by_an_unreachable_vault() {
    let world = World::new();
    let mut fake = FakeVault::start(&world);
    fake.token_life(3);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let mut broker = VaultBroker::default();
    refused_behind_a_lease(&fake, &mut broker, &mut vault);

    // Vault can then not be reached: the read's login cannot be made, and
    // the refusal stands.
    fake.stop();
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        served(on_model_route(&mut broker, &mut vault)),
        Err(VaultError::SecretNotFound)
    );
    // No login reached the stand-in after the refused replacement.
    assert_eq!(fake.logins(), 2);
}

#[test]
fn a_path_vault_refused_stays_refused_through_an_outage_for_every_reference_to_it() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.store(
        "database/creds/other",
        Stored::Leased { lease_seconds: 240 },
    );
    // Two references of the tenant name the billing path: an alias.
    let mut vault = world.vault_at(
        fake.address,
        vec![
            billing(),
            spec("billing/alias", VAULT_PATH),
            spec("billing/other", "database/creds/other"),
        ],
    );
    vault.probe(PROBE).unwrap();
    settled(&mut vault).unwrap();

    // The policy no longer allows the path: the read's `403` stands after
    // the login it forces.
    fake.deny(VAULT_PATH);
    assert_eq!(refusal(settled(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(fake.logins(), 2);

    // Vault is sealed. The refused path is still not found, under either
    // reference that names it: Vault's refusal is not undone by an outage,
    // which a model route's lease would cover (VH16). A path Vault did not
    // refuse is an outage.
    fake.login_status(Some(503));
    fake.hold(Script::status(503, r#"{"errors":["Vault is sealed"]}"#));
    assert_eq!(refusal(settled(&mut vault)), VaultError::SecretNotFound);
    assert_eq!(
        refusal(settled_ref(&mut vault, &named("billing/alias"))),
        VaultError::SecretNotFound
    );
    assert_eq!(
        refusal(settled_ref(&mut vault, &named("billing/other"))),
        VaultError::Unavailable
    );

    // Vault is unsealed and allows the path again: a read succeeds, and an
    // outage after it is one again.
    fake.release();
    fake.login_status(None);
    fake.allow(VAULT_PATH);
    settled(&mut vault).unwrap();
    fake.login_status(Some(503));
    fake.hold(Script::status(503, r#"{"errors":["Vault is sealed"]}"#));
    assert_eq!(refusal(settled(&mut vault)), VaultError::Unavailable);
}

#[test]
fn a_login_refused_while_vault_holds_a_read_ends_the_read_as_not_found() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    // Tokens that live three seconds are replaced after two.
    fake.token_life(3);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    let start = Instant::now();
    vault.probe(PROBE).unwrap();
    settled(&mut vault).unwrap();

    // Vault stops admitting the gateway, and takes 400 ms over a login.
    // Every read is held for a second.
    fake.admit(&gateway(), false);
    fake.login_delay(Duration::from_millis(400));
    fake.hold(Script::Silence(Duration::from_secs(1)));
    // The token's replacement is asked for two seconds in, and refused at
    // 2.4 s, while a read made at 2.25 s with the token in hand waits on
    // Vault: the read is ended then, as not found, not left to its deadline.
    sleep_until(start, Duration::from_millis(2_250));
    let asked = Instant::now();
    let outcome = fetch(&mut vault);
    let elapsed = asked.elapsed();
    assert_eq!(refusal(outcome), VaultError::SecretNotFound);
    assert!(elapsed < VAULT_DEADLINE, "{elapsed:?}");
    assert_eq!(fake.logins(), 2);
    // The refusal then stands for a read that does not reach Vault.
    fake.release();
    assert_eq!(refusal(fetch(&mut vault)), VaultError::SecretNotFound);
}

#[test]
fn a_refusal_one_reference_met_stands_for_another() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.store(
        "database/creds/other",
        Stored::Leased { lease_seconds: 240 },
    );
    let other = named("billing/other");
    let mut vault = world.vault_at(
        fake.address,
        vec![billing(), spec("billing/other", "database/creds/other")],
    );
    vault.probe(PROBE).unwrap();
    let mut broker = VaultBroker::default();
    // A model route holds a lease of each.
    assert_eq!(
        served(released(&mut broker, &mut vault, RouteKind::ModelProvider)),
        Ok(false)
    );
    assert_eq!(
        served(released_of(
            &mut broker,
            &mut vault,
            &other,
            RouteKind::ModelProvider
        )),
        Ok(false)
    );

    // Vault no longer admits the gateway, and has revoked its tokens. A read
    // of the first meets the refusal, and its lease ends.
    fake.admit(&gateway(), false);
    fake.revoke_tokens();
    assert_eq!(
        served(on_model_route(&mut broker, &mut vault)),
        Err(VaultError::SecretNotFound)
    );
    assert_eq!(fake.logins(), 2);

    // Vault is then sealed. The refusal stands for the other reference too:
    // its lease is not served, and it ends.
    fake.login_status(Some(503));
    fake.hold(Script::status(503, r#"{"errors":["Vault is sealed"]}"#));
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        served(release_of(
            &mut broker,
            &mut vault,
            &other,
            CallerRole::EgressGateway,
            RouteKind::ModelProvider
        )),
        Err(VaultError::SecretNotFound)
    );
    assert_eq!(fake.logins(), 3);
}

#[test]
fn a_lease_longer_than_the_brokers_ceiling_is_refused_by_the_broker() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    // Vault's default for a database role: an hour, read with a token that
    // lives two.
    fake.store(
        VAULT_PATH,
        Stored::Leased {
            lease_seconds: 3_600,
        },
    );
    fake.token_life(7_200);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let mut broker = VaultBroker::default();
    match released(&mut broker, &mut vault, RouteKind::ToolBackend) {
        ReleaseOutcome::Outage(outage) => assert_eq!(
            outage.detail,
            VaultError::NonCompliantCredential(CredentialError::LifetimeTooLong {
                actual_secs: 3_600,
                max_secs: 300
            })
        ),
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Denied { .. }
        | ReleaseOutcome::Released { .. }) => panic!("{other:?}"),
    }
}

#[test]
fn a_configuration_is_checked_before_anything_starts() {
    let world = World::new();
    let address = "127.0.0.1:9".parse().unwrap();
    let start = |secrets: Vec<tatarus_vault_hashicorp::SecretSpec>| {
        HashiCorpVault::start(
            common::config(address, secrets),
            world.client(&gateway()),
            std::sync::Arc::new(tatarus_core::SystemClock),
        )
    };
    let refused = |secrets| match start(secrets) {
        Err(HashiCorpError::Config(error)) => error,
        Err(HashiCorpError::Worker(error)) => panic!("{error}"),
        Ok(vault) => panic!("started: {vault:?}"),
    };
    for path in [
        "sys/mounts",
        "auth/token/lookup-self",
        "AUTH/token/lookup-self",
        "identity/oidc/token/billing",
        "cubbyhole/notes",
        "team/sys/mounts",
        "database/creds/../../sys/mounts",
        "/database/creds/billing",
        "database/creds/billing?list=true",
    ] {
        assert_eq!(
            refused(vec![spec(REFERENCE, path)]),
            ConfigError::VaultPath { index: 0 },
            "{path}"
        );
    }
    let mut no_field = billing();
    no_field.field = "data/password".to_owned();
    assert_eq!(refused(vec![no_field]), ConfigError::Field { index: 0 });
    // An engine whose values are stored, whatever a read of it says.
    for engine in ["kv", "KV", "kv-v2", "generic", "cubbyhole", "", "data/base"] {
        let mut secret = billing();
        secret.engine = engine.to_owned();
        assert_eq!(
            refused(vec![secret]),
            ConfigError::Engine { index: 0 },
            "{engine:?}"
        );
    }
    for (header_name, header_prefix, kind, error) in [
        (
            "host",
            "",
            CredentialKind::ShortLivedApiKey,
            CredentialError::InvalidHeaderName,
        ),
        (
            "x-tatarus-actor",
            "",
            CredentialKind::ShortLivedApiKey,
            CredentialError::InvalidHeaderName,
        ),
        (
            "authorization",
            "Bearer x",
            CredentialKind::ShortLivedAccessToken,
            CredentialError::InvalidHeaderName,
        ),
        (
            "x-api-key",
            "",
            CredentialKind::LongLivedStaticSecret,
            CredentialError::ForbiddenCredentialKind,
        ),
        (
            "authorization",
            "Bearer",
            CredentialKind::RefreshToken,
            CredentialError::ForbiddenCredentialKind,
        ),
    ] {
        let mut secret = billing();
        secret.header_name = header_name.to_owned();
        secret.header_prefix = header_prefix.to_owned();
        secret.kind = kind;
        assert_eq!(
            refused(vec![secret]),
            ConfigError::Credential {
                index: 0,
                source: error
            },
            "{header_name}"
        );
    }
    let mut traversal = billing();
    traversal.reference = "billing/../other".to_owned();
    assert!(matches!(
        refused(vec![traversal]),
        ConfigError::Reference { index: 0, .. }
    ));
    assert_eq!(
        refused(vec![
            billing(),
            spec("billing/other", VAULT_PATH),
            billing()
        ]),
        ConfigError::Duplicate { index: 2 }
    );
    // The same reference for two tenants is two secrets, each read from
    // its own path. One tenant's path is never another's: what Vault issues
    // there would be released to both.
    let mut globex = billing();
    globex.tenant_id = "globex".to_owned();
    assert_eq!(
        refused(vec![
            billing(),
            spec("billing/other", VAULT_PATH),
            globex.clone()
        ]),
        ConfigError::SharedPath { index: 2 }
    );
    // Exact paths remain exclusive even when only one of the two declared
    // engines recognizes the role alias. Check both insertion orders.
    let mut other_engine = globex.clone();
    other_engine.engine = "azure".to_owned();
    for secrets in [
        vec![billing(), other_engine.clone()],
        vec![other_engine, billing()],
    ] {
        assert_eq!(refused(secrets), ConfigError::SharedPath { index: 1 });
    }
    globex.vault_path = "database/creds/globex".to_owned();
    let vault = start(vec![billing(), spec("billing/other", VAULT_PATH), globex]).unwrap();
    assert_eq!(vault.secrets(), 3);

    // The AWS engine answers `creds/<role>` and `sts/<role>` from one role,
    // so two tenants may not split the pair between them either. The same
    // tenant may use both, and different roles never collide.
    let aws = |tenant: &str, reference: &str, path: &str| tatarus_vault_hashicorp::SecretSpec {
        tenant_id: tenant.to_owned(),
        engine: "aws".to_owned(),
        ..spec(reference, path)
    };
    for (first, second) in [
        ("aws/creds/deploy", "aws/sts/deploy"),
        ("aws/sts/deploy", "aws/creds/deploy"),
        ("team/aws/creds/deploy", "team/aws/sts/deploy"),
    ] {
        assert_eq!(
            refused(vec![
                aws(TENANT, "aws/one", first),
                aws("globex", "aws/two", second)
            ]),
            ConfigError::SharedPath { index: 1 },
            "{first} vs {second}"
        );
    }
    let same_tenant = start(vec![
        aws(TENANT, "aws/one", "aws/creds/deploy"),
        aws(TENANT, "aws/two", "aws/sts/deploy"),
    ])
    .unwrap();
    assert_eq!(same_tenant.secrets(), 2);
    let other_roles = start(vec![
        aws(TENANT, "aws/one", "aws/creds/deploy"),
        aws("globex", "aws/two", "aws/sts/audit"),
    ])
    .unwrap();
    assert_eq!(other_roles.secrets(), 2);

    let start_with = |config| {
        HashiCorpVault::start(
            config,
            world.client(&gateway()),
            std::sync::Arc::new(tatarus_core::SystemClock),
        )
    };
    for (mount, role) in [
        ("cert", ""),
        ("", "tatarus"),
        ("cert/../token", "tatarus"),
        ("cert", "a\"b"),
    ] {
        let mut config = common::config(address, vec![billing()]);
        config.login.mount = mount.to_owned();
        config.login.role = role.to_owned();
        match start_with(config) {
            Err(HashiCorpError::Config(ConfigError::Login)) => {}
            other => panic!("{mount} {role}: {other:?}"),
        }
    }
    // No identity Vault's listener could prove.
    let mut config = common::config(address, vec![billing()]);
    config.server.expected = ExpectedServer::AnyOf(BTreeSet::new());
    match start_with(config) {
        Err(HashiCorpError::Config(ConfigError::Server)) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_leased_reply_whose_credential_field_is_rejected_still_revokes_its_lease() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();

    // Warm up the mount and block cleanup. The rejection must still reach
    // the caller before its shorter deadline, preventing a cache fallback.
    settled(&mut vault).unwrap();
    let release = fake.hold_next_revoke();
    fake.next(Script::Answer {
        status: 200,
        body: br#"{"request_id":"r-bad","lease_id":"database/creds/billing/missing-pw-1","renewable":true,"lease_duration":120,"data":{"username":"v-cert-only"},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"database"}"#.to_vec(),
    });
    assert_eq!(
        refusal(vault.fetch_short_lived_credential(&reference(), Duration::from_millis(150))),
        VaultError::NonCompliantCredential(CredentialError::InvalidSecretValue)
    );
    release.send(()).unwrap();
    vault.probe(PROBE).unwrap();
    assert!(
        fake.revoked_leases()
            .iter()
            .any(|id| id == "database/creds/billing/missing-pw-1")
    );
    assert!(
        !fake
            .live_leases()
            .contains("database/creds/billing/missing-pw-1"),
        "rejected lease must not remain live"
    );
}

#[test]
fn a_late_lease_crossing_into_the_tokens_final_tenth_is_still_revoked() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    // 2-second token: `usable_until` is 1.8 s (90%), actual `expires_at` is 2.0 s.
    // Block replacement logins with an outage (503) so the original token stays
    // in hand without triggering a login refusal.
    fake.token_life(2);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    // Prime mount discovery while the token is fresh.
    settled(&mut vault).unwrap();
    fake.login_status(Some(503));

    // Wait until ~1.55 s into the 2.0 s token life: still < 1.8 s (`usable`
    // is true when the read starts), and a 350 ms late reply arrives at ~1.90 s
    // (past `usable_until` 1.8 s, but before `expires_at` 2.0 s).
    std::thread::sleep(Duration::from_millis(1_550));
    let revoked_before = fake.revoked_leases().len();
    fake.next(Script::Late(Duration::from_millis(350)));
    assert_eq!(
        refusal(vault.fetch_short_lived_credential(&reference(), Duration::from_millis(100))),
        VaultError::Timeout
    );
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        fake.revoked_leases().len().checked_sub(revoked_before),
        Some(1),
        "still-unexpired token past its 90% read cutoff must still revoke the late lease"
    );
}

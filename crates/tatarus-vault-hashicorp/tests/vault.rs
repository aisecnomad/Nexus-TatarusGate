//! The adapter against a stand-in Vault: what is released, what is
//! refused, what each failure is, and the deadline.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use common::{
    FakeVault, REFERENCE, Script, Stored, T0, TENANT, VAULT_PATH, World, billing, gateway,
    reference, spec, spiffe,
};
use http::Method;
use tatarus_core::TrustDomain;
use tatarus_devpki::DevCa;
use tatarus_vault::{
    CredentialError, CredentialKind, ExternalVaultKind, ExternalVaultPort, RawVaultReply,
    VAULT_DEADLINE, VaultError, VaultSecretRef,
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
    let mut last = Err(VaultError::Timeout);
    for _ in 0..8 {
        last = fetch(vault);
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
    assert_eq!(reply.secret, fake.issued().last().unwrap().as_str());
    // The lease of the stand-in's database role, counted from when the read
    // was asked.
    assert_eq!(reply.expires_at, T0.plus(Duration::from_secs(240)));
    assert!(reply.elapsed <= VAULT_DEADLINE, "{:?}", reply.elapsed);
    // The secret is not printed.
    assert!(!format!("{reply:?}").contains(&reply.secret));

    // A new lease and a new value at each read, with the same token.
    let again = settled(&mut vault).unwrap();
    assert_ne!(again.secret, reply.secret);
    let seen = fake.seen();
    let login = &seen[0];
    assert_eq!(login.method, Method::POST);
    assert_eq!(login.path, "/v1/auth/cert/login");
    assert_eq!(login.body, br#"{"name":"tatarus"}"#);
    assert_eq!(login.caller, gateway());
    assert_eq!(login.tokens, 0);
    let reads: Vec<_> = seen.iter().filter(|s| s.method == Method::GET).collect();
    assert_eq!(reads.len(), 2);
    for read in reads {
        assert_eq!(read.path, format!("/v1/{VAULT_PATH}"));
        assert_eq!(read.tokens, 1);
        assert_eq!(read.token.as_deref(), Some("hvs.CAESIstandin0000"));
        assert!(read.body.is_empty());
    }
    assert_eq!(fake.logins(), 1);
    // Nothing secret in the adapter's own description.
    let printed = format!("{vault:?}");
    assert!(!printed.contains("hvs."), "{printed}");
    assert!(!printed.contains(&reply.secret), "{printed}");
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
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    for other in [
        VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, TENANT, "billing/other").unwrap(),
        VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "globex", REFERENCE).unwrap(),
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
        // A reply that holds a Vault token, or a response-wrapping token.
        r#"{"request_id":"r","lease_id":"x/1","renewable":true,"lease_duration":60,"data":{"password":"A1a-stored-value"},"wrap_info":null,"warnings":null,"auth":{"client_token":"hvs.other","lease_duration":60},"mount_type":""}"#,
        r#"{"request_id":"r","lease_id":"x/1","renewable":true,"lease_duration":60,"data":{"password":"A1a-stored-value"},"wrap_info":{"token":"hvs.wrap","ttl":60},"warnings":null,"auth":null,"mount_type":""}"#,
    ] {
        fake.next(Script::ok(body));
        assert_eq!(
            refusal(fetch(&mut vault)),
            VaultError::NonCompliantCredential(CredentialError::ForbiddenCredentialKind),
            "{body}"
        );
    }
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
        Script::ok(&large),
        // A success that is not a read's answer.
        Script::status(204, ""),
        Script::status(
            202,
            r#"{"lease_id":"x/1","lease_duration":60,"data":{"password":"A1a-value"}}"#,
        ),
    ] {
        fake.next(script);
        assert_eq!(
            refusal(fetch(&mut vault)),
            VaultError::NonCompliantCredential(CredentialError::InvalidSecretValue)
        );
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
    assert_eq!(reply.secret, fake.issued().last().unwrap().as_str());
    assert_eq!(fake.logins(), 2);
    let tokens: Vec<_> = fake
        .seen()
        .into_iter()
        .filter(|s| s.method == Method::GET)
        .map(|s| s.token.unwrap())
        .collect();
    assert_eq!(
        tokens,
        [
            "hvs.CAESIstandin0000",
            "hvs.CAESIstandin0000",
            "hvs.CAESIstandin0002"
        ]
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
    // Then, for ten seconds, a `403` is the policy's answer.
    for _ in 0..5 {
        assert_eq!(refusal(settled(&mut vault)), VaultError::SecretNotFound);
    }
    assert_eq!(fake.logins(), 2);
    assert_eq!(fake.reads(), 7);
}

#[test]
fn a_refused_login_is_an_outage_and_is_not_tried_again_at_once() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    let other = spiffe("billing-agent");
    let mut vault = world.vault_as(&other, fake.address, vec![billing()]);

    assert_eq!(vault.probe(PROBE), Err(VaultError::Unavailable));
    assert_eq!(fake.logins(), 1);
    // A read within a second of the refusal does not log in again.
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Unavailable);
    assert_eq!(fake.logins(), 1);
    assert_eq!(fake.reads(), 0);
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Unavailable);
    assert_eq!(fake.logins(), 2);
    assert_eq!(fake.reads(), 0);

    // The same Vault admits it once its role does.
    fake.admit(&other, true);
    std::thread::sleep(Duration::from_millis(1_100));
    settled(&mut vault).unwrap();
    assert_eq!(fake.seen()[2].caller, other);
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

    // No time at all: nothing is asked.
    let reads = fake.reads();
    assert_eq!(
        refusal(vault.fetch_short_lived_credential(&reference(), Duration::ZERO)),
        VaultError::Timeout
    );
    assert_eq!(fake.reads(), reads);

    // The late answers were dropped: the next read gets a new one.
    std::thread::sleep(Duration::from_millis(600));
    let late = fake.issued();
    let reply = settled(&mut vault).unwrap();
    assert!(!late.contains(&reply.secret));
}

#[test]
fn the_token_is_replaced_before_it_runs_out() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.token_life(3);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    assert_eq!(fake.logins(), 1);

    // Two thirds of three seconds, with no read in between.
    let waited = Instant::now();
    while fake.logins() < 2 {
        assert!(waited.elapsed() < Duration::from_secs(5), "no new login");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        waited.elapsed() >= Duration::from_millis(1_800),
        "{:?}",
        waited.elapsed()
    );
    assert_eq!(fake.reads(), 0);
    settled(&mut vault).unwrap();
    let read = fake
        .seen()
        .into_iter()
        .find(|s| s.method == Method::GET)
        .unwrap();
    assert_eq!(read.token.as_deref(), Some("hvs.CAESIstandin0001"));
}

#[test]
fn a_token_that_could_not_be_replaced_is_used_until_its_last_tenth_and_then_not() {
    let world = World::new();
    let fake = FakeVault::start(&world);
    fake.token_life(3);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    let start = Instant::now();
    vault.probe(PROBE).unwrap();
    // The replacement, two seconds in, is refused.
    fake.admit(&gateway(), false);
    while fake.logins() < 2 {
        assert!(start.elapsed() < Duration::from_secs(5), "no new login");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Still inside nine tenths of the token's life: the old token is used.
    assert!(
        start.elapsed() < Duration::from_millis(2_500),
        "{:?}",
        start.elapsed()
    );
    settled(&mut vault).unwrap();
    // Past them: a read must log in, and the login is refused.
    std::thread::sleep(Duration::from_millis(2_800).saturating_sub(start.elapsed()));
    assert_eq!(refusal(fetch(&mut vault)), VaultError::Unavailable);
    assert_eq!(fake.reads(), 1);
}

#[test]
fn the_broker_releases_it_to_the_egress_gateway_and_never_to_an_agent() {
    use tatarus_core::{BackendName, Subject};
    use tatarus_vault::{
        CallerRole, CredentialReleaseRequest, DelegationTokenProof, ReleaseOutcome, ReleaseProof,
        RouteKind, VaultBroker, VaultDenyReason,
    };

    let world = World::new();
    let fake = FakeVault::start(&world);
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let target = BackendName::parse("billing-api").unwrap();
    let secret = reference().with_bound_backend(target.clone());
    let proof = ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti_01".to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: TENANT.to_owned(),
        audience: target.clone(),
        expires_at: T0.plus(Duration::from_secs(600)),
        revoked: false,
        approval_digest: None,
    });
    let request = |caller_role| CredentialReleaseRequest {
        caller_role,
        route_kind: RouteKind::ToolBackend,
        target_backend: &target,
        requires_brokered_credential: true,
        secret_ref: Some(&secret),
        proof: Some(&proof),
        required_approval_digest: None,
        action_digest: None,
    };
    let mut broker = VaultBroker::default();

    // An agent never gets it, and Vault is not asked.
    match broker.release_for_egress(&request(CallerRole::AgentWorkload), &mut vault, T0) {
        ReleaseOutcome::Denied { detail, .. } => {
            assert_eq!(detail, VaultDenyReason::DirectAgentReadForbidden);
        }
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Released { .. }
        | ReleaseOutcome::Outage(_)) => panic!("{other:?}"),
    }
    assert_eq!(fake.reads(), 0);

    let mut released = None;
    for _ in 0..8 {
        match broker.release_for_egress(&request(CallerRole::EgressGateway), &mut vault, T0) {
            ReleaseOutcome::Released {
                credential,
                served_from_model_lease,
            } => {
                assert!(!served_from_model_lease);
                released = Some(credential);
                break;
            }
            ReleaseOutcome::Outage(outage) if outage.detail == VaultError::Timeout => {}
            other @ (ReleaseOutcome::NotRequired
            | ReleaseOutcome::Denied { .. }
            | ReleaseOutcome::Outage(_)) => panic!("{other:?}"),
        }
    }
    let credential = released.unwrap();
    let value = fake.issued().last().unwrap().clone();
    assert_eq!(credential.header_name(), "x-api-key");
    assert_eq!(credential.format_egress_header_value(), value);
    assert_eq!(credential.expires_at(), T0.plus(Duration::from_secs(240)));
    // What a tool echoes back to the agent is scrubbed of it.
    let echoed = credential.scrub_agent_visible_text(&format!("upstream said: key={value}"));
    assert!(!echoed.contains(&value), "{echoed}");

    // A value Vault stores is an outage for the tool route, not a release.
    fake.next(Script::ok(
        r#"{"lease_id":"","lease_duration":2764800,"data":{"password":"A1a-stored-value"},"wrap_info":null,"auth":null}"#,
    ));
    match broker.release_for_egress(&request(CallerRole::EgressGateway), &mut vault, T0) {
        ReleaseOutcome::Outage(outage) => {
            assert_eq!(outage.http_status, 503);
            assert_eq!(
                outage.detail,
                VaultError::NonCompliantCredential(CredentialError::ForbiddenCredentialKind)
            );
        }
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Denied { .. }
        | ReleaseOutcome::Released { .. }) => panic!("{other:?}"),
    }
}

#[test]
fn a_lease_longer_than_the_brokers_ceiling_is_refused_by_the_broker() {
    use tatarus_core::{BackendName, Subject};
    use tatarus_vault::{
        CallerRole, CredentialReleaseRequest, DelegationTokenProof, ReleaseOutcome, ReleaseProof,
        RouteKind, VaultBroker,
    };

    let world = World::new();
    let fake = FakeVault::start(&world);
    // Vault's default for a database role: an hour.
    fake.store(
        VAULT_PATH,
        Stored::Leased {
            lease_seconds: 3_600,
        },
    );
    let mut vault = world.vault_at(fake.address, vec![billing()]);
    vault.probe(PROBE).unwrap();
    let target = BackendName::parse("billing-api").unwrap();
    let secret = reference().with_bound_backend(target.clone());
    let proof = ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti_02".to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: TENANT.to_owned(),
        audience: target.clone(),
        expires_at: T0.plus(Duration::from_secs(600)),
        revoked: false,
        approval_digest: None,
    });
    let mut broker = VaultBroker::default();
    let outcome = broker.release_for_egress(
        &CredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind: RouteKind::ToolBackend,
            target_backend: &target,
            requires_brokered_credential: true,
            secret_ref: Some(&secret),
            proof: Some(&proof),
            required_approval_digest: None,
            action_digest: None,
        },
        &mut vault,
        T0,
    );
    match outcome {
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
    // The same reference for two tenants is two secrets.
    let mut globex = billing();
    globex.tenant_id = "globex".to_owned();
    let vault = start(vec![billing(), globex]).unwrap();
    assert_eq!(vault.secrets(), 2);

    for (mount, role) in [
        ("cert", ""),
        ("", "tatarus"),
        ("cert/../token", "tatarus"),
        ("cert", "a\"b"),
    ] {
        let mut config = common::config(address, vec![billing()]);
        config.login.mount = mount.to_owned();
        config.login.role = role.to_owned();
        match HashiCorpVault::start(
            config,
            world.client(&gateway()),
            std::sync::Arc::new(tatarus_core::SystemClock),
        ) {
            Err(HashiCorpError::Config(ConfigError::Login)) => {}
            other => panic!("{mount} {role}: {other:?}"),
        }
    }
}

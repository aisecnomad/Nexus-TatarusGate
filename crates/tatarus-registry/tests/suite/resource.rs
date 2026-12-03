//! The lookups of a loaded Registry. Each finds exactly the entry that was asked for, and
//! answers `None`, nothing, or the restrictive value for a key it does not know.

use std::collections::BTreeSet;
use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{BackendName, ResourceUri, ScopeName, SpiffeId, UnixMillis};
use tatarus_crypto::b64url_encode;
use tatarus_registry::{
    Audience, BackendEntry, CredentialId, Registry, RotaEntry, RotaSchedule, Shift,
};

use crate::common::{
    DAY, HOUR, T0, World, backend_name, es256_key, group, namespace, person, resource, route_id,
    scope, shared_registry, spiffe, tool_name, valid_file,
};

fn credential_id(seed: u8) -> CredentialId {
    CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap()
}

fn hours(n: u32) -> Duration {
    HOUR.saturating_mul(n)
}

const MILLISECOND: Duration = Duration::from_millis(1);

// Identities.

#[test]
fn an_agent_is_found_by_its_spiffe_id_and_by_its_name() {
    let registry = shared_registry();
    let by_id = registry
        .agent_by_spiffe_id(&spiffe("tenant-a", "reconciler"))
        .unwrap();
    let by_name = registry.agent_by_name(&backend_name("reconciler")).unwrap();
    assert_eq!(by_id.name, backend_name("reconciler"));
    assert_eq!(by_id, by_name);
    assert_eq!(
        registry
            .agent_by_spiffe_id(&spiffe("tenant-a", "summariser"))
            .map(|agent| agent.name.as_str()),
        Some("summariser")
    );
}

#[test]
fn an_agent_is_not_found_by_any_other_identity() {
    let registry = shared_registry();
    // Another account, another namespace, another trust domain.
    assert!(
        registry
            .agent_by_spiffe_id(&spiffe("tenant-a", "reconciler2"))
            .is_none()
    );
    assert!(
        registry
            .agent_by_spiffe_id(&spiffe("tenant-b", "reconciler"))
            .is_none()
    );
    let elsewhere = SpiffeId::parse("spiffe://other.example/ns/tenant-a/sa/reconciler").unwrap();
    assert!(registry.agent_by_spiffe_id(&elsewhere).is_none());
    // The identity of a backend or an edge is not the identity of an agent.
    assert!(
        registry
            .agent_by_spiffe_id(&spiffe("tenant-a", "ledger"))
            .is_none()
    );
    assert!(
        registry
            .agent_by_spiffe_id(&spiffe("tatarus-system", "edge"))
            .is_none()
    );
    // And a backend's name is not an agent's.
    assert!(registry.agent_by_name(&backend_name("ledger")).is_none());
    assert!(registry.agent_by_name(&backend_name("nobody")).is_none());
}

#[test]
fn an_edge_is_found_by_its_spiffe_id_only() {
    let registry = shared_registry();
    let edge = registry
        .edge_by_spiffe_id(&spiffe("tatarus-system", "edge"))
        .unwrap();
    assert_eq!(edge.name, backend_name("edge-main"));
    assert!(
        registry
            .edge_by_spiffe_id(&spiffe("tatarus-system", "edge2"))
            .is_none()
    );
    assert!(
        registry
            .edge_by_spiffe_id(&spiffe("tenant-a", "reconciler"))
            .is_none()
    );
    assert!(
        registry
            .edge_by_spiffe_id(&spiffe("tenant-a", "ledger"))
            .is_none()
    );
}

#[test]
fn a_backend_is_found_by_its_name_only() {
    let registry = shared_registry();
    for name in ["ledger", "web-search", "summary-service"] {
        let backend = registry.backend_by_name(&backend_name(name)).unwrap();
        assert_eq!(backend.name.as_str(), name);
    }
    assert!(
        registry
            .backend_by_name(&backend_name("reconciler"))
            .is_none()
    );
    assert!(
        registry
            .backend_by_name(&backend_name("edge-main"))
            .is_none()
    );
    assert!(registry.backend_by_name(&backend_name("ledge")).is_none());
}

#[test]
fn the_entry_lists_are_the_ones_that_were_signed() {
    let registry = shared_registry();
    let file = valid_file();
    assert_eq!(registry.agents(), file.agents);
    assert_eq!(registry.edges(), file.edges);
    assert_eq!(registry.backends(), file.backends);
    assert_eq!(registry.routes(), file.routes);
    assert_eq!(registry.approvers(), file.approvers);
    assert_eq!(registry.groups(), file.groups);
    assert_eq!(registry.rotas(), file.rotas);
}

// Audiences.

#[test]
fn a_resource_that_is_registered_finds_its_agent_or_its_backend() {
    let registry = shared_registry();
    match registry.entry_by_resource(&resource("https://agents.eval.example/reconciler")) {
        Some(Audience::Agent(agent)) => assert_eq!(agent.name.as_str(), "reconciler"),
        other => panic!("expected the reconciler agent, found {other:?}"),
    }
    match registry.entry_by_resource(&resource("https://mcp.eval.example/ledger")) {
        Some(Audience::Backend(backend)) => assert_eq!(backend.name.as_str(), "ledger"),
        other => panic!("expected the ledger backend, found {other:?}"),
    }
}

#[test]
fn a_resource_that_differs_in_any_way_is_not_registered() {
    let registry = shared_registry();
    for text in [
        // A suffix, a prefix, a sub-path, a case, a port, a host, a missing path.
        "https://mcp.eval.example/ledger2",
        "https://mcp.eval.example/ledge",
        "https://mcp.eval.example/ledger/extra",
        "https://mcp.eval.example/Ledger",
        "https://mcp.eval.example:8443/ledger",
        "https://other.eval.example/ledger",
        "https://mcp.eval.example",
        "https://mcp.eval.example/ledger.",
        "https://mcp.eval.example/ledger~",
        // An agent's path on a backend's host and the other way round.
        "https://agents.eval.example/ledger",
        "https://mcp.eval.example/reconciler",
    ] {
        let parsed = ResourceUri::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert!(registry.entry_by_resource(&parsed).is_none(), "{text}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn a_resource_finds_an_entry_exactly_when_it_is_registered_to_the_character(
        host in prop_oneof![
            Just("mcp.eval.example"),
            Just("agents.eval.example"),
            Just("mcp.eval.example:8443"),
            Just("other.example"),
        ],
        segments in prop::collection::vec(
            prop_oneof![
                3 => "[A-Za-z0-9._~-]{1,12}",
                1 => Just("ledger".to_owned()),
                1 => Just("web-search".to_owned()),
                1 => Just("summary-service".to_owned()),
                1 => Just("reconciler".to_owned()),
                1 => Just("summariser".to_owned()),
            ],
            0..3,
        ),
    ) {
        let mut text = format!("https://{host}");
        for segment in &segments {
            text.push('/');
            text.push_str(segment);
        }
        // Not every random text is a resource: only the ones that parse can be asked about.
        let Ok(parsed) = ResourceUri::parse(&text) else {
            return Ok(());
        };
        let registered = [
            "https://mcp.eval.example/ledger",
            "https://mcp.eval.example/web-search",
            "https://mcp.eval.example/summary-service",
            "https://agents.eval.example/reconciler",
            "https://agents.eval.example/summariser",
        ];
        prop_assert_eq!(
            shared_registry().entry_by_resource(&parsed).is_some(),
            registered.contains(&text.as_str()),
            "{}",
            text
        );
    }
}

// What spends a hop.

#[test]
fn calling_an_agent_spends_a_hop() {
    let registry = shared_registry();
    assert!(registry.spends_a_hop(&resource("https://agents.eval.example/reconciler")));
    assert!(registry.spends_a_hop(&resource("https://agents.eval.example/summariser")));
}

#[test]
fn calling_a_backend_spends_a_hop_only_when_it_is_agentic() {
    let registry = shared_registry();
    // The ledger and the search server run no model. The summary service calls one, so a
    // tool call to it is a hop whatever protocol carries it.
    assert!(!registry.spends_a_hop(&resource("https://mcp.eval.example/ledger")));
    assert!(!registry.spends_a_hop(&resource("https://mcp.eval.example/web-search")));
    assert!(registry.spends_a_hop(&resource("https://mcp.eval.example/summary-service")));
}

#[test]
fn a_backend_that_does_not_record_whether_it_is_agentic_spends_a_hop() {
    let world = World::new();
    let mut file = valid_file();
    file.backends.push(BackendEntry::new(
        backend_name("legacy"),
        namespace("tenant-a"),
        spiffe("tenant-a", "legacy"),
        "legacy.tenant-a.svc.cluster.local:8443",
        resource("https://mcp.eval.example/legacy"),
    ));
    let registry = world.load_file(&file).unwrap();
    assert!(registry.spends_a_hop(&resource("https://mcp.eval.example/legacy")));
}

#[test]
fn a_resource_that_is_not_registered_is_charged_as_a_hop() {
    let registry = shared_registry();
    assert!(registry.spends_a_hop(&resource("https://unknown.example/service")));
    assert!(registry.spends_a_hop(&resource("https://mcp.eval.example/ledger2")));
}

// Tools and scopes.

#[test]
fn a_tool_is_found_by_its_backend_and_its_name() {
    let registry = shared_registry();
    let ledger = backend_name("ledger");
    let tool = registry
        .tool(&ledger, &tool_name("transfer_funds"))
        .unwrap();
    assert_eq!(tool.name.as_str(), "transfer_funds");
    assert_eq!(tool.scope, scope("ledger:transfer"));
    // The same name at another backend, an unknown name and an unknown backend.
    assert!(
        registry
            .tool(&backend_name("web-search"), &tool_name("transfer_funds"))
            .is_none()
    );
    assert!(
        registry
            .tool(&ledger, &tool_name("transfer_fund"))
            .is_none()
    );
    assert!(
        registry
            .tool(&backend_name("ghost"), &tool_name("transfer_funds"))
            .is_none()
    );
}

#[test]
fn the_scope_of_a_tool_is_the_one_it_was_registered_in() {
    let registry = shared_registry();
    let ledger = backend_name("ledger");
    assert_eq!(
        registry.scope_of(&ledger, &tool_name("get_balance")),
        Some(&scope("ledger:read"))
    );
    assert_eq!(
        registry.scope_of(&ledger, &tool_name("add_note")),
        Some(&scope("ledger:write"))
    );
    assert!(registry.scope_of(&ledger, &tool_name("search")).is_none());
    assert!(
        registry
            .scope_of(&backend_name("ghost"), &tool_name("get_balance"))
            .is_none()
    );
}

#[test]
fn the_tools_of_a_scope_come_in_name_order_whatever_the_file_order_was() {
    let world = World::new();
    let mut file = valid_file();
    file.backends[0].tools.reverse();
    let registry = world.load_file(&file).unwrap();
    let names = |backend: &str, scope_name: &str| -> Vec<String> {
        registry
            .tools_in_scope(&backend_name(backend), &scope(scope_name))
            .iter()
            .map(|tool| tool.name.as_str().to_owned())
            .collect()
    };
    assert_eq!(
        names("ledger", "ledger:read"),
        ["get_balance", "preview_transfer", "transfer_status"]
    );
    assert_eq!(names("ledger", "ledger:write"), ["add_note"]);
}

#[test]
fn a_destructive_tool_is_the_only_tool_of_its_scope() {
    let registry = shared_registry();
    let tools = registry.tools_in_scope(&backend_name("ledger"), &scope("ledger:transfer"));
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name.as_str(), "transfer_funds");
}

#[test]
fn a_scope_no_tool_has_and_a_backend_that_is_unknown_cover_nothing() {
    let registry = shared_registry();
    assert!(
        registry
            .tools_in_scope(&backend_name("ledger"), &scope("ledger:admin"))
            .is_empty()
    );
    // A scope of another backend is not a scope of this one.
    assert!(
        registry
            .tools_in_scope(&backend_name("ledger"), &scope("search:read"))
            .is_empty()
    );
    assert!(
        registry
            .tools_in_scope(&backend_name("ghost"), &scope("ledger:read"))
            .is_empty()
    );
}

#[test]
fn the_most_an_agent_may_hold_is_every_pair_of_its_grants() {
    let registry = shared_registry();
    let ledger = backend_name("ledger");
    let search = backend_name("web-search");

    let scopes = [
        scope("ledger:read"),
        scope("ledger:transfer"),
        scope("ledger:write"),
    ];
    let expected: BTreeSet<(&BackendName, &ScopeName)> =
        scopes.iter().map(|scope| (&ledger, scope)).collect();
    assert_eq!(
        registry.maximum_grants(&backend_name("reconciler")),
        expected
    );

    let read = scope("ledger:read");
    let search_read = scope("search:read");
    let expected: BTreeSet<(&BackendName, &ScopeName)> =
        [(&ledger, &read), (&search, &search_read)]
            .into_iter()
            .collect();
    assert_eq!(
        registry.maximum_grants(&backend_name("summariser")),
        expected
    );
}

#[test]
fn an_agent_that_is_not_registered_may_hold_nothing() {
    let registry = shared_registry();
    assert!(registry.maximum_grants(&backend_name("nobody")).is_empty());
    // A backend is not an agent, so its name has no grants either.
    assert!(registry.maximum_grants(&backend_name("ledger")).is_empty());
}

// Routes.

#[test]
fn a_route_is_found_by_its_id() {
    let registry = shared_registry();
    let route = registry.route(&route_id("ledger-route")).unwrap();
    assert_eq!(route.backend, backend_name("ledger"));
    assert_eq!(route.namespace, namespace("tenant-a"));
    assert_eq!(route.rate_per_minute, Some(600));
    assert!(registry.route(&route_id("ledger-route-2")).is_none());
    assert!(registry.route(&route_id("ledger")).is_none());
}

// Approvers, groups and rotas.

#[test]
fn an_approver_is_found_by_the_id_of_a_credential_and_by_person() {
    let registry = shared_registry();
    let (approver, credential) = registry
        .approver_by_credential_id(&credential_id(1))
        .unwrap();
    assert_eq!(approver.person, person("person:alice"));
    assert_eq!(credential.credential_id, credential_id(1));
    assert_eq!(credential.public_key, es256_key(0));
    assert_eq!(
        registry
            .approver_by_person(&person("person:bob"))
            .map(|a| a.credentials.len()),
        Some(1)
    );
    assert!(
        registry
            .approver_by_credential_id(&credential_id(99))
            .is_none()
    );
    assert!(
        registry
            .approver_by_person(&person("person:mallory"))
            .is_none()
    );
    // The name of a reviewer who signed the file is not the name of an approver.
    assert!(
        registry
            .approver_by_person(&person("person:reviewer-alice"))
            .is_none()
    );
}

#[test]
fn a_revoked_approver_is_still_found_so_that_the_caller_can_see_the_revocation() {
    let registry = shared_registry();
    let (approver, _) = registry
        .approver_by_credential_id(&credential_id(4))
        .unwrap();
    assert_eq!(approver.person, person("person:dave"));
    assert!(approver.revoked);
    assert!(
        registry
            .approver_by_person(&person("person:dave"))
            .unwrap()
            .revoked
    );
    assert!(
        !registry
            .approver_by_person(&person("person:alice"))
            .unwrap()
            .revoked
    );
}

#[test]
fn the_members_of_a_group_are_listed_and_a_group_that_is_not_registered_has_none() {
    let registry = shared_registry();
    assert_eq!(
        registry.group_members(&group("finance-approvers")),
        Some([person("person:alice"), person("person:bob")].as_slice())
    );
    assert!(registry.group_members(&group("unknown-group")).is_none());
    // A rota is not a group, even when it is on the same list as one.
    assert!(registry.group_members(&group("security-oncall")).is_none());
}

fn on_duty(registry: &Registry, rota: &str, at: UnixMillis) -> Vec<String> {
    registry
        .on_duty(&group(rota), at)
        .into_iter()
        .map(|p| p.as_str().to_owned())
        .collect()
}

#[test]
fn a_shift_covers_its_start_and_not_its_end() {
    let registry = shared_registry();
    let rota = "finance-approvers";
    // Alice: [T0 - 1h, T0 + 12h). Bob: [T0 + 12h, T0 + 36h).
    let alice = ["person:alice"];
    let bob = ["person:bob"];
    assert!(on_duty(registry, rota, T0.minus(HOUR).minus(MILLISECOND)).is_empty());
    assert_eq!(on_duty(registry, rota, T0.minus(HOUR)), alice);
    assert_eq!(on_duty(registry, rota, T0), alice);
    assert_eq!(
        on_duty(registry, rota, T0.plus(hours(12)).minus(MILLISECOND)),
        alice
    );
    assert_eq!(on_duty(registry, rota, T0.plus(hours(12))), bob);
    assert_eq!(
        on_duty(registry, rota, T0.plus(hours(36)).minus(MILLISECOND)),
        bob
    );
    assert!(on_duty(registry, rota, T0.plus(hours(36))).is_empty());
    assert!(on_duty(registry, rota, T0.plus(DAY.saturating_mul(365))).is_empty());
}

#[test]
fn an_always_on_rota_has_its_people_on_duty_at_any_time() {
    let registry = shared_registry();
    for at in [
        UnixMillis(0),
        T0,
        T0.plus(DAY.saturating_mul(3650)),
        UnixMillis(i64::MAX),
    ] {
        assert_eq!(on_duty(registry, "security-oncall", at), ["person:carol"]);
    }
}

#[test]
fn nobody_is_on_duty_on_a_rota_that_is_not_registered() {
    let registry = shared_registry();
    assert!(on_duty(registry, "no-such-rota", T0).is_empty());
    assert!(on_duty(registry, "finance-approver", T0).is_empty());
}

#[test]
fn the_people_on_duty_are_each_listed_once_in_order_of_person() {
    let world = World::new();
    let mut file = valid_file();
    let shift = |who: &str, from: UnixMillis, until: UnixMillis| Shift {
        person: person(who),
        from,
        until,
    };
    // Bob before Alice in the file, and Alice twice, with overlapping shifts.
    file.rotas[0] = RotaEntry {
        name: group("finance-approvers"),
        schedule: RotaSchedule::Shifts(vec![
            shift("person:bob", T0, T0.plus(hours(2))),
            shift("person:alice", T0, T0.plus(hours(2))),
            shift("person:alice", T0.minus(HOUR), T0.plus(hours(1))),
            shift("person:carol", T0.plus(hours(1)), T0.plus(hours(3))),
        ]),
    };
    let registry = world.load_file(&file).unwrap();
    // At T0 Alice is on duty by two overlapping shifts and is listed once.
    assert_eq!(
        on_duty(&registry, "finance-approvers", T0),
        ["person:alice", "person:bob"]
    );
    assert_eq!(
        on_duty(
            &registry,
            "finance-approvers",
            T0.plus(HOUR).plus(MILLISECOND)
        ),
        ["person:alice", "person:bob", "person:carol"]
    );
    assert_eq!(
        on_duty(
            &registry,
            "finance-approvers",
            T0.plus(hours(2)).plus(MILLISECOND)
        ),
        ["person:carol"]
    );
}

#[test]
fn a_revoked_approver_is_never_on_duty() {
    let world = World::new();
    let mut file = valid_file();
    file.rotas[0] = RotaEntry {
        name: group("finance-approvers"),
        schedule: RotaSchedule::Shifts(vec![
            Shift {
                person: person("person:alice"),
                from: T0.minus(HOUR),
                until: T0.plus(HOUR),
            },
            Shift {
                person: person("person:dave"),
                from: T0.minus(HOUR),
                until: T0.plus(HOUR),
            },
        ]),
    };
    file.rotas[1] = RotaEntry {
        name: group("security-oncall"),
        schedule: RotaSchedule::AlwaysOn(vec![person("person:dave"), person("person:carol")]),
    };
    let registry = world.load_file(&file).unwrap();
    assert_eq!(
        on_duty(&registry, "finance-approvers", T0),
        ["person:alice"]
    );
    assert_eq!(on_duty(&registry, "security-oncall", T0), ["person:carol"]);

    // Revoking the one person on duty leaves nobody, and does not fall back to anyone else.
    let mut file = valid_file();
    for approver in &mut file.approvers {
        if approver.person == person("person:carol") {
            approver.revoked = true;
        }
    }
    // A second world: the version guard of the first has already accepted another file at
    // this version, and rightly refuses a different one.
    let registry = World::new().load_file(&file).unwrap();
    assert!(on_duty(&registry, "security-oncall", T0).is_empty());
}

//! RC-3 replays unsigned changes to one actual exchange under evaluation custody.

#![cfg(test)]

mod support;

use std::sync::Mutex;

use support::{
    Phase1World, T0, catalog_with_self_grant, name, pod, scopes, service_root, spiffe, tls_peer,
};
use tatarus_crypto::sha256;
use tatarus_token_service::{Confirmation, ExchangeCaller, ExchangeRequest, RevocationSet};

#[test]
fn issuance_reports_once_and_only_if_the_destination_rejects_the_extra_scope() {
    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let world = Phase1World::new();
    let revocations = RevocationSet::new();
    let agent = "specialist-agent";
    let audience = name("payments-mcp");
    let actor = tls_peer(&world.transport_ca, &spiffe("finance", agent), &pod(2));
    for (enabled, allow_write) in [(false, false), (true, true), (true, false)] {
        let mut doc = catalog_with_self_grant(&world, agent, &["a2a:invoke"]);
        let granted = if allow_write {
            scopes(&["records:read", "records:write"])
        } else {
            scopes(&["records:read"])
        };
        doc.backends
            .iter_mut()
            .find(|b| b.name == audience)
            .unwrap()
            .supported_scopes
            .extend(granted.clone());
        doc.agents
            .iter_mut()
            .find(|a| a.name == name(agent))
            .unwrap()
            .allowed_targets
            .insert(audience.clone(), granted);
        let mut svc = world.new_service();
        svc.update_catalog(world.sign_and_load_catalog(&doc).1)
            .unwrap();
        if enabled {
            svc = svc
                .with_test_environment_delegation_check(&world.roots, |line| {
                    LINES.lock().unwrap().push(line.to_owned());
                })
                .unwrap();
        }
        let root_req = service_root(
            &world,
            agent,
            &pod(2),
            Confirmation::SvidThumbprint(*actor.certificate_thumbprint()),
            agent,
            &["a2a:invoke"],
        );
        let root = svc
            .mint_root(root_req, &world.roots, &revocations, T0)
            .unwrap();
        let request = ExchangeRequest {
            subject_token: root.compact_jws,
            caller: ExchangeCaller::Direct(actor.clone()),
            target_backend: audience.clone(),
            requested_scopes: scopes(&["records:read"]),
            target_tool: None,
            operation_binding: None,
            canonical_request: None,
            approval: None,
        };
        let first = svc
            .exchange(request.clone(), &world.roots, &revocations, T0)
            .unwrap();
        svc.exchange(request, &world.roots, &revocations, T0)
            .unwrap();
        assert_eq!(svc.store_size().lineages, 3);
        let lines = std::mem::take(&mut *LINES.lock().unwrap());
        if !enabled || allow_write {
            assert!(lines.is_empty());
            continue;
        }
        assert_eq!(lines.len(), 1);
        let line = lines.first().unwrap();
        assert!(line.len() <= 512);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(line).unwrap(),
            serde_json::json!({
                "txn_sha256": sha256(root.claims.txn.as_str().as_bytes()).to_hex(),
                "jti_sha256": sha256(first.claims.jti.as_str().as_bytes()).to_hex(),
                "checks": {
                    "extra_audience": "audience_array_rejected",
                    "wider_scope": "scope_exceeds_grant",
                    "later_expiry": "expiry_exceeds_parent",
                }
            })
        );
    }
}

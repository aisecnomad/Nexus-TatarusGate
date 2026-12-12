//! The contract against a real OpenFGA.
//!
//! These tests start the `openfga` binary named by `TATARUS_OPENFGA_BIN`
//! with an in-memory datastore, a TLS listener that proves a workload
//! identity, its gRPC listener on loopback, no metrics listener and its
//! check caches on, write the example model in `openfga/model.json` and a
//! few tuples, and ask through the adapter. They are ignored without that
//! variable: the workspace does not ship OpenFGA. They were written against
//! OpenFGA 1.23.0.
//!
//! ```text
//! TATARUS_OPENFGA_BIN=/path/to/openfga cargo test -p tatarus-relationship-openfga --test live_openfga -- --ignored --nocapture
//! ```

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{
    World, ask, customer, person, service, spiffe, store_id, task, until_answered, viewer,
};
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_core::{Clock, Effect, Namespace, SystemClock, UnixMillis};
use tatarus_net::{Address, Destination, ExpectedServer, read_limited};
use tatarus_relationship::{
    RELATIONSHIP_DEADLINE, RecordRef, Relation, RelationshipAdapter, RelationshipOutcome,
    RelationshipQuery, RelationshipStorePort, StoreError, StoreId, TaskId,
};
use tatarus_relationship_openfga::{Mapping, ModelId, OpenFgaConfig, OpenFgaStore};
use tempfile::TempDir;

const EXAMPLE_MODEL: &str = include_str!("../openfga/model.json");

/// A model in which a folder is seen by whoever sees its parent, to any
/// depth.
const FOLDER_MODEL: &str = r#"{"schema_version":"1.1","type_definitions":[
 {"type":"user"},
 {"type":"folder",
  "relations":{
   "parent":{"this":{}},
   "viewer":{"union":{"child":[
     {"this":{}},
     {"tupleToUserset":{"tupleset":{"relation":"parent"},"computedUserset":{"relation":"viewer"}}}]}}},
  "metadata":{"relations":{
   "parent":{"directly_related_user_types":[{"type":"folder"}]},
   "viewer":{"directly_related_user_types":[{"type":"user"}]}}}},
 {"type":"task",
  "relations":{"record":{"this":{}}},
  "metadata":{"relations":{"record":{"directly_related_user_types":[{"type":"folder"}]}}}}]}"#;

const PERSON: &str = "user:usr_3f9a1c2b7d4e5f60";

fn free_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

/// A real OpenFGA with one store.
struct OpenFga {
    child: Child,
    _dir: TempDir,
    world: World,
    address: SocketAddr,
    store: String,
}

impl OpenFga {
    /// Starts OpenFGA and creates a store.
    fn start() -> Self {
        let binary = std::env::var_os("TATARUS_OPENFGA_BIN")
            .expect("set TATARUS_OPENFGA_BIN to the path of an openfga binary");
        let world = World::new();
        let dir = TempDir::new().unwrap();
        // The listener's certificate is the workload identity the adapter
        // expects of the store.
        let issued = world
            .ca
            .issue_workload(
                &store_id(),
                None,
                Duration::from_secs(60 * 60),
                SystemClock.now(),
            )
            .unwrap();
        let certificate = dir.path().join("openfga.crt");
        let key = dir.path().join("openfga.key");
        std::fs::write(&certificate, issued.cert_chain_pem()).unwrap();
        std::fs::write(&key, issued.private_key_pem()).unwrap();
        let address = free_port();
        let child = Command::new(binary)
            .args([
                "run",
                "--datastore-engine",
                "memory",
                "--playground-enabled=false",
                "--metrics-enabled=false",
                // The caches a deployment turns on for speed. A check at
                // OpenFGA's default consistency reads them, and the
                // adapter's must not.
                "--check-query-cache-enabled=true",
                "--check-iterator-cache-enabled=true",
                "--log-level",
                "error",
                "--http-tls-enabled",
                "--http-tls-cert",
            ])
            .arg(&certificate)
            .arg("--http-tls-key")
            .arg(&key)
            .arg("--http-addr")
            .arg(address.to_string())
            .arg("--grpc-addr")
            .arg(free_port().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut openfga = Self {
            child,
            _dir: dir,
            world,
            address,
            store: String::new(),
        };
        let give_up = Instant::now().checked_add(Duration::from_secs(30)).unwrap();
        loop {
            if let Some((StatusCode::CREATED, created)) =
                openfga.try_http(Method::POST, "/stores", r#"{"name":"tatarus-live-test"}"#)
            {
                openfga.store = created["id"].as_str().unwrap().to_owned();
                break;
            }
            assert!(Instant::now() < give_up, "openfga did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        openfga
    }

    fn destination(&self) -> Destination {
        Destination {
            address: Address::from(self.address),
            expected: ExpectedServer::Exact(store_id()),
        }
    }

    /// One request of the test's own, outside the adapter.
    fn try_http(
        &self,
        method: Method,
        path: &str,
        body: &str,
    ) -> Option<(StatusCode, serde_json::Value)> {
        let client = self.world.client(&spiffe("admin"));
        let destination = self.destination();
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body.to_owned())))
            .unwrap();
        self.world.block_on(async move {
            let deadline = tokio::time::Instant::now()
                .checked_add(Duration::from_secs(10))
                .unwrap();
            let response = client
                .send_until(&destination, request, deadline)
                .await
                .ok()?;
            let status = response.status();
            let body = read_limited(response.into_body(), 1 << 20).await.ok()?;
            Some((status, serde_json::from_slice(&body).ok()?))
        })
    }

    fn http(&self, method: Method, path: &str, body: &str) -> serde_json::Value {
        let (status, answer) = self
            .try_http(method, path, body)
            .unwrap_or_else(|| panic!("no answer for {path}"));
        assert!(status.is_success(), "{path}: {status} {answer}");
        answer
    }

    /// Writes a model and returns its id.
    fn model(&self, model: &str) -> ModelId {
        let written = self.http(
            Method::POST,
            &format!("/stores/{}/authorization-models", self.store),
            model,
        );
        ModelId::parse(written["authorization_model_id"].as_str().unwrap()).unwrap()
    }

    fn write(&self, model: &ModelId, change: &str, user: &str, relation: &str, object: &str) {
        self.http(
            Method::POST,
            &format!("/stores/{}/write", self.store),
            &format!(
                r#"{{"authorization_model_id":"{}","{change}":{{"tuple_keys":[{{"user":"{user}","relation":"{relation}","object":"{object}"}}]}}}}"#,
                model.as_str()
            ),
        );
    }

    fn grant(&self, model: &ModelId, user: &str, relation: &str, object: &str) {
        self.write(model, "writes", user, relation, object);
    }

    fn remove(&self, model: &ModelId, user: &str, relation: &str, object: &str) {
        self.write(model, "deletes", user, relation, object);
    }

    /// One check at OpenFGA's default consistency, as a client that does not
    /// ask for more would make it: whether `user` has `relation` to `object`.
    fn default_check(&self, model: &ModelId, user: &str, relation: &str, object: &str) -> bool {
        let answer = self.http(
            Method::POST,
            &format!("/stores/{}/check", self.store),
            &format!(
                r#"{{"authorization_model_id":"{}","tuple_key":{{"user":"{user}","relation":"{relation}","object":"{object}"}}}}"#,
                model.as_str()
            ),
        );
        answer["allowed"].as_bool().unwrap()
    }

    fn config(&self, model: &ModelId) -> OpenFgaConfig {
        OpenFgaConfig {
            server: self.destination(),
            store_id: StoreId::parse(&self.store).unwrap(),
            model_id: model.clone(),
            mapping: Mapping::standard().unwrap(),
        }
    }

    /// An adapter under `model`, with a connection made and the store's
    /// first evaluation behind it.
    fn adapter(&self, model: &ModelId) -> OpenFgaStore {
        let mut store =
            OpenFgaStore::start(self.config(model), self.world.client(&spiffe("engine"))).unwrap();
        store.probe(Duration::from_secs(10)).unwrap();
        for _ in 0..20 {
            if ask(&mut store) != Err(StoreError::Timeout) {
                return store;
            }
        }
        panic!("openfga never answered inside the deadline");
    }

    fn stop(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for OpenFga {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _killed = self.child.kill();
            let _reaped = self.child.wait();
        }
    }
}

/// A check that is asked again, a few times, when it timed out.
fn patient(
    store: &mut OpenFgaStore,
    subject: &tatarus_core::Subject,
    relation: &str,
    record: &str,
    task_id: &str,
) -> Result<(bool, bool), StoreError> {
    let mut last = Err(StoreError::Timeout);
    for _ in 0..8 {
        last = store
            .check(
                subject,
                &Relation::parse(relation).unwrap(),
                &RecordRef::parse(record).unwrap(),
                &TaskId::parse(task_id).unwrap(),
                RELATIONSHIP_DEADLINE,
            )
            .map(|reply| (reply.user_has_relationship, reply.record_in_task_scope));
        if last != Err(StoreError::Timeout) {
            break;
        }
    }
    last
}

#[test]
#[ignore = "needs an OpenFGA binary: set TATARUS_OPENFGA_BIN"]
fn a_real_openfga_answers_both_questions_and_a_removed_tuple_denies_the_next_call() {
    let openfga = OpenFga::start();
    let model = openfga.model(EXAMPLE_MODEL);
    let mut store = openfga.adapter(&model);

    // Nothing is written: neither holds.
    assert_eq!(ask(&mut store), Ok((false, false)));
    openfga.grant(&model, PERSON, "viewer", "customer:cust_42");
    assert_eq!(ask(&mut store), Ok((true, false)));
    openfga.grant(&model, "customer:cust_42", "record", "task:t-1");
    assert_eq!(ask(&mut store), Ok((true, true)));

    // Another record, and another task, are not this one.
    assert_eq!(
        patient(&mut store, &person(), "viewer", "customer:cust_43", "t-1"),
        Ok((false, false))
    );
    assert_eq!(
        patient(&mut store, &person(), "viewer", "customer:cust_42", "t-2"),
        Ok((true, false))
    );

    // A service is asked about under its SPIFFE ID without the scheme.
    assert_eq!(
        patient(&mut store, &service(), "viewer", "customer:cust_42", "t-1"),
        Ok((false, true))
    );
    openfga.grant(
        &model,
        "service:prod.example/ns/finance/sa/refund-bot",
        "viewer",
        "customer:cust_42",
    );
    assert_eq!(
        patient(&mut store, &service(), "viewer", "customer:cust_42", "t-1"),
        Ok((true, true))
    );

    // Through the Gate 5 adapter: allowed, and after the tuple is deleted
    // the next call is denied, a read as much as a write, although the
    // adapter holds the answer of a moment ago and OpenFGA's own cache
    // still says yes to a check that does not ask for more.
    let mut gate = RelationshipAdapter::default();
    let tenant = Namespace::parse("finance").unwrap();
    let store_id = StoreId::parse(&openfga.store).unwrap();
    // Made again only while the store itself was too slow: a read served
    // from the Gate 5 adapter's cache after a timely answer fails the test.
    let mut call = |store: &mut OpenFgaStore, effect: Effect| {
        until_answered(store, |store| {
            gate.evaluate(
                &RelationshipQuery {
                    tenant: &tenant,
                    store_id: &store_id,
                    route_requires_check: true,
                    subject: &person(),
                    relation: &viewer(),
                    record: Some(&customer()),
                    task_id: &task(),
                    token_task_scope: None,
                    tool_effect: effect,
                },
                store,
                UnixMillis(1_795_478_400_000),
            )
        })
    };
    assert!(openfga.default_check(&model, PERSON, "viewer", "customer:cust_42"));
    for effect in [Effect::ReadOnly, Effect::Additive] {
        assert!(
            matches!(
                call(&mut store, effect),
                RelationshipOutcome::Allowed {
                    record_in_task_scope: true,
                    served_from_cache: false
                }
            ),
            "{effect:?}"
        );
    }
    openfga.remove(&model, PERSON, "viewer", "customer:cust_42");
    // OpenFGA's check cache still holds the answer from before the delete,
    // for up to its time to live: what a check that does not ask for higher
    // consistency would let through.
    assert!(
        openfga.default_check(&model, PERSON, "viewer", "customer:cust_42"),
        "the cache answered from the datastore: this test no longer shows why the adapter asks for higher consistency"
    );
    for effect in [Effect::ReadOnly, Effect::Additive] {
        assert!(
            matches!(
                call(&mut store, effect),
                RelationshipOutcome::Denied {
                    http_status: 403,
                    ..
                }
            ),
            "{effect:?}"
        );
    }
}

#[test]
#[ignore = "needs an OpenFGA binary: set TATARUS_OPENFGA_BIN"]
fn a_real_openfga_refuses_what_its_model_does_not_define_and_the_adapter_says_so() {
    let openfga = OpenFga::start();
    let model = openfga.model(EXAMPLE_MODEL);
    openfga.grant(&model, PERSON, "viewer", "customer:cust_42");
    openfga.grant(&model, "customer:cust_42", "record", "task:t-1");
    let mut store = openfga.adapter(&model);
    assert_eq!(ask(&mut store), Ok((true, true)));

    // A relation the record's type does not have, and a type the model does
    // not have: OpenFGA answers 200 with an error for the question, and
    // that is not "no relationship".
    for (relation, record) in [("editor", "customer:cust_42"), ("viewer", "order:o-1")] {
        assert_eq!(
            patient(&mut store, &person(), relation, record, "t-1"),
            Err(StoreError::MalformedReply),
            "{relation} {record}"
        );
    }

    // A model the store does not have, and a store OpenFGA does not have.
    let mut config = openfga.config(&ModelId::parse("01M9MSQ4CP1ESCJFZ3RQET91XX").unwrap());
    for _ in 0..2 {
        let mut other =
            OpenFgaStore::start(config.clone(), openfga.world.client(&spiffe("engine"))).unwrap();
        assert_eq!(
            other.probe(Duration::from_secs(10)),
            Err(StoreError::MalformedReply)
        );
        assert_eq!(ask(&mut other), Err(StoreError::MalformedReply));
        config = openfga.config(&model);
        config.store_id = StoreId::parse("01M9MSQ4B71XJGJ63AEMMV57YH").unwrap();
    }

    // A newer model in the same store does not change what is asked: the
    // adapter stays on the one it pins, and one pinned to the newer model
    // gets that model's answer.
    let newer = openfga.model(FOLDER_MODEL);
    assert_eq!(ask(&mut store), Ok((true, true)));
    let mut under_newer = OpenFgaStore::start(
        openfga.config(&newer),
        openfga.world.client(&spiffe("engine")),
    )
    .unwrap();
    under_newer.probe(Duration::from_secs(10)).unwrap();
    assert_eq!(ask(&mut under_newer), Err(StoreError::MalformedReply));
}

#[test]
#[ignore = "needs an OpenFGA binary: set TATARUS_OPENFGA_BIN"]
fn a_real_openfga_that_gives_up_on_a_deep_question_is_not_read_as_no_relationship() {
    let openfga = OpenFga::start();
    let model = openfga.model(FOLDER_MODEL);
    // The person sees the first folder, and each folder is the parent of
    // the next, forty deep.
    openfga.grant(&model, PERSON, "viewer", "folder:f0");
    for depth in 1..=40 {
        openfga.grant(
            &model,
            &format!("folder:f{}", depth - 1),
            "parent",
            &format!("folder:f{depth}"),
        );
    }
    let mut store = OpenFgaStore::start(
        openfga.config(&model),
        openfga.world.client(&spiffe("engine")),
    )
    .unwrap();
    store.probe(Duration::from_secs(10)).unwrap();

    // Near the top the relationship is found.
    let mut near = Err(StoreError::Timeout);
    for _ in 0..20 {
        near = patient(&mut store, &person(), "viewer", "folder:f2", "t-1");
        if near != Err(StoreError::Timeout) {
            break;
        }
    }
    assert_eq!(near, Ok((true, false)));

    // Forty deep, OpenFGA stops at its resolution limit. The person does
    // see the folder, so "no relationship" would be wrong, and the adapter
    // reports the limit.
    let deep = patient(&mut store, &person(), "viewer", "folder:f40", "t-1");
    eprintln!("forty folders deep: {deep:?}");
    assert_eq!(deep, Err(StoreError::TraversalLimitExceeded));
}

#[test]
#[ignore = "needs an OpenFGA binary: set TATARUS_OPENFGA_BIN"]
fn a_real_openfga_answers_inside_the_deadline_and_a_stopped_one_is_an_outage() {
    let mut openfga = OpenFga::start();
    let model = openfga.model(EXAMPLE_MODEL);
    openfga.grant(&model, PERSON, "viewer", "customer:cust_42");
    openfga.grant(&model, "customer:cust_42", "record", "task:t-1");
    let mut store = openfga.adapter(&model);

    let mut times = Vec::new();
    for _ in 0..200 {
        let reply = store
            .check(
                &person(),
                &viewer(),
                &customer(),
                &task(),
                RELATIONSHIP_DEADLINE,
            )
            .unwrap();
        assert!(reply.user_has_relationship && reply.record_in_task_scope);
        times.push(reply.elapsed);
    }
    times.sort();
    eprintln!(
        "200 checks of a real OpenFGA: median {:?}, 99th percentile {:?}, slowest {:?}",
        times[100], times[197], times[199]
    );
    assert!(times[199] <= RELATIONSHIP_DEADLINE);

    openfga.stop();
    let answer = ask(&mut store);
    assert_eq!(answer, Err(StoreError::Unavailable));
    assert_eq!(
        store.probe(Duration::from_secs(5)),
        Err(StoreError::Unavailable)
    );
}

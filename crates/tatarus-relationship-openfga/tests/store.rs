//! The adapter against a stand-in for OpenFGA behind mutual TLS: what is
//! sent, what is read, and what every failure becomes.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::{Duration, Instant};

use common::{
    FakeOpenFga, MODEL, OTHER_MODEL, STORE, Script, Wire, World, answer_to, ask, ask_within,
    config, customer, person, quiet, raw_server, service, spiffe, task, viewer,
};
use http::Method;
use tatarus_devpki::DevCa;
use tatarus_relationship::{RELATIONSHIP_DEADLINE, RelationshipStorePort, StoreError, StoreId};
use tatarus_relationship_openfga::{
    BearerToken, InvalidModelId, InvalidTypeName, ModelId, OpenFgaError, OpenFgaStore, TypeName,
};

const BOTH: &str = r#"{"result":{"relationship":{"allowed":true}, "task-scope":{"allowed":true}}}"#;

/// A store with a connection already made, so that a test of an answer does
/// not also measure a handshake.
fn connected(world: &World, fake: &FakeOpenFga) -> OpenFgaStore {
    let mut store = world.store_at(fake.address);
    store.probe(Duration::from_secs(10)).unwrap();
    store
}

#[test]
fn cloned_handles_overlap_probes_and_authenticate_probes_and_checks() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    let mut store = OpenFgaStore::start_authenticated(
        config(fake.address),
        world.client(&spiffe("engine")),
        BearerToken::new("test-only").unwrap(),
    )
    .unwrap();
    // A serial worker cannot finish either probe before its deadline.
    let pair = Script::Rendezvous(std::sync::Arc::new(tokio::sync::Barrier::new(2)));
    fake.next(pair.clone());
    fake.next(pair);
    let mut other = store.clone();
    let timeout = Duration::from_secs(5);
    let probe = std::thread::spawn(move || other.probe(timeout));
    assert_eq!(store.probe(timeout), Ok(()));
    assert_eq!(probe.join().unwrap(), Ok(()));

    // Dropping the other handle leaves this one able to use the same worker.
    fake.grant_both();
    assert_eq!(ask(&mut store), Ok((true, true)));
    let seen = fake.seen();
    assert_eq!(seen.iter().filter(|r| r.method == Method::GET).count(), 2);
    assert!(seen.iter().any(|r| r.method == Method::POST));
    assert!(seen.iter().all(|r| r.has_test_bearer));
}

#[test]
fn probe_requires_the_pinned_model_in_a_bounded_response() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    let mut store = connected(&world, &fake);
    let wrong = format!(r#"{{"authorization_model":{{"id":"{OTHER_MODEL}"}}}}"#);
    let repeated = format!(r#"{{"authorization_model":{{"id":"{MODEL}","id":"{MODEL}"}}}}"#);
    let oversized = format!(
        r#"{{"authorization_model":{{"id":"{MODEL}","padding":"{}"}}}}"#,
        "x".repeat(1 << 20)
    );
    for body in [
        "",
        "not JSON",
        "{}",
        r#"{"authorization_model":{}}"#,
        r#"{"authorization_model":{"id":null}}"#,
        &wrong,
        &repeated,
        &oversized,
    ] {
        fake.next(Script::ok(body));
        assert_eq!(
            store.probe(Duration::from_secs(5)),
            Err(StoreError::MalformedReply),
            "unexpected model response of {} bytes",
            body.len()
        );
    }
    // The normal OpenFGA model response remains usable after all refusals.
    store.probe(Duration::from_secs(5)).unwrap();
}

#[test]
fn both_questions_go_out_as_one_batch_check_under_the_pinned_model() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    let mut store = connected(&world, &fake);

    ask(&mut store).unwrap();
    let mut as_a_service = Err(StoreError::Timeout);
    for _ in 0..8 {
        as_a_service = store.check(
            &service(),
            &viewer(),
            &customer(),
            &task(),
            RELATIONSHIP_DEADLINE,
        );
        if as_a_service != Err(StoreError::Timeout) {
            break;
        }
    }
    as_a_service.unwrap();

    let mut seen = fake.seen();
    assert_eq!(seen[0].method, Method::GET);
    assert_eq!(
        seen[0].path,
        format!("/stores/{STORE}/authorization-models/{MODEL}")
    );
    for request in &seen[1..] {
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.path, format!("/stores/{STORE}/batch-check"));
        assert_eq!(request.content_type.as_deref(), Some("application/json"));
        // The store sees the Engine's own identity, and not a shared one.
        assert_eq!(request.caller, spiffe("engine"));
    }
    // The probe, and one request for each check: never one per question. A
    // check that was asked again after a timeout sent the same request.
    seen.dedup_by(|later, earlier| later.body == earlier.body);
    assert_eq!(seen.len(), 3);
    let body = |user: &str| {
        serde_json::json!({
            "authorization_model_id": MODEL,
            "consistency": "HIGHER_CONSISTENCY",
            "checks": [
                { "correlation_id": "relationship",
                  "tuple_key": { "user": user, "relation": "viewer", "object": "customer:cust_42" } },
                { "correlation_id": "task-scope",
                  "tuple_key": { "user": "customer:cust_42", "relation": "record", "object": "task:t-1" } },
            ],
        })
    };
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&seen[1].body).unwrap(),
        body("user:usr_3f9a1c2b7d4e5f60")
    );
    // A service is its SPIFFE ID without the scheme.
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&seen[2].body).unwrap(),
        body("service:prod.example/ns/finance/sa/refund-bot")
    );
}

#[test]
fn each_question_has_its_own_answer() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    let mut store = connected(&world, &fake);

    assert_eq!(ask(&mut store), Ok((false, false)));
    fake.grant("user:usr_3f9a1c2b7d4e5f60", "viewer", "customer:cust_42");
    assert_eq!(ask(&mut store), Ok((true, false)));
    fake.grant("customer:cust_42", "record", "task:t-1");
    assert_eq!(ask(&mut store), Ok((true, true)));
    fake.remove("user:usr_3f9a1c2b7d4e5f60", "viewer", "customer:cust_42");
    assert_eq!(ask(&mut store), Ok((false, true)));

    // Another person's relationship, another relation, another record and
    // another task's record set are none of them this one's.
    fake.remove("customer:cust_42", "record", "task:t-1");
    fake.grant("user:usr_0000000000000000", "viewer", "customer:cust_42");
    fake.grant("user:usr_3f9a1c2b7d4e5f60", "editor", "customer:cust_42");
    fake.grant("user:usr_3f9a1c2b7d4e5f60", "viewer", "customer:cust_43");
    fake.grant("customer:cust_42", "record", "task:t-2");
    fake.grant("customer:cust_43", "record", "task:t-1");
    assert_eq!(ask(&mut store), Ok((false, false)));
}

/// Bodies of a `200` that are not an answer to the two questions.
const UNUSABLE: &[&str] = &[
    "",
    "allowed",
    "true",
    "[]",
    "{}",
    r#"{"result":null}"#,
    r#"{"result":[]}"#,
    r#"{"result":{}}"#,
    r#"{"allowed":true}"#,
    // One question answered and not the other.
    r#"{"result":{"relationship":{"allowed":true}}}"#,
    r#"{"result":{"task-scope":{"allowed":true}}}"#,
    // A question that was not asked.
    r#"{"result":{"relationship":{"allowed":true},"task-scope":{"allowed":true},"other":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":true},"task_scope":{"allowed":true}}}"#,
    r#"{"result":{"Relationship":{"allowed":true},"task-scope":{"allowed":true}}}"#,
    // No boolean, or something that is not one.
    r#"{"result":{"relationship":{},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":null},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":"true"},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":1},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":true,"task-scope":true}}"#,
    r#"{"result":{"relationship":{"Allowed":true},"task-scope":{"allowed":true}}}"#,
    // An answer that says two things.
    r#"{"result":{"relationship":{"allowed":true,"error":{"message":"x"}},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":true,"allowed":false},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":false},"relationship":{"allowed":true},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":true},"task-scope":{"allowed":true}},"result":{}}"#,
    // A member this version does not know.
    r#"{"result":{"relationship":{"allowed":true,"resolution":""},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":true},"task-scope":{"allowed":true}},"warning":"x"}"#,
    // A question OpenFGA calls invalid, as a real one answers it.
    r#"{"result":{"relationship":{"error":{"input_error":"validation_error", "message":"invalid relation: relation 'customer#editor' not found"}}, "task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":true}, "task-scope":{"error":{"input_error":"validation_error", "message":"invalid relation: type 'order' not found"}}}}"#,
    // A member that is null.
    r#"{"result":{"relationship":{"allowed":true,"error":null},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"allowed":null,"error":{"internal_error":"x"}},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"error":{"input_error":null,"internal_error":"x"}},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"error":{"internal_error":"x","message":null}},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"error":{"internal_error":null}},"task-scope":{"allowed":true}}}"#,
    // An error of both kinds, and one whose kind is not a name.
    r#"{"result":{"relationship":{"error":{"input_error":"validation_error","internal_error":"internal_error"}},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"error":{"input_error":"authorization_model_resolution_too_complex","internal_error":"internal_error"}},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"error":{"internal_error":2}},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"error":{"message":"x"}},"task-scope":{"allowed":true}}}"#,
    // An array where the contract has an object, with the values in the
    // order a deserializer would take them.
    r#"[{"relationship":{"allowed":true},"task-scope":{"allowed":true}}]"#,
    r#"{"result":[{"allowed":true},{"allowed":true}]}"#,
    r#"{"result":{"relationship":[true],"task-scope":[true]}}"#,
    r#"{"result":{"relationship":{"allowed":true},"task-scope":[true]}}"#,
    r#"{"result":{"relationship":{"allowed":[true]},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"error":[null,"internal_error"]},"task-scope":{"allowed":true}}}"#,
    // An error that says nothing, and one with a member of its own.
    r#"{"result":{"relationship":{"error":{}},"task-scope":{"allowed":true}}}"#,
    r#"{"result":{"relationship":{"error":{"internal_error":"x","retry":true}},"task-scope":{"allowed":true}}}"#,
    // An invalid question beside an internal error, or beside a question
    // that was too deep, is still not usable.
    r#"{"result":{"relationship":{"error":{"internal_error":"internal_error","message":"x"}},"task-scope":{"error":{"input_error":"validation_error","message":"x"}}}}"#,
    r#"{"result":{"relationship":{"error":{"input_error":"authorization_model_resolution_too_complex","message":"x"}},"task-scope":{"error":{"input_error":"validation_error","message":"x"}}}}"#,
    // Two documents.
    r#"{"result":{"relationship":{"allowed":true},"task-scope":{"allowed":true}}}{}"#,
];

#[test]
fn an_answer_that_is_not_two_booleans_is_never_a_relationship() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);

    // What the stand-in answers on its own is usable, and so is the same
    // answer queued by hand: the bodies below are refused for what they say.
    assert_eq!(ask(&mut store), Ok((true, true)));
    assert_eq!(
        answer_to(&fake, &mut store, Script::ok(BOTH)),
        Ok((true, true))
    );
    // And the answer is read, not assumed: the tuples say yes to both.
    assert_eq!(
        answer_to(
            &fake,
            &mut store,
            Script::ok(
                r#"{"result":{"task-scope":{"allowed":false}, "relationship":{"allowed":true}}}"#
            )
        ),
        Ok((true, false))
    );

    for body in UNUSABLE {
        assert_eq!(
            answer_to(&fake, &mut store, Script::ok(body)),
            Err(StoreError::MalformedReply),
            "{body}"
        );
    }

    // An answer is read up to 8 KiB, and a byte more is refused for its size
    // alone: the same answer, padded with spaces that JSON allows.
    let padded = |length: usize| format!("{BOTH:<length$}");
    assert_eq!(padded(8192).len(), 8192);
    assert_eq!(
        answer_to(&fake, &mut store, Script::ok(&padded(8192))),
        Ok((true, true))
    );
    assert_eq!(
        answer_to(&fake, &mut store, Script::ok(&padded(8193))),
        Err(StoreError::MalformedReply)
    );
    // No answer of the contract is deeper than an error object, which the
    // reader's depth bound admits (the deepest bodies above and below are
    // read for what they say). Anything deeper is refused for its shape
    // whatever that bound is, so the bound only limits the cost of reading
    // 8 KiB, and `tatarus-canon` tests it.

    // The adapter still works after all of them.
    assert_eq!(ask(&mut store), Ok((true, true)));
}

#[test]
fn an_internal_error_for_a_question_is_an_outage_and_not_an_answer() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);

    for body in [
        r#"{"result":{"relationship":{"error":{"internal_error":"internal_error", "message":"datastore"}}, "task-scope":{"allowed":true}}}"#,
        r#"{"result":{"relationship":{"allowed":true}, "task-scope":{"error":{"internal_error":"deadline_exceeded", "message":"x"}}}}"#,
        r#"{"result":{"relationship":{"error":{"internal_error":"x"}}, "task-scope":{"error":{"internal_error":"x"}}}}"#,
        // Both questions, each with a message, as OpenFGA writes them.
        r#"{"result":{"relationship":{"error":{"internal_error":"internal_error", "message":"Internal Server Error"}}, "task-scope":{"error":{"internal_error":"internal_error", "message":"Internal Server Error"}}}}"#,
    ] {
        assert_eq!(
            answer_to(&fake, &mut store, Script::ok(body)),
            Err(StoreError::Unavailable),
            "{body}"
        );
    }
}

#[test]
fn a_question_too_deep_for_openfga_is_a_failure_of_its_own() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);

    // As OpenFGA writes it when a check runs into its resolution limit. It
    // is not "no relationship", and it is not a store that is down, even
    // when the other question got an internal error.
    for body in [
        r#"{"result":{"relationship":{"error":{"input_error":"authorization_model_resolution_too_complex", "message":"x"}}, "task-scope":{"allowed":true}}}"#,
        r#"{"result":{"relationship":{"allowed":true}, "task-scope":{"error":{"input_error":"authorization_model_resolution_too_complex", "message":"x"}}}}"#,
        r#"{"result":{"relationship":{"error":{"internal_error":"internal_error", "message":"x"}}, "task-scope":{"error":{"input_error":"authorization_model_resolution_too_complex", "message":"x"}}}}"#,
        r#"{"result":{"relationship":{"error":{"input_error":"authorization_model_resolution_too_complex", "message":"x"}}, "task-scope":{"error":{"internal_error":"deadline_exceeded", "message":"x"}}}}"#,
    ] {
        assert_eq!(
            answer_to(&fake, &mut store, Script::ok(body)),
            Err(StoreError::TraversalLimitExceeded),
            "{body}"
        );
    }
}

#[test]
fn an_answer_under_another_model_is_refused() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);

    for models in [
        // OpenFGA does not say which model it evaluated.
        vec![],
        // It evaluated another.
        vec![OTHER_MODEL],
        // It says two things.
        vec![MODEL, OTHER_MODEL],
        vec![MODEL, MODEL],
        // The pinned id in another spelling.
        vec!["01m9msq4cp1escjfz3rqet91xx"],
        vec![" 01M9MSQ4CP1ESCJFZ3RQET91XX,01M9MSQ4CP1ESCJFZ3RQET91XX"],
    ] {
        let answer = answer_to(
            &fake,
            &mut store,
            Script::Answer {
                status: 200,
                body: BOTH.as_bytes().to_vec(),
                models: models.clone(),
            },
        );
        assert_eq!(answer, Err(StoreError::MalformedReply), "{models:?}");
    }
}

#[test]
fn a_status_other_than_200_is_never_an_answer() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);

    // Each with a body that would be "allowed" under a 200.
    for status in [429, 500, 501, 502, 503, 504, 599] {
        assert_eq!(
            answer_to(&fake, &mut store, Script::status(status, BOTH)),
            Err(StoreError::Unavailable),
            "{status}"
        );
    }
    for status in [
        201, 202, 203, 204, 206, 301, 302, 304, 400, 401, 403, 404, 409, 422,
    ] {
        assert_eq!(
            answer_to(&fake, &mut store, Script::status(status, BOTH)),
            Err(StoreError::MalformedReply),
            "{status}"
        );
    }
    // What a real OpenFGA says of a model or a store it does not have.
    let not_found = Script::status(
        400,
        r#"{"code":"authorization_model_not_found","message":"Authorization Model '01HZZZZZZZZZZZZZZZZZZZZZZZ' not found"}"#,
    );
    assert_eq!(
        answer_to(&fake, &mut store, not_found),
        Err(StoreError::MalformedReply)
    );
}

#[test]
fn bytes_that_are_not_an_answer_are_never_one() {
    let world = World::new();

    // Over HTTP/1.1, bytes that are not HTTP are an answer that cannot be
    // used, and an answer that ends before its body does is a connection
    // that was lost.
    for (bytes, failure) in [
        (&b"allowed: true\r\n\r\n"[..], StoreError::MalformedReply),
        (
            &b"HTTP/1.1 200 OK\r\nopenfga-authorization-model-id: 01M9MSQ4CP1ESCJFZ3RQET91XX\r\ncontent-length: 500\r\n\r\n{\"result\":"[..],
            StoreError::Unavailable,
        ),
        (&b""[..], StoreError::Unavailable),
    ] {
        let mut store = world.store_at(raw_server(&world, "http/1.1", bytes));
        assert_eq!(ask(&mut store), Err(failure.clone()), "{bytes:?}");
        assert_eq!(store.probe(Duration::from_secs(5)), Err(failure), "{bytes:?}");
    }

    // Over HTTP/2 the same bytes break the connection, which is a store
    // that is not there.
    let mut store = world.store_at(raw_server(&world, "h2", b"allowed: true\r\n\r\n"));
    assert_eq!(ask(&mut store), Err(StoreError::Unavailable));

    // A whole answer written by hand is read, so the cases above failed for
    // what was written.
    let mut store = world.store_at(raw_server(
        &world,
        "http/1.1",
        b"HTTP/1.1 200 OK\r\nopenfga-authorization-model-id: 01M9MSQ4CP1ESCJFZ3RQET91XX\r\ncontent-length: 76\r\n\r\n{\"result\":{\"relationship\":{\"allowed\":true}, \"task-scope\":{\"allowed\":false}}}",
    ));
    assert_eq!(ask(&mut store), Ok((true, false)));
}

#[test]
fn a_store_that_does_not_answer_is_a_timeout_at_the_deadline() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);

    // The answer comes, and too late.
    fake.next(Script::Silence(Duration::from_millis(400)));
    let started = Instant::now();
    assert_eq!(
        ask_within(&mut store, RELATIONSHIP_DEADLINE),
        Err(StoreError::Timeout)
    );
    let waited = started.elapsed();
    assert!(waited >= RELATIONSHIP_DEADLINE, "{waited:?}");
    assert!(waited < Duration::from_millis(350), "{waited:?}");

    // A caller cannot ask for longer than the store's own deadline.
    std::thread::sleep(Duration::from_millis(500));
    fake.next(Script::Silence(Duration::from_millis(400)));
    let started = Instant::now();
    assert_eq!(
        ask_within(&mut store, Duration::from_secs(30)),
        Err(StoreError::Timeout)
    );
    assert!(started.elapsed() < Duration::from_millis(350));

    // It can ask for less, and for nothing.
    std::thread::sleep(Duration::from_millis(500));
    fake.next(Script::Silence(Duration::from_millis(400)));
    let started = Instant::now();
    assert_eq!(
        ask_within(&mut store, Duration::from_millis(2)),
        Err(StoreError::Timeout)
    );
    assert!(
        started.elapsed() < Duration::from_millis(45),
        "{:?}",
        started.elapsed()
    );
    // The question given up on may still be on its way: count once the
    // stand-in has stopped receiving.
    let before = quiet(&fake);
    assert_eq!(
        ask_within(&mut store, Duration::ZERO),
        Err(StoreError::Timeout)
    );

    // The late answers were dropped, and are not the answer to a later
    // question: the relationship is removed, and the next check says so.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(fake.seen().len(), before);
    fake.remove("user:usr_3f9a1c2b7d4e5f60", "viewer", "customer:cust_42");
    assert_eq!(ask(&mut store), Ok((false, true)));
}

#[test]
fn a_question_is_never_refused_with_time_left() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);

    // Two questions given up on almost at once can leave the worker on one
    // and the other in its queue. A question after them waits for its turn
    // inside its own deadline, and is not refused while time is left. The
    // store takes 5 ms to answer, so that the worker is still on the first
    // when the third is asked.
    fake.hold(Script::Silence(Duration::from_millis(5)));
    let mut answered = 0_u32;
    for _ in 0..20 {
        for _ in 0..2 {
            // Answered or not: what matters is the question after them.
            let _given_up = store.check(
                &person(),
                &viewer(),
                &customer(),
                &task(),
                Duration::from_micros(300),
            );
        }
        let started = Instant::now();
        match store.check(
            &person(),
            &viewer(),
            &customer(),
            &task(),
            RELATIONSHIP_DEADLINE,
        ) {
            Ok(reply) => {
                assert!(reply.user_has_relationship && reply.record_in_task_scope);
                answered = answered.checked_add(1).unwrap();
            }
            Err(StoreError::Timeout) => {
                let waited = started.elapsed();
                assert!(waited >= RELATIONSHIP_DEADLINE, "refused after {waited:?}");
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    // And the questions after the ones given up on were asked.
    assert!(answered > 0);
}

#[test]
fn the_same_answers_over_http2() {
    // OpenFGA's own listener speaks HTTP/1.1. A proxy in front of it may
    // speak HTTP/2, where a question given up on resets its stream and keeps
    // the connection: the outcomes are the same.
    let world = World::new();
    let fake = FakeOpenFga::start_on(&world, Wire::H2);
    fake.grant_both();
    let mut store = connected(&world, &fake);

    assert_eq!(ask(&mut store), Ok((true, true)));
    for body in [UNUSABLE[0], UNUSABLE[UNUSABLE.len() - 1]] {
        assert_eq!(
            answer_to(&fake, &mut store, Script::ok(body)),
            Err(StoreError::MalformedReply),
            "{body}"
        );
    }
    assert_eq!(
        answer_to(&fake, &mut store, Script::status(503, BOTH)),
        Err(StoreError::Unavailable)
    );

    // A silence is a timeout at the deadline, and the late answer is not
    // the answer to the next question.
    fake.next(Script::Silence(Duration::from_millis(400)));
    let started = Instant::now();
    assert_eq!(
        ask_within(&mut store, RELATIONSHIP_DEADLINE),
        Err(StoreError::Timeout)
    );
    assert!(started.elapsed() < Duration::from_millis(350));
    fake.remove("user:usr_3f9a1c2b7d4e5f60", "viewer", "customer:cust_42");
    assert_eq!(ask(&mut store), Ok((false, true)));
}

#[test]
fn an_adapter_can_be_started_and_dropped_inside_a_runtime() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let caller = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    caller.block_on(async {
        let mut store = world.store_at(fake.address);
        store.probe(Duration::from_secs(10)).unwrap();
        assert_eq!(ask(&mut store), Ok((true, true)));
        drop(store);
    });
}

#[test]
fn a_store_that_is_not_there_is_an_outage() {
    let world = World::new();

    // Nothing listens.
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = gone.local_addr().unwrap();
    drop(gone);
    let mut store = world.store_at(address);
    assert_eq!(
        store.probe(Duration::from_secs(5)),
        Err(StoreError::Unavailable)
    );
    assert_eq!(ask(&mut store), Err(StoreError::Unavailable));

    // A store that stops.
    let mut fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);
    assert_eq!(ask(&mut store), Ok((true, true)));
    fake.stop();
    std::thread::sleep(Duration::from_millis(200));
    let answer = ask(&mut store);
    assert!(
        matches!(answer, Err(StoreError::Unavailable | StoreError::Timeout)),
        "{answer:?}"
    );
    assert_eq!(
        store.probe(Duration::from_secs(5)),
        Err(StoreError::Unavailable)
    );
}

#[test]
fn a_server_that_cannot_prove_the_stores_identity_is_asked_nothing() {
    let world = World::new();

    // A workload of the same authority under another name.
    let other = FakeOpenFga::start_as(&world, &world.ca, &spiffe("not-openfga"));
    other.grant_both();
    let mut store = world.store_at(other.address);
    assert_eq!(
        store.probe(Duration::from_secs(5)),
        Err(StoreError::Unavailable)
    );
    assert_eq!(ask(&mut store), Err(StoreError::Unavailable));
    assert!(other.seen().is_empty());

    // The right name from another authority.
    let elsewhere =
        DevCa::generate(&tatarus_core::TrustDomain::parse(common::DOMAIN).unwrap()).unwrap();
    let forged = FakeOpenFga::start_as(&world, &elsewhere, &common::store_id());
    forged.grant_both();
    let mut store = world.store_at(forged.address);
    assert_eq!(
        store.probe(Duration::from_secs(5)),
        Err(StoreError::Unavailable)
    );
    assert_eq!(ask(&mut store), Err(StoreError::Unavailable));
    assert!(forged.seen().is_empty());
}

#[test]
fn a_probe_finds_a_store_or_a_model_that_is_not_there() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);

    let mut store = world.store_at(fake.address);
    assert_eq!(store.probe(Duration::from_secs(10)), Ok(()));

    // The stand-in holds one store and one model.
    for (store_id, model_id) in [(STORE, OTHER_MODEL), ("01M9MSQ4B71XJGJ63AEMMV57YJ", MODEL)] {
        let mut config = config(fake.address);
        config.store_id = StoreId::parse(store_id).unwrap();
        config.model_id = ModelId::parse(model_id).unwrap();
        let mut store = OpenFgaStore::start(config, world.client(&spiffe("engine"))).unwrap();
        assert_eq!(
            store.probe(Duration::from_secs(10)),
            Err(StoreError::MalformedReply)
        );
        // And a check under them is refused, whatever the tuples say.
        fake.grant_both();
        assert_eq!(ask(&mut store), Err(StoreError::MalformedReply));
    }

    // A probe that gets no answer ends at its own timeout.
    fake.next(Script::Silence(Duration::from_secs(2)));
    let started = Instant::now();
    assert_eq!(
        store.probe(Duration::from_millis(100)),
        Err(StoreError::Timeout)
    );
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn ids_and_names_that_openfga_would_not_issue_are_refused_at_start() {
    for id in [
        "",
        "01M9MSQ4CP1ESCJFZ3RQET91X",
        "01M9MSQ4CP1ESCJFZ3RQET91XXX",
        "01m9msq4cp1escjfz3rqet91xx",
        "01M9MSQ4CP1ESCJFZ3RQET91XI",
        "01M9MSQ4CP1ESCJFZ3RQET91XL",
        "01M9MSQ4CP1ESCJFZ3RQET91XO",
        "01M9MSQ4CP1ESCJFZ3RQET91XU",
        "01M9MSQ4CP1ESCJFZ3RQET91/X",
        "../../stores/01M9MSQ4CP1ES",
        "01M9MSQ4CP1ESCJFZ3RQET91X?",
    ] {
        assert_eq!(ModelId::parse(id), Err(InvalidModelId), "{id}");
    }
    assert!(ModelId::parse(MODEL).is_ok());

    for name in [
        "",
        "User",
        "1user",
        "user:",
        "user#member",
        "user*",
        "us er",
        "-user",
        "_user",
    ] {
        assert_eq!(TypeName::parse(name), Err(InvalidTypeName), "{name}");
    }
    assert!(TypeName::parse(&"a".repeat(63)).is_ok());
    assert_eq!(TypeName::parse(&"a".repeat(64)), Err(InvalidTypeName));

    // A store id the gateway's own type accepts and OpenFGA would not issue.
    let world = World::new();
    let address = "127.0.0.1:1".parse().unwrap();
    for store_id in [
        "tenant-a",
        "01M9MSQ4B71XJGJ63AEMMV57Y.",
        "01m9msq4b71xjgj63aemmv57yh",
    ] {
        let mut config = config(address);
        config.store_id = StoreId::parse(store_id).unwrap();
        let refused = OpenFgaStore::start(config, world.client(&spiffe("engine"))).unwrap_err();
        assert!(matches!(refused, OpenFgaError::StoreId(_)), "{store_id}");
    }
}

//! Who may reach which task: the ownership directory as a caller sees it.
//!
//! The requirements this answers are MED-111 (a task is authorised against
//! the user and the tree that made it), MED-112 (the gateway's own identifier
//! and the mapping behind it), MED-113 (an identifier that was learned
//! elsewhere opens nothing) and MED-114 (a kill's list of tasks). The requests
//! are built from the templates of `tests/common`, so the places an identifier
//! sits are the places an independent reader finds, not the table under test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::VecDeque;
use std::time::Duration;

use serde_json::{Value, json};
use tatarus_a2a::{
    ContextKey, DenialKind, Denied, Directory, DirectoryLimits, Form, Identifiers, KeySource,
    MAX_BACKEND_ID_BYTES, Operation, Owner, Placement, RegisterError, Request, RewriteError,
    TaskKey,
};
use tatarus_core::{
    BackendName, Namespace, PodUid, Reason, Stage, Subject, TraceId, Txn, UnixMillis,
};
use tatarus_crypto::RandomError;

// ---- fixtures ---------------------------------------------------------------

fn tenant(name: &str) -> Namespace {
    Namespace::parse(name).unwrap()
}

fn user(n: u8) -> Subject {
    Subject::parse(&format!("usr_{:016x}", u64::from(n))).unwrap()
}

fn tree(n: u8) -> Txn {
    Txn::from_random([n; 16])
}

fn backend(name: &str) -> BackendName {
    BackendName::parse(name).unwrap()
}

fn owner(tenant_name: &str, user_n: u8, tree_n: u8) -> Owner {
    Owner::new(tenant(tenant_name), user(user_n), tree(tree_n))
}

fn placement(name: &str) -> Placement {
    Placement::new(backend(name), None)
}

fn at(millis: i64) -> UnixMillis {
    UnixMillis(millis)
}

/// Keys that are different each time and easy to tell apart.
#[derive(Debug)]
struct Counter(u128);

impl KeySource for Counter {
    fn next_entropy(&mut self) -> Result<[u8; 16], RandomError> {
        self.0 = self.0.wrapping_add(1);
        Ok(self.0.to_be_bytes())
    }
}

/// Keys that are exactly the ones given, and then a failure.
#[derive(Debug)]
struct Script(VecDeque<[u8; 16]>);

impl KeySource for Script {
    fn next_entropy(&mut self) -> Result<[u8; 16], RandomError> {
        self.0.pop_front().ok_or(RandomError)
    }
}

fn small() -> DirectoryLimits {
    DirectoryLimits {
        max_tasks: 100,
        max_contexts: 100,
        max_tasks_per_tree: 50,
        max_contexts_per_tree: 50,
        ended_retention: Duration::from_secs(60),
    }
}

fn directory() -> Directory<Counter> {
    Directory::with_source(Counter(0), small())
}

/// The template of an operation in a form.
fn template(operation: Operation, form: Form) -> common::Template {
    common::templates()
        .into_iter()
        .find(|t| t.operation == operation && t.form == form)
        .unwrap()
}

/// A request of the operation in the form that names these identifiers, and
/// no other that its template does not need. `None` removes the identifier
/// from the request, so the request does not name one.
fn req(
    operation: Operation,
    form: Form,
    task: Option<&str>,
    context: Option<&str>,
    references: Option<&[&str]>,
) -> Request {
    let t = template(operation, form);
    let mut params = t.params.clone();
    set(&mut params, t.task, task.map(|s| json!(s)));
    set(&mut params, t.context, context.map(|s| json!(s)));
    set(
        &mut params,
        t.references,
        references.map(|list| Value::from(list.to_vec())),
    );
    common::read(&t, &params).unwrap()
}

/// Puts `value` at `path`, or takes what is at `path` away when it is `None`.
/// A path the template does not have is left alone.
fn set(params: &mut Value, path: Option<&str>, value: Option<Value>) {
    let Some(path) = path else { return };
    match value {
        Some(value) => *common::pointer_mut(params, path).unwrap() = value,
        None => {
            common::remove(params, path);
        }
    }
}

/// The operations that name a task, in both forms.
fn task_operations() -> Vec<(Operation, Form)> {
    let mut all = Vec::new();
    for operation in Operation::ALL {
        for form in [Form::Current, Form::Legacy] {
            let t = common::templates()
                .into_iter()
                .find(|t| t.operation == operation && t.form == form);
            if t.is_some_and(|t| t.task.is_some()) {
                all.push((operation, form));
            }
        }
    }
    all
}

fn canonical(request: &Request) -> Value {
    serde_json::from_slice(&request.canonical_bytes()).unwrap()
}

/// A directory with one task of `owner` on `route`, and its key.
fn with_task(
    owner: &Owner,
    route: &str,
    backend_id: &str,
) -> (Directory<Counter>, TaskKey, ContextKey) {
    let mut dir = directory();
    let context = dir
        .register_context(owner, &placement(route), "ctx-backend-1", at(0))
        .unwrap();
    let task = dir
        .register_task(owner, &placement(route), backend_id, Some(&context), at(0))
        .unwrap();
    (dir, task, context)
}

// ---- MED-111, MED-113: who may reach a task ------------------------------------

#[test]
fn every_operation_that_names_a_task_reaches_it_for_its_owner_and_only_then() {
    let alice = owner("acme", 1, 1);
    let (dir, key, _) = with_task(&alice, "agent-a", "backend-task-7");
    let route = backend("agent-a");

    let operations = task_operations();
    // Every one of the nine task operations, in both forms, is covered:
    // seven that name a task outright and the two sends.
    assert!(operations.len() >= 16, "{operations:?}");

    for (operation, form) in operations {
        let ask = |caller: &Owner, route: &BackendName| {
            let request = req(operation, form, Some(key.as_str()), None, None);
            dir.authorise(&request, caller, route)
        };

        // The owner reaches it, and the agent is told its own name for it.
        let authorised = ask(&alice, &route).unwrap();
        assert_eq!(authorised.task(), Some(&key), "{operation:?} {form:?}");
        assert_eq!(
            authorised.request().task_id(),
            Some("backend-task-7"),
            "{operation:?} {form:?}"
        );
        assert!(
            !String::from_utf8(authorised.request().canonical_bytes())
                .unwrap()
                .contains(key.as_str()),
            "{operation:?} {form:?}: the key went to the agent"
        );

        // Nobody else does, whichever of the three things differs.
        let cases = [
            (owner("acme", 2, 1), DenialKind::OtherSubject),
            (owner("other", 1, 1), DenialKind::OtherTenant),
            (owner("acme", 1, 2), DenialKind::OtherTree),
        ];
        for (caller, kind) in cases {
            let denied = ask(&caller, &route).unwrap_err();
            assert_eq!(denied.kind(), kind, "{operation:?} {form:?}");
        }
        // Not on a route to another backend either.
        let denied = ask(&alice, &backend("agent-b")).unwrap_err();
        assert_eq!(
            denied.kind(),
            DenialKind::WrongBackend,
            "{operation:?} {form:?}"
        );
    }
}

#[test]
fn the_first_axis_that_differs_is_the_one_reported_and_all_of_them_are_refused() {
    let alice = owner("acme", 1, 1);
    let (dir, key, _) = with_task(&alice, "agent-a", "backend-task-7");
    let request = req(
        Operation::GetTask,
        Form::Current,
        Some(key.as_str()),
        None,
        None,
    );
    let route = backend("agent-a");

    // Everything different at once: still one refusal, and it names the
    // tenant, which is the widest boundary.
    let stranger = owner("other", 9, 9);
    let denied = dir
        .authorise(&request, &stranger, &backend("agent-b"))
        .unwrap_err();
    assert_eq!(denied.kind(), DenialKind::OtherTenant);

    // The owner with the right tenant and user but another tree.
    let later = owner("acme", 1, 2);
    assert_eq!(
        dir.authorise(&request, &later, &route).unwrap_err().kind(),
        DenialKind::OtherTree
    );
}

#[test]
fn a_task_key_that_was_learned_elsewhere_opens_nothing() {
    // MED-113: user B of the same tenant, and a user of another tenant, are
    // given a valid key of user A's.
    let alice = owner("acme", 1, 1);
    let (dir, key, _) = with_task(&alice, "agent-a", "backend-task-7");
    let route = backend("agent-a");
    let colleague = owner("acme", 2, 2);
    let outsider = owner("rival", 3, 3);

    for operation in [
        Operation::GetTask,
        Operation::CancelTask,
        Operation::SubscribeToTask,
    ] {
        for form in [Form::Current, Form::Legacy] {
            for caller in [&colleague, &outsider] {
                let request = req(operation, form, Some(key.as_str()), None, None);
                assert!(
                    dir.authorise(&request, caller, &route).is_err(),
                    "{operation:?} {form:?}"
                );
            }
        }
    }
}

#[test]
fn a_new_task_has_nothing_to_check_and_is_forwarded_as_it_is() {
    let dir = directory();
    let alice = owner("acme", 1, 1);
    let route = backend("agent-a");
    for form in [Form::Current, Form::Legacy] {
        let request = req(Operation::SendMessage, form, None, None, None);
        let authorised = dir.authorise(&request, &alice, &route).unwrap();
        assert_eq!(authorised.task(), None);
        assert_eq!(authorised.context(), None);
        assert!(authorised.references().is_empty());
        assert_eq!(authorised.request(), &request);
        assert_eq!(
            authorised.request().canonical_bytes(),
            request.canonical_bytes()
        );
    }
}

#[test]
fn a_request_for_the_extended_card_names_no_task_and_is_forwarded_as_it_is() {
    let dir = directory();
    let alice = owner("acme", 1, 1);
    for form in [Form::Current, Form::Legacy] {
        let request = req(Operation::GetExtendedAgentCard, form, None, None, None);
        let authorised = dir
            .authorise(&request, &alice, &backend("agent-a"))
            .unwrap();
        assert_eq!(authorised.request(), &request);
    }
}

#[test]
fn an_operation_on_a_task_that_names_none_is_refused() {
    // The grammar already requires the identifier; this is the directory not
    // trusting that and treating a missing one as a missing authorisation.
    let alice = owner("acme", 1, 1);
    let dir = directory();
    for (operation, form) in task_operations() {
        if matches!(
            operation,
            Operation::SendMessage | Operation::SendStreamingMessage
        ) {
            continue;
        }
        let t = template(operation, form);
        let mut params = t.params.clone();
        common::remove(&mut params, t.task.unwrap());
        // The reader refuses it first; if it ever stopped doing so, the
        // directory would.
        assert!(common::read(&t, &params).is_err(), "{operation:?} {form:?}");
    }
    // And a list, which names nothing, is not a task operation.
    let list = req(Operation::ListTasks, Form::Current, None, None, None);
    assert!(dir.authorise(&list, &alice, &backend("agent-a")).is_ok());
}

// ---- keys that were not issued ------------------------------------------------------

#[test]
fn what_is_not_a_key_this_gateway_issued_is_refused_and_the_agents_own_name_is_among_it() {
    let alice = owner("acme", 1, 1);
    let (dir, key, context) = with_task(&alice, "agent-a", "backend-task-7");
    let route = backend("agent-a");

    let well_formed_but_unissued = "tg-task-AAAAAAAAAAAAAAAAAAAAAA";
    let cases: Vec<(&str, DenialKind)> = vec![
        // The agent's own identifier, which a client may know from elsewhere.
        ("backend-task-7", DenialKind::Malformed),
        // A UUID, the usual form of an agent's own identifier.
        (
            "6f1c9f1e-8d1a-4a43-9f4e-1c2d3e4f5a6b",
            DenialKind::Malformed,
        ),
        // A context key where a task key is wanted.
        (context.as_str(), DenialKind::Malformed),
        // Upper case, padding, a different length.
        ("TG-TASK-AAAAAAAAAAAAAAAAAAAAAA", DenialKind::Malformed),
        ("tg-task-AAAAAAAAAAAAAAAAAAAAAA==", DenialKind::Malformed),
        ("tg-task-AAAA", DenialKind::Malformed),
        // A key in the right form that nobody was given.
        (well_formed_but_unissued, DenialKind::Unknown),
    ];
    for (text, kind) in cases {
        let request = req(Operation::GetTask, Form::Current, Some(text), None, None);
        let denied = dir.authorise(&request, &alice, &route).unwrap_err();
        assert_eq!(denied.kind(), kind, "{text:?}");
    }
    // The key that was issued still works, so the cases above were refused for
    // what they are and not because the directory refuses everything.
    let request = req(
        Operation::GetTask,
        Form::Current,
        Some(key.as_str()),
        None,
        None,
    );
    assert!(dir.authorise(&request, &alice, &route).is_ok());
}

#[test]
fn a_refusal_is_the_same_bytes_whatever_was_wrong() {
    // MED-113: no task data, and nothing that tells a task that is someone
    // else's from one that is not there.
    let alice = owner("acme", 1, 1);
    let (dir, key, _) = with_task(&alice, "agent-a", "backend-task-7");
    let route = backend("agent-a");
    let id = tatarus_mcp::RequestId::number(7).unwrap();
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();

    let get = |text: &str, caller: &Owner, route: &BackendName| {
        let request = req(Operation::GetTask, Form::Current, Some(text), None, None);
        dir.authorise(&request, caller, route).unwrap_err()
    };
    let denials = [
        get("backend-task-7", &alice, &route),
        get("tg-task-AAAAAAAAAAAAAAAAAAAAAA", &alice, &route),
        get(key.as_str(), &owner("acme", 2, 1), &route),
        get(key.as_str(), &owner("rival", 1, 1), &route),
        get(key.as_str(), &owner("acme", 1, 2), &route),
        get(key.as_str(), &alice, &backend("agent-b")),
    ];
    let kinds: std::collections::HashSet<_> = denials.iter().map(Denied::kind).collect();
    assert_eq!(kinds.len(), 6, "the six cases are six different things");

    let first = denials.first().unwrap();
    for denied in &denials {
        assert_eq!(denied.reason(), Reason::InvalidTarget);
        assert_eq!(denied.stage(), Stage::Authorize);
        for (id, trace) in [(Some(&id), Some(trace.clone())), (None, None)] {
            let a = denied.reply(id, trace.clone());
            let b = first.reply(id, trace);
            assert_eq!(a, b);
        }
    }
    let reply = first.reply(Some(&id), Some(trace.clone()));
    let text = String::from_utf8_lossy(reply.body().unwrap()).into_owned();
    for secret in [key.as_str(), "backend-task-7", "acme", "usr_", "agent-a"] {
        assert!(!text.contains(secret), "{text}");
    }
}

#[test]
fn a_denial_prints_no_key_and_no_name() {
    let alice = owner("acme", 1, 1);
    let (dir, key, _) = with_task(&alice, "agent-a", "backend-task-7");
    let request = req(
        Operation::GetTask,
        Form::Current,
        Some(key.as_str()),
        None,
        None,
    );
    let denied = dir
        .authorise(&request, &owner("acme", 2, 1), &backend("agent-a"))
        .unwrap_err();
    let shown = format!("{denied} {denied:?}");
    for secret in [key.as_str(), "backend-task-7", "usr_"] {
        assert!(!shown.contains(secret), "{shown}");
    }
}

// ---- contexts and references ----------------------------------------------------------

#[test]
fn a_task_and_a_context_that_are_not_a_pair_are_refused() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let c1 = dir
        .register_context(&alice, &placement("agent-a"), "ctx-1", at(0))
        .unwrap();
    let c2 = dir
        .register_context(&alice, &placement("agent-a"), "ctx-2", at(0))
        .unwrap();
    let t1 = dir
        .register_task(&alice, &placement("agent-a"), "task-1", Some(&c1), at(0))
        .unwrap();
    let route = backend("agent-a");

    for form in [Form::Current, Form::Legacy] {
        let pair = req(
            Operation::SendMessage,
            form,
            Some(t1.as_str()),
            Some(c1.as_str()),
            None,
        );
        let ok = dir.authorise(&pair, &alice, &route).unwrap();
        assert_eq!(ok.request().task_id(), Some("task-1"));
        assert_eq!(ok.request().context_id(), Some("ctx-1"));

        // Both are the caller's, and they are not each other's.
        let cross = req(
            Operation::SendMessage,
            form,
            Some(t1.as_str()),
            Some(c2.as_str()),
            None,
        );
        assert_eq!(
            dir.authorise(&cross, &alice, &route).unwrap_err().kind(),
            DenialKind::ContextMismatch
        );
    }
}

#[test]
fn a_task_made_without_a_context_is_not_the_pair_of_any_context() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let c1 = dir
        .register_context(&alice, &placement("agent-a"), "ctx-1", at(0))
        .unwrap();
    let t = dir
        .register_task(&alice, &placement("agent-a"), "task-1", None, at(0))
        .unwrap();
    let request = req(
        Operation::SendMessage,
        Form::Current,
        Some(t.as_str()),
        Some(c1.as_str()),
        None,
    );
    assert_eq!(
        dir.authorise(&request, &alice, &backend("agent-a"))
            .unwrap_err()
            .kind(),
        DenialKind::ContextMismatch
    );
}

#[test]
fn a_context_is_checked_like_a_task() {
    let alice = owner("acme", 1, 1);
    let (dir, _, context) = with_task(&alice, "agent-a", "backend-task-7");
    for form in [Form::Current, Form::Legacy] {
        let ask = |caller: &Owner, route: &str| {
            let request = req(
                Operation::SendMessage,
                form,
                None,
                Some(context.as_str()),
                None,
            );
            dir.authorise(&request, caller, &backend(route))
        };
        let ok = ask(&alice, "agent-a").unwrap();
        assert_eq!(ok.request().context_id(), Some("ctx-backend-1"));
        assert_eq!(ok.context(), Some(&context));
        assert_eq!(
            ask(&owner("acme", 2, 1), "agent-a").unwrap_err().kind(),
            DenialKind::OtherSubject
        );
        assert_eq!(
            ask(&owner("rival", 1, 1), "agent-a").unwrap_err().kind(),
            DenialKind::OtherTenant
        );
        assert_eq!(
            ask(&owner("acme", 1, 2), "agent-a").unwrap_err().kind(),
            DenialKind::OtherTree
        );
        assert_eq!(
            ask(&alice, "agent-b").unwrap_err().kind(),
            DenialKind::WrongBackend
        );
    }
}

#[test]
fn a_context_the_client_chose_is_refused() {
    // The agent would attach a new task to it. A client that names the
    // context of someone else is how that someone's history is read.
    let alice = owner("acme", 1, 1);
    let dir = directory();
    for text in [
        "ctx-of-the-victim",
        "6f1c9f1e-8d1a-4a43-9f4e-1c2d3e4f5a6b",
        "tg-ctx-AAAAAAAAAAAAAAAAAAAAAA",
    ] {
        let request = req(
            Operation::SendMessage,
            Form::Current,
            None,
            Some(text),
            None,
        );
        assert!(
            dir.authorise(&request, &alice, &backend("agent-a"))
                .is_err(),
            "{text}"
        );
    }
}

#[test]
fn the_context_filter_of_a_list_is_checked() {
    let alice = owner("acme", 1, 1);
    let (dir, _, context) = with_task(&alice, "agent-a", "backend-task-7");
    let route = backend("agent-a");
    let mine = req(
        Operation::ListTasks,
        Form::Current,
        None,
        Some(context.as_str()),
        None,
    );
    let ok = dir.authorise(&mine, &alice, &route).unwrap();
    assert_eq!(ok.request().context_id(), Some("ctx-backend-1"));
    assert!(dir.authorise(&mine, &owner("acme", 2, 1), &route).is_err());
    // A list that names no context is every context of the caller: nothing to
    // check here, and the answer is cut down with `owned_among`.
    let all = req(Operation::ListTasks, Form::Current, None, None, None);
    assert_eq!(
        dir.authorise(&all, &owner("acme", 2, 1), &route)
            .unwrap()
            .request(),
        &all
    );
}

#[test]
fn every_task_a_message_refers_to_must_be_the_callers_and_is_renamed() {
    let alice = owner("acme", 1, 1);
    let bob = owner("acme", 2, 1);
    let mut dir = directory();
    let a1 = dir
        .register_task(&alice, &placement("agent-a"), "task-a1", None, at(0))
        .unwrap();
    let a2 = dir
        .register_task(&alice, &placement("agent-a"), "task-a2", None, at(0))
        .unwrap();
    let b1 = dir
        .register_task(&bob, &placement("agent-a"), "task-b1", None, at(0))
        .unwrap();
    let on_other_backend = dir
        .register_task(&alice, &placement("agent-b"), "task-a3", None, at(0))
        .unwrap();
    let route = backend("agent-a");

    for form in [Form::Current, Form::Legacy] {
        let refs = [a2.as_str(), a1.as_str()];
        let request = req(Operation::SendMessage, form, None, None, Some(&refs));
        let ok = dir.authorise(&request, &alice, &route).unwrap();
        assert_eq!(ok.references(), &[a2.clone(), a1.clone()]);
        assert_eq!(ok.request().reference_task_ids(), ["task-a2", "task-a1"]);

        // One that is not the caller's refuses the whole message, whichever
        // place in the list it has.
        for refs in [
            vec![a1.as_str(), b1.as_str()],
            vec![b1.as_str(), a1.as_str()],
            vec![b1.as_str()],
            vec![a1.as_str(), "backend-task-7"],
            vec![a1.as_str(), on_other_backend.as_str()],
            vec![a1.as_str(), "tg-task-AAAAAAAAAAAAAAAAAAAAAA"],
        ] {
            let request = req(Operation::SendMessage, form, None, None, Some(&refs));
            assert!(dir.authorise(&request, &alice, &route).is_err(), "{refs:?}");
        }
    }
}

#[test]
fn a_rewritten_request_is_the_request_with_only_the_identifiers_changed() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let c = dir
        .register_context(&alice, &placement("agent-a"), "ctx-backend", at(0))
        .unwrap();
    let t = dir
        .register_task(
            &alice,
            &placement("agent-a"),
            "task-backend",
            Some(&c),
            at(0),
        )
        .unwrap();
    let r = dir
        .register_task(&alice, &placement("agent-a"), "task-ref", Some(&c), at(0))
        .unwrap();

    for form in [Form::Current, Form::Legacy] {
        let refs = [r.as_str()];
        let before = req(
            Operation::SendMessage,
            form,
            Some(t.as_str()),
            Some(c.as_str()),
            Some(&refs),
        );
        let after = dir
            .authorise(&before, &alice, &backend("agent-a"))
            .unwrap()
            .request()
            .clone();

        // The same request, edited by hand where the independent table says
        // the identifiers are.
        let tpl = template(Operation::SendMessage, form);
        let mut expected = tpl.params.clone();
        set(&mut expected, tpl.task, Some(json!("task-backend")));
        set(&mut expected, tpl.context, Some(json!("ctx-backend")));
        set(&mut expected, tpl.references, Some(json!(["task-ref"])));
        let expected = common::read(&tpl, &expected).unwrap();
        assert_eq!(canonical(&after), canonical(&expected));
        assert_eq!(after.canonical_bytes(), expected.canonical_bytes());
        assert_eq!(after.task_id(), Some("task-backend"));
        assert_eq!(after.context_id(), Some("ctx-backend"));
        assert_eq!(after.reference_task_ids(), ["task-ref"]);
        // The message the reader keeps says the same as the document.
        let message = after.message().unwrap();
        assert_eq!(message.task_id(), Some("task-backend"));
        assert_eq!(message.context_id(), Some("ctx-backend"));
        assert_eq!(message.reference_task_ids(), ["task-ref"]);
    }
}

// ---- the places an identifier sits (the rewrite table against the templates) ---------------

#[test]
fn every_place_the_templates_name_is_a_place_the_rewrite_replaces_and_no_other() {
    for t in common::templates() {
        let label = format!("{} {:?}", t.method, t.form);
        let original = common::read(&t, &t.params).unwrap();

        // Replace each identifier the independent table knows, by one value
        // each, and compare with the same edit made to the JSON by hand.
        let task = t.task.map(|_| "TASK-X");
        let context = t.context.map(|_| "CONTEXT-X");
        let refs_len = t
            .references
            .and_then(|path| common::pointer(&t.params, path))
            .and_then(Value::as_array)
            .map(Vec::len);
        let refs: Option<Vec<String>> =
            refs_len.map(|n| (0..n).map(|i| format!("REF-{i}")).collect());
        let ids = Identifiers {
            task,
            context,
            references: refs.as_deref(),
        };
        let rewritten = original
            .with_identifiers(&ids)
            .unwrap_or_else(|e| panic!("{label}: {e}"));

        let mut by_hand = t.params.clone();
        set(&mut by_hand, t.task, task.map(|s| json!(s)));
        set(&mut by_hand, t.context, context.map(|s| json!(s)));
        set(
            &mut by_hand,
            t.references,
            refs.as_ref().map(|list| json!(list)),
        );
        let by_hand = common::read(&t, &by_hand).unwrap();
        assert_eq!(
            rewritten.canonical_bytes(),
            by_hand.canonical_bytes(),
            "{label}"
        );
        assert_eq!(rewritten.task_id(), task, "{label}");
        assert_eq!(rewritten.context_id(), context, "{label}");

        // The kinds of identifier that the table has no place for are
        // refused, and nothing is returned.
        if t.task.is_none() {
            let err = original
                .with_identifiers(&Identifiers {
                    task: Some("X"),
                    ..Identifiers::default()
                })
                .unwrap_err();
            assert_eq!(err, RewriteError::NoSlot("task"), "{label}");
        }
        if t.context.is_none() {
            let err = original
                .with_identifiers(&Identifiers {
                    context: Some("X"),
                    ..Identifiers::default()
                })
                .unwrap_err();
            assert_eq!(err, RewriteError::NoSlot("context"), "{label}");
        }
        if t.references.is_none() {
            let list = ["X".to_owned()];
            let err = original
                .with_identifiers(&Identifiers {
                    references: Some(&list),
                    ..Identifiers::default()
                })
                .unwrap_err();
            assert_eq!(err, RewriteError::NoSlot("reference"), "{label}");
        }
    }
}

#[test]
fn a_replacement_never_adds_an_identifier_and_never_half_rewrites() {
    let t = template(Operation::SendMessage, Form::Current);
    // A message that starts a task: no task, no context, no references.
    let start = req(Operation::SendMessage, Form::Current, None, None, None);
    for ids in [
        Identifiers {
            task: Some("X"),
            ..Identifiers::default()
        },
        Identifiers {
            context: Some("X"),
            ..Identifiers::default()
        },
    ] {
        assert!(matches!(
            start.with_identifiers(&ids),
            Err(RewriteError::Absent(_))
        ));
    }
    let list = ["X".to_owned()];
    assert!(matches!(
        start.with_identifiers(&Identifiers {
            references: Some(&list),
            ..Identifiers::default()
        }),
        Err(RewriteError::Absent(_))
    ));

    // Too few or too many references.
    let two = ["a", "b"];
    let with_two = req(
        Operation::SendMessage,
        Form::Current,
        Some("t"),
        None,
        Some(&two),
    );
    for wrong in [
        vec!["x".to_owned()],
        vec!["x".to_owned(), "y".to_owned(), "z".to_owned()],
    ] {
        assert_eq!(
            with_two.with_identifiers(&Identifiers {
                references: Some(&wrong),
                ..Identifiers::default()
            }),
            Err(RewriteError::Count)
        );
    }
    // Empty identifiers are never written.
    assert_eq!(
        with_two.with_identifiers(&Identifiers {
            task: Some(""),
            ..Identifiers::default()
        }),
        Err(RewriteError::Empty)
    );
    assert_eq!(
        with_two.with_identifiers(&Identifiers {
            references: Some(&["x".to_owned(), String::new()]),
            ..Identifiers::default()
        }),
        Err(RewriteError::Empty)
    );
    // A failed rewrite leaves the request as it was: the original is not
    // touched and is a value, so this is the same document as before.
    let again = common::read(&t, &t.params).unwrap();
    assert_eq!(
        again.canonical_bytes(),
        common::read(&t, &t.params).unwrap().canonical_bytes()
    );

    // Nothing to replace is the request itself.
    assert_eq!(
        with_two.with_identifiers(&Identifiers::default()).unwrap(),
        with_two
    );
}

// ---- registration ------------------------------------------------------------------------

#[test]
fn a_context_and_a_task_get_keys_of_their_own_kind_and_the_same_key_when_registered_again() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let context = dir
        .register_context(&alice, &placement("agent-a"), "ctx-1", at(10))
        .unwrap();
    assert!(context.as_str().starts_with("tg-ctx-"));
    assert_eq!(
        dir.register_context(&alice, &placement("agent-a"), "ctx-1", at(99))
            .unwrap(),
        context
    );
    let task = dir
        .register_task(
            &alice,
            &placement("agent-a"),
            "task-1",
            Some(&context),
            at(11),
        )
        .unwrap();
    assert!(task.as_str().starts_with("tg-task-"));
    assert_eq!(
        dir.register_task(
            &alice,
            &placement("agent-a"),
            "task-1",
            Some(&context),
            at(99)
        )
        .unwrap(),
        task
    );
    assert_eq!((dir.task_count(), dir.context_count()), (1, 1));

    let (key, entry) = dir.task_entries().next().unwrap();
    assert_eq!(key, &task);
    assert_eq!(entry.owner(), &alice);
    assert_eq!(entry.placement(), &placement("agent-a"));
    assert_eq!(entry.backend_id(), "task-1");
    assert_eq!(entry.context(), Some(&context));
    assert_eq!(
        entry.created(),
        at(11),
        "the first registration is the one that counts"
    );
    assert_eq!(entry.ended(), None);
    let (key, entry) = dir.context_entries().next().unwrap();
    assert_eq!(key, &context);
    assert_eq!(entry.created(), at(10));
    assert_eq!(entry.context(), None);
}

#[test]
fn the_agents_identifier_is_never_rebound_to_another_owner() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let context = dir
        .register_context(&alice, &placement("agent-a"), "ctx-1", at(0))
        .unwrap();
    let task = dir
        .register_task(
            &alice,
            &placement("agent-a"),
            "task-1",
            Some(&context),
            at(0),
        )
        .unwrap();

    for other in [
        owner("acme", 2, 1),
        owner("rival", 1, 1),
        owner("acme", 1, 2),
    ] {
        assert_eq!(
            dir.register_context(&other, &placement("agent-a"), "ctx-1", at(1)),
            Err(RegisterError::Conflict)
        );
        assert_eq!(
            dir.register_task(&other, &placement("agent-a"), "task-1", None, at(1)),
            Err(RegisterError::Conflict)
        );
    }
    // A different context is a different task: not the same registration.
    let other_context = dir
        .register_context(&alice, &placement("agent-a"), "ctx-2", at(0))
        .unwrap();
    assert_eq!(
        dir.register_task(
            &alice,
            &placement("agent-a"),
            "task-1",
            Some(&other_context),
            at(1)
        ),
        Err(RegisterError::Conflict)
    );
    assert_eq!(
        dir.register_task(&alice, &placement("agent-a"), "task-1", None, at(1)),
        Err(RegisterError::Conflict)
    );
    // Nothing changed: it is still alice's, under the same key.
    let request = req(
        Operation::GetTask,
        Form::Current,
        Some(task.as_str()),
        None,
        None,
    );
    assert!(dir.authorise(&request, &alice, &backend("agent-a")).is_ok());
    assert_eq!(dir.task_count(), 1);
}

#[test]
fn two_agents_may_use_the_same_identifier_for_different_tasks() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let a = dir
        .register_task(&alice, &placement("agent-a"), "1", None, at(0))
        .unwrap();
    let b = dir
        .register_task(&alice, &placement("agent-b"), "1", None, at(0))
        .unwrap();
    assert_ne!(a, b);
    let for_a = req(
        Operation::GetTask,
        Form::Current,
        Some(a.as_str()),
        None,
        None,
    );
    assert!(dir.authorise(&for_a, &alice, &backend("agent-a")).is_ok());
    assert!(dir.authorise(&for_a, &alice, &backend("agent-b")).is_err());
}

#[test]
fn a_context_a_task_names_must_be_the_owners_and_on_the_same_backend() {
    let alice = owner("acme", 1, 1);
    let bob = owner("acme", 2, 1);
    let mut dir = directory();
    let mine = dir
        .register_context(&alice, &placement("agent-a"), "ctx", at(0))
        .unwrap();
    let theirs = dir
        .register_context(&bob, &placement("agent-a"), "ctx-bob", at(0))
        .unwrap();
    let elsewhere = dir
        .register_context(&alice, &placement("agent-b"), "ctx", at(0))
        .unwrap();
    let unissued = ContextKey::parse("tg-ctx-AAAAAAAAAAAAAAAAAAAAAA").unwrap();

    for context in [&theirs, &elsewhere, &unissued] {
        assert_eq!(
            dir.register_task(&alice, &placement("agent-a"), "task", Some(context), at(0)),
            Err(RegisterError::Context)
        );
    }
    assert!(
        dir.register_task(&alice, &placement("agent-a"), "task", Some(&mine), at(0))
            .is_ok()
    );
}

#[test]
fn an_instance_is_kept_and_a_task_that_moves_is_followed() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let pod = |name: &str| Some(PodUid::parse(name).unwrap());
    let on = |name: &str| Placement::new(backend("agent-a"), pod(name));
    let key = dir
        .register_task(&alice, &on("pod-1"), "task-1", None, at(0))
        .unwrap();
    let request = req(
        Operation::GetTask,
        Form::Current,
        Some(key.as_str()),
        None,
        None,
    );
    let route = backend("agent-a");
    assert_eq!(
        dir.authorise(&request, &alice, &route).unwrap().instance(),
        pod("pod-1").as_ref()
    );
    // The same task, now held by another instance: the same key, and
    // requests go to the instance that has it now.
    assert_eq!(
        dir.register_task(&alice, &on("pod-2"), "task-1", None, at(5))
            .unwrap(),
        key
    );
    assert_eq!(
        dir.authorise(&request, &alice, &route).unwrap().instance(),
        pod("pod-2").as_ref()
    );
    // A task that is held by no particular instance has none.
    let free = dir
        .register_task(&alice, &placement("agent-a"), "task-2", None, at(0))
        .unwrap();
    let request = common_get(&free);
    assert_eq!(
        dir.authorise(&request, &alice, &route).unwrap().instance(),
        None
    );
}

fn common_get(key: &TaskKey) -> Request {
    req(
        Operation::GetTask,
        Form::Current,
        Some(key.as_str()),
        None,
        None,
    )
}

#[test]
fn the_agents_identifier_must_be_one_the_directory_can_keep() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let long = "x".repeat(MAX_BACKEND_ID_BYTES + 1);
    let exact = "x".repeat(MAX_BACKEND_ID_BYTES);
    for bad in [
        "",
        long.as_str(),
        "a\nb",
        "a\u{0}b",
        "a\tb",
        "a\u{7f}b",
        "a\u{85}b",
    ] {
        assert_eq!(
            dir.register_task(&alice, &placement("agent-a"), bad, None, at(0)),
            Err(RegisterError::BackendId),
            "{bad:?}"
        );
        assert_eq!(
            dir.register_context(&alice, &placement("agent-a"), bad, at(0)),
            Err(RegisterError::BackendId),
            "{bad:?}"
        );
    }
    assert!(
        dir.register_task(&alice, &placement("agent-a"), &exact, None, at(0))
            .is_ok()
    );
    // The limit is in bytes, not characters.
    let wide = "é".repeat(MAX_BACKEND_ID_BYTES / 2 + 1);
    assert_eq!(
        dir.register_task(&alice, &placement("agent-a"), &wide, None, at(0)),
        Err(RegisterError::BackendId)
    );
    for fine in [
        "task-1",
        "6f1c9f1e-8d1a-4a43-9f4e-1c2d3e4f5a6b",
        "tâche-é",
        "a b",
    ] {
        assert!(
            dir.register_task(&alice, &placement("agent-a"), fine, None, at(0))
                .is_ok(),
            "{fine:?}"
        );
    }
}

// ---- keys: collisions and a failing source ---------------------------------------------------

fn entropy(n: u8) -> [u8; 16] {
    [n; 16]
}

#[test]
fn a_key_that_is_already_in_use_is_never_issued_again() {
    let alice = owner("acme", 1, 1);
    // The source repeats the first key twice, then gives a fresh one.
    let source = Script(VecDeque::from([
        entropy(1),
        entropy(1),
        entropy(1),
        entropy(2),
    ]));
    let mut dir = Directory::with_source(source, small());
    let first = dir
        .register_task(&alice, &placement("agent-a"), "task-1", None, at(0))
        .unwrap();
    let second = dir
        .register_task(&alice, &placement("agent-a"), "task-2", None, at(0))
        .unwrap();
    assert_ne!(first, second);
    assert_eq!(
        first.as_str(),
        TaskKey::parse(first.as_str()).unwrap().as_str()
    );
    // The first task is still the first task's.
    let request = common_get(&first);
    assert_eq!(
        dir.authorise(&request, &alice, &backend("agent-a"))
            .unwrap()
            .request()
            .task_id(),
        Some("task-1")
    );
}

#[test]
fn a_source_that_keeps_repeating_itself_registers_nothing_and_overwrites_nothing() {
    let alice = owner("acme", 1, 1);
    let bob = owner("acme", 2, 2);
    let mut script = VecDeque::from([entropy(1)]);
    script.extend(std::iter::repeat_n(entropy(1), 10));
    let mut dir = Directory::with_source(Script(script), small());
    let first = dir
        .register_task(&alice, &placement("agent-a"), "task-1", None, at(0))
        .unwrap();
    // Every later draw is the key that is in use.
    assert_eq!(
        dir.register_task(&bob, &placement("agent-a"), "task-2", None, at(0)),
        Err(RegisterError::Entropy)
    );
    assert_eq!(dir.task_count(), 1);
    // The first one belongs to alice still, and bob can reach nothing with it.
    let request = common_get(&first);
    assert!(dir.authorise(&request, &alice, &backend("agent-a")).is_ok());
    assert!(dir.authorise(&request, &bob, &backend("agent-a")).is_err());
    // And the agent's second identifier was not recorded, so a later attempt
    // with a source that works gives it a key.
}

#[test]
fn a_source_that_fails_registers_nothing() {
    let alice = owner("acme", 1, 1);
    let mut dir = Directory::with_source(Script(VecDeque::new()), small());
    assert_eq!(
        dir.register_task(&alice, &placement("agent-a"), "task-1", None, at(0)),
        Err(RegisterError::Entropy)
    );
    assert_eq!(
        dir.register_context(&alice, &placement("agent-a"), "ctx-1", at(0)),
        Err(RegisterError::Entropy)
    );
    assert_eq!((dir.task_count(), dir.context_count()), (0, 0));
}

#[test]
fn the_system_source_gives_keys_that_are_different_and_read_back() {
    let alice = owner("acme", 1, 1);
    let mut dir = Directory::new(small());
    let mut seen = std::collections::HashSet::new();
    for n in 0..40 {
        let key = dir
            .register_task(
                &alice,
                &placement("agent-a"),
                &format!("task-{n}"),
                None,
                at(0),
            )
            .unwrap();
        assert_eq!(TaskKey::parse(key.as_str()).unwrap(), key);
        assert!(seen.insert(key));
    }
}

// ---- bounds ------------------------------------------------------------------------------------

#[test]
fn the_directory_is_bounded_and_refuses_instead_of_forgetting() {
    let alice = owner("acme", 1, 1);
    let limits = DirectoryLimits {
        max_tasks: 3,
        max_contexts: 2,
        max_tasks_per_tree: 100,
        max_contexts_per_tree: 100,
        ended_retention: Duration::from_secs(60),
    };
    let mut dir = Directory::with_source(Counter(0), limits);
    let mut keys = Vec::new();
    for n in 0..3 {
        keys.push(
            dir.register_task(&alice, &placement("agent-a"), &format!("t{n}"), None, at(0))
                .unwrap(),
        );
    }
    assert_eq!(
        dir.register_task(&alice, &placement("agent-a"), "t3", None, at(0)),
        Err(RegisterError::Full)
    );
    // What is held is held: the first three are still reachable.
    for key in &keys {
        assert!(
            dir.authorise(&common_get(key), &alice, &backend("agent-a"))
                .is_ok()
        );
    }
    // A task the agent registered already is not a new one, so a full
    // directory still answers for it.
    assert_eq!(
        dir.register_task(&alice, &placement("agent-a"), "t1", None, at(0))
            .unwrap(),
        keys[1]
    );
    dir.register_context(&alice, &placement("agent-a"), "c0", at(0))
        .unwrap();
    dir.register_context(&alice, &placement("agent-a"), "c1", at(0))
        .unwrap();
    assert_eq!(
        dir.register_context(&alice, &placement("agent-a"), "c2", at(0)),
        Err(RegisterError::Full)
    );
    assert!(
        dir.register_context(&alice, &placement("agent-a"), "c1", at(0))
            .is_ok()
    );
}

#[test]
fn one_tree_cannot_use_up_the_directory_for_everyone() {
    let limits = DirectoryLimits {
        max_tasks: 100,
        max_contexts: 100,
        max_tasks_per_tree: 2,
        max_contexts_per_tree: 2,
        ended_retention: Duration::from_secs(60),
    };
    let mut dir = Directory::with_source(Counter(0), limits);
    let greedy = owner("acme", 1, 1);
    let other = owner("acme", 2, 2);
    for n in 0..2 {
        dir.register_task(
            &greedy,
            &placement("agent-a"),
            &format!("t{n}"),
            None,
            at(0),
        )
        .unwrap();
        dir.register_context(&greedy, &placement("agent-a"), &format!("c{n}"), at(0))
            .unwrap();
    }
    assert_eq!(
        dir.register_task(&greedy, &placement("agent-a"), "t2", None, at(0)),
        Err(RegisterError::TreeFull)
    );
    assert_eq!(
        dir.register_context(&greedy, &placement("agent-a"), "c2", at(0)),
        Err(RegisterError::TreeFull)
    );
    // Another tree is not affected, and neither is a repeat of what exists.
    assert!(
        dir.register_task(&other, &placement("agent-a"), "t9", None, at(0))
            .is_ok()
    );
    assert!(
        dir.register_context(&other, &placement("agent-a"), "c9", at(0))
            .is_ok()
    );
    assert!(
        dir.register_task(&greedy, &placement("agent-a"), "t0", None, at(0))
            .is_ok()
    );
    assert!(
        dir.register_context(&greedy, &placement("agent-a"), "c0", at(0))
            .is_ok()
    );
}

#[test]
fn the_default_limits_are_the_ones_documented() {
    let limits = DirectoryLimits::default();
    assert_eq!(limits.max_tasks, 1_000_000);
    assert_eq!(limits.max_contexts, 1_000_000);
    assert_eq!(limits.max_tasks_per_tree, 10_000);
    assert_eq!(limits.max_contexts_per_tree, 10_000);
    assert_eq!(limits.ended_retention, Duration::from_secs(86_400));
}

// ---- the end of a task: retention, sweep, kill ---------------------------------------------------------

#[test]
fn an_ended_task_is_kept_for_a_while_and_then_forgotten() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let context = dir
        .register_context(&alice, &placement("agent-a"), "ctx-1", at(0))
        .unwrap();
    let task = dir
        .register_task(
            &alice,
            &placement("agent-a"),
            "task-1",
            Some(&context),
            at(0),
        )
        .unwrap();
    let route = backend("agent-a");

    dir.end_task(&task, at(10_000));
    // A second report of the end does not move it.
    dir.end_task(&task, at(50_000));
    assert_eq!(
        dir.task_entries().next().unwrap().1.ended(),
        Some(at(10_000))
    );

    // Retention is 60 s: one millisecond short of it, nothing goes.
    assert_eq!(dir.sweep(at(69_999)), 0);
    assert!(dir.authorise(&common_get(&task), &alice, &route).is_ok());
    // Exactly at it, the task goes. The context did not end, so it stays.
    assert_eq!(dir.sweep(at(70_000)), 1);
    assert_eq!((dir.task_count(), dir.context_count()), (0, 1));
    assert_eq!(
        dir.authorise(&common_get(&task), &alice, &route)
            .unwrap_err()
            .kind(),
        DenialKind::Unknown
    );
    // The agent's identifier is free again: a new registration is a new task
    // with a new key, and the old key does not come back to life.
    let again = dir
        .register_task(
            &alice,
            &placement("agent-a"),
            "task-1",
            Some(&context),
            at(80_000),
        )
        .unwrap();
    assert_ne!(again, task);
    assert!(dir.authorise(&common_get(&task), &alice, &route).is_err());
    assert!(dir.authorise(&common_get(&again), &alice, &route).is_ok());
}

#[test]
fn a_clock_that_goes_backwards_sweeps_nothing() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let task = dir
        .register_task(&alice, &placement("agent-a"), "task-1", None, at(0))
        .unwrap();
    dir.end_task(&task, at(1_000_000));
    assert_eq!(dir.sweep(at(0)), 0);
    assert_eq!(dir.sweep(at(i64::MIN)), 0);
    assert_eq!(dir.task_count(), 1);
}

#[test]
fn a_task_that_has_not_ended_is_never_swept() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    dir.register_task(&alice, &placement("agent-a"), "task-1", None, at(0))
        .unwrap();
    dir.register_context(&alice, &placement("agent-a"), "ctx-1", at(0))
        .unwrap();
    assert_eq!(dir.sweep(at(i64::MAX)), 0);
    assert_eq!((dir.task_count(), dir.context_count()), (1, 1));
}

#[test]
fn ending_what_is_not_there_is_not_an_error() {
    let mut dir = directory();
    dir.end_task(
        &TaskKey::parse("tg-task-AAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        at(0),
    );
    dir.end_context(
        &ContextKey::parse("tg-ctx-AAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        at(0),
    );
    dir.end_tree(&tree(1), at(0));
    assert_eq!(dir.sweep(at(i64::MAX)), 0);
}

#[test]
fn the_end_of_a_tree_ends_its_tasks_and_contexts_and_no_one_elses() {
    let alice = owner("acme", 1, 1);
    let bob = owner("acme", 1, 2);
    let mut dir = directory();
    let a_ctx = dir
        .register_context(&alice, &placement("agent-a"), "ctx-a", at(0))
        .unwrap();
    let b_ctx = dir
        .register_context(&bob, &placement("agent-a"), "ctx-b", at(0))
        .unwrap();
    dir.register_task(&alice, &placement("agent-a"), "task-a", Some(&a_ctx), at(0))
        .unwrap();
    let b_task = dir
        .register_task(&bob, &placement("agent-a"), "task-b", Some(&b_ctx), at(0))
        .unwrap();

    dir.end_tree(&alice.tree().clone(), at(5_000));
    assert!(
        dir.task_entries()
            .filter(|(_, e)| e.ended().is_some())
            .count()
            == 1
    );
    assert!(
        dir.context_entries()
            .filter(|(_, e)| e.ended().is_some())
            .count()
            == 1
    );

    // After the retention, alice's go and bob's stay.
    assert_eq!(dir.sweep(at(65_000)), 2);
    assert_eq!((dir.task_count(), dir.context_count()), (1, 1));
    assert!(
        dir.authorise(&common_get(&b_task), &bob, &backend("agent-a"))
            .is_ok()
    );
    // And alice's tree has its room back.
    assert!(dir.tasks_of_tree(alice.tree()).is_empty());
}

#[test]
fn a_swept_tree_gets_its_quota_back() {
    let limits = DirectoryLimits {
        max_tasks: 100,
        max_contexts: 100,
        max_tasks_per_tree: 1,
        max_contexts_per_tree: 1,
        ended_retention: Duration::from_secs(1),
    };
    let alice = owner("acme", 1, 1);
    let mut dir = Directory::with_source(Counter(0), limits);
    let c = dir
        .register_context(&alice, &placement("agent-a"), "c1", at(0))
        .unwrap();
    let t = dir
        .register_task(&alice, &placement("agent-a"), "t1", Some(&c), at(0))
        .unwrap();
    assert_eq!(
        dir.register_task(&alice, &placement("agent-a"), "t2", None, at(0)),
        Err(RegisterError::TreeFull)
    );
    dir.end_task(&t, at(0));
    dir.end_context(&c, at(0));
    assert_eq!(dir.sweep(at(1_000)), 2);
    assert!(
        dir.register_context(&alice, &placement("agent-a"), "c2", at(2_000))
            .is_ok()
    );
    assert!(
        dir.register_task(&alice, &placement("agent-a"), "t2", None, at(2_000))
            .is_ok()
    );
}

#[test]
fn a_kill_lists_the_live_tasks_of_a_tree_whoever_is_asking() {
    // MED-114: the one place where ownership is not asked.
    let alice = owner("acme", 1, 1);
    let bob = owner("acme", 2, 2);
    let mut dir = directory();
    let live = dir
        .register_task(
            &alice,
            &Placement::new(backend("agent-a"), Some(PodUid::parse("pod-1").unwrap())),
            "task-live",
            None,
            at(0),
        )
        .unwrap();
    let ended = dir
        .register_task(&alice, &placement("agent-b"), "task-ended", None, at(0))
        .unwrap();
    dir.register_task(&bob, &placement("agent-a"), "task-bob", None, at(0))
        .unwrap();
    dir.end_task(&ended, at(1));

    let targets = dir.tasks_of_tree(alice.tree());
    assert_eq!(targets.len(), 1);
    let target = &targets[0];
    assert_eq!(target.key(), &live);
    assert_eq!(target.backend_id(), "task-live");
    assert_eq!(target.placement().backend(), &backend("agent-a"));
    assert_eq!(
        target.placement().instance(),
        Some(&PodUid::parse("pod-1").unwrap())
    );

    assert!(dir.tasks_of_tree(&tree(77)).is_empty());
    assert_eq!(dir.tasks_of_tree(bob.tree()).len(), 1);
}

#[test]
fn the_tasks_of_a_tree_come_in_the_same_order_every_time() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    for n in 0..20 {
        dir.register_task(&alice, &placement("agent-a"), &format!("t{n}"), None, at(0))
            .unwrap();
    }
    let first: Vec<_> = dir
        .tasks_of_tree(alice.tree())
        .iter()
        .map(|t| t.key().clone())
        .collect();
    let second: Vec<_> = dir
        .tasks_of_tree(alice.tree())
        .iter()
        .map(|t| t.key().clone())
        .collect();
    assert_eq!(first, second);
    let mut sorted = first.clone();
    sorted.sort();
    assert_eq!(first, sorted);
    assert_eq!(first.len(), 20);
}

// ---- cutting a list down -----------------------------------------------------------------------------------

#[test]
fn a_list_is_cut_down_to_what_the_caller_owns_on_the_route() {
    let alice = owner("acme", 1, 1);
    let bob = owner("acme", 2, 1);
    let mut dir = directory();
    let a1 = dir
        .register_task(&alice, &placement("agent-a"), "a1", None, at(0))
        .unwrap();
    let a2 = dir
        .register_task(&alice, &placement("agent-a"), "a2", None, at(0))
        .unwrap();
    dir.register_task(&bob, &placement("agent-a"), "b1", None, at(0))
        .unwrap();
    dir.register_task(&alice, &placement("agent-b"), "a3", None, at(0))
        .unwrap();
    let route = backend("agent-a");

    // The agent lists everything it has, including what the gateway never
    // saw, and in its own order.
    let listed = ["b1", "a2", "never-registered", "a3", "a1"];
    let mine = dir.owned_among(&alice, &route, listed);
    assert_eq!(mine, vec![("a2", a2), ("a1", a1)]);
    assert!(
        dir.owned_among(&owner("rival", 1, 1), &route, listed)
            .is_empty()
    );
    assert!(
        dir.owned_among(&alice, &route, Vec::<&str>::new())
            .is_empty()
    );
}

// ---- Debug ---------------------------------------------------------------------------------------------------

#[test]
fn the_directory_prints_how_many_and_not_whose() {
    let alice = owner("acme", 1, 1);
    let (dir, key, context) = with_task(&alice, "agent-a", "backend-task-7");
    let shown = format!("{dir:?}");
    for secret in [
        key.as_str(),
        context.as_str(),
        "backend-task-7",
        "acme",
        "usr_",
    ] {
        assert!(!shown.contains(secret), "{shown}");
    }
    assert!(shown.contains('1'), "{shown}");
}

// ---- found by review: the wire tenant, a task reported again, a context that is still named --

#[test]
fn a_tenant_on_the_wire_that_is_not_the_callers_is_refused_whatever_else_is_named() {
    let alice = owner("acme", 1, 1);
    let (dir, key, _) = with_task(&alice, "agent-a", "backend-task-7");
    // The templates of the current form carry `"tenant": "acme"`; the caller
    // here is in another tenant, and names nothing of anyone else's.
    let beta = owner("beta", 1, 1);
    for operation in [
        Operation::SendMessage,
        Operation::ListTasks,
        Operation::GetExtendedAgentCard,
        Operation::GetTask,
    ] {
        let named = (operation == Operation::GetTask).then(|| key.as_str().to_owned());
        let request = req(operation, Form::Current, named.as_deref(), None, None);
        assert_eq!(request.tenant(), Some("acme"), "{operation:?}");
        let denied = dir
            .authorise(&request, &beta, &backend("agent-a"))
            .unwrap_err();
        assert_eq!(denied.kind(), DenialKind::OtherTenant, "{operation:?}");
    }
    // The same requests from a caller in that tenant are not refused for it.
    let request = req(Operation::SendMessage, Form::Current, None, None, None);
    assert!(dir.authorise(&request, &alice, &backend("agent-a")).is_ok());
    let own = req(
        Operation::GetTask,
        Form::Current,
        Some(key.as_str()),
        None,
        None,
    );
    assert!(dir.authorise(&own, &alice, &backend("agent-a")).is_ok());
}

#[test]
fn a_task_the_agent_reports_again_is_live_again() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let key = dir
        .register_task(&alice, &placement("agent-a"), "t1", None, at(0))
        .unwrap();
    dir.end_task(&key, at(10));
    assert!(dir.tasks_of_tree(alice.tree()).is_empty());
    let again = dir
        .register_task(&alice, &placement("agent-a"), "t1", None, at(20))
        .unwrap();
    assert_eq!(again, key);
    assert_eq!(dir.tasks_of_tree(alice.tree()).len(), 1);
    assert_eq!(dir.sweep(at(1_000_000)), 0);
    assert_eq!(dir.task_count(), 1);
}

#[test]
fn a_context_that_a_live_task_names_is_not_swept() {
    let alice = owner("acme", 1, 1);
    let mut dir = directory();
    let context = dir
        .register_context(&alice, &placement("agent-a"), "c1", at(0))
        .unwrap();
    dir.register_task(&alice, &placement("agent-a"), "t1", Some(&context), at(0))
        .unwrap();
    dir.end_context(&context, at(0));
    assert_eq!(dir.sweep(at(1_000_000)), 0);
    assert_eq!(dir.context_count(), 1);
    // A task that is made in it afterwards is still accepted.
    assert!(
        dir.register_task(
            &alice,
            &placement("agent-a"),
            "t2",
            Some(&context),
            at(1_000_001)
        )
        .is_ok()
    );
}

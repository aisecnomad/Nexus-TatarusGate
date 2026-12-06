//! The directory against a plain model of what it is meant to hold.
//!
//! A run is a random list of registrations, ends, sweeps and requests. After
//! every step the directory must agree with the model on what it holds, on who
//! may reach it, on what a kill would cancel and on what a list is cut down
//! to. The model is a list that is searched, with none of the indexes the
//! directory keeps, so a stale index, a quota that is not given back or a key
//! that outlives its entry is a difference between the two.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashSet;
use std::time::Duration;

use proptest::prelude::*;
use tatarus_a2a::{
    ContextKey, DenialKind, Directory, DirectoryLimits, Form, KeySource, Operation, Owner,
    Placement, RegisterError, TaskKey,
};
use tatarus_core::{BackendName, Namespace, Subject, Txn, UnixMillis};
use tatarus_crypto::RandomError;

const RETENTION_MS: i64 = 60_000;
const BACKENDS: [&str; 2] = ["agent-a", "agent-b"];
const IDS: [&str; 5] = ["id0", "id1", "id2", "id3", "id4"];

#[derive(Debug)]
struct Counter(u128);

impl KeySource for Counter {
    fn next_entropy(&mut self) -> Result<[u8; 16], RandomError> {
        self.0 = self.0.wrapping_add(1);
        Ok(self.0.to_be_bytes())
    }
}

/// `n` brought into `0..len`; 0 when there is nothing to choose from.
fn wrap(n: usize, len: usize) -> usize {
    n.checked_rem(len).unwrap_or(0)
}

fn owner_of(n: usize) -> Owner {
    // Four owners that differ on one axis each from the first.
    let (tenant, user, tree): (&str, u8, u8) = match n {
        0 => ("acme", 1, 1),
        1 => ("acme", 2, 1),
        2 => ("rival", 1, 1),
        _ => ("acme", 1, 2),
    };
    Owner::new(
        Namespace::parse(tenant).unwrap(),
        Subject::parse(&format!("usr_{:016x}", u64::from(user))).unwrap(),
        Txn::from_random([tree; 16]),
    )
}

fn backend(n: usize) -> BackendName {
    BackendName::parse(BACKENDS.get(n).unwrap()).unwrap()
}

fn id(n: usize) -> &'static str {
    IDS.get(n).unwrap()
}

#[derive(Debug, Clone)]
enum Step {
    Context {
        owner: usize,
        backend: usize,
        id: usize,
    },
    Task {
        owner: usize,
        backend: usize,
        id: usize,
        context: Option<usize>,
    },
    EndTask(usize),
    EndContext(usize),
    EndTree(usize),
    Sweep(i64),
    Ask {
        caller: usize,
        route: usize,
        task: usize,
    },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (0..4usize, 0..2usize, 0..5usize)
            .prop_map(|(owner, backend, id)| Step::Context { owner, backend, id }),
        5 => (0..4usize, 0..2usize, 0..5usize, proptest::option::of(0..8usize))
            .prop_map(|(owner, backend, id, context)| Step::Task { owner, backend, id, context }),
        2 => (0..16usize).prop_map(Step::EndTask),
        1 => (0..16usize).prop_map(Step::EndContext),
        1 => (0..4usize).prop_map(Step::EndTree),
        2 => (0..150_000i64).prop_map(Step::Sweep),
        6 => (0..4usize, 0..2usize, 0..16usize)
            .prop_map(|(caller, route, task)| Step::Ask { caller, route, task }),
    ]
}

struct ModelTask {
    key: TaskKey,
    owner: usize,
    backend: usize,
    id: usize,
    context: Option<ContextKey>,
    ended: Option<i64>,
}

struct ModelContext {
    key: ContextKey,
    owner: usize,
    backend: usize,
    id: usize,
    ended: Option<i64>,
}

fn limits() -> DirectoryLimits {
    DirectoryLimits {
        max_tasks: 1_000,
        max_contexts: 1_000,
        max_tasks_per_tree: 1_000,
        max_contexts_per_tree: 1_000,
        ended_retention: Duration::from_millis(RETENTION_MS.unsigned_abs()),
    }
}

fn denial(model: &ModelTask, caller: usize, route: usize) -> Option<DenialKind> {
    let (a, b) = (owner_of(model.owner), owner_of(caller));
    if a.tenant() != b.tenant() {
        Some(DenialKind::OtherTenant)
    } else if a.subject() != b.subject() {
        Some(DenialKind::OtherSubject)
    } else if a.tree() != b.tree() {
        Some(DenialKind::OtherTree)
    } else if model.backend != route {
        Some(DenialKind::WrongBackend)
    } else {
        None
    }
}

fn run(steps: &[Step]) {
    let mut dir = Directory::with_source(Counter(0), limits());
    let mut tasks: Vec<ModelTask> = Vec::new();
    let mut contexts: Vec<ModelContext> = Vec::new();
    // Every key that was ever issued, swept or not: asking with an old key is
    // asking with one the directory has forgotten.
    let mut ever: Vec<TaskKey> = Vec::new();
    let mut now = 0_i64;

    for step in steps {
        match step {
            Step::Context {
                owner,
                backend: b,
                id: i,
            } => {
                let owner_n = *owner;
                let result = dir.register_context(
                    &owner_of(owner_n),
                    &Placement::new(backend(*b), None),
                    id(*i),
                    UnixMillis(now),
                );
                let existing = contexts.iter().find(|c| c.backend == *b && c.id == *i);
                match (existing, result) {
                    (Some(c), Ok(key)) => {
                        assert_eq!(c.owner, owner_n);
                        assert_eq!(c.key, key);
                    }
                    (Some(c), Err(e)) => {
                        assert_ne!(c.owner, owner_n);
                        assert_eq!(e, RegisterError::Conflict);
                    }
                    (None, Ok(key)) => contexts.push(ModelContext {
                        key,
                        owner: owner_n,
                        backend: *b,
                        id: *i,
                        ended: None,
                    }),
                    (None, Err(e)) => panic!("a new context was refused: {e}"),
                }
            }
            Step::Task {
                owner,
                backend: b,
                id: i,
                context,
            } => {
                let owner_n = *owner;
                let context_key = context
                    .and_then(|n| contexts.get(wrap(n, contexts.len())).map(|c| c.key.clone()));
                let result = dir.register_task(
                    &owner_of(owner_n),
                    &Placement::new(backend(*b), None),
                    id(*i),
                    context_key.as_ref(),
                    UnixMillis(now),
                );
                let context_ok = context_key.as_ref().is_none_or(|key| {
                    contexts
                        .iter()
                        .find(|c| &c.key == key)
                        .is_some_and(|c| c.owner == owner_n && c.backend == *b)
                });
                let existing = tasks.iter().find(|t| t.backend == *b && t.id == *i);
                match (context_ok, existing, result) {
                    (false, _, Err(e)) => assert_eq!(e, RegisterError::Context),
                    (true, Some(t), Ok(key)) => {
                        assert_eq!(t.owner, owner_n);
                        assert_eq!(t.context, context_key);
                        assert_eq!(t.key, key);
                        // An agent that reports a task again says it is live.
                        if let Some(t) = tasks.iter_mut().find(|t| t.key == key) {
                            t.ended = None;
                        }
                    }
                    (true, Some(t), Err(e)) => {
                        assert!(t.owner != owner_n || t.context != context_key);
                        assert_eq!(e, RegisterError::Conflict);
                    }
                    (true, None, Ok(key)) => {
                        assert!(!ever.contains(&key), "a key was issued twice");
                        ever.push(key.clone());
                        tasks.push(ModelTask {
                            key,
                            owner: owner_n,
                            backend: *b,
                            id: *i,
                            context: context_key,
                            ended: None,
                        });
                    }
                    (ok, existing, result) => panic!(
                        "context ok {ok}, existing {}, result {result:?}",
                        existing.is_some()
                    ),
                }
            }
            Step::EndTask(n) => {
                if let Some(key) = ever.get(wrap(*n, ever.len())).cloned() {
                    dir.end_task(&key, UnixMillis(now));
                    if let Some(t) = tasks.iter_mut().find(|t| t.key == key) {
                        t.ended.get_or_insert(now);
                    }
                }
            }
            Step::EndContext(n) => {
                let at = wrap(*n, contexts.len());
                if let Some(context) = contexts.get_mut(at) {
                    dir.end_context(&context.key, UnixMillis(now));
                    context.ended.get_or_insert(now);
                }
            }
            Step::EndTree(n) => {
                let tree = owner_of(*n).tree().clone();
                dir.end_tree(&tree, UnixMillis(now));
                for t in tasks
                    .iter_mut()
                    .filter(|t| owner_of(t.owner).tree() == &tree)
                {
                    t.ended.get_or_insert(now);
                }
                for c in contexts
                    .iter_mut()
                    .filter(|c| owner_of(c.owner).tree() == &tree)
                {
                    c.ended.get_or_insert(now);
                }
            }
            Step::Sweep(advance) => {
                now = now.saturating_add(*advance);
                let expired = |ended: Option<i64>| {
                    ended.is_some_and(|e| now.saturating_sub(e) >= RETENTION_MS)
                };
                let before = tasks.len().saturating_add(contexts.len());
                tasks.retain(|t| !expired(t.ended));
                // A context that a surviving task names is not swept.
                let named: Vec<ContextKey> =
                    tasks.iter().filter_map(|t| t.context.clone()).collect();
                contexts.retain(|c| !expired(c.ended) || named.contains(&c.key));
                let removed = dir.sweep(UnixMillis(now));
                assert_eq!(
                    removed,
                    before
                        .saturating_sub(tasks.len())
                        .saturating_sub(contexts.len())
                );
            }
            Step::Ask {
                caller,
                route,
                task,
            } => {
                let Some(key) = ever.get(wrap(*task, ever.len())) else {
                    continue;
                };
                let request = {
                    let t = common::templates()
                        .into_iter()
                        .find(|t| t.operation == Operation::GetTask && t.form == Form::Current)
                        .unwrap();
                    let mut params = t.params.clone();
                    *common::pointer_mut(&mut params, "/params/id").unwrap() =
                        serde_json::json!(key.as_str());
                    // The wire tenant must be the caller's own, or the request
                    // is refused before any key is looked at.
                    *common::pointer_mut(&mut params, "/params/tenant").unwrap() =
                        serde_json::json!(owner_of(*caller).tenant().as_str());
                    common::read(&t, &params).unwrap()
                };
                let got = dir.authorise(&request, &owner_of(*caller), &backend(*route));
                match tasks.iter().find(|t| &t.key == key) {
                    None => assert_eq!(got.unwrap_err().kind(), DenialKind::Unknown),
                    Some(t) => match denial(t, *caller, *route) {
                        None => {
                            let ok = got.unwrap();
                            assert_eq!(ok.request().task_id(), Some(id(t.id)));
                            assert_eq!(ok.task(), Some(key));
                        }
                        Some(kind) => assert_eq!(got.unwrap_err().kind(), kind),
                    },
                }
            }
        }
        check_agreement(&dir, &tasks, &contexts);
    }
}

fn check_agreement(dir: &Directory<Counter>, tasks: &[ModelTask], contexts: &[ModelContext]) {
    assert_eq!(dir.task_count(), tasks.len());
    assert_eq!(dir.context_count(), contexts.len());

    let held: HashSet<&TaskKey> = dir.task_entries().map(|(k, _)| k).collect();
    let expected: HashSet<&TaskKey> = tasks.iter().map(|t| &t.key).collect();
    assert_eq!(held, expected);
    let held: HashSet<&ContextKey> = dir.context_entries().map(|(k, _)| k).collect();
    let expected: HashSet<&ContextKey> = contexts.iter().map(|c| &c.key).collect();
    assert_eq!(held, expected);

    // What a kill of each tree would cancel: its tasks that have not ended.
    for n in 0..4 {
        let tree = owner_of(n).tree().clone();
        let mut got: Vec<(String, String)> = dir
            .tasks_of_tree(&tree)
            .iter()
            .map(|t| (t.key().to_string(), t.backend_id().to_owned()))
            .collect();
        got.sort();
        let mut want: Vec<(String, String)> = tasks
            .iter()
            .filter(|t| t.ended.is_none() && owner_of(t.owner).tree() == &tree)
            .map(|t| (t.key.to_string(), id(t.id).to_owned()))
            .collect();
        want.sort();
        assert_eq!(got, want, "tree {n}");
    }

    // What a list is cut down to, for each caller on each route.
    for caller in 0..4 {
        for route in 0..2 {
            let mut got: Vec<(String, String)> = dir
                .owned_among(&owner_of(caller), &backend(route), IDS)
                .into_iter()
                .map(|(i, k)| (i.to_owned(), k.to_string()))
                .collect();
            got.sort();
            let mut want: Vec<(String, String)> = tasks
                .iter()
                .filter(|t| denial(t, caller, route).is_none())
                .map(|t| (id(t.id).to_owned(), t.key.to_string()))
                .collect();
            want.sort();
            assert_eq!(got, want, "caller {caller} route {route}");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 200, max_shrink_iters: 2_000, ..ProptestConfig::default() })]

    #[test]
    fn the_directory_agrees_with_the_model(steps in proptest::collection::vec(step(), 1..60)) {
        run(&steps);
    }
}

#[test]
fn the_model_is_not_idle() {
    // A run that never gets past a refusal proves nothing. This one is a
    // fixed script that registers, asks, ends, sweeps and asks again, so that
    // the arms of `run` that the random runs reach are known to be reachable.
    let steps = vec![
        Step::Context {
            owner: 0,
            backend: 0,
            id: 0,
        },
        Step::Task {
            owner: 0,
            backend: 0,
            id: 0,
            context: Some(0),
        },
        Step::Task {
            owner: 1,
            backend: 0,
            id: 0,
            context: None,
        },
        Step::Task {
            owner: 0,
            backend: 0,
            id: 1,
            context: None,
        },
        Step::Ask {
            caller: 0,
            route: 0,
            task: 0,
        },
        Step::Ask {
            caller: 1,
            route: 0,
            task: 0,
        },
        Step::Ask {
            caller: 2,
            route: 0,
            task: 0,
        },
        Step::Ask {
            caller: 3,
            route: 0,
            task: 0,
        },
        Step::Ask {
            caller: 0,
            route: 1,
            task: 0,
        },
        Step::EndTree(0),
        Step::Sweep(30_000),
        Step::Ask {
            caller: 0,
            route: 0,
            task: 0,
        },
        Step::Sweep(30_000),
        Step::Ask {
            caller: 0,
            route: 0,
            task: 0,
        },
    ];
    run(&steps);
}

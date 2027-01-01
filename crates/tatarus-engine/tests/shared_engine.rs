//! One engine behind many calls. They wait for the advisor side by side, a
//! permit made meanwhile is checked again before it counts, and budgets and
//! limits still hold for all of them together.
//!
//! The race for a grant's cumulative allowance is in `task_grants.rs`, beside
//! the grants it needs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::{Arc, mpsc};
use std::time::Duration;

use support::{Meeting, PATIENCE, build_policy_store, make_request, refund_schema, single_class};
use tatarus_behaviour_detector::{AnomalyKind, Profile};
use tatarus_core::{
    ActionClass, Effect, ManualClock, OperationId, Outcome, Reason, Stage, Subject, TraceId, Txn,
    UnixMillis,
};
use tatarus_engine::{
    AdvisorFailure, AdvisorVerdict, BehaviourMonitor, BudgetKey, BudgetLedger, BudgetPolicy,
    DecisionEngine, EngineCallRequest, EngineDecision, EvaluationOutput, NoOpAdvisor,
    PolicyAdvisorPort, RecordedOutcome, SharedEngine,
};
use tatarus_policy::{BundleVersion, DecisionInput};
use tatarus_schema::CompiledSchema;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const TENANT: &str = "tenant-a";
const SUB: &str = "usr_0000000000000001";
const UNITS: u64 = 100;

/// Everything one refund request borrows.
struct Call {
    schema: CompiledSchema,
    trace: TraceId,
    tree: Txn,
    operation: OperationId,
}

impl Call {
    fn new(tree: u8, operation: u8) -> Self {
        Self {
            schema: refund_schema(),
            trace: TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
            tree: Txn::from_random([tree; 16]),
            operation: OperationId::from_random([operation; 16]),
        }
    }

    fn request(&self) -> EngineCallRequest<'_> {
        let mut req = make_request(
            &self.schema,
            &self.trace,
            &self.tree,
            SUB,
            TENANT,
            br#"{"amount_usd": 50.00}"#,
            single_class(ActionClass::FinancialTransaction),
            Effect::Additive,
            true,
        );
        req.estimated_budget_units = UNITS;
        req.operation_id = self.operation.clone();
        req
    }
}

fn engine(budgets: BudgetPolicy) -> DecisionEngine {
    DecisionEngine::new(
        build_policy_store(&refund_schema()),
        BudgetLedger::new(budgets),
    )
    .with_advisor(true)
}

fn used(engine: &SharedEngine) -> u64 {
    let key = BudgetKey {
        tenant_id: TENANT.to_owned(),
        subject: Subject::parse(SUB).unwrap(),
        pod: None,
    };
    engine.with(|e| e.budgets().total_used(&key)).unwrap()
}

#[cfg(unix)]
fn private_accounting_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;

    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[cfg(unix)]
fn private_accounting_subdir(parent: &std::path::Path, name: &str) -> std::path::PathBuf {
    use std::os::unix::fs::DirBuilderExt;

    let directory = parent.join(name);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    directory
}

#[cfg(unix)]
#[test]
fn local_accounting_rechecks_writable_ancestors_and_recovers_when_protection_returns() {
    use std::os::unix::fs::PermissionsExt;

    let parent = private_accounting_dir();
    let directory = private_accounting_subdir(parent.path(), "accounting");
    for mode in [0o770, 0o707] {
        std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        let exposed = SharedEngine::new(engine(BudgetPolicy::default()));
        assert!(matches!(
            exposed.enable_local_accounting(&directory, true),
            Err(tatarus_engine::AccountingError::Permissions)
        ));
        assert!(std::fs::read_dir(&directory).unwrap().next().is_none());
    }
    std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared.enable_local_accounting(&directory, true).unwrap();
    assert_eq!(
        shared
            .evaluate_call(
                &Call::new(1, 1).request(),
                &mut NoOpAdvisor,
                &ManualClock::new(T0)
            )
            .unwrap()
            .record
            .outcome,
        RecordedOutcome::Allow
    );
    let committed = std::fs::read(directory.join("accounting.json")).unwrap();
    std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(
        shared
            .evaluate_call(
                &Call::new(1, 2).request(),
                &mut NoOpAdvisor,
                &ManualClock::new(T0)
            )
            .is_err()
    );
    assert_eq!(
        std::fs::read(directory.join("accounting.json")).unwrap(),
        committed
    );
    std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(shared.with(|_| ()).is_err(), "failure must stay latched");
    drop(shared);
    let recovered = SharedEngine::new(engine(BudgetPolicy::default()));
    recovered
        .enable_local_accounting(&directory, false)
        .unwrap();
    assert_eq!(used(&recovered), UNITS);
}

#[cfg(unix)]
#[test]
fn local_accounting_refuses_symlinked_ancestors_and_parent_traversal() {
    use std::os::unix::fs::symlink;

    let parent = private_accounting_dir();
    let real = private_accounting_subdir(parent.path(), "real");
    let directory = private_accounting_subdir(&real, "accounting");
    let alias = parent.path().join("alias");
    symlink(&real, &alias).unwrap();
    let traversal = real.join("..").join("real").join("accounting");
    for initialize in [true, false] {
        let through_link = SharedEngine::new(engine(BudgetPolicy::default()));
        assert!(
            through_link
                .enable_local_accounting(&alias.join("accounting"), initialize)
                .is_err()
        );
        let through_parent = SharedEngine::new(engine(BudgetPolicy::default()));
        assert!(matches!(
            through_parent.enable_local_accounting(&traversal, initialize),
            Err(tatarus_engine::AccountingError::Permissions)
        ));
        if initialize {
            assert!(std::fs::read_dir(&directory).unwrap().next().is_none());
            let shared = SharedEngine::new(engine(BudgetPolicy::default()));
            shared.enable_local_accounting(&directory, true).unwrap();
            assert_eq!(
                shared
                    .evaluate_call(
                        &Call::new(1, 1).request(),
                        &mut NoOpAdvisor,
                        &ManualClock::new(T0)
                    )
                    .unwrap()
                    .record
                    .outcome,
                RecordedOutcome::Allow
            );
        }
    }
    let recovered = SharedEngine::new(engine(BudgetPolicy::default()));
    recovered
        .enable_local_accounting(&directory, false)
        .unwrap();
    assert_eq!(used(&recovered), UNITS);
}

#[cfg(unix)]
#[test]
fn local_accounting_directory_and_state_replacement_fence_the_held_writer() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let parent = private_accounting_dir();
    let directory = private_accounting_subdir(parent.path(), "accounting");
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared.enable_local_accounting(&directory, true).unwrap();
    assert_eq!(
        shared
            .evaluate_call(
                &Call::new(1, 1).request(),
                &mut NoOpAdvisor,
                &ManualClock::new(T0)
            )
            .unwrap()
            .record
            .outcome,
        RecordedOutcome::Allow
    );
    let committed = std::fs::read(directory.join("accounting.json")).unwrap();
    let moved = parent.path().join("moved");
    std::fs::rename(&directory, &moved).unwrap();
    private_accounting_subdir(parent.path(), "accounting");
    assert!(shared.with(|_| ()).is_err());
    assert!(std::fs::read_dir(&directory).unwrap().next().is_none());
    assert_eq!(
        std::fs::read(moved.join("accounting.json")).unwrap(),
        committed
    );
    drop(shared);

    let recovered = SharedEngine::new(engine(BudgetPolicy::default()));
    recovered.enable_local_accounting(&moved, false).unwrap();
    assert_eq!(used(&recovered), UNITS);
    let replacement = moved.join("replacement.json");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&replacement)
        .unwrap();
    file.write_all(&committed).unwrap();
    drop(file);
    std::fs::rename(replacement, moved.join("accounting.json")).unwrap();
    assert!(recovered.with(|_| ()).is_err());
    drop(recovered);
    let recovered = SharedEngine::new(engine(BudgetPolicy::default()));
    recovered.enable_local_accounting(&moved, false).unwrap();
    assert_eq!(used(&recovered), UNITS);
}

#[cfg(unix)]
#[test]
fn local_accounting_refuses_exposed_directories_before_initializing_or_recovering() {
    use std::os::unix::fs::PermissionsExt;

    let directory = private_accounting_dir();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let exposed = SharedEngine::new(engine(BudgetPolicy::default()));
    assert!(matches!(
        exposed.enable_local_accounting(directory.path(), true),
        Err(tatarus_engine::AccountingError::Permissions)
    ));
    assert!(exposed.with(|_| ()).is_err());
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );

    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared
        .enable_local_accounting(directory.path(), true)
        .unwrap();
    assert_eq!(
        shared
            .evaluate_call(
                &Call::new(1, 1).request(),
                &mut NoOpAdvisor,
                &ManualClock::new(T0)
            )
            .unwrap()
            .record
            .outcome,
        RecordedOutcome::Allow
    );
    drop(shared);
    let state = directory.path().join("accounting.json");
    let committed = std::fs::read(&state).unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let exposed = SharedEngine::new(engine(BudgetPolicy::default()));
    assert!(matches!(
        exposed.enable_local_accounting(directory.path(), false),
        Err(tatarus_engine::AccountingError::Permissions)
    ));
    assert!(exposed.with(|_| ()).is_err());
    assert_eq!(std::fs::read(state).unwrap(), committed);

    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let recovered = SharedEngine::new(engine(BudgetPolicy::default()));
    recovered
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    assert_eq!(used(&recovered), UNITS);
}

#[cfg(unix)]
#[test]
fn local_accounting_keeps_history_uncertain_reservations_and_tombstones_after_restart() {
    let directory = private_accounting_dir();
    let first = Call::new(1, 1);
    let pending = Call::new(1, 2);
    {
        let shared = SharedEngine::new(engine(BudgetPolicy::default()));
        shared
            .enable_local_accounting(directory.path(), true)
            .unwrap();
        for call in [&first, &pending] {
            let result = shared
                .evaluate_call(&call.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
                .unwrap();
            assert_eq!(result.record.outcome, RecordedOutcome::Allow);
        }
        assert!(
            shared
                .with(|e| e.close_operation(&first.operation, Outcome::Committed, Some(UNITS)))
                .unwrap()
        );
        assert_eq!(used(&shared), 2 * UNITS);
    }
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    assert_eq!(used(&shared), 2 * UNITS);
    assert_eq!(counted(&shared, &first.tree), (2, 1));
    let replay = shared
        .evaluate_call(&first.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
        .unwrap();
    assert_ne!(replay.record.outcome, RecordedOutcome::Allow);
    let third = Call::new(1, 3);
    assert_eq!(
        shared
            .evaluate_call(&third.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
            .unwrap()
            .record
            .outcome,
        RecordedOutcome::Allow
    );
    let fourth = Call::new(1, 4);
    let denied = shared
        .evaluate_call(&fourth.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
        .unwrap();
    assert_eq!(
        denied.record.anomaly.unwrap().kind,
        AnomalyKind::LoopDetected
    );
    assert_eq!(used(&shared), 3 * UNITS);
    assert!(
        shared
            .with(|e| e.close_operation(&pending.operation, Outcome::Rejected, None))
            .unwrap()
    );
    assert_eq!(used(&shared), 2 * UNITS);
}

#[cfg(unix)]
#[test]
fn local_accounting_survives_engine_reload_and_refuses_unchecked_replacement() {
    let directory = private_accounting_dir();
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared
        .enable_local_accounting(directory.path(), true)
        .unwrap();
    let first = Call::new(1, 1);
    let pending = Call::new(1, 2);
    for call in [&first, &pending] {
        assert_eq!(
            shared
                .evaluate_call(&call.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
                .unwrap()
                .record
                .outcome,
            RecordedOutcome::Allow
        );
    }
    assert!(
        shared
            .with(|e| e.close_operation(&first.operation, Outcome::Committed, Some(UNITS)))
            .unwrap()
    );
    let incompatible = engine(BudgetPolicy {
        txn_call_cap: 1,
        ..BudgetPolicy::default()
    });
    assert!(matches!(
        shared.replace_engine(incompatible),
        Err(tatarus_engine::AccountingError::Configuration)
    ));
    assert_eq!(used(&shared), 2 * UNITS);
    shared
        .replace_engine(engine(BudgetPolicy::default()))
        .unwrap();
    assert_eq!(used(&shared), 2 * UNITS);
    assert_eq!(counted(&shared, &first.tree), (2, 1));
    assert_ne!(
        shared
            .evaluate_call(&first.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
            .unwrap()
            .record
            .outcome,
        RecordedOutcome::Allow
    );
    assert!(
        shared
            .with(|e| e.close_operation(&pending.operation, Outcome::Rejected, None))
            .unwrap()
    );
    assert_eq!(used(&shared), UNITS);

    assert!(
        shared
            .with(|e| *e = engine(BudgetPolicy::default()))
            .is_err()
    );
    assert!(shared.with(|_| ()).is_err());
    drop(shared);
    let recovered = SharedEngine::new(engine(BudgetPolicy::default()));
    recovered
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    assert_eq!(used(&recovered), UNITS);
}

#[cfg(unix)]
#[test]
fn local_accounting_rejects_misbound_or_reused_reservations_on_restart() {
    let directory = private_accounting_dir();
    {
        let shared = SharedEngine::new(engine(BudgetPolicy::default()));
        shared
            .enable_local_accounting(directory.path(), true)
            .unwrap();
        for call in [Call::new(1, 1), Call::new(1, 2)] {
            let output = shared
                .evaluate_call(&call.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
                .unwrap();
            assert_eq!(output.record.outcome, RecordedOutcome::Allow);
        }
    }

    let path = directory.path().join("accounting.json");
    let committed = std::fs::read(&path).unwrap();
    let (_, payload) = committed.split_at_checked(65).unwrap();
    let snapshot: serde_json::Value = serde_json::from_slice(payload).unwrap();
    let mut wrong_tenant = snapshot.clone();
    wrong_tenant["open"][0][0][0] = serde_json::json!("tenant-b");
    let mut wrong_tree = snapshot.clone();
    wrong_tree["open"][0][1] = serde_json::json!(Txn::from_random([2; 16]));
    let mut duplicate = snapshot.clone();
    duplicate["open"][1][2] = snapshot["open"][0][2].clone();

    for invalid in [wrong_tenant, wrong_tree, duplicate] {
        // A valid checksum is insufficient proof of internal consistency.
        let payload = serde_json::to_string(&invalid).unwrap();
        let digest = tatarus_crypto::sha256(payload.as_bytes()).to_hex();
        std::fs::write(&path, format!("{digest}\n{payload}")).unwrap();
        let recovered = SharedEngine::new(engine(BudgetPolicy::default()));
        assert!(matches!(
            recovered.enable_local_accounting(directory.path(), false),
            Err(tatarus_engine::AccountingError::Invalid)
        ));
        assert!(recovered.with(|_| ()).is_err());
    }
}

#[cfg(unix)]
#[test]
fn local_accounting_does_not_restore_a_spent_tree_budget_on_restart() {
    let directory = private_accounting_dir();
    let policy = BudgetPolicy {
        txn_call_cap: 1,
        ..BudgetPolicy::default()
    };
    let first = Call::new(1, 1);
    {
        let shared = SharedEngine::new(engine(policy));
        shared
            .enable_local_accounting(directory.path(), true)
            .unwrap();
        assert_eq!(
            shared
                .evaluate_call(&first.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
                .unwrap()
                .record
                .outcome,
            RecordedOutcome::Allow
        );
        assert!(
            shared
                .with(|e| e.close_operation(&first.operation, Outcome::Committed, Some(UNITS)))
                .unwrap()
        );
    }
    let shared = SharedEngine::new(engine(policy));
    shared
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    let second = Call::new(1, 2);
    let result = shared
        .evaluate_call(&second.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
        .unwrap();
    assert!(matches!(
        result.decision,
        EngineDecision::BudgetDenied { .. }
    ));
}

/// Three separate engine instances race for the same persistent state.
/// Keep all of them alive until every call returns. Losing the lock must
/// fence the instance even if its caller ignores the error and submits work.
#[cfg(unix)]
#[test]
fn three_engines_cannot_spend_independent_allowances_on_one_journal() {
    let directory = private_accounting_dir();
    let policy = BudgetPolicy {
        unit_cap: UNITS,
        ..BudgetPolicy::default()
    };
    let build = || SharedEngine::new(engine(policy));
    build()
        .enable_local_accounting(directory.path(), true)
        .unwrap();
    let clock = ManualClock::new(T0);
    let call = |shared: &SharedEngine, id| {
        shared.evaluate_gateway_call(&Call::new(1, id).request(), &mut NoOpAdvisor, &clock)
    };
    let start = std::sync::Barrier::new(3);
    {
        let contenders = [build(), build(), build()];
        let results = std::thread::scope(|scope| {
            let submit = |(id, instance): (u8, &SharedEngine)| {
                start.wait();
                let opened = instance.enable_local_accounting(directory.path(), false);
                let result = call(instance, id);
                match opened {
                    Ok(()) => {
                        assert_eq!(result.unwrap().record.outcome, RecordedOutcome::Allow);
                        true
                    }
                    Err(tatarus_engine::AccountingError::InUse) => {
                        assert!(result.is_err());
                        false
                    }
                    Err(error) => panic!("unexpected journal failure: {error}"),
                }
            };
            let handles: Vec<_> = (1..=3)
                .zip(&contenders)
                .map(|entry| scope.spawn(move || submit(entry)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(results.len(), 3);
        assert_eq!(results.into_iter().filter(|allowed| *allowed).count(), 1);
    }
    let resumed = build();
    resumed
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    assert_eq!(used(&resumed), UNITS);
    assert_eq!(counted(&resumed, &Txn::from_random([1; 16])), (1, 1));
    let blocked = resumed
        .evaluate_gateway_call(&Call::new(2, 4).request(), &mut NoOpAdvisor, &clock)
        .unwrap();
    assert_eq!(blocked.record.outcome, RecordedOutcome::BudgetExhausted);
    assert_eq!(
        refused_with(&call(&resumed, 5).unwrap()),
        (Reason::PolicyDenied, Stage::Authorize)
    );
}

#[cfg(unix)]
#[test]
fn local_accounting_fences_other_writers_and_refuses_deleted_or_corrupt_state() {
    let directory = private_accounting_dir();
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared
        .enable_local_accounting(directory.path(), true)
        .unwrap();
    let other = SharedEngine::new(engine(BudgetPolicy::default()));
    assert!(
        other
            .enable_local_accounting(directory.path(), false)
            .is_err()
    );
    drop(shared);
    let state = directory.path().join("accounting.json");
    std::fs::write(&state, b"partial write").unwrap();
    let broken = SharedEngine::new(engine(BudgetPolicy::default()));
    assert!(
        broken
            .enable_local_accounting(directory.path(), false)
            .is_err()
    );
    assert!(broken.with(|_| ()).is_err());
    std::fs::remove_file(state).unwrap();
    let missing = SharedEngine::new(engine(BudgetPolicy::default()));
    assert!(
        missing
            .enable_local_accounting(directory.path(), false)
            .is_err()
    );
    let reset = SharedEngine::new(engine(BudgetPolicy::default()));
    assert!(
        reset
            .enable_local_accounting(directory.path(), true)
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn local_accounting_refuses_oversized_state_and_a_replaced_lock() {
    let directory = private_accounting_dir();
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared
        .enable_local_accounting(directory.path(), true)
        .unwrap();
    let lock = directory.path().join("accounting.lock");
    std::fs::remove_file(&lock).unwrap();
    std::fs::File::create(&lock).unwrap();
    assert!(shared.with(|_| ()).is_err());
    drop(shared);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(lock, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(directory.path().join("accounting.json"))
        .unwrap();
    file.set_len(64 * 1024 * 1024 + 1).unwrap();
    let oversized = SharedEngine::new(engine(BudgetPolicy::default()));
    assert!(matches!(
        oversized.enable_local_accounting(directory.path(), false),
        Err(tatarus_engine::AccountingError::Size)
    ));
}

#[cfg(unix)]
#[test]
fn local_accounting_storage_failure_withholds_decisions_and_latches_failure() {
    let directory = private_accounting_dir();
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared
        .enable_local_accounting(directory.path(), true)
        .unwrap();
    let temporary = directory.path().join("accounting.next");
    std::fs::create_dir(&temporary).unwrap();
    let first = Call::new(1, 1);
    assert!(
        shared
            .evaluate_call(&first.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
            .is_err()
    );
    std::fs::remove_dir(temporary).unwrap();
    assert!(
        shared
            .evaluate_call(&first.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
            .is_err()
    );
    drop(shared);
    let resumed = SharedEngine::new(engine(BudgetPolicy::default()));
    resumed
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    assert_eq!(used(&resumed), 0);
}

#[cfg(unix)]
#[test]
fn local_accounting_recovers_a_committed_reservation_after_abrupt_process_exit() {
    const CHILD: &str = "TATARUS_ACCOUNTING_TEST_DIRECTORY";
    if let Some(directory) = std::env::var_os(CHILD) {
        let shared = SharedEngine::new(engine(BudgetPolicy::default()));
        shared
            .enable_local_accounting(std::path::Path::new(&directory), true)
            .unwrap();
        let first = Call::new(1, 1);
        assert_eq!(
            shared
                .evaluate_call(&first.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
                .unwrap()
                .record
                .outcome,
            RecordedOutcome::Allow
        );
        std::process::exit(17);
    }
    let directory = private_accounting_dir();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "local_accounting_recovers_a_committed_reservation_after_abrupt_process_exit",
        ])
        .env(CHILD, directory.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(17));
    std::fs::write(directory.path().join("accounting.next"), b"unfinished").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            directory.path().join("accounting.next"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    assert_eq!(used(&shared), UNITS);
    assert_eq!(counted(&shared, &Call::new(1, 1).tree), (1, 1));
}

/// How many attempts and open calls the detector has on record for `tree`.
fn counted(engine: &SharedEngine, tree: &Txn) -> (u64, u32) {
    engine
        .with(|e| {
            e.behaviour()
                .counters_for_tenant(TENANT, tree)
                .map_or((0, 0), |c| (c.total_calls, c.in_flight))
        })
        .unwrap()
}

fn refused_with(output: &EvaluationOutput) -> (Reason, Stage) {
    match &output.decision {
        EngineDecision::Deny { refusal, .. }
        | EngineDecision::Hold { refusal, .. }
        | EngineDecision::BudgetDenied { refusal, .. }
        | EngineDecision::Outage { refusal, .. } => (refusal.reason, refusal.stage),
        EngineDecision::Allow(_) => panic!("the call was allowed"),
    }
}

/// Has no objection, after something else has happened on another thread.
/// Times out when the engine is not free for it to happen.
struct Meanwhile<F>(Option<F>);

impl<F: FnOnce() + Send + 'static> PolicyAdvisorPort for Meanwhile<F> {
    fn consult(&mut self, _: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
        let event = self.0.take().expect("the advisor is asked once");
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            event();
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(PATIENCE)
            .map(|()| AdvisorVerdict::NoObjection)
            .map_err(|_| AdvisorFailure::Timeout)
    }
}

/// Judges `calls` at the same moment and commits them in whatever order the
/// scheduler picks.
fn all_at_once(engine: &SharedEngine, calls: &[Call]) -> Vec<EvaluationOutput> {
    let clock = ManualClock::new(T0);
    let meeting = Meeting::of(calls.len());
    std::thread::scope(|scope| {
        let running: Vec<_> = calls
            .iter()
            .map(|call| {
                let (clock, mut advisor) = (&clock, &meeting);
                scope.spawn(move || {
                    engine
                        .evaluate_call(&call.request(), &mut advisor, clock)
                        .unwrap()
                })
            })
            .collect();
        running.into_iter().map(|c| c.join().unwrap()).collect()
    })
}

fn how_many(outputs: &[EvaluationOutput], outcome: RecordedOutcome) -> usize {
    outputs
        .iter()
        .filter(|output| output.record.outcome == outcome)
        .count()
}

#[cfg(unix)]
#[test]
fn gateway_holds_dependent_writes_across_restart_until_confirmed() {
    let directory = private_accounting_dir();
    let first = Call::new(1, 1);
    let next = Call::new(1, 2);
    let clock = ManualClock::new(T0);
    let invoke = |shared: &SharedEngine, call: &Call| {
        shared
            .evaluate_gateway_call(&call.request(), &mut NoOpAdvisor, &clock)
            .unwrap()
    };
    let denied = (Reason::PolicyDenied, Stage::Authorize);
    let op = &first.operation;
    {
        let shared = SharedEngine::new(engine(BudgetPolicy::default()));
        shared
            .enable_local_accounting(directory.path(), true)
            .unwrap();
        let opened = invoke(&shared, &first);
        assert_eq!(opened.record.outcome, RecordedOutcome::Allow);
        let held = shared
            .with(|e| e.close_tenant_operation(TENANT, op, Outcome::Unknown, None))
            .unwrap();
        assert!(held);
        assert_eq!(refused_with(&invoke(&shared, &next)), denied);
        assert_eq!(counted(&shared, &first.tree), (1, 1));
    }
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    let wrong = shared
        .with(|e| e.close_tenant_operation("other", op, Outcome::Committed, None))
        .unwrap();
    assert!(!wrong);
    assert_eq!(refused_with(&invoke(&shared, &next)), denied);
    assert_eq!(counted(&shared, &first.tree), (1, 1));
    let other = invoke(&shared, &Call::new(2, 3));
    assert_eq!(other.record.outcome, RecordedOutcome::Allow);
    let closed = shared
        .with(|e| e.close_tenant_operation(TENANT, op, Outcome::Committed, None))
        .unwrap();
    assert!(closed);
    let resumed = invoke(&shared, &next);
    assert_eq!(resumed.record.outcome, RecordedOutcome::Allow);
}

#[test]
fn concurrent_gateway_writes_in_one_tree_open_only_one_reservation() {
    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    let calls: Vec<_> = (1..=3).map(|n| Call::new(1, n)).collect();
    let clock = ManualClock::new(T0);
    let meeting = Meeting::of(calls.len());
    let outputs: Vec<_> = std::thread::scope(|scope| {
        let running: Vec<_> = calls
            .iter()
            .map(|call| {
                let (engine, clock, mut advisor) = (&shared, &clock, &meeting);
                scope.spawn(move || {
                    engine
                        .evaluate_gateway_call(&call.request(), &mut advisor, clock)
                        .unwrap()
                })
            })
            .collect();
        running.into_iter().map(|c| c.join().unwrap()).collect()
    });
    assert_eq!(how_many(&outputs, RecordedOutcome::Allow), 1);
    assert_eq!(used(&shared), UNITS);
    assert_eq!(counted(&shared, &Txn::from_random([1; 16])), (1, 1));
}

#[test]
fn calls_wait_for_the_advisor_side_by_side() {
    let engine = SharedEngine::new(engine(BudgetPolicy::default()));
    let calls: Vec<_> = (1..=8).map(|n| Call::new(n, n)).collect();

    let outputs = all_at_once(&engine, &calls);

    assert_eq!(how_many(&outputs, RecordedOutcome::Allow), 8);
    assert_eq!(used(&engine), 8 * UNITS);
}

#[test]
fn concurrent_calls_cannot_together_pass_a_budget() {
    let engine = SharedEngine::new(engine(BudgetPolicy {
        unit_cap: 3 * UNITS,
        ..BudgetPolicy::default()
    }));
    let calls: Vec<_> = (1..=8).map(|n| Call::new(n, n)).collect();

    let outputs = all_at_once(&engine, &calls);

    assert_eq!(how_many(&outputs, RecordedOutcome::Allow), 3);
    assert_eq!(how_many(&outputs, RecordedOutcome::BudgetExhausted), 5);
    assert_eq!(used(&engine), 3 * UNITS);
}

#[cfg(unix)]
#[test]
fn concurrent_durable_calls_keep_the_same_budget_after_recovery() {
    let directory = private_accounting_dir();
    let policy = BudgetPolicy {
        unit_cap: 3 * UNITS,
        ..BudgetPolicy::default()
    };
    {
        let shared = SharedEngine::new(engine(policy));
        shared
            .enable_local_accounting(directory.path(), true)
            .unwrap();
        let calls: Vec<_> = (1..=8).map(|n| Call::new(n, n)).collect();
        let outputs = all_at_once(&shared, &calls);
        assert_eq!(how_many(&outputs, RecordedOutcome::Allow), 3);
        assert_eq!(how_many(&outputs, RecordedOutcome::BudgetExhausted), 5);
    }
    let resumed = SharedEngine::new(engine(policy));
    resumed
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    assert_eq!(used(&resumed), 3 * UNITS);
    assert_eq!(
        resumed
            .evaluate_call(
                &Call::new(9, 9).request(),
                &mut NoOpAdvisor,
                &ManualClock::new(T0)
            )
            .unwrap()
            .record
            .outcome,
        RecordedOutcome::BudgetExhausted
    );
}

#[test]
fn concurrent_calls_of_one_tree_cannot_together_pass_its_concurrency_limit() {
    let monitor = BehaviourMonitor::new(Profile {
        max_calls_per_tree: 100,
        max_calls_per_window: 100,
        frequency_window_ms: 10_000,
        max_consecutive_same_tool: 100,
        max_identical_calls: 100,
        max_concurrent_calls: 3,
    })
    .unwrap();
    let engine = SharedEngine::new(engine(BudgetPolicy::default()).with_behaviour_monitor(monitor));
    let calls: Vec<_> = (1..=8).map(|n| Call::new(1, n)).collect();

    let outputs = all_at_once(&engine, &calls);

    assert_eq!(how_many(&outputs, RecordedOutcome::Allow), 3);
    for denied in outputs
        .iter()
        .filter(|o| o.record.outcome != RecordedOutcome::Allow)
    {
        assert_eq!(
            denied.record.anomaly.as_ref().map(|a| a.kind),
            Some(AnomalyKind::ConcurrencyExceeded)
        );
        assert_eq!(
            refused_with(denied),
            (Reason::RateLimited, Stage::Authorize)
        );
    }
    // A refused call holds nothing: only the three allowed ones are open.
    assert_eq!(used(&engine), 3 * UNITS);
    assert_eq!(counted(&engine, &calls[0].tree).1, 3);
    for call in &calls {
        engine
            .with(|e| e.close_operation(&call.operation, Outcome::Committed, None))
            .unwrap();
    }
    assert_eq!(counted(&engine, &calls[0].tree).1, 0);
}

#[test]
fn two_calls_judged_together_cannot_both_open_one_operation() {
    let engine = SharedEngine::new(engine(BudgetPolicy::default()));
    let calls = [Call::new(1, 7), Call::new(1, 7)];

    let outputs = all_at_once(&engine, &calls);

    assert_eq!(how_many(&outputs, RecordedOutcome::Allow), 1);
    let loser = outputs
        .iter()
        .find(|o| o.record.outcome != RecordedOutcome::Allow)
        .unwrap();
    assert_eq!(refused_with(loser), (Reason::PolicyError, Stage::Validate));
    // The loser reserved nothing and was not counted.
    assert_eq!(used(&engine), UNITS);
    assert_eq!(counted(&engine, &calls[0].tree), (1, 1));
}

/// A permit made under rules that were replaced while the advisor answered is
/// refused, and leaves no trace in the engine that takes over. The retry is
/// judged under the new rules.
#[test]
fn a_permit_made_under_replaced_rules_is_refused() {
    type Change = fn(&mut DecisionEngine);
    let changes: [(&str, Change); 2] = [
        ("a new engine", |current| {
            *current = engine(BudgetPolicy::default());
        }),
        // Even the same setting, set again, is a change to the rules.
        ("a new setting", |current| current.set_advisor(true)),
    ];
    for (what, change) in changes {
        let engine = Arc::new(SharedEngine::new(engine(BudgetPolicy::default())));
        let call = Call::new(1, 1);
        let clock = ManualClock::new(T0);
        let operator = Arc::clone(&engine);
        let mut advisor = Meanwhile(Some(move || operator.with(change).unwrap()));

        let output = engine
            .evaluate_call(&call.request(), &mut advisor, &clock)
            .unwrap();

        let EngineDecision::Deny { refusal, .. } = &output.decision else {
            panic!("{what}: a permit outlived its rules");
        };
        assert_eq!(
            (refusal.reason, refusal.stage, refusal.retry_after_secs),
            (Reason::StaleBundle, Stage::Authorize, Some(1)),
            "{what}"
        );
        assert_eq!(output.record.outcome, RecordedOutcome::Deny, "{what}");
        assert_eq!(used(&engine), 0, "{what}");
        assert_eq!(counted(&engine, &call.tree), (0, 0), "{what}");

        let retry = engine
            .evaluate_call(&call.request(), &mut NoOpAdvisor, &clock)
            .unwrap();
        assert_eq!(retry.record.outcome, RecordedOutcome::Allow, "{what}");
        assert_eq!(retry.record.floor_version, BundleVersion(1), "{what}");
    }
}

#[test]
fn a_grant_must_still_be_in_force_when_the_call_is_committed() {
    let call = Call::new(1, 1);
    let request = call.request();
    let end = request.task_grant.as_ref().unwrap().expires_at();
    let last_moment = UnixMillis(end.0 - 1);
    for (committed_at, expected) in [
        (last_moment, RecordedOutcome::Allow),
        (end, RecordedOutcome::Deny),
    ] {
        let engine = SharedEngine::new(engine(BudgetPolicy::default()));
        let clock = Arc::new(ManualClock::new(T0));
        let time = Arc::clone(&clock);
        let mut advisor = Meanwhile(Some(move || time.set(committed_at)));

        let output = engine
            .evaluate_call(&request, &mut advisor, &*clock)
            .unwrap();

        assert_eq!(output.record.outcome, expected);
        if expected == RecordedOutcome::Deny {
            assert_eq!(
                refused_with(&output),
                (Reason::PolicyDenied, Stage::Authorize)
            );
            assert_eq!(used(&engine), 0);
            assert_eq!(counted(&engine, &call.tree), (0, 0));
        }
    }
}

/// Calls are counted at the time they are committed. With the time they
/// arrived, a call that waited longer would be counted in a window that
/// others have already moved past.
#[test]
fn a_call_is_counted_at_the_time_it_is_committed() {
    let engine = SharedEngine::new(engine(BudgetPolicy::default()));
    let call = Call::new(1, 1);
    let clock = Arc::new(ManualClock::new(T0));
    let time = Arc::clone(&clock);
    let mut advisor = Meanwhile(Some(move || time.advance(Duration::from_secs(5))));

    let output = engine
        .evaluate_call(&call.request(), &mut advisor, &*clock)
        .unwrap();

    assert_eq!(output.record.outcome, RecordedOutcome::Allow);
    let seen = engine
        .with(|e| {
            e.behaviour()
                .counters_for_tenant(TENANT, &call.tree)
                .unwrap()
                .recent_timestamps
                .clone()
        })
        .unwrap();
    assert_eq!(seen, [T0.plus(Duration::from_secs(5))]);
}

/// A panic in an advisor ends its own call. The engine was not being changed,
/// so its state is sound and the other calls go on.
#[test]
fn a_panicking_advisor_takes_down_only_its_own_call() {
    struct Broken;
    impl PolicyAdvisorPort for Broken {
        fn consult(&mut self, _: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
            panic!("a broken advisor");
        }
    }
    let engine = SharedEngine::new(engine(BudgetPolicy::default()));
    let clock = ManualClock::new(T0);
    let first = Call::new(1, 1);

    let panicked = std::thread::scope(|scope| {
        scope
            .spawn(|| engine.evaluate_call(&first.request(), &mut Broken, &clock))
            .join()
            .is_err()
    });

    assert!(panicked);
    assert_eq!(used(&engine), 0);
    assert_eq!(counted(&engine, &first.tree), (0, 0));
    let next = engine
        .evaluate_call(&Call::new(2, 2).request(), &mut NoOpAdvisor, &clock)
        .unwrap();
    assert_eq!(next.record.outcome, RecordedOutcome::Allow);
}

/// A panic while the engine was being changed is another matter: the state it
/// leaves cannot be trusted, and every later call is refused.
#[test]
fn a_panic_inside_the_engine_refuses_every_later_call() {
    let engine = SharedEngine::new(engine(BudgetPolicy::default()));
    let clock = ManualClock::new(T0);

    let panicked = std::thread::scope(|scope| {
        scope
            .spawn(|| engine.with(|_| panic!("a change was interrupted")))
            .join()
            .is_err()
    });

    assert!(panicked);
    assert!(
        engine
            .evaluate_call(&Call::new(1, 1).request(), &mut NoOpAdvisor, &clock)
            .is_err()
    );
    assert!(engine.with(|_| ()).is_err());
    assert!(engine.inspect(|_| ()).is_err());
}

#[cfg(unix)]
#[test]
fn inspect_reads_live_policy_without_persisting_and_refuses_enable_after_use() {
    use std::os::unix::fs::PermissionsExt;

    let directory = private_accounting_dir();
    let fresh = SharedEngine::new(engine(BudgetPolicy::default()));
    assert_eq!(
        fresh.inspect(|e| e.policy_store().floor_version()).unwrap(),
        BundleVersion(1)
    );
    assert!(matches!(
        fresh.enable_local_accounting(directory.path(), true),
        Err(tatarus_engine::AccountingError::InUse)
    ));

    let shared = SharedEngine::new(engine(BudgetPolicy::default()));
    shared
        .enable_local_accounting(directory.path(), true)
        .unwrap();
    let state_path = directory.path().join("accounting.json");
    let before = std::fs::metadata(&state_path).unwrap().modified().unwrap();
    assert_eq!(
        shared
            .inspect(|e| e.policy_store().floor_version())
            .unwrap(),
        BundleVersion(1)
    );
    let after = std::fs::metadata(&state_path).unwrap().modified().unwrap();
    assert_eq!(before, after);

    // Replacing or exposing the accounting directory fences inspect() (used at
    // authority-release boundaries like seal_dispatch) and latches failure.
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(shared.inspect(|_| ()).is_err());
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        shared.inspect(|_| ()).is_err(),
        "fencing failure must stay latched across subsequent inspect calls"
    );
    assert!(shared.with(|_| ()).is_err());
}

#[cfg(unix)]
#[test]
fn restore_accounting_refuses_broken_reservation_bijections_and_corrupt_invariants() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let directory = private_accounting_dir();
    let first = Call::new(1, 1);
    let second = Call::new(1, 2);
    let third = Call::new(2, 3);
    {
        let shared = SharedEngine::new(engine(BudgetPolicy::default()));
        shared
            .enable_local_accounting(directory.path(), true)
            .unwrap();
        for call in [&first, &second, &third] {
            assert_eq!(
                shared
                    .evaluate_call(&call.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
                    .unwrap()
                    .record
                    .outcome,
                RecordedOutcome::Allow
            );
        }
        assert!(
            shared
                .with(|e| e.close_operation(&third.operation, Outcome::Committed, Some(UNITS)))
                .unwrap()
        );
    }

    let state_path = directory.path().join("accounting.json");
    let raw = std::fs::read(&state_path).unwrap();
    let (_, payload) = raw.split_at_checked(65).unwrap();
    let baseline: serde_json::Value = serde_json::from_slice(payload).unwrap();

    let assert_refused = |mutated: serde_json::Value, label: &str| {
        let encoded = serde_json::to_vec(&mutated).unwrap();
        let digest = tatarus_crypto::sha256(&encoded);
        let tmp = directory.path().join("tampered.tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .unwrap();
        writeln!(f, "{}", digest.to_hex()).unwrap();
        f.write_all(&encoded).unwrap();
        drop(f);
        std::fs::rename(&tmp, &state_path).unwrap();

        let candidate = SharedEngine::new(engine(BudgetPolicy::default()));
        let err = candidate
            .enable_local_accounting(directory.path(), false)
            .expect_err(label);
        assert!(
            matches!(err, tatarus_engine::AccountingError::Invalid),
            "{label}: unexpected error {err:?}"
        );
    };

    // 1. Orphan reservation (budget holds 2 reservations, open_operations only lists 1).
    let mut orphan = baseline.clone();
    orphan
        .pointer_mut("/open")
        .unwrap()
        .as_array_mut()
        .unwrap()
        .pop();
    assert_refused(orphan, "orphan reservation without open_operation");

    // 2. Duplicate reservation handle shared by two open operations.
    let mut dup_handle = baseline.clone();
    let first_res = dup_handle.pointer("/open/0/2").unwrap().clone();
    *dup_handle.pointer_mut("/open/1/2").unwrap() = first_res;
    assert_refused(dup_handle, "duplicate reservation handle across open ops");

    // 3. Mismatched tree binding on an open operation relative to its budget reservation.
    let mut wrong_tree = baseline.clone();
    *wrong_tree.pointer_mut("/open/0/1").unwrap() = serde_json::json!(Txn::from_random([99; 16]));
    assert_refused(wrong_tree, "mismatched tree binding on open operation");

    // 4. Reservation ID 0.
    let mut zero_id = baseline.clone();
    *zero_id.pointer_mut("/budgets/reservations/0/0").unwrap() = serde_json::json!(0_u64);
    *zero_id.pointer_mut("/open/0/2").unwrap() = serde_json::json!(0_u64);
    assert_refused(zero_id, "zero reservation id");

    // 5. Empty finalized bucket order.
    let mut empty_finalized = baseline.clone();
    *empty_finalized.pointer_mut("/finalized/0/order").unwrap() = serde_json::json!([]);
    assert_refused(empty_finalized, "empty finalized order");

    // 6. Zero last_active_seq on non-empty finalized bucket.
    let mut zero_seq = baseline.clone();
    *zero_seq
        .pointer_mut("/finalized/0/last_active_seq")
        .unwrap() = serde_json::json!(0_u64);
    assert_refused(zero_seq, "zero finalized last_active_seq");

    // 7. signed_reset = true without last_reset_at watermark.
    let mut bad_reset = baseline.clone();
    *bad_reset
        .pointer_mut("/budgets/identities/0/1/signed_reset")
        .unwrap() = serde_json::json!(true);
    *bad_reset
        .pointer_mut("/budgets/identities/0/1/last_reset_at")
        .unwrap() = serde_json::Value::Null;
    assert_refused(bad_reset, "signed_reset without last_reset_at");

    // 8. Inconsistent TreeCounters: signature count exceeds total_calls.
    let mut bad_counters = baseline.clone();
    *bad_counters
        .pointer_mut("/behaviour/trees/0/1/counters/total_calls")
        .unwrap() = serde_json::json!(0_u64);
    assert_refused(bad_counters, "call_signatures sum exceeding total_calls");

    // 9. Inconsistent TreeCounters: last_tool is None while in_flight > 0.
    let mut ghost_in_flight = baseline.clone();
    *ghost_in_flight
        .pointer_mut("/behaviour/trees/0/1/counters/last_tool")
        .unwrap() = serde_json::Value::Null;
    *ghost_in_flight
        .pointer_mut("/behaviour/trees/0/1/counters/last_backend")
        .unwrap() = serde_json::Value::Null;
    *ghost_in_flight
        .pointer_mut("/behaviour/trees/0/1/counters/total_calls")
        .unwrap() = serde_json::json!(0_u64);
    *ghost_in_flight
        .pointer_mut("/behaviour/trees/0/1/counters/call_signatures")
        .unwrap() = serde_json::json!({});
    *ghost_in_flight
        .pointer_mut("/behaviour/trees/0/1/counters/recent_timestamps")
        .unwrap() = serde_json::json!([]);
    *ghost_in_flight
        .pointer_mut("/behaviour/trees/0/1/counters/in_flight")
        .unwrap() = serde_json::json!(1_u32);
    assert_refused(ghost_in_flight, "last_tool None with nonzero in_flight");

    // 10. Inconsistent TreeCounters: last_tool is None while recent_timestamps is non-empty.
    let mut ghost_timestamps = baseline.clone();
    *ghost_timestamps
        .pointer_mut("/behaviour/trees/0/1/counters/last_tool")
        .unwrap() = serde_json::Value::Null;
    *ghost_timestamps
        .pointer_mut("/behaviour/trees/0/1/counters/last_backend")
        .unwrap() = serde_json::Value::Null;
    *ghost_timestamps
        .pointer_mut("/behaviour/trees/0/1/counters/total_calls")
        .unwrap() = serde_json::json!(0_u64);
    *ghost_timestamps
        .pointer_mut("/behaviour/trees/0/1/counters/call_signatures")
        .unwrap() = serde_json::json!({});
    *ghost_timestamps
        .pointer_mut("/behaviour/trees/0/1/counters/in_flight")
        .unwrap() = serde_json::json!(0_u32);
    assert_refused(
        ghost_timestamps,
        "last_tool None with nonempty recent_timestamps",
    );

    // Restore unmodified baseline and confirm clean recovery still succeeds.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&state_path)
        .unwrap();
    f.write_all(&raw).unwrap();
    drop(f);
    let clean = SharedEngine::new(engine(BudgetPolicy::default()));
    clean
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    assert_eq!(used(&clean), 3 * UNITS);
}

#[cfg(unix)]
#[test]
fn budget_denial_persists_only_when_budget_state_mutates() {
    use std::os::unix::fs::MetadataExt;

    let directory = private_accounting_dir();
    let policy = BudgetPolicy {
        unit_cap: UNITS,
        txn_call_cap: 2,
        window_secs: 60,
    };
    let state_path = directory.path().join("accounting.json");
    {
        let shared = SharedEngine::new(engine(policy));
        shared
            .enable_local_accounting(directory.path(), true)
            .unwrap();
        let first = Call::new(1, 1);
        assert_eq!(
            shared
                .evaluate_call(&first.request(), &mut NoOpAdvisor, &ManualClock::new(T0))
                .unwrap()
                .record
                .outcome,
            RecordedOutcome::Allow
        );
        assert!(
            shared
                .with(|e| e.close_operation(&first.operation, Outcome::Committed, Some(UNITS)))
                .unwrap()
        );
        let ino_before = std::fs::metadata(&state_path).unwrap().ino();

        // A retry before the window elapses is denied without mutating persisted state,
        // so the stamp cache skips snapshotting and leaves accounting.json untouched.
        let denied_same_window = Call::new(1, 2);
        let out = shared
            .evaluate_call(
                &denied_same_window.request(),
                &mut NoOpAdvisor,
                &ManualClock::new(T0),
            )
            .unwrap();
        assert!(matches!(out.decision, EngineDecision::BudgetDenied { .. }));
        assert_eq!(std::fs::metadata(&state_path).unwrap().ino(), ino_before);

        // Once the window elapses, an oversized request still denies with BudgetDenied,
        // but rolling the elapsed window mutates persisted IdentityLedger state and
        // MUST advance the stamp and commit the rolled snapshot to disk.
        let oversized = Call::new(2, 3);
        let mut oversized_req = oversized.request();
        oversized_req.estimated_budget_units = UNITS * 2;
        let rolled_time = T0.plus(Duration::from_secs(61));
        let out_rolled = shared
            .evaluate_call(
                &oversized_req,
                &mut NoOpAdvisor,
                &ManualClock::new(rolled_time),
            )
            .unwrap();
        assert!(matches!(
            out_rolled.decision,
            EngineDecision::BudgetDenied { .. }
        ));
        assert_ne!(std::fs::metadata(&state_path).unwrap().ino(), ino_before);
    }

    let recovered = SharedEngine::new(engine(policy));
    recovered
        .enable_local_accounting(directory.path(), false)
        .unwrap();
    assert_eq!(used(&recovered), 0);
}

//! The contract against a real Open Policy Agent.
//!
//! These tests start the `opa` binary named by `TATARUS_OPA_BIN` on a Unix
//! socket, with the example policy in `rego/advisor.rego`, and ask it through
//! the adapter. They are ignored without that variable: the workspace does
//! not ship OPA. They were written against OPA 1.4.2.
//!
//! ```text
//! TATARUS_OPA_BIN=/path/to/opa cargo test -p tatarus-advisor-opa --test live_opa -- --ignored
//! ```

#![cfg(test)]

mod common;
#[path = "../../tatarus-engine/tests/support/mod.rs"]
mod support;

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{me, owner, refund, usd};
use support::{build_policy_store, make_request, refund_schema, single_class};
use tatarus_advisor_opa::{DecisionPath, MAX_DEADLINE, OpaAdvisor, OpaConfig};
use tatarus_core::{ActionClass, Effect, GroupName, Reason, RuleId, TraceId, Txn, UnixMillis};
use tatarus_engine::{
    AdvisorFailure, AdvisorHold, AdvisorVerdict, BudgetLedger, DecisionEngine, EngineDecision,
    EvaluationOutput, PolicyAdvisorPort,
};
use tatarus_policy::{ApproverCount, Approvers};
use tempfile::TempDir;

struct Opa {
    child: Child,
    _dir: TempDir,
    socket: PathBuf,
}

impl Opa {
    /// Starts OPA with `policy` and waits until it accepts connections.
    fn start(policy: &Path) -> Self {
        let binary = std::env::var_os("TATARUS_OPA_BIN")
            .expect("set TATARUS_OPA_BIN to the path of an opa binary");
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("opa.sock");
        let child = Command::new(binary)
            .args([
                "run",
                "--server",
                "--disable-telemetry",
                "--log-level",
                "error",
                "--addr",
            ])
            .arg(format!("unix://{}", socket.display()))
            .arg(policy)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let give_up = Instant::now().checked_add(Duration::from_secs(20)).unwrap();
        while UnixStream::connect(&socket).is_err() {
            assert!(Instant::now() < give_up, "opa did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        Self {
            child,
            _dir: dir,
            socket,
        }
    }

    fn advisor(&self, path: &str) -> OpaAdvisor {
        OpaAdvisor::start(OpaConfig {
            deadline: MAX_DEADLINE,
            ..OpaConfig::local(
                &self.socket,
                me(),
                DecisionPath::parse(path).unwrap(),
                owner(),
            )
        })
        .unwrap()
    }

    fn stop(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for Opa {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _killed = self.child.kill();
            let _reaped = self.child.wait();
        }
    }
}

fn example_policy() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("rego/advisor.rego")
}

/// Asks until the first answer that is not a timeout: the first evaluation
/// in a new OPA process compiles the query.
fn warm(advisor: &mut OpaAdvisor) {
    for _ in 0..20 {
        if advisor.consult(&refund(1)) != Err(AdvisorFailure::Timeout) {
            return;
        }
    }
    panic!("opa never answered inside the deadline");
}

#[test]
#[ignore = "needs an OPA binary: set TATARUS_OPA_BIN"]
fn a_real_opa_answers_each_of_the_three_decisions_and_a_stopped_one_is_an_outage() {
    let mut opa = Opa::start(&example_policy());
    let mut advisor = opa.advisor("/v1/data/tatarus/advisor/decision");
    warm(&mut advisor);

    // A small refund: no objection.
    assert_eq!(
        advisor.consult(&refund(12_500)),
        Ok(AdvisorVerdict::NoObjection)
    );
    // A large one: the policy's hold, with the group it names.
    assert_eq!(
        advisor.consult(&refund(50_000)),
        Ok(AdvisorVerdict::RestrictHold {
            rule_id: RuleId::parse("opa::large-refund").unwrap(),
            approvers: Approvers::Group {
                group: GroupName::parse("finance-approvers").unwrap(),
                rota: GroupName::parse("finance-oncall").unwrap(),
            },
            approver_count: ApproverCount::Two,
        })
    );
    // A blocked note: the policy's deny, which comes before the hold.
    let mut blocked = refund(90_000);
    blocked.context.input = serde_json::json!({
        "amount_usd": usd(90_000),
        "note": "chargeback-dispute"
    });
    assert_eq!(
        advisor.consult(&blocked),
        Ok(AdvisorVerdict::RestrictDeny {
            rule_id: RuleId::parse("opa::blocked-note").unwrap()
        })
    );

    // How long a consultation takes on this machine, for the record. The
    // assertion is only that every one of them was answered.
    let mut took: Vec<Duration> = (100..300)
        .map(|n| {
            let started = Instant::now();
            assert_eq!(advisor.consult(&refund(n)), Ok(AdvisorVerdict::NoObjection));
            started.elapsed()
        })
        .collect();
    took.sort();
    println!(
        "200 consultations of a real OPA: median {:?}, 99th percentile {:?}, slowest {:?}",
        took[100], took[197], took[199]
    );

    opa.stop();
    assert_eq!(
        advisor.consult(&refund(1)),
        Err(AdvisorFailure::Unavailable)
    );
}

#[test]
#[ignore = "needs an OPA binary: set TATARUS_OPA_BIN"]
fn a_real_opa_asked_for_a_rule_it_does_not_define_denies_every_call() {
    let opa = Opa::start(&example_policy());
    // The package exists and the rule does not, and then neither does.
    for path in [
        "/v1/data/tatarus/advisor/decison",
        "/v1/data/tatarus/adviser/decision",
        "/v1/data/elsewhere",
    ] {
        let mut advisor = opa.advisor(path);
        warm(&mut advisor);
        assert_eq!(
            advisor.consult(&refund(1)),
            Err(AdvisorFailure::Malformed),
            "{path}"
        );
    }
    // The package itself is an object of rules, not a decision.
    let mut advisor = opa.advisor("/v1/data/tatarus/advisor");
    warm(&mut advisor);
    assert_eq!(advisor.consult(&refund(1)), Err(AdvisorFailure::Malformed));
}

#[test]
#[ignore = "needs an OPA binary: set TATARUS_OPA_BIN"]
fn a_real_opa_whose_policy_fails_to_evaluate_denies() {
    // Two bodies of a complete rule match with different values. OPA answers
    // 500, and an error denies.
    let dir = TempDir::new().unwrap();
    let policy = dir.path().join("conflict.rego");
    std::fs::write(
        &policy,
        "package tatarus.advisor\n\n\
         decision := {\"decision\": \"allow\"} if input.format\n\n\
         decision := {\"decision\": \"deny\"} if input.format\n",
    )
    .unwrap();
    let opa = Opa::start(&policy);
    let mut advisor = opa.advisor("/v1/data/tatarus/advisor/decision");
    warm(&mut advisor);
    assert_eq!(advisor.consult(&refund(1)), Err(AdvisorFailure::Malformed));
}

#[test]
#[ignore = "needs an OPA binary: set TATARUS_OPA_BIN"]
fn a_real_opa_whose_deny_rule_hits_a_builtin_error_denies_and_does_not_fall_through_to_allow() {
    // The shape the how-to prescribes: a deny, and `allow` at the end of the
    // chain. The deny's condition calls a built-in function that fails on
    // this input. Left to its default, OPA treats that as "undefined", the
    // deny does not match, and the answer is `allow`. The adapter asks with
    // `strict-builtin-errors`, OPA answers 500, and the call is denied.
    let dir = TempDir::new().unwrap();
    let policy = dir.path().join("builtin.rego");
    std::fs::write(
        &policy,
        "package tatarus.advisor\n\n\
         decision := {\"decision\": \"deny\", \"rule\": \"opa::after-cutoff\"} if {\n\
         \ttime.parse_rfc3339_ns(input.context.input.note) > 0\n\
         } else := {\"decision\": \"allow\"}\n",
    )
    .unwrap();
    let opa = Opa::start(&policy);
    let mut advisor = opa.advisor("/v1/data/tatarus/advisor/decision");

    // A note that is a time: the deny matches.
    let mut dated = refund(1);
    dated.context.input = serde_json::json!({ "note": "2026-01-01T00:00:00Z" });
    for _ in 0..20 {
        if advisor.consult(&dated) != Err(AdvisorFailure::Timeout) {
            break;
        }
    }
    assert_eq!(
        advisor.consult(&dated),
        Ok(AdvisorVerdict::RestrictDeny {
            rule_id: RuleId::parse("opa::after-cutoff").unwrap()
        })
    );
    // A note that is not: the built-in fails, and the call is denied. It is
    // never "no objection".
    let mut undated = refund(1);
    undated.context.input = serde_json::json!({ "note": "tomorrow" });
    assert_eq!(advisor.consult(&undated), Err(AdvisorFailure::Malformed));
    // No note at all is not an error in Rego. The condition is false and
    // the chain ends in `allow`: a policy must say what a missing member
    // means, and this one does not.
    let mut silent = refund(1);
    silent.context.input = serde_json::json!({ "amount_usd": usd(1) });
    assert_eq!(advisor.consult(&silent), Ok(AdvisorVerdict::NoObjection));
}

/// Evaluates a refund of `amount` USD through the real Engine, with its own
/// Cedar fixture (it permits a refund up to 1,000 USD, holds one above it
/// and forbids one above 10,000), asking `advisor`. Asked again when the
/// answer was only late.
fn through_the_engine(advisor: &mut OpaAdvisor, amount: &str) -> EvaluationOutput {
    let mut last = None;
    for _ in 0..8 {
        let schema = refund_schema();
        let mut engine = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default())
            .with_advisor(true);
        let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
        let txn = Txn::parse("del-00000000-0000-4000-8000-000000000301").unwrap();
        let arguments = format!(r#"{{"amount_usd": {amount}}}"#);
        let request = make_request(
            &schema,
            &trace,
            &txn,
            "usr_0000000000000001",
            "tenant-a",
            arguments.as_bytes(),
            single_class(ActionClass::FinancialTransaction),
            Effect::Additive,
            true,
        );
        let output = engine.evaluate_call(&request, advisor, UnixMillis(1_800_000_000_000));
        let late = matches!(
            output.decision,
            EngineDecision::Outage {
                failure: AdvisorFailure::Timeout,
                ..
            }
        );
        last = Some(output);
        if !late {
            break;
        }
    }
    last.unwrap()
}

/// The example policy, on the document the Engine really sends for a refund
/// (`amount_usd` as a Cedar decimal), and not on a fixture written to suit
/// the policy: a rule over a name or a form the call does not carry matches
/// nothing and allows everything. The boundary is 500.00 USD.
#[test]
#[ignore = "needs an OPA binary: set TATARUS_OPA_BIN"]
fn the_example_policy_holds_the_large_refund_the_engine_really_sends() {
    let opa = Opa::start(&example_policy());
    let mut advisor = opa.advisor("/v1/data/tatarus/advisor/decision");
    warm(&mut advisor);

    for amount in ["0.01", "400.00", "499.99"] {
        let output = through_the_engine(&mut advisor, amount);
        assert!(
            matches!(output.decision, EngineDecision::Allow(_)),
            "{amount}: the call was not allowed"
        );
    }
    for amount in ["500.00", "600.00", "999.99"] {
        let output = through_the_engine(&mut advisor, amount);
        let EngineDecision::Hold {
            refusal,
            cedar_holds,
            advisor_hold,
            ..
        } = output.decision
        else {
            panic!("{amount}: the policy's hold did not fire");
        };
        assert_eq!(refusal.reason, Reason::ApprovalPendingGroup, "{amount}");
        assert!(cedar_holds.is_none(), "{amount}");
        assert_eq!(
            advisor_hold.as_deref(),
            Some(&AdvisorHold {
                rule_id: RuleId::parse("opa::large-refund").unwrap(),
                approvers: Approvers::Group {
                    group: GroupName::parse("finance-approvers").unwrap(),
                    rota: GroupName::parse("finance-oncall").unwrap(),
                },
                approver_count: ApproverCount::Two,
            }),
            "{amount}"
        );
    }
}

/// A refund whose amount the policy cannot read is refused by name, and is
/// never "no objection": the name of an earlier version of the example
/// (`amount_cents`), a missing amount, a bare number or a string and a
/// decimal with no digits to read.
#[test]
#[ignore = "needs an OPA binary: set TATARUS_OPA_BIN"]
fn the_example_policy_refuses_a_refund_whose_amount_it_cannot_read() {
    let opa = Opa::start(&example_policy());
    let mut advisor = opa.advisor("/v1/data/tatarus/advisor/decision");
    warm(&mut advisor);

    let unreadable = RuleId::parse("opa::refund-amount-unreadable").unwrap();
    for (what, input) in [
        (
            "an earlier name",
            serde_json::json!({ "amount_cents": 90_000 }),
        ),
        ("no amount", serde_json::json!({ "note": "x" })),
        ("no input at all", serde_json::json!({})),
        ("a bare number", serde_json::json!({ "amount_usd": 900 })),
        ("a string", serde_json::json!({ "amount_usd": "900.0000" })),
        (
            "a decimal with no arg",
            serde_json::json!({ "amount_usd": { "__extn": { "fn": "decimal" } } }),
        ),
        (
            "another extension function",
            serde_json::json!({ "amount_usd": { "__extn": { "fn": "ip", "arg": "10.0.0.1" } } }),
        ),
    ] {
        let mut call = refund(1);
        call.context.input = input;
        assert_eq!(
            advisor.consult(&call),
            Ok(AdvisorVerdict::RestrictDeny {
                rule_id: unreadable.clone()
            }),
            "{what}"
        );
    }

    // A decimal whose text is not a number is a failing built-in function,
    // which denies the call as an answer that cannot be used.
    let mut garbled = refund(1);
    garbled.context.input = serde_json::json!({
        "amount_usd": { "__extn": { "fn": "decimal", "arg": "lots" } }
    });
    assert_eq!(advisor.consult(&garbled), Err(AdvisorFailure::Malformed));

    // The same name and form, readable, on a tool that is not a refund: the
    // policy has nothing to say.
    let mut other = refund(90_000);
    other.resource.name = tatarus_core::ToolName::parse("lookup_balance").unwrap();
    assert_eq!(advisor.consult(&other), Ok(AdvisorVerdict::NoObjection));
}

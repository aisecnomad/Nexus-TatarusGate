//! What the enforcement hook costs for one call, measured through its public
//! interface.
//!
//! The roadmap lists "deterministic path unit costs: published" in the exit
//! gate of Phase 2, and the specification's cost model gives the unit for
//! enforcement and policy: CPU-seconds per call. This file measures this
//! crate's part of that: the work of the gates, the Engine reply, the second
//! look at revocation, the dispatch and the record step, for one call, with
//! every dependency answering from memory. It states no target, because the
//! specification names none for the hook alone, and it fails on no time.
//!
//! - `every_measured_call_ends_as_its_name_says` and
//!   `the_cpu_clock_reader_reads_a_stat_line` run with every `cargo test`.
//!   The first checks that each call in the table below still ends the way
//!   its name states, so that the timing test cannot quietly start timing a
//!   call that fails early, and that the loop gives every debt back. The
//!   second checks the parser of the process's CPU clock.
//! - `what_the_hook_costs_per_call` is ignored by default, because a time
//!   measured in a debug build or on a busy shared runner says nothing. Run
//!   it on a quiet machine with:
//!
//!   ```text
//!   cargo test --release -p tatarus-pep --test cost -- --ignored --nocapture
//!   ```
//!
//! Two environment variables change the run: `TATARUS_PEP_ITERATIONS` (calls
//! timed one by one for the percentiles, default 100000) and
//! `TATARUS_PEP_BATCH_MS` (how long the batch that gives the mean and the
//! CPU time runs, in milliseconds, default 2000: the process CPU clock ticks
//! every 10 ms, so a batch must run for a second or more).
//!
//! What is timed is `decide` and, for a call that is forwarded, the dispatch
//! and the record step, against dependencies that answer from memory and
//! keep no record. Those stand-ins are in the time: a token answer, an
//! Engine reply and a response reply have to be built by value for every
//! call, which clones strings. Two lines at the end of the table say what
//! does not belong to the hook: the stand-ins alone for the first call, so
//! that the part that belongs to the hook can be read as the difference, and
//! the same loop with nothing in it, which is the cost of reading the clock
//! that every one-by-one time includes. The adapter's own work is not in the
//! time: parsing the request, the network, the verifier's signature check, a
//! lookup in a real revocation copy, the limiter, and the receipt.

// Clippy's allowances for printing, `unwrap` and `panic` apply to code under
// `cfg(test)`. See the note in `crates/tatarus-policy/tests/permit_binding.rs`.
#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::hint::black_box;
use std::time::{Duration, Instant};

use common::{
    RESERVATION, allow, call, copy_in, dangerous_tool, facts, harmless_tool, operation, ticket,
    workload,
};
use tatarus_core::{ActionClass, ActionClasses, Effect, OperationId, Reason, Refusal, Stage};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Call, Completion, EchoedTag, EngineAnswer, EngineReply, Freshness,
    Pending, Port, PortFailure, Ports, ResponseAnswer, ResponseReply, RevocationView, RouteRules,
    Target, TargetKind, TokenAnswer, TokenFacts, Verdict, abandoned, decide,
};

/// How a call ended, as far as the table needs to tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The backend was reached and its response released to the caller.
    Delivered,
    /// The caller was refused, with this reason, at this gate.
    Refused { reason: Reason, stage: Stage },
    /// The call was held for approval, with this reason.
    Paused { reason: Reason },
}

/// Dependencies that answer from memory and keep no record.
struct Lean {
    token: Port<TokenAnswer>,
    revocation: Port<RevocationView>,
    admission: Port<AdmissionAnswer>,
    rules: Port<RouteRules>,
    engine: EngineAnswer<&'static str>,
    at_dispatch: Port<RevocationView>,
    response: ResponseAnswer<&'static str>,
}

impl Lean {
    /// Every answer allows, and the call is a read.
    fn allowing() -> Self {
        Self {
            token: Ok(TokenAnswer::Valid(facts())),
            revocation: copy_in(Freshness::Fresh),
            admission: Ok(AdmissionAnswer::Admitted(RESERVATION)),
            rules: Ok(RouteRules::Pass),
            engine: allow(harmless_tool()),
            at_dispatch: copy_in(Freshness::Fresh),
            response: ResponseAnswer::Release("response"),
        }
    }
}

impl Ports<&'static str> for Lean {
    fn verify_token(&mut self, _: &Call<'_>) -> Port<TokenAnswer> {
        self.token.clone()
    }

    fn revocation(&mut self, _: &Call<'_>, _: Option<&TokenFacts>) -> Port<RevocationView> {
        self.revocation
    }

    fn admit(&mut self, _: &Call<'_>, _: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        self.admission
    }

    fn route_rules(&mut self, _: &Call<'_>) -> Port<RouteRules> {
        self.rules
    }

    fn engine(&mut self, _: &Call<'_>, admitted: &Admitted<'_>) -> Port<EngineReply<&'static str>> {
        Ok(EngineReply {
            tag: EchoedTag::from_wire(admitted.tag().wire()),
            answer: self.engine.clone(),
        })
    }

    fn revocation_at_dispatch(
        &mut self,
        _: &Call<'_>,
        _: Option<&TokenFacts>,
        _: &OperationId,
        _: &Target,
    ) -> Port<RevocationView> {
        self.at_dispatch
    }
}

/// One line of the table: a call, the answers its dependencies give, and how
/// it must end.
struct Scenario {
    name: &'static str,
    call: Call<'static>,
    ports: Lean,
    expected: End,
}

fn model_route() -> Target {
    Target {
        audience: Some(common::audience()),
        kind: TargetKind::Model,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::ReadOnly,
    }
}

fn refusal_end(reason: Reason, stage: Stage) -> End {
    End::Refused { reason, stage }
}

/// The calls that are timed, from the cheapest refusal to the longest path.
fn scenarios() -> Vec<Scenario> {
    let ordinary = || call(Some(workload()), true, harmless_tool());
    let listed = Ok(RevocationView {
        listed: true,
        ..copy_in(Freshness::Fresh).unwrap()
    });
    vec![
        Scenario {
            name: "read, allowed",
            call: ordinary(),
            ports: Lean::allowing(),
            expected: End::Delivered,
        },
        Scenario {
            name: "high-impact call, allowed",
            call: call(Some(workload()), true, dangerous_tool()),
            ports: Lean {
                engine: allow(dangerous_tool()),
                ..Lean::allowing()
            },
            expected: End::Delivered,
        },
        Scenario {
            name: "model route, allowed",
            call: call(Some(workload()), true, model_route()),
            ports: Lean {
                engine: allow(model_route()),
                ..Lean::allowing()
            },
            expected: End::Delivered,
        },
        Scenario {
            name: "no caller, refused at gate 1",
            call: call(None, false, harmless_tool()),
            ports: Lean::allowing(),
            expected: refusal_end(Reason::Unauthenticated, Stage::Authenticate),
        },
        Scenario {
            name: "workload on the revocation list, refused at gate 2",
            call: ordinary(),
            ports: Lean {
                revocation: listed,
                ..Lean::allowing()
            },
            expected: refusal_end(Reason::Revoked, Stage::VerifyTokens),
        },
        Scenario {
            name: "admission unavailable, refused at gate 3",
            call: ordinary(),
            ports: Lean {
                admission: Err(PortFailure::Unavailable),
                ..Lean::allowing()
            },
            expected: refusal_end(Reason::DependencyUnavailable, Stage::Admit),
        },
        Scenario {
            name: "a route rule fails, refused at gate 3 with a reservation",
            call: ordinary(),
            ports: Lean {
                rules: Ok(RouteRules::Fail),
                ..Lean::allowing()
            },
            expected: refusal_end(Reason::RouteForbidden, Stage::Admit),
        },
        Scenario {
            name: "Engine denies, refused at gate 5",
            call: ordinary(),
            ports: Lean {
                engine: EngineAnswer::Refuse(Refusal::new(Reason::PolicyDenied, Stage::Authorize)),
                ..Lean::allowing()
            },
            expected: refusal_end(Reason::PolicyDenied, Stage::Authorize),
        },
        Scenario {
            name: "Engine holds the call for approval",
            call: ordinary(),
            ports: Lean {
                engine: EngineAnswer::Pause(Pending {
                    refusal: Refusal::new(Reason::ApprovalRequired, Stage::Authorize),
                    ticket: ticket(),
                }),
                ..Lean::allowing()
            },
            expected: End::Paused {
                reason: Reason::ApprovalRequired,
            },
        },
        Scenario {
            name: "revoked while the Engine worked, refused at dispatch",
            call: ordinary(),
            ports: Lean {
                at_dispatch: listed,
                ..Lean::allowing()
            },
            expected: refusal_end(Reason::Revoked, Stage::Dispatch),
        },
        Scenario {
            name: "backend answers, Engine withholds the response",
            call: ordinary(),
            ports: Lean {
                response: ResponseAnswer::Withhold,
                ..Lean::allowing()
            },
            expected: refusal_end(Reason::ResponseWithheld, Stage::InspectAndRecord),
        },
    ]
}

/// One whole call as an adapter drives it, up to the point where the debt of
/// a refusal has been taken. Settling that debt with the limiter and the
/// Engine is the adapter's work and is not in the time.
fn drive(call: &Call<'_>, ports: &mut Lean) -> End {
    match decide(black_box(call), ports) {
        Verdict::Forward(forward) => {
            let (payload, dispatched) = forward.dispatch();
            black_box(payload);
            let answered = dispatched.answered();
            let reply = ResponseReply {
                tag: EchoedTag::from_wire(answered.tag().wire()),
                operation: answered.operation().clone(),
                answer: ports.response.clone(),
            };
            match answered.record(Ok(reply)) {
                Completion::Deliver(delivery) => {
                    black_box(delivery.into_response());
                    End::Delivered
                }
                Completion::Withhold(mut refused) => {
                    let end = End::Refused {
                        reason: refused.refusal().reason,
                        stage: refused.refusal().stage,
                    };
                    drop(black_box(refused.take_debt()));
                    end
                }
            }
        }
        Verdict::Refuse(mut refused) => {
            let end = End::Refused {
                reason: refused.refusal().reason,
                stage: refused.refusal().stage,
            };
            drop(black_box(refused.take_debt()));
            end
        }
        Verdict::Pause(mut paused) => {
            let end = End::Paused {
                reason: paused.refusal().reason,
            };
            drop(black_box(paused.take_debt()));
            end
        }
    }
}

/// Takes a value and lets nothing be optimised away. Unlike `drop`, it is
/// fine with a value that is `Copy` or `must_use`.
fn keep<T>(value: T) {
    black_box(value);
}

/// What the stand-in dependencies do for the first call, without the hook:
/// every answer built by value, as `drive` has them built. The operation and
/// the target are the ones the Engine's answer holds, built once.
fn stand_ins_alone(call: &Call<'_>, ports: &mut Lean, operation: &OperationId, target: &Target) {
    keep(ports.verify_token(black_box(call)));
    keep(ports.revocation(call, None));
    keep(ports.admit(call, None));
    keep(ports.route_rules(call));
    keep(EngineReply {
        tag: EchoedTag::from_wire(7),
        answer: ports.engine.clone(),
    });
    keep(ports.revocation_at_dispatch(call, None, operation, target));
    keep(ResponseReply {
        tag: EchoedTag::from_wire(7),
        operation: operation.clone(),
        answer: ports.response.clone(),
    });
}

/// The CPU time used so far by the whole process, in ticks of the Linux
/// process clock. `None` where `/proc/self/stat` cannot be read or parsed.
fn cpu_ticks() -> Option<u64> {
    parse_cpu_ticks(&std::fs::read_to_string("/proc/self/stat").ok()?)
}

/// The user and system time of the process in a line of `/proc/<pid>/stat`.
///
/// The name of the process comes first, in parentheses, and may hold spaces
/// and parentheses, so the fields are counted from the last closing one. The
/// field after it is the third overall; the user time is the fourteenth and
/// the system time the fifteenth.
fn parse_cpu_ticks(line: &str) -> Option<u64> {
    let after_name = line.rsplit_once(')')?.1;
    let mut fields = after_name.split_whitespace();
    let user: u64 = fields.nth(11)?.parse().ok()?;
    let system: u64 = fields.next()?.parse().ok()?;
    user.checked_add(system)
}

/// How many calls the batch makes between two looks at the clock.
const BATCH_STEP: u64 = 1_000;

/// The ticks of that clock in one second: `USER_HZ`, which is 100 on x86-64
/// and arm64 Linux (`getconf CLK_TCK` says so).
const TICKS_PER_SECOND: f64 = 100.0;

fn setting(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(text) => text
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be a whole number, got {text:?}")),
        Err(_) => default,
    }
}

/// The value at `per_mille` thousandths of the way through `sorted`.
fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    let last = sorted.len().saturating_sub(1);
    sorted[last.saturating_mul(per_mille).div_ceil(1000)]
}

fn micros(time: Duration) -> f64 {
    time.as_secs_f64() * 1_000_000.0
}

/// What one call costs, as `measure` finds it.
struct Cost {
    p50: Duration,
    p99: Duration,
    p999: Duration,
    mean_wall_us: f64,
    mean_cpu_us: Option<f64>,
}

/// How long `one` takes, per call: the percentiles of `iterations` calls
/// timed one by one, then the mean wall time and the mean CPU time of a
/// batch of calls that runs for `batch` and is not timed call by call. The
/// CPU clock ticks in tens of milliseconds, so the batch must run for long
/// enough for that to be small.
fn measure(iterations: usize, batch: Duration, mut one: impl FnMut()) -> Cost {
    // Warm the caches and the allocator before anything is timed.
    for _ in 0..iterations / 10 {
        one();
    }
    let mut times = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        one();
        times.push(start.elapsed());
    }
    times.sort_unstable();

    let cpu_before = cpu_ticks();
    let start = Instant::now();
    let mut calls = 0_u64;
    while start.elapsed() < batch {
        for _ in 0..BATCH_STEP {
            one();
        }
        calls = calls.saturating_add(BATCH_STEP);
    }
    let wall = start.elapsed();
    let cpu_after = cpu_ticks();
    let batch_calls = calls as f64;
    let mean_cpu_us = match (cpu_before, cpu_after) {
        (Some(before), Some(after)) => {
            Some(after.saturating_sub(before) as f64 / TICKS_PER_SECOND * 1_000_000.0 / batch_calls)
        }
        _ => None,
    };
    Cost {
        p50: percentile(&times, 500),
        p99: percentile(&times, 990),
        p999: percentile(&times, 999),
        mean_wall_us: micros(wall) / batch_calls,
        mean_cpu_us,
    }
}

fn print_line(name: &str, cost: &Cost) {
    let cpu = cost
        .mean_cpu_us
        .map_or_else(|| "       -".to_owned(), |us| format!("{us:>8.2}"));
    println!(
        "{name:<55} {:>7.2} {:>7.2} {:>7.2} {:>9.2} {cpu}",
        micros(cost.p50),
        micros(cost.p99),
        micros(cost.p999),
        cost.mean_wall_us,
    );
}

#[test]
fn every_measured_call_ends_as_its_name_says() {
    let mut names = Vec::new();
    for Scenario {
        name,
        call,
        mut ports,
        expected,
    } in scenarios()
    {
        names.push(name);
        // More than once: the process-wide tag counter and the reused
        // dependencies must not change how a call ends.
        for _ in 0..3 {
            assert_eq!(drive(&call, &mut ports), expected, "{name}");
        }
    }
    names.sort_unstable();
    let before = names.len();
    names.dedup();
    assert_eq!(names.len(), before, "two lines of the table share a name");
    // Every debt was taken and handed back, so nothing was counted as
    // dropped while a reservation or an operation was still owed.
    assert_eq!(abandoned(), 0);
}

#[test]
fn the_cpu_clock_reader_reads_a_stat_line() {
    // A process name with spaces and a closing parenthesis, as the kernel
    // writes it.
    let line =
        "4242 (a b) c) S 1 4242 4242 0 -1 4194560 100 0 0 0 1234 567 0 0 20 0 1 0 99 1000 50";
    assert_eq!(parse_cpu_ticks(line), Some(1234 + 567));
    assert_eq!(parse_cpu_ticks("4242 (short) S 1 2"), None);
    assert_eq!(parse_cpu_ticks("no parenthesis at all"), None);
    assert_eq!(
        parse_cpu_ticks("1 (x) S 1 1 1 0 -1 0 0 0 0 0 notanumber 5"),
        None
    );
    // On Linux the real file reads: the two readings never go backwards.
    if let (Some(first), Some(second)) = (cpu_ticks(), cpu_ticks()) {
        assert!(second >= first);
    }
}

#[test]
#[ignore = "a measurement: run it in a release build on a quiet machine"]
fn what_the_hook_costs_per_call() {
    if cfg!(debug_assertions) {
        panic!("this is a debug build: its times say nothing. Run with --release");
    }
    let iterations = usize::try_from(setting("TATARUS_PEP_ITERATIONS", 100_000)).unwrap();
    let batch = Duration::from_millis(setting("TATARUS_PEP_BATCH_MS", 2_000));
    assert!(
        iterations >= 1_000,
        "too few iterations for a 99th percentile"
    );
    assert!(
        batch >= Duration::from_secs(1),
        "too short a batch for the 10 ms clock of the CPU time"
    );

    println!(
        "enforcement hook, microseconds per call: percentiles of {iterations} calls timed one by \
         one, mean of a batch that runs for {} ms",
        batch.as_millis()
    );
    println!(
        "{:<55} {:>7} {:>7} {:>7} {:>9} {:>8}",
        "call", "p50", "p99", "p99.9", "mean wall", "mean CPU"
    );
    let before = abandoned();
    for Scenario {
        name,
        call,
        mut ports,
        expected,
    } in scenarios()
    {
        let cost = measure(iterations, batch, || {
            // Checked on every call: a time counts only for the ending the
            // line is named after.
            assert_eq!(black_box(drive(&call, &mut ports)), expected, "{name}");
        });
        print_line(name, &cost);
    }
    let first = call(Some(workload()), true, harmless_tool());
    let mut ports = Lean::allowing();
    let (operation, target) = (operation(), harmless_tool());
    let alone = measure(iterations, batch, || {
        stand_ins_alone(&first, &mut ports, &operation, &target);
    });
    print_line(
        "(the stand-in dependencies alone, for the first call)",
        &alone,
    );
    // Reading the clock twice around nothing: what every p50, p99 and p99.9
    // above includes. The mean of a batch does not.
    let clock = measure(iterations, batch, || {});
    print_line("(two clock reads around nothing)", &clock);
    assert_eq!(abandoned(), before, "a call was dropped with a debt");
}

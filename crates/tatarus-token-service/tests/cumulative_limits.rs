//! `RMP-037`: the running totals of a tool under a cumulative limit are kept by the Token
//! Service. The entry file puts the tool under the limit, the mint reads the amount of each
//! call from the canonical bytes of its request, and reserves it under the user's and the
//! agent's running total in the commit that issues the token. The outcome that closes the
//! call's dispatch intent moves the reservation.
//!
//! The tests also pin `TS2`: a tool the entry file marks as high-impact, with or without a
//! limit, is exchanged for only under an operation, and a backend with such tools is exchanged
//! for only by tool.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::collections::BTreeMap;
use std::time::Duration;

use support::wal::{MINUTE, ReceiptWal, engine, intent, op};
use support::{Phase1World, T0, cnf_for, name, pod, scopes, service_root, spiffe, tls_peer};
use tatarus_canon::{Limits, parse, to_canonical_bytes};
use tatarus_core::{OperationId, Outcome, Sha256Digest, ToolName, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, sha256};
use tatarus_net::PeerIdentity;
use tatarus_token::{Counter, IntentField, MintError as CoreMintError, SpendError};
use tatarus_token_service::{
    CatalogError, CumulativeLimit, ExchangeCaller, ExchangeRequest, FeedReport, IntentFeed,
    IntentRegistration, MinimalEntryCatalogDoc, MintError, MintedToken, OutcomeRegistration,
    RenewalRequest, RevocationSet, TokenService,
};
use tatarus_wal::Statement;
use tatarus_wal::statement::{DispatchIntent, DispatchOutcome, Resolution};

const ARGUMENT: &str = "amount_minor";
/// The ceiling of `refund.create`: 5,000.00 in a window.
const CEILING: u64 = 500_000;
const WINDOW: Duration = Duration::from_secs(60 * 60);
const REFUND: &str = "refund.create";
const CANCEL: &str = "refund.cancel";

fn tool(text: &str) -> ToolName {
    ToolName::parse(text).unwrap()
}

/// The world's catalog with `refund.create` of `payments-mcp` under a cumulative limit and
/// `refund.cancel` marked high-impact without one.
fn limited_catalog(world: &Phase1World) -> MinimalEntryCatalogDoc {
    let mut doc = world.default_catalog_doc();
    doc.version = doc.version.checked_add(1).unwrap();
    let payments = doc
        .backends
        .iter_mut()
        .find(|backend| backend.name == name("payments-mcp"))
        .unwrap();
    payments.cumulative_limits.insert(
        tool(REFUND),
        CumulativeLimit {
            argument: ARGUMENT.to_owned(),
            window_secs: WINDOW.as_secs(),
            max_minor_units: CEILING,
        },
    );
    payments.high_impact_tools.insert(tool(CANCEL));
    doc
}

/// The canonical bytes of the request written as `text`.
fn canonical(text: &str) -> Vec<u8> {
    to_canonical_bytes(&parse(text.as_bytes(), &Limits::DEFAULT).unwrap())
}

/// The canonical bytes of a `tools/call` of `tool` with `arguments`, written as JSON.
fn call(tool: &str, arguments: &str) -> Vec<u8> {
    canonical(&format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#
    ))
}

/// The canonical bytes of a refund of `amount` minor units.
fn refund(amount: u64) -> Vec<u8> {
    call(
        REFUND,
        &format!(r#"{{"amount_minor":{amount},"currency":"EUR"}}"#),
    )
}

/// A tree in which the specialist agent holds a token toward the payments backend of a
/// limited catalog, and the Receipt WAL whose records it is given.
struct Refunds {
    world: Phase1World,
    wal: ReceiptWal,
    svc: TokenService,
    specialist: PeerIdentity,
    root: MintedToken,
}

impl Refunds {
    fn new() -> Self {
        let world = Phase1World::new();
        let (_, catalog) = world.sign_and_load_catalog(&limited_catalog(&world));
        let svc = TokenService::new(
            world.token_svc_spiffe.clone(),
            world.issuer_uri.clone(),
            SignatureAlgorithm::Es256,
            &world.km,
            catalog,
            T0,
        )
        .unwrap();
        Self::with_service(world, svc, 1, T0)
    }

    /// A tree opened at `now` from the planner on pod `planner_pod`, over `svc`. The planner
    /// is under `PerTxnPod` isolation, so each tree needs a pod of its own; the specialist is
    /// under `SingleUser`, and serves every tree of the one subject from one pod.
    fn with_service(
        world: Phase1World,
        mut svc: TokenService,
        planner_pod: u32,
        now: UnixMillis,
    ) -> Self {
        let wal = ReceiptWal::new(&world);
        let specialist = tls_peer(
            &world.transport_ca,
            &spiffe("finance", "specialist-agent"),
            &pod(2),
        );
        let root = svc
            .mint_root(
                service_root(
                    &world,
                    "planner-agent",
                    &pod(planner_pod),
                    cnf_for(b"planner"),
                    "specialist-agent",
                    &["a2a:invoke"],
                ),
                &world.roots,
                &RevocationSet::new(),
                now,
            )
            .unwrap();
        Self {
            world,
            wal,
            svc,
            specialist,
            root,
        }
    }

    /// A new tree for the same subject, opened at `now` from the planner on pod `planner_pod`,
    /// over the same service.
    fn new_tree(self, planner_pod: u32, now: UnixMillis) -> Self {
        Self::with_service(self.world, self.svc, planner_pod, now)
    }

    /// The enforcement point's intent for operation `n`: a call of `tool` at the payments
    /// backend whose request is `request`, written at `now`.
    fn intent(&self, n: u8, tool_name: &str, request: &[u8], now: UnixMillis) -> DispatchIntent {
        DispatchIntent {
            txn: self.root.claims.txn.clone(),
            sub: self.root.claims.sub.clone(),
            actor: self.specialist.spiffe_id().clone(),
            tool: tool(tool_name),
            request_digest: sha256(request),
            ..intent(&engine(), n, now)
        }
    }

    /// Gives the service `statement` as the Receipt WAL's reader would. The same statement is
    /// the same record, so a call tried again is held to the intent already on record.
    fn register(&mut self, statement: DispatchIntent, now: UnixMillis) {
        let registration = self
            .svc
            .register_durable_intent(&self.wal.attest(statement), now);
        assert!(
            matches!(
                registration,
                Ok(IntentRegistration::Stored | IntentRegistration::AlreadyHeld)
            ),
            "{registration:?}"
        );
    }

    /// Writes the intent for operation `n` with `request` and exchanges for it, as the
    /// enforcement point does for a call of `refund.create`.
    fn refund(&mut self, n: u8, request: &[u8], now: UnixMillis) -> Result<MintedToken, MintError> {
        let statement = self.intent(n, REFUND, request, now);
        self.register(statement, now);
        self.exchange(now, |req| {
            req.operation_binding = Some((op(n), sha256(request)));
            req.canonical_request = Some(request.to_vec());
        })
    }

    /// The specialist's exchange toward `refund.create`, after `change`. Without a change it
    /// names no operation and carries no request.
    fn exchange(
        &mut self,
        now: UnixMillis,
        change: impl FnOnce(&mut ExchangeRequest),
    ) -> Result<MintedToken, MintError> {
        let mut request = ExchangeRequest {
            approval: None,
            subject_token: self.root.compact_jws.clone(),
            caller: ExchangeCaller::Direct(self.specialist.clone()),
            target_backend: name("payments-mcp"),
            target_tool: Some(tool(REFUND)),
            requested_scopes: scopes(&["payments:refund"]),
            operation_binding: None,
            canonical_request: None,
        };
        change(&mut request);
        self.svc
            .exchange(request, &self.world.roots, &RevocationSet::new(), now)
    }

    /// The outcome of operation `n` as the enforcement point records it.
    fn outcome(&mut self, n: u8, outcome: Outcome, now: UnixMillis) -> OutcomeRegistration {
        let statement = DispatchOutcome {
            operation_id: op(n),
            node: engine(),
            time: now,
            outcome,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        };
        self.svc
            .register_durable_outcome(&self.wal.attest_outcome(statement))
    }

    fn reservations(&self) -> usize {
        self.svc.store_size().reservations
    }
}

fn over_limit(result: &Result<MintedToken, MintError>) -> bool {
    matches!(
        result,
        Err(MintError::CoreMint(CoreMintError::OverLimit(
            Counter::User | Counter::Agent
        )))
    )
}

// What the mint reserves.

/// A call that fits under the limit is minted for, and its amount, read from the request, is
/// reserved under the user's total and the agent's.
#[test]
fn a_call_under_the_limit_mints_and_reserves_its_amount() {
    let mut refunds = Refunds::new();
    let request = refund(300_000);
    let token = refunds.refund(1, &request, T0).unwrap();
    let charge = token.cumulative_charge().unwrap();
    assert_eq!(charge.amount, 300_000);
    assert_eq!(charge.window, WINDOW);
    assert_eq!(charge.ceiling, CEILING);
    assert_ne!(charge.user, charge.agent);
    assert!(refunds.root.cumulative_charge().is_none());
    assert_eq!(token.mint_record.operation_id, Some(op(1)));
    assert_eq!(token.mint_record.request_digest, Some(sha256(&request)));
    assert_eq!(refunds.reservations(), 2);
    assert_eq!(
        refunds
            .svc
            .txn_record(&token.claims.txn)
            .unwrap()
            .calls_minted,
        2
    );
}

/// Two calls that each fit under the ceiling alone, and not together, never both get a token:
/// the second is refused as over the limit, and reserves nothing.
#[test]
fn two_calls_that_fit_alone_but_not_together_never_both_mint() {
    let mut refunds = Refunds::new();
    refunds.refund(1, &refund(300_000), T0).unwrap();
    let second = refunds.refund(2, &refund(300_000), T0);
    assert!(over_limit(&second), "{second:?}");
    assert_eq!(refunds.reservations(), 2);
    // What is left under the ceiling is still minted for, to the last minor unit.
    refunds.refund(3, &refund(200_000), T0).unwrap();
    assert_eq!(refunds.reservations(), 4);
    let fourth = refunds.refund(4, &refund(1), T0);
    assert!(over_limit(&fourth), "{fourth:?}");
}

/// A call over the ceiling on its own is refused, whatever the totals.
#[test]
fn a_call_over_the_ceiling_alone_is_refused() {
    let mut refunds = Refunds::new();
    let result = refunds.refund(1, &refund(CEILING + 1), T0);
    assert!(over_limit(&result), "{result:?}");
    assert_eq!(refunds.reservations(), 0);
    refunds.refund(2, &refund(CEILING), T0).unwrap();
}

/// The totals are the user's and the agent's, not the tree's: a second tree for the same
/// subject within the window is held to what the first spent, and once the window has passed
/// the total has slid.
#[test]
fn the_totals_span_trees_and_slide_with_the_window() {
    let mut refunds = Refunds::new();
    refunds.refund(1, &refund(300_000), T0).unwrap();

    let later = T0.plus(MINUTE.saturating_mul(30));
    let mut refunds = refunds.new_tree(3, later);
    let second = refunds.refund(2, &refund(300_000), later);
    assert!(over_limit(&second), "{second:?}");

    let after_window = T0.plus(WINDOW);
    let mut refunds = refunds.new_tree(4, after_window);
    refunds.refund(3, &refund(300_000), after_window).unwrap();
}

// Where the amount comes from.

/// The amount is read from the canonical request and nowhere else: a request that names no
/// amount, one that is not canonical, and one that calls another tool are each refused, and
/// nothing is reserved.
#[test]
fn the_amount_is_read_from_the_canonical_request() {
    let cases: [(Vec<u8>, SpendError); 4] = [
        (
            call(REFUND, r#"{"currency":"EUR"}"#),
            SpendError::NoAmount,
        ),
        (
            call(REFUND, r#"{"amount_minor":"300000"}"#),
            SpendError::NotAnAmount,
        ),
        (
            // The canonical form of this request is written without the space.
            br#"{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":1}, "name":"refund.create"}}"#.to_vec(),
            SpendError::NotCanonical,
        ),
        (call(CANCEL, r#"{"amount_minor":1}"#), SpendError::NotThisTool),
    ];
    for (n, (request, expected)) in (1_u8..).zip(cases) {
        let mut refunds = Refunds::new();
        let result = refunds.refund(n, &request, T0);
        assert_eq!(result.err(), Some(MintError::Spend(expected)));
        assert_eq!(refunds.reservations(), 0);
    }
}

/// An amount the call names more than once to a reader that ignores case is refused: the
/// backend could read the other one.
#[test]
fn an_amount_named_twice_to_a_case_folding_reader_is_refused() {
    let mut refunds = Refunds::new();
    let request = call(REFUND, r#"{"amount_minor":1,"AMOUNT_MINOR":900000}"#);
    assert_eq!(
        refunds.refund(1, &request, T0).err(),
        Some(MintError::Spend(SpendError::Ambiguous))
    );
}

// Which bytes.

/// The bytes the exchange carries are the bytes the binding names, which are the bytes the
/// intent names. Bytes that hash to neither, and a binding that names bytes other than the
/// intent's, are each refused before anything is read or reserved.
#[test]
fn the_request_is_the_one_the_binding_and_the_intent_name() {
    let intended = refund(300_000);
    let other = refund(1);

    // The binding names the intent's bytes; the exchange carries others.
    let mut refunds = Refunds::new();
    let statement = refunds.intent(1, REFUND, &intended, T0);
    refunds.register(statement, T0);
    let swapped = refunds.exchange(T0, |req| {
        req.operation_binding = Some((op(1), sha256(&intended)));
        req.canonical_request = Some(other.clone());
    });
    assert_eq!(swapped.err(), Some(MintError::RequestDigestMismatch(op(1))));

    // The binding and the bytes agree with each other, and not with the intent.
    let rebound = refunds.exchange(T0, |req| {
        req.operation_binding = Some((op(1), sha256(&other)));
        req.canonical_request = Some(other.clone());
    });
    assert_eq!(
        rebound.err(),
        Some(MintError::CoreMint(CoreMintError::IntentMismatch(
            IntentField::Request
        )))
    );
    assert_eq!(refunds.reservations(), 0);

    // The one call the intent names is minted for.
    refunds
        .exchange(T0, |req| {
            req.operation_binding = Some((op(1), sha256(&intended)));
            req.canonical_request = Some(intended.clone());
        })
        .unwrap();
}

// What an exchange toward a high-impact tool must carry.

/// A call of a tool under a limit is exchanged for under its operation and with its request:
/// an exchange that names no operation, one that carries no request, and a request with no
/// operation are each refused.
#[test]
fn a_limited_tool_is_exchanged_for_under_an_operation_with_its_request() {
    let mut refunds = Refunds::new();
    let request = refund(1);
    let statement = refunds.intent(1, REFUND, &request, T0);
    refunds.register(statement, T0);

    let no_operation = refunds.exchange(T0, |_| {});
    assert_eq!(
        no_operation.err(),
        Some(MintError::OperationRequired {
            backend: name("payments-mcp"),
            tool: tool(REFUND),
        })
    );
    let no_request = refunds.exchange(T0, |req| {
        req.operation_binding = Some((op(1), sha256(&request)));
    });
    assert_eq!(
        no_request.err(),
        Some(MintError::RequestBytesRequired {
            backend: name("payments-mcp"),
            tool: tool(REFUND),
        })
    );
    // A request carried without an operation is malformed, whatever the tool: there is no
    // intent whose bytes it could be.
    let request_without_operation = refunds.exchange(T0, |req| {
        req.target_tool = Some(tool("refund.list"));
        req.canonical_request = Some(request.clone());
    });
    assert!(
        matches!(
            request_without_operation,
            Err(MintError::InvalidParameter(_))
        ),
        "{request_without_operation:?}"
    );
    assert_eq!(refunds.reservations(), 0);
}

/// Neither a root nor a renewal can carry the dispatch intent for a new operation.
fn unbound_refusals() -> [(Option<ToolName>, MintError); 3] {
    let marked = |selector| {
        (
            Some(tool(selector)),
            MintError::OperationRequired {
                backend: name("payments-mcp"),
                tool: tool(selector),
            },
        )
    };
    [
        marked(REFUND),
        marked(CANCEL),
        (None, MintError::ToolSelectorRequired(name("payments-mcp"))),
    ]
}

#[test]
fn a_root_cannot_replace_an_exchange_that_requires_an_intent() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    svc.update_catalog(world.sign_and_load_catalog(&limited_catalog(&world)).1)
        .unwrap();
    let mut root = service_root(
        &world,
        "specialist-agent",
        &pod(2),
        cnf_for(b"specialist"),
        "payments-mcp",
        &["payments:refund"],
    );
    let before = svc.store_size();
    for (selector, expected) in unbound_refusals() {
        root.target_tool = selector;
        let result = svc.mint_root(root.clone(), &world.roots, &RevocationSet::new(), T0);
        assert_eq!(result.err(), Some(expected));
        assert_eq!(svc.store_size(), before);
    }
    root.target_tool = Some(tool("refund.list"));
    svc.mint_root(root, &world.roots, &RevocationSet::new(), T0)
        .unwrap();
    assert_eq!(svc.store_size().trees, before.trees + 1);
}

#[test]
fn a_renewal_rechecks_the_original_selector_against_the_current_catalog() {
    let world = Phase1World::new();
    let svc = world.new_service();
    let mut refunds = Refunds::with_service(world, svc, 1, T0);
    let mut tokens = Vec::new();
    for (selector, expected) in unbound_refusals() {
        let token = refunds
            .exchange(T0, |req| req.target_tool = selector)
            .unwrap();
        tokens.push((token, expected));
    }
    let read = refunds
        .exchange(T0, |req| req.target_tool = Some(tool("refund.list")))
        .unwrap();
    let catalog = limited_catalog(&refunds.world);
    refunds
        .svc
        .update_catalog(refunds.world.sign_and_load_catalog(&catalog).1)
        .unwrap();
    let renew = |svc: &mut TokenService, token: MintedToken| {
        svc.renew(
            RenewalRequest {
                current_token: token.compact_jws,
                target_backend: name("payments-mcp"),
                caller: refunds.specialist.clone(),
            },
            &refunds.world.roots,
            &RevocationSet::new(),
            T0.plus(Duration::from_secs(1)),
        )
    };
    let txn = &refunds.root.claims.txn;
    let before = refunds.svc.store_size();
    let calls = refunds.svc.txn_record(txn).unwrap().calls_minted;
    for (token, expected) in tokens {
        assert_eq!(renew(&mut refunds.svc, token).err(), Some(expected));
        assert_eq!(refunds.svc.store_size(), before);
        assert_eq!(refunds.svc.txn_record(txn).unwrap().calls_minted, calls);
    }
    renew(&mut refunds.svc, read).unwrap();
    assert_eq!(refunds.svc.txn_record(txn).unwrap().calls_minted, calls + 1);
}

/// A tool marked high-impact without a limit is exchanged for under its operation too, and an
/// exchange toward a backend with high-impact tools names the tool it is for.
#[test]
fn a_high_impact_tool_without_a_limit_is_exchanged_for_under_an_operation() {
    let mut refunds = Refunds::new();
    let no_operation = refunds.exchange(T0, |req| req.target_tool = Some(tool(CANCEL)));
    assert_eq!(
        no_operation.err(),
        Some(MintError::OperationRequired {
            backend: name("payments-mcp"),
            tool: tool(CANCEL),
        })
    );
    let no_tool = refunds.exchange(T0, |req| req.target_tool = None);
    assert_eq!(
        no_tool.err(),
        Some(MintError::ToolSelectorRequired(name("payments-mcp")))
    );

    // Under its operation, with no limit to read an amount for, it is minted for without a
    // request and reserves nothing.
    let request = call(CANCEL, r#"{"refund_id":"r-1"}"#);
    let statement = refunds.intent(1, CANCEL, &request, T0);
    refunds.register(statement, T0);
    refunds
        .exchange(T0, |req| {
            req.target_tool = Some(tool(CANCEL));
            req.operation_binding = Some((op(1), sha256(&request)));
        })
        .unwrap();
    assert_eq!(refunds.reservations(), 0);
}

/// Where the entry file marks no tool, an exchange is as it was: by tool or not, under an
/// operation or not, and under no limit.
#[test]
fn a_backend_whose_entry_marks_no_tool_is_exchanged_for_as_before() {
    let world = Phase1World::new();
    let svc = world.new_service();
    let mut refunds = Refunds::with_service(world, svc, 1, T0);
    refunds.exchange(T0, |req| req.target_tool = None).unwrap();
    refunds.exchange(T0, |_| {}).unwrap();
    assert_eq!(refunds.reservations(), 0);
}

// What the outcome does.

fn readers(refunds: &Refunds) -> [IntentFeed; 3] {
    use support::wal::grants;
    use tatarus_net::Address;
    use tatarus_wal::{QuorumSet, ReplicaSpec};

    let peers = [7001, 7002, 7003].map(|port| ReplicaSpec {
        address: Address::new("127.0.0.1", port).unwrap(),
        identity: spiffe("tatarus-system", &format!("wal-{port}")),
    });
    let members = QuorumSet::new(peers.to_vec(), 2).unwrap();
    peers.each_ref().map(|peer| {
        IntentFeed::for_quorum_member(refunds.wal.roots(), grants(), &members, peer).unwrap()
    })
}

fn deliver(refunds: &mut Refunds, feed: &mut IntentFeed, statement: &Statement) -> FeedReport {
    let position = feed.cursor().checked_add(1).unwrap();
    let page = tatarus_wal::wire::ReadResponse {
        records: vec![refunds.wal.wire(&engine(), statement, position)],
        next_after: position,
        last_position: position,
    };
    feed.apply_page(page, &mut refunds.svc, T0).unwrap()
}

#[test]
fn a_signed_status_check_after_an_inconclusive_resend_releases_both_debits() {
    let mut refunds = Refunds::new();
    let [mut first, mut second, mut third] = readers(&refunds);
    let request = refund(300_000);
    let intent = Statement::Intent(refunds.intent(1, REFUND, &request, T0));
    assert_eq!(deliver(&mut refunds, &mut first, &intent).pending_quorum, 1);
    assert_eq!(
        deliver(&mut refunds, &mut second, &intent).intents_stored,
        1
    );
    refunds
        .exchange(T0, |req| {
            req.operation_binding = Some((op(1), sha256(&request)));
            req.canonical_request = Some(request.clone());
        })
        .unwrap();

    let report = |outcome, resolved_by| {
        Statement::Outcome(DispatchOutcome {
            operation_id: op(1),
            node: engine(),
            time: T0,
            outcome,
            backend_reference: None,
            response_withheld: false,
            resolved_by,
        })
    };
    let initial = report(Outcome::Unknown, None);
    let resend = report(Outcome::Unknown, Some(Resolution::Resend));
    let lookup = report(Outcome::Rejected, Some(Resolution::StatusLookup));
    // Independent feeds can deliver the lookup before a delayed copy
    // of the initial outcome. The lookup alone cannot settle either debit.
    for statement in [&initial, &resend, &lookup] {
        assert_eq!(
            deliver(&mut refunds, &mut first, statement).pending_quorum,
            1
        );
    }
    for statement in [&resend, &lookup] {
        assert_eq!(
            deliver(&mut refunds, &mut third, statement).pending_quorum,
            1
        );
    }
    assert_eq!(refunds.reservations(), 2);
    assert_eq!(
        deliver(&mut refunds, &mut second, &initial).outcomes_applied,
        1
    );
    assert_eq!(refunds.reservations(), 0);
}

/// A limited mint backed by a quorum keeps both debits until a quorum also
/// confirms the rejection. Neither replaying one replica nor presenting the
/// same attested outcome to the single-reader API can free the budget.
#[test]
fn a_quorum_mint_requires_independent_replicas_to_release_the_amount() {
    let mut refunds = Refunds::new();
    let [mut first, mut second, _] = readers(&refunds);
    let request = refund(300_000);
    let exchange = |refunds: &mut Refunds, n| {
        refunds.exchange(T0, |req| {
            req.operation_binding = Some((op(n), sha256(&request)));
            req.canonical_request = Some(request.clone());
        })
    };
    for n in [1, 2] {
        let intent = Statement::Intent(refunds.intent(n, REFUND, &request, T0));
        assert_eq!(deliver(&mut refunds, &mut first, &intent).pending_quorum, 1);
        assert!(matches!(
            exchange(&mut refunds, n),
            Err(MintError::CoreMint(CoreMintError::NoIntent))
        ));
        assert_eq!(
            deliver(&mut refunds, &mut second, &intent).intents_stored,
            1
        );
    }
    exchange(&mut refunds, 1).unwrap();
    assert_eq!(refunds.reservations(), 2);
    let rejection = |n| {
        Statement::Outcome(DispatchOutcome {
            operation_id: op(n),
            node: engine(),
            time: T0,
            outcome: Outcome::Rejected,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        })
    };
    let rejected = rejection(1);
    for _ in 0..2 {
        assert_eq!(
            deliver(&mut refunds, &mut first, &rejected).pending_quorum,
            1
        );
    }
    assert_eq!(
        refunds.outcome(1, Outcome::Rejected, T0),
        OutcomeRegistration::Contradicted
    );
    assert_eq!(refunds.reservations(), 2);
    assert!(over_limit(&exchange(&mut refunds, 2)));
    assert_eq!(
        deliver(&mut refunds, &mut second, &rejected).outcomes_applied,
        1
    );
    assert_eq!(refunds.reservations(), 0);
    let second_mint = exchange(&mut refunds, 2).unwrap();

    // A definitively declined provisional charge drops a pending ballot too.
    let declined = rejection(2);
    assert_eq!(
        deliver(&mut refunds, &mut first, &declined).pending_quorum,
        1
    );
    refunds.svc.discard_declined_charge(&second_mint);
    assert_eq!(refunds.reservations(), 0);
    assert_eq!(
        deliver(&mut refunds, &mut second, &declined).outcomes_ignored,
        1
    );
}

/// The outcome that closes the call moves its reservations: a rejected or unsent call stops
/// counting and its amount is free again, a committed one counts for good, and an outcome
/// that contradicts the record changes nothing.
#[test]
fn the_outcome_of_the_call_moves_its_reservation() {
    let mut refunds = Refunds::new();
    refunds.refund(1, &refund(300_000), T0).unwrap();
    assert!(over_limit(&refunds.refund(2, &refund(300_000), T0)));

    assert_eq!(
        refunds.outcome(1, Outcome::Rejected, T0),
        OutcomeRegistration::Applied { counts: false }
    );
    assert_eq!(refunds.reservations(), 0);
    // Again changes nothing.
    assert_eq!(
        refunds.outcome(1, Outcome::Rejected, T0),
        OutcomeRegistration::Applied { counts: false }
    );
    // A released reservation is not committed afterwards.
    assert_eq!(
        refunds.outcome(1, Outcome::Committed, T0),
        OutcomeRegistration::Contradicted
    );
    // The rejected call keeps its one token: a second attempt at it is a new operation.
    assert_eq!(
        refunds.refund(1, &refund(300_000), T0).err(),
        Some(MintError::OperationAlreadyMinted(op(1)))
    );
    // The amount is free again. The refused call was minted no token, so its operation, under
    // the intent already on record, is minted for now.
    refunds.refund(2, &refund(300_000), T0).unwrap();
    assert_eq!(refunds.reservations(), 2);

    assert_eq!(
        refunds.outcome(2, Outcome::Committed, T0),
        OutcomeRegistration::Applied { counts: true }
    );
    assert_eq!(refunds.reservations(), 2);
    assert_eq!(
        refunds.outcome(2, Outcome::Rejected, T0),
        OutcomeRegistration::Contradicted
    );
    assert!(over_limit(&refunds.refund(3, &refund(300_000), T0)));

    // A call under no limit, or never minted for, reserved nothing.
    assert_eq!(
        refunds.outcome(9, Outcome::Committed, T0),
        OutcomeRegistration::NoReservation
    );
}

/// A call whose outcome is unknown keeps counting: it may have spent.
#[test]
fn an_unknown_outcome_keeps_the_reservation() {
    let mut refunds = Refunds::new();
    refunds.refund(1, &refund(300_000), T0).unwrap();
    assert_eq!(
        refunds.outcome(1, Outcome::Unknown, T0),
        OutcomeRegistration::Applied { counts: true }
    );
    assert!(over_limit(&refunds.refund(2, &refund(300_000), T0)));
    // Resolved as rejected, it is released.
    assert_eq!(
        refunds.outcome(1, Outcome::Rejected, T0),
        OutcomeRegistration::Applied { counts: false }
    );
    refunds.refund(3, &refund(300_000), T0).unwrap();
}

// What the entry file may set.

/// A limit the Token Service cannot keep fails the file: a window of no length, an argument
/// that is empty, too long or not printable ASCII.
#[test]
fn a_limit_that_cannot_be_kept_fails_the_file() {
    let world = Phase1World::new();
    let bad_limits = [
        CumulativeLimit {
            argument: ARGUMENT.to_owned(),
            window_secs: 0,
            max_minor_units: CEILING,
        },
        CumulativeLimit {
            argument: String::new(),
            window_secs: 1,
            max_minor_units: CEILING,
        },
        CumulativeLimit {
            argument: "amount minor".to_owned(),
            window_secs: 1,
            max_minor_units: CEILING,
        },
        CumulativeLimit {
            argument: "a".repeat(tatarus_token_service::MAX_LIMIT_ARGUMENT_BYTES + 1),
            window_secs: 1,
            max_minor_units: CEILING,
        },
    ];
    for limit in bad_limits {
        let mut doc = limited_catalog(&world);
        let payments = doc
            .backends
            .iter_mut()
            .find(|backend| backend.name == name("payments-mcp"))
            .unwrap();
        payments.cumulative_limits = BTreeMap::from([(tool(REFUND), limit)]);
        assert_eq!(
            world.try_load_catalog(&doc).err(),
            Some(CatalogError::InvalidCumulativeLimit {
                backend: name("payments-mcp"),
                tool: tool(REFUND),
            })
        );
    }
}

/// The limits and the markers survive signing: a loaded file answers for them.
#[test]
fn a_signed_file_carries_its_limits_and_markers() {
    let world = Phase1World::new();
    let (bytes, catalog) = world.sign_and_load_catalog(&limited_catalog(&world));
    assert!(
        std::str::from_utf8(&bytes).is_ok(),
        "the envelope is canonical JSON"
    );
    let limit = catalog
        .cumulative_limit(&name("payments-mcp"), &tool(REFUND))
        .unwrap();
    assert_eq!(limit.max_minor_units, CEILING);
    assert_eq!(limit.window_secs, WINDOW.as_secs());
    assert!(catalog.is_high_impact_tool(&name("payments-mcp"), &tool(REFUND)));
    assert!(catalog.is_high_impact_tool(&name("payments-mcp"), &tool(CANCEL)));
    assert!(!catalog.is_high_impact_tool(&name("payments-mcp"), &tool("refund.list")));
    assert!(!catalog.is_high_impact_tool(&name("ledger-mcp"), &tool(REFUND)));
    assert!(
        catalog
            .cumulative_limit(&name("ledger-mcp"), &tool(REFUND))
            .is_none()
    );
}

/// `Debug` of an exchange request shows no token and no request body.
#[test]
fn an_exchange_request_debugs_without_its_credential_or_body() {
    let refunds = Refunds::new();
    let request = ExchangeRequest {
        approval: None,
        subject_token: refunds.root.compact_jws.clone(),
        caller: ExchangeCaller::Direct(refunds.specialist.clone()),
        target_backend: name("payments-mcp"),
        target_tool: Some(tool(REFUND)),
        requested_scopes: scopes(&["payments:refund"]),
        operation_binding: Some((op(1), Sha256Digest::from_bytes([1; 32]))),
        canonical_request: Some(refund(300_000)),
    };
    let shown = format!("{request:?}");
    assert!(shown.contains("<redacted>"), "{shown}");
    assert!(!shown.contains(&refunds.root.compact_jws), "{shown}");
    assert!(!shown.contains("300000"), "{shown}");
    assert!(!shown.contains("amount_minor"), "{shown}");
}

/// The operation an exchange reads an amount for is the one in its binding: a `Spend` is
/// owned by the mint, not the caller, so an `OperationId` the caller names elsewhere is never
/// read.
#[test]
fn the_mint_record_names_the_operation_and_the_bytes() {
    let mut refunds = Refunds::new();
    let request = refund(42);
    let token = refunds.refund(1, &request, T0).unwrap();
    let operation: Option<OperationId> = token.mint_record.operation_id;
    assert_eq!(operation, Some(op(1)));
    assert_eq!(token.mint_record.request_digest, Some(sha256(&request)));
}

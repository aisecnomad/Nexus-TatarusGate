//! `CC-SWARM-036`: the Token Service holds a dispatch intent only when the Receipt WAL's reader
//! verified it. An exchange that names an operation is held to the intent on record for it, so
//! the intent must be one an enforcement point signed, and not a value a caller made.
//!
//! The tests below also pin what the service does with the intents it is given: which one it
//! holds for an operation, for how long, and what an exchange is held to.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::time::Duration;

use support::wal::{HOUR, MINUTE, ReceiptWal, attested_intent, engine, intent, op};
use support::{Phase1World, T0, cnf_for, name, pod, scopes, service_root, spiffe, tls_peer};
use tatarus_core::{ResourceUri, Sha256Digest, Subject, ToolName, Txn, UnixMillis, UserHandle};
use tatarus_net::PeerIdentity;
use tatarus_token::{IntentField, MintError as CoreMintError};
use tatarus_token_service::{
    ExchangeCaller, ExchangeRequest, IntentRegistration, MAX_INTENT_CALL_WINDOW,
    MAX_INTENTS_ON_RECORD, MintError, MintedToken, RevocationSelector, RevocationSet,
    RootMintRequest, TokenService,
};
use tatarus_wal::server::MAX_STATEMENT_SKEW;
use tatarus_wal::statement::DispatchIntent;

const SECOND: Duration = Duration::from_secs(1);

fn held(svc: &TokenService) -> usize {
    svc.store_size().intents
}

fn mismatch(field: IntentField) -> MintError {
    MintError::CoreMint(CoreMintError::IntentMismatch(field))
}

/// A delegation tree in which the specialist agent holds a token, and the refund its
/// enforcement point decided on: operation 1, written at `T0`, to be ended a minute later.
struct Refund {
    world: Phase1World,
    wal: ReceiptWal,
    svc: TokenService,
    root: MintedToken,
    specialist: PeerIdentity,
    statement: DispatchIntent,
}

impl Refund {
    fn new() -> Self {
        let world = Phase1World::new();
        let wal = ReceiptWal::new(&world);
        let mut svc = world.new_service();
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
                    &pod(1),
                    cnf_for(b"planner"),
                    "specialist-agent",
                    &["a2a:invoke"],
                ),
                &world.roots,
                &RevocationSet::new(),
                T0,
            )
            .unwrap();
        let statement = DispatchIntent {
            txn: root.claims.txn.clone(),
            sub: root.claims.sub.clone(),
            actor: specialist.spiffe_id().clone(),
            ..intent(&engine(), 1, T0)
        };
        Self {
            world,
            wal,
            svc,
            root,
            specialist,
            statement,
        }
    }

    /// Gives the service `statement` as the Receipt WAL's reader would, at `T0`. The same
    /// statement is the same record each time.
    fn register(&mut self, statement: DispatchIntent) -> Result<IntentRegistration, MintError> {
        self.svc
            .register_durable_intent(&self.wal.attest(statement), T0)
    }

    /// The specialist's exchange for the refund as its intent names it, after `change`.
    fn exchange_with(
        &mut self,
        revocations: &RevocationSet,
        now: UnixMillis,
        change: impl FnOnce(&mut ExchangeRequest),
    ) -> Result<MintedToken, MintError> {
        let mut request = ExchangeRequest {
            subject_token: self.root.compact_jws.clone(),
            caller: ExchangeCaller::Direct(self.specialist.clone()),
            target_backend: self.statement.backend.clone(),
            target_tool: Some(self.statement.tool.clone()),
            requested_scopes: scopes(&["payments:refund"]),
            operation_binding: Some((
                self.statement.operation_id.clone(),
                self.statement.request_digest,
            )),
            canonical_request: None,
            approval: None,
        };
        change(&mut request);
        self.svc
            .exchange(request, &self.world.roots, revocations, now)
    }

    /// The specialist's exchange for the refund as its intent names it.
    fn exchange(&mut self, now: UnixMillis) -> Result<MintedToken, MintError> {
        self.exchange_with(&RevocationSet::new(), now, |_| {})
    }

    /// How many tokens the tree was charged for.
    fn charged(&self) -> u32 {
        self.svc
            .txn_record(&self.root.claims.txn)
            .unwrap()
            .calls_minted
    }
}

#[test]
fn an_intent_an_enforcement_point_signed_is_held() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);

    let read = attested_intent(&world, intent(&engine(), 1, now));
    assert_eq!(
        svc.register_durable_intent(&read, now),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(held(&svc), 1);
}

/// What the function takes exists only for a record the reader kept. A workload with a good
/// node audit key and no grant to write intents signs one: the record verifies, the reader
/// refuses it, and there is nothing to give the Token Service.
#[test]
fn an_intent_from_a_workload_that_may_not_write_intents_never_reaches_the_service() {
    let world = Phase1World::new();
    let agent = spiffe("finance", "specialist-agent");
    let now = T0.plus(MINUTE);

    let (intents, refused) = ReceiptWal::new(&world).read(&agent, intent(&agent, 1, now));
    assert!(intents.is_empty());
    assert_eq!(refused.len(), 1);
}

#[test]
fn the_first_intent_for_an_operation_is_the_one_held() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);
    let first = intent(&engine(), 1, now);

    assert_eq!(
        svc.register_durable_intent(&wal.attest(first.clone()), now),
        Ok(IntentRegistration::Stored)
    );
    // A reader that meets the record again changes nothing.
    assert_eq!(
        svc.register_durable_intent(&wal.attest(first.clone()), now),
        Ok(IntentRegistration::AlreadyHeld)
    );

    // A second intent for the operation does not take the first one's place, whatever it
    // differs in: a field a mint compares, or one it does not.
    let rivals = [
        DispatchIntent {
            request_digest: Sha256Digest::from_bytes([99; 32]),
            ..first.clone()
        },
        DispatchIntent {
            txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0002").unwrap(),
            ..first.clone()
        },
        DispatchIntent {
            sub: Subject::User(UserHandle::from_bytes([8; 8])),
            ..first.clone()
        },
        DispatchIntent {
            actor: spiffe("finance", "other-agent"),
            ..first.clone()
        },
        DispatchIntent {
            target: ResourceUri::parse("https://ledger.internal/mcp").unwrap(),
            ..first.clone()
        },
        DispatchIntent {
            high_impact: false,
            ..first.clone()
        },
        DispatchIntent {
            registry_version: 4,
            ..first.clone()
        },
    ];
    for rival in rivals {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(rival.clone()), now),
            Err(MintError::ConflictingIntent(op(1))),
            "{rival:?}"
        );
    }
    // The same statement under another key is another record. A Receipt WAL replica refuses
    // it for the same reason: an operation has one intent record.
    assert_eq!(
        svc.register_durable_intent(&attested_intent(&world, first.clone()), now),
        Err(MintError::ConflictingIntent(op(1)))
    );
    assert_eq!(held(&svc), 1);
    // Two records were read for one call, so from then on the first is refused too.
    assert_eq!(
        svc.register_durable_intent(&wal.attest(first), now),
        Err(MintError::ConflictingIntent(op(1)))
    );
}

/// The service cannot tell which of two records is the call's, so it mints for neither: not
/// for the one it read first, and not for the other.
#[test]
fn once_two_records_were_read_nothing_is_minted_for_the_operation() {
    let mut refund = Refund::new();
    let first = refund.statement.clone();
    let rival = DispatchIntent {
        registry_version: 4,
        ..first.clone()
    };
    assert_eq!(refund.register(first), Ok(IntentRegistration::Stored));
    assert_eq!(
        refund.register(rival),
        Err(MintError::ConflictingIntent(op(1)))
    );

    assert_eq!(
        refund.exchange(T0).err(),
        Some(MintError::CoreMint(CoreMintError::NoIntent))
    );
    assert_eq!(refund.charged(), 1);
}

/// `TG-AUD-018`: one operation has one token. The intent says one call may be made, so a second
/// exchange that names the operation mints nothing, also when the first token never reached
/// its caller.
#[test]
fn one_token_is_minted_for_an_operation() {
    let mut refund = Refund::new();
    let statement = refund.statement.clone();
    assert_eq!(
        refund.register(statement.clone()),
        Ok(IntentRegistration::Stored)
    );

    let token = refund.exchange(T0).unwrap();
    assert_eq!(
        token.mint_record.operation_id,
        Some(statement.operation_id.clone())
    );
    assert_eq!(
        token.mint_record.request_digest,
        Some(statement.request_digest)
    );
    assert_eq!(refund.charged(), 2);
    let lineages = refund.svc.store_size().lineages;

    for now in [T0, T0.plus(SECOND)] {
        assert_eq!(
            refund.exchange(now).err(),
            Some(MintError::OperationAlreadyMinted(op(1)))
        );
    }
    // The reader meeting the record again does not give the operation a second token.
    assert_eq!(
        refund.register(statement),
        Ok(IntentRegistration::AlreadyHeld)
    );
    assert_eq!(
        refund.exchange(T0.plus(SECOND)).err(),
        Some(MintError::OperationAlreadyMinted(op(1)))
    );
    // A refusal charges nothing and stores nothing.
    assert_eq!(refund.charged(), 2);
    assert_eq!(refund.svc.store_size().lineages, lineages);
}

/// The intent names the Registry entry and the tool as well as the resource. The exchange
/// names the same, so the tool the revocation list is asked about is the tool the enforcement
/// point decided on.
#[test]
fn an_exchange_is_held_to_the_tool_and_the_registry_entry_of_its_intent() {
    let other_tool = ToolName::parse("refund.cancel").unwrap();

    let mut refund = Refund::new();
    let statement = refund.statement.clone();
    assert_eq!(refund.register(statement), Ok(IntentRegistration::Stored));
    let no_revocations = RevocationSet::new();
    let no_tool = refund.exchange_with(&no_revocations, T0, |request| request.target_tool = None);
    assert_eq!(no_tool.err(), Some(mismatch(IntentField::Target)));
    let another_tool = refund.exchange_with(&no_revocations, T0, |request| {
        request.target_tool = Some(other_tool.clone());
    });
    assert_eq!(another_tool.err(), Some(mismatch(IntentField::Target)));

    // With the intent's tool revoked, the call is refused under its own name, and naming
    // another tool does not get a token for it.
    let mut tool_revoked = RevocationSet::new();
    tool_revoked.insert(RevocationSelector::Tool {
        backend: refund.statement.backend.clone(),
        tool: refund.statement.tool.clone(),
    });
    assert!(matches!(
        refund.exchange_with(&tool_revoked, T0, |_| {}),
        Err(MintError::Revoked { kind: "tool", .. })
    ));
    let dodge = refund.exchange_with(&tool_revoked, T0, |request| {
        request.target_tool = Some(other_tool.clone());
    });
    assert_eq!(dodge.err(), Some(mismatch(IntentField::Target)));
    assert_eq!(refund.charged(), 1);
    assert!(refund.exchange(T0).is_ok());

    // An intent whose resource is the one the exchange names and whose Registry entry is not.
    let mut refund = Refund::new();
    let elsewhere = DispatchIntent {
        backend: name("ledger-mcp"),
        ..refund.statement.clone()
    };
    assert_eq!(refund.register(elsewhere), Ok(IntentRegistration::Stored));
    assert_eq!(
        refund.exchange(T0).err(),
        Some(mismatch(IntentField::Target))
    );
    assert_eq!(refund.charged(), 1);
}

/// The token is for one call, so it expires no later than the call must have ended, and none
/// is minted when less than the shortest token's life is left.
/// Rule 11 at the intent (`DEL-069`, issue 245): an intent written under an approval names an
/// approval the service did not verify, since it verifies none yet. The call is not minted for,
/// rather than minted for without the approval, and the tree is not charged.
#[test]
fn an_intent_written_under_an_approval_the_service_did_not_verify_is_refused() {
    let mut refund = Refund::new();
    let statement = DispatchIntent {
        approval_h: Some(Sha256Digest::from_bytes([0xA5; 32])),
        ..refund.statement.clone()
    };
    assert_eq!(refund.register(statement), Ok(IntentRegistration::Stored));
    assert_eq!(
        refund.exchange(T0).err(),
        Some(mismatch(IntentField::Approval))
    );
    assert_eq!(refund.charged(), 1);
}

#[test]
fn a_token_for_a_call_does_not_outlive_the_calls_deadline() {
    let half = Duration::from_millis(500);
    let millisecond = Duration::from_millis(1);
    // The deadline, and the expiry of the token minted at `T0`. A token's expiry is in whole
    // seconds, rounded down, and no token lives longer than sixty seconds.
    let minted = [
        (SECOND.saturating_mul(2), SECOND.saturating_mul(2)),
        (
            SECOND.saturating_mul(10).saturating_add(half),
            SECOND.saturating_mul(10),
        ),
        (MINUTE.saturating_mul(30), MINUTE),
    ];
    for (deadline, expiry) in minted {
        let mut refund = Refund::new();
        let statement = DispatchIntent {
            call_deadline: T0.plus(deadline),
            ..refund.statement.clone()
        };
        assert_eq!(refund.register(statement), Ok(IntentRegistration::Stored));
        let token = refund.exchange(T0).unwrap();
        assert_eq!(token.claims.exp, T0.plus(expiry).as_secs(), "{deadline:?}");
    }

    let mut refund = Refund::new();
    let statement = DispatchIntent {
        call_deadline: T0.plus(SECOND.saturating_mul(2)).minus(millisecond),
        ..refund.statement.clone()
    };
    assert_eq!(refund.register(statement), Ok(IntentRegistration::Stored));
    assert_eq!(
        refund.exchange(T0).err(),
        Some(mismatch(IntentField::Deadline))
    );
    assert_eq!(refund.charged(), 1);
}

/// `TooManyIntents` is the answer when as many are on record as the service is set to keep,
/// and the intent it refuses leaves no trace: the same record is taken once there is room.
#[test]
fn no_more_intents_are_taken_than_the_service_is_set_to_keep() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);

    // The count is held to at least one and at most the service's own ceiling.
    assert_eq!(svc.set_intent_capacity(0), 1);
    assert_eq!(svc.set_intent_capacity(usize::MAX), MAX_INTENTS_ON_RECORD);
    assert_eq!(svc.set_intent_capacity(2), 2);

    for n in [1, 2] {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(intent(&engine(), n, now)), now),
            Ok(IntentRegistration::Stored)
        );
    }
    let third = wal.attest(DispatchIntent {
        call_deadline: now.plus(HOUR),
        ..intent(&engine(), 3, now)
    });
    assert_eq!(
        svc.register_durable_intent(&third, now),
        Err(MintError::TooManyIntents(op(3)))
    );
    assert_eq!(held(&svc), 2);

    // The two go off the record a call window after their deadline. The third is offered
    // again and taken: it was not remembered as refused.
    let room = now.plus(MINUTE).plus(MAX_INTENT_CALL_WINDOW);
    assert_eq!(
        svc.register_durable_intent(&third, room),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 1);
}

/// A call whose intent found no room has no intent on record, so nothing is minted for it
/// and its tree is not charged. A full record refuses calls; it never lets one through.
#[test]
fn a_call_whose_intent_found_no_room_is_refused_and_its_tree_is_not_charged() {
    let mut refund = Refund::new();
    assert_eq!(refund.svc.set_intent_capacity(1), 1);
    let another = refund.wal.attest(intent(&engine(), 2, T0));
    assert_eq!(
        refund.svc.register_durable_intent(&another, T0),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(
        refund.register(refund.statement.clone()),
        Err(MintError::TooManyIntents(op(1)))
    );

    let charged = refund.charged();
    assert_eq!(
        refund.exchange(T0.plus(SECOND)).err(),
        Some(MintError::CoreMint(CoreMintError::NoIntent))
    );
    assert_eq!(refund.charged(), charged);
    assert_eq!(held(&refund.svc), 1);
}

#[test]
fn an_intent_is_kept_one_call_window_past_its_deadline_and_then_dropped() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);

    // Two intents whose calls end a minute from now, and one that ends a minute after that.
    for n in [1, 2] {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(intent(&engine(), n, now)), now),
            Ok(IntentRegistration::Stored)
        );
    }
    let later = wal.attest(intent(&engine(), 3, now.plus(MINUTE)));
    assert_eq!(
        svc.register_durable_intent(&later, now),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(held(&svc), 3);

    // Once a call's deadline has passed nothing may be minted for it, and the service says so
    // for the record it holds and for one it meets for the first time. Both stay on record,
    // so that a second intent for their operation is still refused.
    let deadline = now.plus(MINUTE);
    assert_eq!(
        svc.register_durable_intent(&wal.attest(intent(&engine(), 1, now)), deadline),
        Ok(IntentRegistration::Expired)
    );
    let stale = wal.attest(intent(&engine(), 4, now.minus(MINUTE)));
    assert_eq!(
        svc.register_durable_intent(&stale, deadline),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(
        svc.register_durable_intent(&later, deadline),
        Ok(IntentRegistration::AlreadyHeld)
    );
    assert_eq!(held(&svc), 4);

    // One call window after a deadline, every intent that could contradict it has a deadline
    // that has passed too, and the record is dropped. The one still inside its window stays.
    let forgotten = deadline.plus(MAX_INTENT_CALL_WINDOW);
    assert_eq!(
        svc.register_durable_intent(&later, forgotten),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 1);
    assert_eq!(
        svc.register_durable_intent(&later, forgotten.plus(MINUTE)),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 0);
}

#[test]
fn a_second_intent_written_before_the_first_ones_deadline_is_never_held() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);
    let first = intent(&engine(), 1, now);
    let deadline = first.call_deadline;
    // Written at the same moment, for another request, with the longest window an intent may
    // have: the rival with the best chance of outliving the first.
    let rival = DispatchIntent {
        request_digest: Sha256Digest::from_bytes([99; 32]),
        call_deadline: now.plus(MAX_INTENT_CALL_WINDOW),
        ..first.clone()
    };
    assert_eq!(
        svc.register_durable_intent(&wal.attest(first), now),
        Ok(IntentRegistration::Stored)
    );

    // While the first is in flight, after its deadline, and at the moment the first alone
    // would have been dropped. The rival's own call could run for most of that time.
    let first_alone_gone = deadline.plus(MAX_INTENT_CALL_WINDOW);
    for at in [now, deadline, deadline.plus(MINUTE), first_alone_gone] {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(rival.clone()), at),
            Err(MintError::ConflictingIntent(op(1))),
            "at {at:?}"
        );
    }
    assert_eq!(held(&svc), 1);

    // The operation stays on record for two call windows and the skew after the rival was
    // last offered. By then the rival is past the time it would have been kept for, so it
    // is not put on record.
    let gone = first_alone_gone
        .plus(MAX_STATEMENT_SKEW)
        .plus(MAX_INTENT_CALL_WINDOW)
        .plus(MAX_INTENT_CALL_WINDOW);
    let unrelated = wal.attest(intent(&engine(), 2, now));
    assert_eq!(
        svc.register_durable_intent(&unrelated, gone.minus(Duration::from_millis(1))),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 1);
    assert_eq!(
        svc.register_durable_intent(&wal.attest(rival), gone),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 0);
}

/// A reader that starts at the beginning of the log meets intents whose calls ended before
/// the service started. They are on record all the same.
#[test]
fn an_intent_first_read_after_its_deadline_still_refuses_a_second_for_its_operation() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let written = T0.plus(MINUTE);
    let first = intent(&engine(), 1, written);
    let rival = DispatchIntent {
        request_digest: Sha256Digest::from_bytes([99; 32]),
        call_deadline: written.plus(HOUR),
        ..first.clone()
    };

    let now = first.call_deadline.plus(MINUTE);
    assert_eq!(
        svc.register_durable_intent(&wal.attest(first), now),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(
        svc.register_durable_intent(&wal.attest(rival), now),
        Err(MintError::ConflictingIntent(op(1)))
    );
}

#[test]
fn an_intent_with_a_window_no_enforcement_point_writes_is_refused() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);
    let millisecond = Duration::from_millis(1);

    // The longest window, and the furthest ahead of this service's clock, are both taken.
    let longest = DispatchIntent {
        call_deadline: now.plus(MAX_INTENT_CALL_WINDOW),
        ..intent(&engine(), 1, now)
    };
    let ahead = intent(&engine(), 2, now.plus(MAX_STATEMENT_SKEW));
    for taken in [longest, ahead] {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(taken), now),
            Ok(IntentRegistration::Stored)
        );
    }

    // One millisecond more is not: a deadline further out than any call may run, a deadline
    // that is not after the intent's own time, and a time further ahead than a replica would
    // have stored.
    let too_long = DispatchIntent {
        call_deadline: now.plus(MAX_INTENT_CALL_WINDOW).plus(millisecond),
        ..intent(&engine(), 3, now)
    };
    let no_window = DispatchIntent {
        call_deadline: now.plus(MINUTE),
        ..intent(&engine(), 4, now.plus(MINUTE))
    };
    let from_the_future = intent(&engine(), 5, now.plus(MAX_STATEMENT_SKEW).plus(millisecond));
    for (n, refused) in [(3, too_long), (4, no_window), (5, from_the_future)] {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(refused), now),
            Err(MintError::IntentOutsideCallWindow(op(n)))
        );
    }
    assert_eq!(held(&svc), 2);
}

/// A dispatch intent names its tree. A root mint is what opens the tree, so no intent can be
/// on record for a call it would mint a token for, and it mints none: also not when an
/// intent for the operation is held, since that one names another tree.
#[test]
fn a_root_mint_that_names_an_operation_is_refused_and_opens_no_tree() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let statement = intent(&engine(), 1, T0);
    let named = (statement.operation_id.clone(), statement.request_digest);
    let request = |operation_binding| RootMintRequest {
        operation_binding,
        ..service_root(
            &world,
            "planner-agent",
            &pod(1),
            cnf_for(b"planner"),
            "specialist-agent",
            &["a2a:invoke"],
        )
    };
    let mint = |svc: &mut TokenService, binding| {
        svc.mint_root(request(binding), &world.roots, &RevocationSet::new(), T0)
    };

    assert_eq!(
        mint(&mut svc, Some(named.clone())).err(),
        Some(MintError::CoreMint(CoreMintError::NoIntent))
    );
    assert_eq!(
        svc.register_durable_intent(&attested_intent(&world, statement), T0),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(
        mint(&mut svc, Some(named)).err(),
        Some(MintError::CoreMint(CoreMintError::NoIntent))
    );
    assert_eq!(svc.store_size().trees, 0);

    // The same request with no operation is minted, so the refusal was for the operation.
    assert!(mint(&mut svc, None).is_ok());
    assert_eq!(svc.store_size().trees, 1);
}

#[test]
fn only_the_held_wal_record_can_supply_the_signed_operation() {
    let mut refund = Refund::new();
    let statement = refund.statement.clone();
    let attested = refund.wal.attest(statement.clone());
    let digest = attested.digest();
    assert!(!refund.svc.holds_intent(&op(1), digest));
    refund.svc.register_durable_intent(&attested, T0).unwrap();
    assert!(refund.svc.holds_intent(&op(1), digest));
    assert!(
        !refund
            .svc
            .holds_intent(&op(1), Sha256Digest::from_bytes([0; 32]))
    );

    let token = refund.exchange(T0).unwrap();
    let envelope = token.claims.operation.unwrap();
    assert_eq!(envelope.operation_id, statement.operation_id);
    assert_eq!(envelope.request_digest, statement.request_digest);
    assert_eq!(envelope.intent_digest, digest);
    assert_eq!(envelope.backend, statement.backend);
    assert_eq!(envelope.tool, statement.tool);
    assert_eq!(envelope.tool_pin, statement.tool_pin);
    assert_eq!(envelope.registry_version, statement.registry_version);
    assert_eq!(
        &envelope.policy_bundle_versions,
        statement.policy_bundle_versions.as_map()
    );
    assert_eq!(envelope.expected_preview, None);
}

#[test]
fn a_node_cannot_mark_a_call_low_impact_without_a_matching_signed_read() {
    let mut refund = Refund::new();
    refund.statement.high_impact = false;
    refund.register(refund.statement.clone()).unwrap();
    assert_eq!(
        refund.exchange(T0).err(),
        Some(mismatch(IntentField::HighImpact))
    );
    assert_eq!(refund.charged(), 1);
}

#[test]
fn conflicting_read_declarations_never_enter_the_signed_catalog() {
    use tatarus_token_service::CatalogError;
    let world = Phase1World::new();
    let mut doc = world.default_catalog_doc();
    let backend = &mut doc.backends[0];
    let tool = ToolName::parse("pay.lookup").unwrap();
    let scope = backend.supported_scopes.first().unwrap().clone();
    backend.read_only_tools.insert(tool.clone(), scope.clone());
    world.try_load_catalog(&doc).unwrap();

    for index in 0..5 {
        let mut different = doc.clone();
        let backend = &mut different.backends[0];
        match index {
            0 => {
                backend.destructive_scopes.insert(scope.clone());
            }
            1 => {
                backend.high_impact_tools.insert(tool.clone());
            }
            2 => backend.external_sink = true,
            3 => backend.agentic = None,
            _ => {
                backend.read_only_tools.insert(
                    tool.clone(),
                    tatarus_core::ScopeName::parse("missing:read").unwrap(),
                );
            }
        }
        assert!(matches!(
            world.try_load_catalog(&different),
            Err(CatalogError::InvalidInternalRead(_))
        ));
    }
}

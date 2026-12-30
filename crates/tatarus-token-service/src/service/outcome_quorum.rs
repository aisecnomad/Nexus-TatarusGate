//! Only the mint creates a place to collect outcome observations. The operation
//! ID remains spent after settlement, but the observations do not.

use std::collections::HashMap;

use tatarus_core::{Outcome, Sha256Digest, SpiffeId};
use tatarus_token::TotalKey;
use tatarus_wal::client::MAX_REPLICAS;
use tatarus_wal::reconcile::Attested;
use tatarus_wal::record::Writer;
use tatarus_wal::statement::{DispatchOutcome, Resolution};

use super::{OutcomeRegistration, TokenService, TransactionalStore};

/// Pin the read mode and certified dispatching writer of the intent at mint
/// time. An outcome can arrive well after the service has forgotten the
/// original intent.
pub(super) struct ReservedOperation {
    pub(super) keys: Vec<TotalKey>,
    intent_writer: Option<Writer>,
    votes: Votes,
}

enum Votes {
    Direct,
    Waiting(usize),
    Collecting(Box<Pending>),
    Contradicted,
    Settled,
}

impl ReservedOperation {
    pub(super) fn new(
        keys: Vec<TotalKey>,
        intent_writer: Option<Writer>,
        quorum: Option<usize>,
    ) -> Self {
        Self {
            keys,
            intent_writer,
            votes: quorum.map_or(Votes::Direct, Votes::Waiting),
        }
    }

    pub(super) fn finish(&mut self) {
        // Preserve the single reader's existing idempotent replay behaviour.
        if !matches!(self.votes, Votes::Direct) {
            self.votes = Votes::Settled;
        }
    }
}

/// The WAL has four possible outcome keys per operation (ADR 0010): the
/// dispatch itself, a resend, a status lookup and a person's decision.
/// Each can have at most one digest and its own bounded set of witnesses.
struct Pending {
    quorum: usize,
    ballots: HashMap<Option<Resolution>, Ballot>,
}

struct Ballot {
    outcome: Outcome,
    digest: Sha256Digest,
    /// Drop the identities as soon as the record has its quorum.
    replicas: Option<Vec<SpiffeId>>,
}

impl Ballot {
    fn agrees(
        &self,
        method: Option<Resolution>,
        next: &DispatchOutcome,
        digest: Sha256Digest,
    ) -> bool {
        if method == next.resolved_by {
            return self.digest == digest && self.outcome == next.outcome;
        }
        // Only an unknown dispatch can be resolved. A sent call cannot
        // become NotSent and two methods cannot settle it differently.
        if (method.is_none() && self.outcome != Outcome::Unknown)
            || (next.resolved_by.is_none() && next.outcome != Outcome::Unknown)
        {
            return false;
        }
        match (self.outcome, next.outcome) {
            (Outcome::NotSent, _) | (_, Outcome::NotSent) => false,
            (Outcome::Unknown, _) | (_, Outcome::Unknown) => true,
            (first, second) => first == second,
        }
    }
}

impl Pending {
    fn observe(
        &mut self,
        statement: &DispatchOutcome,
        digest: Sha256Digest,
        replica: &SpiffeId,
    ) -> Result<Option<Outcome>, OutcomeRegistration> {
        if !self
            .ballots
            .iter()
            .all(|(method, seen)| seen.agrees(*method, statement, digest))
        {
            return Err(OutcomeRegistration::Contradicted);
        }
        let ballot = self
            .ballots
            .entry(statement.resolved_by)
            .or_insert_with(|| Ballot {
                outcome: statement.outcome,
                digest,
                replicas: Some(Vec::new()),
            });
        let Some(replicas) = &mut ballot.replicas else {
            return Ok(None);
        };
        if replicas.contains(replica) {
            return Ok(None);
        }
        if replicas.len().saturating_add(1) < self.quorum {
            replicas.push(replica.clone());
            return Ok(None);
        }
        ballot.replicas = None;
        Ok(self.corroborated())
    }

    /// An automated resolution may reach quorum before the dispatch record
    /// on independent feeds. Wait for both. As in WAL reconciliation, only
    /// a separately authorised person's decision can stand alone.
    fn corroborated(&self) -> Option<Outcome> {
        let confirmed = |method| {
            self.ballots
                .get(&method)
                .filter(|ballot| ballot.replicas.is_none())
                .map(|ballot| ballot.outcome)
        };
        let dispatch = confirmed(None);
        if dispatch.is_none() {
            return confirmed(Some(Resolution::Person));
        }
        [
            Resolution::Resend,
            Resolution::StatusLookup,
            Resolution::Person,
        ]
        .into_iter()
        .filter_map(|method| confirmed(Some(method)))
        .find(|outcome| *outcome != Outcome::Unknown)
        .or(dispatch)
    }
}

impl TokenService {
    /// The feed supplies the authenticated replica identity independently
    /// of the writer that signed the record.
    pub(crate) fn register_replica_outcome(
        &mut self,
        outcome: &Attested<DispatchOutcome>,
        replica: &SpiffeId,
        quorum: usize,
    ) -> Option<OutcomeRegistration> {
        self.store.observe_outcome(
            outcome.statement(),
            Some(outcome.writer()),
            Some((outcome.digest(), replica, quorum)),
        )
    }
}

impl TransactionalStore {
    pub(super) fn observe_outcome(
        &mut self,
        statement: &DispatchOutcome,
        outcome_writer: Option<&Writer>,
        witness: Option<(Sha256Digest, &SpiffeId, usize)>,
    ) -> Option<OutcomeRegistration> {
        let Some(reserved) = self.reserved_ops.get_mut(&statement.operation_id) else {
            return Some(OutcomeRegistration::NoReservation);
        };
        // Match WAL reconciliation (`tatarus-wal/src/reconcile.rs`): only the
        // enforcement-point instance that signed the DispatchIntent (or an
        // authorised resolver writing a person's decision) can settle the
        // operation's reservation. Ignore foreign-writer records on quorum
        // feeds without setting `Votes::Contradicted` so a peer pod cannot DoS
        // or forge an outcome quorum for another pod's in-flight call.
        if !statement.is_persons_decision()
            && let Some(expected_writer) = &reserved.intent_writer
            && outcome_writer != Some(expected_writer)
        {
            return if witness.is_some() {
                None
            } else {
                Some(OutcomeRegistration::Contradicted)
            };
        }
        let Some((digest, replica, quorum)) = witness else {
            return Some(if matches!(reserved.votes, Votes::Direct) {
                self.apply_outcome(&statement.operation_id, statement.outcome)
            } else {
                OutcomeRegistration::Contradicted
            });
        };
        if !(2..=MAX_REPLICAS).contains(&quorum) {
            return Some(OutcomeRegistration::Contradicted);
        }
        if matches!(reserved.votes, Votes::Waiting(expected) if expected == quorum) {
            reserved.votes = Votes::Collecting(Box::new(Pending {
                quorum,
                ballots: HashMap::new(),
            }));
        }
        let pending = match &mut reserved.votes {
            Votes::Collecting(votes) if votes.quorum == quorum => votes,
            Votes::Settled => return Some(OutcomeRegistration::NoReservation),
            Votes::Waiting(_) | Votes::Collecting(_) | Votes::Direct | Votes::Contradicted => {
                return Some(OutcomeRegistration::Contradicted);
            }
        };
        match pending.observe(statement, digest, replica) {
            Ok(Some(outcome)) => Some(self.apply_outcome(&statement.operation_id, outcome)),
            Ok(None) => None,
            Err(conflict) => {
                reserved.votes = Votes::Contradicted;
                Some(conflict)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{OperationId, UnixMillis};
    use tatarus_token::{Holder, LimitId, Reservation, Standing, Version};

    const CONFLICT: Option<OutcomeRegistration> = Some(OutcomeRegistration::Contradicted);
    const RELEASED: Option<OutcomeRegistration> =
        Some(OutcomeRegistration::Applied { counts: false });
    const COUNTED: Option<OutcomeRegistration> =
        Some(OutcomeRegistration::Applied { counts: true });

    fn peer(n: usize) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://dev.example/ns/system/sa/wal-{n}")).unwrap()
    }

    fn record(outcome: Outcome) -> DispatchOutcome {
        DispatchOutcome {
            operation_id: OperationId::parse("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001").unwrap(),
            node: SpiffeId::parse("spiffe://dev.example/ns/gateway/sa/engine").unwrap(),
            time: UnixMillis(1_800_000_000_000),
            outcome,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        }
    }

    fn resolution(method: Resolution, outcome: Outcome) -> DispatchOutcome {
        DispatchOutcome {
            resolved_by: Some(method),
            ..record(outcome)
        }
    }

    fn reserve(quorum: Option<usize>) -> TransactionalStore {
        let mut store = TransactionalStore::default();
        let call = record(Outcome::Unknown);
        let keys = ["user", "agent"].map(|name| TotalKey {
            limit: LimitId::parse(name).unwrap(),
            holder: Holder::Overall,
        });
        for key in &keys {
            let row = Reservation {
                operation: call.operation_id.clone(),
                amount: 300,
                at: call.time,
                standing: Standing::Reserved,
            };
            store.totals.insert(key.clone(), (vec![row], Version(1)));
        }
        store.reserved_ops.insert(
            call.operation_id,
            ReservedOperation::new(keys.into(), None, quorum),
        );
        store
    }

    fn observe(
        store: &mut TransactionalStore,
        statement: &DispatchOutcome,
        digest: u8,
        replica: usize,
        quorum: usize,
    ) -> Option<OutcomeRegistration> {
        let digest = Sha256Digest::from_bytes([digest; 32]);
        store.observe_outcome(statement, None, Some((digest, &peer(replica), quorum)))
    }

    fn assert_totals(store: &TransactionalStore, expected: Standing) {
        assert_eq!(store.totals.len(), 2);
        for (rows, _) in store.totals.values() {
            if expected == Standing::Released {
                assert!(rows.is_empty());
            } else {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].standing, expected);
            }
        }
    }

    #[test]
    fn only_a_mint_opens_a_ballot_and_settlement_drops_it() {
        let mut store = TransactionalStore::default();
        let call = record(Outcome::NotSent);
        let ignored = Some(OutcomeRegistration::NoReservation);
        assert_eq!(observe(&mut store, &call, 1, 1, 2), ignored);
        assert!(store.reserved_ops.is_empty());

        let mut store = reserve(Some(2));
        for _ in 0..10 {
            assert_eq!(observe(&mut store, &call, 1, 1, 2), None);
        }
        assert_totals(&store, Standing::Reserved);
        assert_eq!(observe(&mut store, &call, 1, 2, 2), RELEASED);
        assert_eq!(observe(&mut store, &call, 1, 3, 2), ignored);
        assert!(matches!(
            store.reserved_ops[&call.operation_id].votes,
            Votes::Settled
        ));
        assert_totals(&store, Standing::Released);
    }

    #[test]
    fn no_direct_or_smaller_quorum_override_and_no_votes_from_wrong_threshold() {
        let call = record(Outcome::Rejected);
        let mut store = reserve(Some(3));
        assert_eq!(observe(&mut store, &call, 1, 1, 3), None);
        for quorum in [0, 1, 2, 4, usize::MAX] {
            assert_eq!(observe(&mut store, &call, 1, 2, quorum), CONFLICT);
        }
        assert_eq!(store.observe_outcome(&call, None, None), CONFLICT);
        assert_eq!(observe(&mut store, &call, 1, 3, 3), None);
        assert_totals(&store, Standing::Reserved);
        assert_eq!(observe(&mut store, &call, 1, 2, 3), RELEASED);

        let mut direct = reserve(None);
        assert_eq!(observe(&mut direct, &call, 1, 1, 2), CONFLICT);
        assert_eq!(direct.observe_outcome(&call, None, None), RELEASED);
        assert_eq!(direct.observe_outcome(&call, None, None), RELEASED);
    }

    #[test]
    fn unknown_and_resolution_have_independent_witnesses_even_when_interleaved() {
        let unknown = record(Outcome::Unknown);
        for (outcome, expected, standing) in [
            (Outcome::Rejected, RELEASED, Standing::Released),
            (Outcome::Committed, COUNTED, Standing::Committed),
        ] {
            let mut store = reserve(Some(2));
            let resolution = resolution(Resolution::StatusLookup, outcome);
            assert_eq!(observe(&mut store, &unknown, 1, 1, 2), None);
            assert_eq!(observe(&mut store, &resolution, 2, 2, 2), None);
            assert_totals(&store, Standing::Reserved);
            assert_eq!(observe(&mut store, &unknown, 1, 2, 2), COUNTED);
            assert_eq!(observe(&mut store, &unknown, 1, 3, 2), None);
            assert_eq!(observe(&mut store, &resolution, 2, 2, 2), None);
            assert_totals(&store, Standing::Unknown);
            assert_eq!(observe(&mut store, &resolution, 2, 3, 2), expected);
            assert_totals(&store, standing);
            assert!(matches!(
                store.reserved_ops[&unknown.operation_id].votes,
                Votes::Settled
            ));
        }
    }

    #[test]
    fn an_inconclusive_resend_does_not_block_a_later_status_check() {
        let mut store = reserve(Some(2));
        let initial = record(Outcome::Unknown);
        let resend = resolution(Resolution::Resend, Outcome::Unknown);
        let lookup = resolution(Resolution::StatusLookup, Outcome::Rejected);
        assert_eq!(observe(&mut store, &initial, 1, 1, 2), None);
        assert_eq!(observe(&mut store, &resend, 2, 2, 2), None);
        assert_totals(&store, Standing::Reserved);
        assert_eq!(observe(&mut store, &initial, 1, 3, 2), COUNTED);
        assert_eq!(observe(&mut store, &resend, 2, 3, 2), COUNTED);
        assert_eq!(observe(&mut store, &lookup, 3, 1, 2), None);
        assert_totals(&store, Standing::Unknown);
        assert_eq!(observe(&mut store, &lookup, 3, 2, 2), RELEASED);
        assert_totals(&store, Standing::Released);
    }

    #[test]
    fn agreeing_resolutions_are_not_votes_for_each_other() {
        let mut store = reserve(Some(2));
        let initial = record(Outcome::Unknown);
        let resend = resolution(Resolution::Resend, Outcome::Rejected);
        let lookup = resolution(Resolution::StatusLookup, Outcome::Rejected);
        assert_eq!(observe(&mut store, &initial, 1, 1, 2), None);
        assert_eq!(observe(&mut store, &initial, 1, 2, 2), COUNTED);
        assert_eq!(observe(&mut store, &resend, 2, 1, 2), None);
        assert_eq!(observe(&mut store, &lookup, 3, 2, 2), None);
        assert_totals(&store, Standing::Unknown);
        assert_eq!(observe(&mut store, &lookup, 3, 1, 2), RELEASED);
    }

    #[test]
    fn only_an_authorised_person_can_resolve_without_a_dispatch_record() {
        for method in [Resolution::Resend, Resolution::StatusLookup] {
            let mut store = reserve(Some(2));
            let initial = record(Outcome::Unknown);
            let early = resolution(method, Outcome::Rejected);
            assert_eq!(observe(&mut store, &early, 1, 1, 2), None);
            assert_eq!(observe(&mut store, &early, 1, 2, 2), None);
            assert_eq!(observe(&mut store, &initial, 2, 1, 2), None);
            assert_totals(&store, Standing::Reserved);
            assert_eq!(observe(&mut store, &initial, 2, 3, 2), RELEASED);
            assert_totals(&store, Standing::Released);
        }
        let mut store = reserve(Some(2));
        let decision = resolution(Resolution::Person, Outcome::Rejected);
        assert_eq!(observe(&mut store, &decision, 1, 1, 2), None);
        assert_eq!(observe(&mut store, &decision, 1, 2, 2), RELEASED);
    }

    #[test]
    fn conflicting_resolution_records_never_release_a_reservation() {
        for incompatible in [
            resolution(Resolution::Resend, Outcome::Rejected),
            resolution(Resolution::Resend, Outcome::Unknown),
            resolution(Resolution::StatusLookup, Outcome::Committed),
            resolution(Resolution::Person, Outcome::NotSent),
            record(Outcome::Rejected),
        ] {
            let mut store = reserve(Some(2));
            let initial = record(Outcome::Unknown);
            let resend = resolution(Resolution::Resend, Outcome::Rejected);
            assert_eq!(observe(&mut store, &initial, 1, 1, 2), None);
            assert_eq!(observe(&mut store, &initial, 1, 2, 2), COUNTED);
            assert_eq!(observe(&mut store, &resend, 2, 1, 2), None);
            assert_eq!(observe(&mut store, &incompatible, 3, 2, 2), CONFLICT);
            assert_eq!(observe(&mut store, &resend, 2, 3, 2), CONFLICT);
            assert_totals(&store, Standing::Unknown);
        }
    }

    #[test]
    fn contradictions_cannot_be_outvoted_even_by_replaying_the_first_record() {
        for (first, other) in [
            (Outcome::Rejected, Outcome::Rejected),
            (Outcome::Rejected, Outcome::Committed),
            (Outcome::Unknown, Outcome::NotSent),
            (Outcome::NotSent, Outcome::Unknown),
        ] {
            let mut store = reserve(Some(2));
            let call = record(first);
            assert_eq!(observe(&mut store, &call, 1, 1, 2), None);
            assert_eq!(observe(&mut store, &record(other), 2, 2, 2), CONFLICT);
            for replica in 2..=MAX_REPLICAS {
                assert_eq!(observe(&mut store, &call, 1, replica, 2), CONFLICT);
            }
            assert!(matches!(
                store.reserved_ops[&call.operation_id].votes,
                Votes::Contradicted
            ));
            assert_totals(&store, Standing::Reserved);
        }
    }

    fn certified_writer(name: &str) -> Writer {
        use tatarus_core::{KeyCustody, TrustDomain};
        use tatarus_crypto::{
            AccessPolicy, KeyManager, RootKeyClass, SignatureAlgorithm, SigningKey,
            SoftwareKeyStore, sha256,
        };
        use tatarus_trust::{
            CertificateRequest, TrustRoot, TrustRoots, TrustRootsDocument, WorkingKeyClass,
            issue_key_certificate, verify_key_certificate,
        };

        let subject =
            SpiffeId::parse(&format!("spiffe://dev.example/ns/gateway/sa/{name}")).unwrap();
        let policy = AccessPolicy {
            issuer: subject.clone(),
            revocation: subject.clone(),
            freshness: subject.clone(),
            enrolment: subject.clone(),
            ledger_checkpoint: subject.clone(),
            agent_card: subject.clone(),
            argument_hash: subject.clone(),
            session_seal: subject.clone(),
            approval_code: subject.clone(),
            subject_map: subject.clone(),
        };
        let dir = tempfile::tempdir().unwrap();
        let km = SoftwareKeyStore::create(&dir.path().join("ks"), policy).unwrap();
        let now = UnixMillis(1_800_000_000_000);
        let not_after = UnixMillis(1_800_003_600_000);
        let roots_doc = TrustRootsDocument::new(
            TrustDomain::parse("dev.example").unwrap(),
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Issuer,
                key: km.root_public_key(RootKeyClass::Issuer).unwrap(),
                not_before: now,
                not_after,
            }],
            Vec::new(),
        );
        let roots_bytes = roots_doc.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let cert = issue_key_certificate(
            &km,
            RootKeyClass::Issuer,
            &subject,
            CertificateRequest {
                class: WorkingKeyClass::TokenSigning,
                key: key.public_key(),
                subject: subject.clone(),
                pod_uid: None,
                issued_at: now,
                not_before: now,
                not_after,
            },
        )
        .unwrap();
        let certified =
            verify_key_certificate(&cert, &roots, WorkingKeyClass::TokenSigning, now).unwrap();
        Writer::of_certified(&certified)
    }

    #[test]
    fn foreign_writer_outcomes_are_ignored_on_quorum_feeds_except_person_decisions() {
        let intent_writer = certified_writer("engine-a");
        let foreign_writer = certified_writer("engine-b");

        let mut store = reserve(Some(2));
        let call = record(Outcome::NotSent);
        store
            .reserved_ops
            .get_mut(&call.operation_id)
            .unwrap()
            .intent_writer = Some(intent_writer.clone());

        // Foreign-writer non-Person records on quorum feeds are ignored without
        // setting Votes::Contradicted or settling the reservation.
        for (idx, stmt) in [
            record(Outcome::NotSent),
            record(Outcome::Committed),
            resolution(Resolution::Resend, Outcome::Rejected),
            resolution(Resolution::StatusLookup, Outcome::Rejected),
        ]
        .iter()
        .enumerate()
        {
            let digest = Sha256Digest::from_bytes([u8::try_from(idx + 10).unwrap(); 32]);
            for replica in [1, 2, 3] {
                assert_eq!(
                    store.observe_outcome(
                        stmt,
                        Some(&foreign_writer),
                        Some((digest, &peer(replica), 2)),
                    ),
                    None
                );
            }
            assert_totals(&store, Standing::Reserved);
            assert!(!matches!(
                store.reserved_ops[&call.operation_id].votes,
                Votes::Contradicted
            ));
        }

        // The original dispatching writer can still reach quorum and release cleanly.
        let good_digest = Sha256Digest::from_bytes([1; 32]);
        assert_eq!(
            store.observe_outcome(
                &call,
                Some(&intent_writer),
                Some((good_digest, &peer(1), 2))
            ),
            None
        );
        assert_eq!(
            store.observe_outcome(
                &call,
                Some(&intent_writer),
                Some((good_digest, &peer(2), 2))
            ),
            RELEASED
        );
        assert_totals(&store, Standing::Released);

        // On direct mode, a foreign writer's non-Person outcome returns Contradicted.
        let mut direct = reserve(None);
        direct
            .reserved_ops
            .get_mut(&call.operation_id)
            .unwrap()
            .intent_writer = Some(intent_writer.clone());
        assert_eq!(
            direct.observe_outcome(&call, Some(&foreign_writer), None),
            CONFLICT
        );
        assert_totals(&direct, Standing::Reserved);

        // A separately authorised person's decision from a foreign writer still settles.
        let mut person_store = reserve(Some(2));
        person_store
            .reserved_ops
            .get_mut(&call.operation_id)
            .unwrap()
            .intent_writer = Some(intent_writer);
        let person_decision = resolution(Resolution::Person, Outcome::Rejected);
        let person_digest = Sha256Digest::from_bytes([7; 32]);
        assert_eq!(
            person_store.observe_outcome(
                &person_decision,
                Some(&foreign_writer),
                Some((person_digest, &peer(1), 2)),
            ),
            None
        );
        assert_eq!(
            person_store.observe_outcome(
                &person_decision,
                Some(&foreign_writer),
                Some((person_digest, &peer(2), 2)),
            ),
            RELEASED
        );
        assert_totals(&person_store, Standing::Released);
    }
}

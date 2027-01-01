//! The two streams that keep the Token Service current: the revocation list and the Receipt
//! WAL's dispatch intents.
//!
//! Both loops run for the life of the process, never stop on an error, and fail closed while
//! they are failing: a revocation stream that is down lets the heartbeat age until the mint
//! path refuses ([`crate::revocation`]). Independent WAL readers can make progress while one
//! stalls. A gateway still needs its quorum-acknowledged operation and exact intent digest.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use tatarus_core::{Clock, OperationId, UnixMillis};
use tatarus_revocation_api::{DistributionClient, ReadError};
use tatarus_revocation_state::revocation::{StreamEvent, unix_ms};
use tatarus_token_service::IntentFeed;
use tatarus_wal::reconcile::VerifiedRecords;
use tatarus_wal::record::Writer;
use tatarus_wal::{MtlsTransport, ReplicaSpec, WalAccess, WalRecord};
use tokio::time::sleep;

use crate::cursor::IntentCursorStore;
use crate::revocation::ReplicaView;
use crate::server::TokenEndpoint;

/// How long to wait before reconnecting a stream that ended.
const RECONNECT_AFTER: Duration = Duration::from_secs(1);
/// The longest wait for a stream to open or for its next event. The Revocation service sends a
/// heartbeat every second, so a stream silent for this long is dead.
const STREAM_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest wait for one page of Receipt WAL records.
const READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Safety retention window past `call_deadline` matching `tatarus-token-service` (`TS1`): 1 hour.
const INTENT_RETENTION_MS: i64 = 3_600_000;
/// Upper bound on live intents tracked by the pump for safe cursor computation.
const MAX_TRACKED_LIVE_INTENTS: usize = 65_536;

fn deadline(after: Duration) -> tokio::time::Instant {
    tokio::time::Instant::now()
        .checked_add(after)
        .unwrap_or_else(tokio::time::Instant::now)
}

/// Follows the Revocation service's push stream into a [`ReplicaView`].
pub struct RevocationFollower {
    client: DistributionClient,
    view: Arc<ReplicaView>,
}

impl std::fmt::Debug for RevocationFollower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationFollower").finish_non_exhaustive()
    }
}

impl RevocationFollower {
    /// A follower that feeds `view` from `client`.
    #[must_use]
    pub fn new(client: DistributionClient, view: Arc<ReplicaView>) -> Self {
        Self { client, view }
    }

    /// Reads the stream, and reads it again when it ends, until the task is dropped.
    pub async fn run(self) {
        loop {
            if let Err(error) = self.read_stream().await {
                // The reason is for the operator. Nothing from the stream is repeated into a
                // log: only the error the replica or the transport gave.
                tracing::warn!(%error, "revocation stream ended");
            }
            sleep(RECONNECT_AFTER).await;
        }
    }

    /// One connection: resume at the verified head, then apply every event.
    async fn read_stream(&self) -> Result<()> {
        let head = self.view.head();
        let opened = self.client.subscribe(&head, deadline(STREAM_TIMEOUT)).await;
        let mut stream = self.checked(opened)?;
        loop {
            let event = self.checked(stream.next(deadline(STREAM_TIMEOUT)).await)?;
            match event {
                StreamEvent::Entry(entry) => self.refuse_on_error(self.view.apply_entry(&entry))?,
                StreamEvent::Heartbeat(heartbeat) => self.refuse_on_error(
                    self.view
                        .apply_heartbeat(&heartbeat, unix_ms()?, Instant::now()),
                )?,
            }
        }
    }

    /// A transport loss lets the last heartbeat age. A protocol error discards it at once:
    /// what came over the connection is not what the authority sent.
    fn checked<T>(&self, received: Result<T, ReadError>) -> Result<T> {
        if let Err(error) = &received
            && error.invalidates_proof()
        {
            self.view.require_fresh_heartbeat();
        }
        Ok(received?)
    }

    /// An entry or heartbeat the replica refused is not the authority's. The proof is dropped
    /// and the connection ends, so a fresh one is verified from the head.
    fn refuse_on_error<T, E>(&self, result: Result<T, E>) -> Result<T>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        result.map_err(|error| {
            self.view.require_fresh_heartbeat();
            anyhow::Error::new(error)
        })
    }
}

enum PageObservation {
    Intent {
        position: u64,
        operation: OperationId,
        deadline: UnixMillis,
        writer: Writer,
    },
    Outcome {
        position: u64,
        operation: OperationId,
        writer: Writer,
        persons_decision: bool,
    },
}

#[derive(Default)]
struct LiveIntentWindow {
    live_intents: BTreeMap<OperationId, (u64, UnixMillis, Writer)>,
    overflow_floor: Option<u64>,
    overflow_until: Option<UnixMillis>,
}

impl LiveIntentWindow {
    fn len(&self) -> usize {
        self.live_intents.len()
    }

    fn observe_and_safe_cursor(
        &mut self,
        observations: &[PageObservation],
        new_cursor: u64,
        now: UnixMillis,
    ) -> u64 {
        for obs in observations {
            match obs {
                PageObservation::Intent {
                    position,
                    operation,
                    deadline,
                    writer,
                } if *position <= new_cursor => {
                    if deadline.0.saturating_add(INTENT_RETENTION_MS) > now.0 {
                        if self.live_intents.contains_key(operation)
                            || self.live_intents.len() < MAX_TRACKED_LIVE_INTENTS
                        {
                            self.live_intents.entry(operation.clone()).or_insert((
                                *position,
                                *deadline,
                                writer.clone(),
                            ));
                        } else {
                            self.overflow_floor = Some(match self.overflow_floor {
                                Some(current) => current.min(*position),
                                None => *position,
                            });
                            self.overflow_until = Some(match self.overflow_until {
                                Some(current) if current.0 >= deadline.0 => current,
                                _ => *deadline,
                            });
                        }
                    }
                }
                PageObservation::Outcome {
                    position,
                    operation,
                    writer,
                    persons_decision,
                } if *position <= new_cursor => {
                    if self
                        .live_intents
                        .get(operation)
                        .is_some_and(|(_, _, intent_writer)| {
                            *persons_decision || intent_writer == writer
                        })
                    {
                        self.live_intents.remove(operation);
                    }
                }
                PageObservation::Intent { .. } | PageObservation::Outcome { .. } => {}
            }
        }
        self.live_intents
            .retain(|_, (_, deadline, _)| deadline.0.saturating_add(INTENT_RETENTION_MS) > now.0);
        if self
            .overflow_until
            .is_some_and(|deadline| deadline.0.saturating_add(INTENT_RETENTION_MS) <= now.0)
        {
            self.overflow_floor = None;
            self.overflow_until = None;
        }
        let min_live = self.live_intents.values().map(|(pos, _, _)| *pos).min();
        match (min_live, self.overflow_floor) {
            (Some(a), Some(b)) => new_cursor.min(a.min(b).saturating_sub(1)),
            (Some(a), None) | (None, Some(a)) => new_cursor.min(a.saturating_sub(1)),
            (None, None) => new_cursor,
        }
    }
}

/// Reads dispatch intents and outcomes from a Receipt WAL replica into the service.
pub struct IntentPump {
    transport: Arc<MtlsTransport>,
    replica: ReplicaSpec,
    feed: IntentFeed,
    observed_head: u64,
    endpoint: Arc<TokenEndpoint>,
    clock: Arc<dyn Clock>,
    poll: Duration,
    cursor_store: Option<Arc<IntentCursorStore>>,
    live_window: LiveIntentWindow,
}

impl std::fmt::Debug for IntentPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntentPump")
            .field("cursor", &self.feed.cursor())
            .field("live_intents", &self.live_window.len())
            .finish_non_exhaustive()
    }
}

impl IntentPump {
    /// A pump over `replica` that hands what it reads to `endpoint`'s service every `poll`.
    #[must_use]
    pub fn new(
        transport: Arc<MtlsTransport>,
        replica: ReplicaSpec,
        feed: IntentFeed,
        endpoint: Arc<TokenEndpoint>,
        clock: Arc<dyn Clock>,
        poll: Duration,
    ) -> Self {
        Self {
            transport,
            replica,
            observed_head: feed.cursor(),
            feed,
            endpoint,
            clock,
            poll,
            cursor_store: None,
            live_window: LiveIntentWindow::default(),
        }
    }

    /// Attaches a durable cursor store (`TD3`) so safe monotonic positions are
    /// persisted strictly before the earliest live (unexpired, unresolved)
    /// dispatch intent.
    #[must_use]
    pub fn with_cursor_store(mut self, store: Arc<IntentCursorStore>) -> Self {
        self.cursor_store = Some(store);
        self
    }

    /// Current in-memory WAL cursor of this replica's feed.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.feed.cursor()
    }

    /// Pulls pages until the task is dropped. A page that moved the cursor is followed at once
    /// by the next, so a backlog drains without waiting a poll interval per page.
    pub async fn run(mut self) {
        loop {
            let moved = match self.pull_once().await {
                Ok(moved) => moved,
                Err(error) => {
                    tracing::warn!(%error, replica = %self.replica.identity, "receipt WAL intent feed failed");
                    false
                }
            };
            if !moved {
                sleep(self.poll).await;
            }
        }
    }

    /// Reads and applies one page. Returns `true` when the cursor moved.
    ///
    /// # Errors
    /// Returns an error if the replica cannot be read, returns a malformed or
    /// non-contiguous page, or applying the page fails.
    pub async fn pull_once(&mut self) -> Result<bool> {
        ensure!(
            self.feed
                .quorum_member()
                .is_none_or(|peer| peer == &self.replica),
            "authenticated WAL destination differs from the quorum member"
        );
        let (after, limit) = self.feed.next_read();
        let page = self
            .transport
            .read_page(&self.replica, after, limit, deadline(READ_TIMEOUT))
            .await
            .context("read a page of the receipt WAL")?;
        // A network WAL returns unfiltered pages. A position gap, rolled
        // back head or bogus continuation could hide a conflicting intent.
        let head = page.last_position;
        ensure!(
            valid_page(
                after,
                limit,
                self.observed_head,
                head,
                page.next_after,
                page.records.iter().map(|record| record.position)
            ),
            "invalid receipt WAL page"
        );

        let now = self.clock.now();
        let observations: Vec<PageObservation> = if self.cursor_store.is_some() {
            page.records
                .iter()
                .filter_map(|wire| {
                    let record = WalRecord::from_envelope(wire.envelope.clone()).ok()?;
                    let verified = record
                        .verify_with_chain_for(
                            &wire.node_chain,
                            self.feed.roots(),
                            now,
                            self.feed.profile(),
                        )
                        .ok()?;
                    cursor_observation(&verified, self.feed.grants(), wire.position)
                })
                .collect()
        } else {
            Vec::new()
        };

        let report = self
            .endpoint
            .apply_intent_page(&mut self.feed, page, now)
            .context("apply a page of the receipt WAL")?;
        // IntentFeed alone advances the cursor. A full registry may have
        // stopped in the middle of this page, before the first unheld intent.
        self.observed_head = head;
        let new_cursor = self.feed.cursor();
        if let Some(store) = &self.cursor_store {
            let safe_cursor =
                self.live_window
                    .observe_and_safe_cursor(&observations, new_cursor, now);
            if let Err(error) = store.advance(&self.replica.identity, safe_cursor) {
                tracing::warn!(
                    %error,
                    replica = %self.replica.identity,
                    "failed to persist receipt WAL intent cursor"
                );
            }
        }
        if report.records_unverified > 0 || !report.intents_refused.is_empty() {
            tracing::warn!(
                unverified = report.records_unverified,
                refused = report.intents_refused.len(),
                "receipt WAL records were left behind"
            );
        }
        Ok(new_cursor != after)
    }
}

/// Cursor observations follow the same grant filter as [`IntentFeed::apply_page`].
/// A cryptographically valid record whose writer is not granted that statement
/// kind must not pin or release a live intent.
fn cursor_observation(
    verified: &tatarus_wal::VerifiedRecord,
    grants: &WalAccess,
    position: u64,
) -> Option<PageObservation> {
    let (sorted, refused) = VerifiedRecords::from_verified([verified.clone()], grants);
    if !refused.is_empty() {
        return None;
    }
    if let Some(intent) = sorted.intents.first() {
        return Some(PageObservation::Intent {
            position,
            operation: intent.statement().operation_id.clone(),
            deadline: intent.statement().call_deadline,
            writer: intent.writer().clone(),
        });
    }
    if let Some(outcome) = sorted.outcomes.first()
        && outcome.statement().outcome != tatarus_core::Outcome::Unknown
    {
        return Some(PageObservation::Outcome {
            position,
            operation: outcome.statement().operation_id.clone(),
            writer: outcome.writer().clone(),
            persons_decision: outcome.statement().is_persons_decision(),
        });
    }
    None
}

fn valid_page(
    after: u64,
    limit: usize,
    observed_head: u64,
    head: u64,
    next_after: u64,
    positions: impl ExactSizeIterator<Item = u64>,
) -> bool {
    if positions.len() > limit
        || head < observed_head
        || next_after > head
        || (positions.len() == 0 && after < observed_head)
    {
        return false;
    }
    let mut previous = after;
    for position in positions {
        if previous.checked_add(1) != Some(position) {
            return false;
        }
        previous = position;
    }
    previous == next_after
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use tatarus_core::{OperationId, SpiffeId, UnixMillis};
    use tempfile::TempDir;

    use super::{
        INTENT_RETENTION_MS, LiveIntentWindow, MAX_TRACKED_LIVE_INTENTS, PageObservation,
        cursor_observation, valid_page,
    };
    use crate::cursor::IntentCursorStore;
    use tatarus_wal::record::Writer;

    fn test_writer(fixture: &WalFixture, node: &SpiffeId) -> Writer {
        let intent = fixture.intent(node, 1);
        fixture
            .verified(node, &tatarus_wal::Statement::Intent(intent))
            .writer()
            .clone()
    }

    #[test]
    fn only_contiguous_bounded_pages_advance_a_replica_cursor() {
        let page = |head, next, positions: &[u64]| {
            valid_page(5, 2, 7, head, next, positions.iter().copied())
        };
        assert!(page(7, 7, &[6, 7]));
        assert!(page(8, 6, &[6]));
        // A concurrent append need not be on this page. Previously
        // advertised records, however, must not vanish.
        assert!(valid_page(5, 2, 5, 8, 5, [].into_iter()));
        assert!(!page(8, 5, &[]));
        assert!(!page(6, 6, &[6]));
        assert!(!page(7, 8, &[6, 7]));
        assert!(!page(8, 8, &[6, 7, 8]));
        assert!(!page(8, 8, &[6, 8]));
        assert!(!page(8, 7, &[7, 6]));
        assert!(!page(8, 6, &[6, 6]));
        assert!(!page(8, 5, &[5]));
        assert!(!page(8, 7, &[]));
        assert!(!valid_page(
            u64::MAX,
            1,
            u64::MAX,
            u64::MAX,
            0,
            [0].into_iter()
        ));
    }

    #[test]
    fn live_window_pins_cursor_before_live_intents_and_advances_on_outcome_or_expiry() {
        let dir = TempDir::new().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let cursor_path = dir.path().join("cursors.json");
        let store = IntentCursorStore::open(&cursor_path).unwrap();
        let replica = SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/wal-0").unwrap();

        let now = UnixMillis(1_800_000_000_000);
        let expired_deadline = UnixMillis(now.0 - INTENT_RETENTION_MS - 1);
        let live_deadline = UnixMillis(now.0 + 60_000);
        let op_old = OperationId::from_random([1; 16]);
        let op_live_a = OperationId::from_random([2; 16]);
        let op_live_b = OperationId::from_random([3; 16]);
        let fixture = WalFixture::new();
        let writer = test_writer(&fixture, &fixture.engine);

        let mut window = LiveIntentWindow::default();
        // Page 1..=52: pos 10 expired intent, pos 50 live intent A, pos 52 live intent B.
        let safe = window.observe_and_safe_cursor(
            &[
                PageObservation::Intent {
                    position: 10,
                    operation: op_old,
                    deadline: expired_deadline,
                    writer: writer.clone(),
                },
                PageObservation::Intent {
                    position: 50,
                    operation: op_live_a.clone(),
                    deadline: live_deadline,
                    writer: writer.clone(),
                },
                PageObservation::Intent {
                    position: 52,
                    operation: op_live_b,
                    deadline: live_deadline,
                    writer: writer.clone(),
                },
            ],
            52,
            now,
        );
        // Must pin strictly before earliest live intent (50 -> 49), skipping historical 1..=49!
        assert_eq!(safe, 49);
        assert_eq!(store.advance(&replica, safe).unwrap(), 49);

        // Outcome for A arrives at 55: earliest live intent is now B (52 -> 51).
        let safe = window.observe_and_safe_cursor(
            &[PageObservation::Outcome {
                position: 55,
                operation: op_live_a,
                writer: writer.clone(),
                persons_decision: false,
            }],
            55,
            now,
        );
        assert_eq!(safe, 51);
        assert_eq!(store.advance(&replica, safe).unwrap(), 51);

        // Once B's deadline + retention window elapses, safe cursor catches up to head 55!
        let later = UnixMillis(live_deadline.0 + INTENT_RETENTION_MS);
        let safe = window.observe_and_safe_cursor(&[], 55, later);
        assert_eq!(safe, 55);
        assert_eq!(store.advance(&replica, safe).unwrap(), 55);
        drop(store);

        // Reopen simulates restart: resumes at 55 instead of scanning from 0!
        let reopened = IntentCursorStore::open(&cursor_path).unwrap();
        assert_eq!(reopened.cursor_for(&replica), 55);
    }

    #[test]
    fn overflow_floor_releases_after_untracked_intents_expire() {
        let now = UnixMillis(1_800_000_000_000);
        let live_deadline = UnixMillis(now.0 + 60_000);
        let fixture = WalFixture::new();
        let writer = test_writer(&fixture, &fixture.engine);
        let mut window = LiveIntentWindow::default();
        let mut observations = Vec::new();
        for n in 0..MAX_TRACKED_LIVE_INTENTS {
            let mut bytes = [0u8; 16];
            bytes[..6].copy_from_slice(&(n as u64).to_be_bytes()[..6]);
            bytes[9..].copy_from_slice(&(n as u64).to_be_bytes()[1..]);
            observations.push(PageObservation::Intent {
                position: (n as u64) + 100,
                operation: OperationId::from_random(bytes),
                deadline: live_deadline,
                writer: writer.clone(),
            });
        }
        let mut overflow_bytes = [0xffu8; 16];
        overflow_bytes[0] = 0xee;
        observations.push(PageObservation::Intent {
            position: 50,
            operation: OperationId::from_random(overflow_bytes),
            deadline: live_deadline,
            writer,
        });
        let head = (MAX_TRACKED_LIVE_INTENTS as u64) + 100;
        let pinned = window.observe_and_safe_cursor(&observations, head, now);
        assert_eq!(pinned, 49);

        let later = UnixMillis(live_deadline.0 + INTENT_RETENTION_MS);
        let released = window.observe_and_safe_cursor(&[], head, later);
        assert_eq!(released, head);
    }

    #[test]
    fn ungranted_outcomes_do_not_unpin_live_intents() {
        let fixture = WalFixture::new();
        let engine = fixture.engine.clone();
        let stranger = fixture.stranger.clone();
        let grants = tatarus_wal::WalAccess::new().allow_writer(
            engine.clone(),
            [
                tatarus_wal::StatementKind::DispatchIntent,
                tatarus_wal::StatementKind::DispatchOutcome,
            ],
        );
        let intent = fixture.intent(&engine, 1);
        let granted = fixture.verified(&engine, &tatarus_wal::Statement::Intent(intent.clone()));
        let observed = cursor_observation(&granted, &grants, 10).expect("granted intent");
        match observed {
            PageObservation::Intent { position, .. } => assert_eq!(position, 10),
            PageObservation::Outcome { .. } => panic!("intent classified as outcome"),
        }

        let outcome = tatarus_wal::statement::DispatchOutcome {
            operation_id: intent.operation_id.clone(),
            node: stranger.clone(),
            time: fixture.now,
            outcome: tatarus_core::Outcome::Committed,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        };
        let ungranted =
            fixture.verified(&stranger, &tatarus_wal::Statement::Outcome(outcome.clone()));
        assert!(cursor_observation(&ungranted, &grants, 11).is_none());

        let allowed = tatarus_wal::statement::DispatchOutcome {
            node: engine.clone(),
            ..outcome
        };
        let granted_outcome = fixture.verified(&engine, &tatarus_wal::Statement::Outcome(allowed));
        match cursor_observation(&granted_outcome, &grants, 12).expect("granted outcome") {
            PageObservation::Outcome { position, .. } => assert_eq!(position, 12),
            PageObservation::Intent { .. } => panic!("outcome classified as intent"),
        }
    }

    #[test]
    fn foreign_writer_outcomes_do_not_unpin_live_intents() {
        let now = UnixMillis(1_800_000_000_000);
        let live_deadline = UnixMillis(now.0 + 60_000);
        let fixture = WalFixture::new();
        let intent_writer = test_writer(&fixture, &fixture.engine);
        let foreign_writer = test_writer(&fixture, &fixture.stranger);
        let operation = OperationId::from_random([9; 16]);
        let mut window = LiveIntentWindow::default();
        let pinned = window.observe_and_safe_cursor(
            &[PageObservation::Intent {
                position: 10,
                operation: operation.clone(),
                deadline: live_deadline,
                writer: intent_writer,
            }],
            10,
            now,
        );
        assert_eq!(pinned, 9);
        let still_pinned = window.observe_and_safe_cursor(
            &[PageObservation::Outcome {
                position: 11,
                operation,
                writer: foreign_writer,
                persons_decision: false,
            }],
            11,
            now,
        );
        assert_eq!(still_pinned, 9);
    }

    struct WalFixture {
        _dir: TempDir,
        now: UnixMillis,
        roots: tatarus_trust::TrustRoots,
        engine: SpiffeId,
        stranger: SpiffeId,
        nodes: std::collections::BTreeMap<
            SpiffeId,
            (
                std::sync::Arc<tatarus_crypto::SigningKey>,
                tatarus_trust::NodeChain,
            ),
        >,
    }

    impl WalFixture {
        fn new() -> Self {
            use std::sync::Arc;
            use tatarus_core::{KeyCustody, TrustDomain};
            use tatarus_crypto::{
                AccessPolicy, KeyManager, RootKeyClass, SignatureAlgorithm, SigningKey,
                SoftwareKeyStore, sha256,
            };
            use tatarus_trust::{
                CertificateRequest, NodeCertificateRequest, TrustRoot, TrustRoots,
                TrustRootsDocument, WorkingKeyClass, issue_key_certificate, issue_node_certificate,
            };

            let dir = TempDir::new().unwrap();
            let now = UnixMillis(1_800_000_000_000);
            let hour = std::time::Duration::from_secs(60 * 60);
            let enrolment =
                SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/enrolment").unwrap();
            let policy = AccessPolicy {
                issuer: SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/token-service")
                    .unwrap(),
                revocation: SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/revocation")
                    .unwrap(),
                freshness: SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/freshness")
                    .unwrap(),
                enrolment: enrolment.clone(),
                ledger_checkpoint: SpiffeId::parse(
                    "spiffe://corp.example/ns/tatarus/sa/audit-ledger",
                )
                .unwrap(),
                agent_card: SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/registry")
                    .unwrap(),
                argument_hash: SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/gateway-hash")
                    .unwrap(),
                session_seal: SpiffeId::parse(
                    "spiffe://corp.example/ns/tatarus/sa/gateway-session",
                )
                .unwrap(),
                approval_code: SpiffeId::parse(
                    "spiffe://corp.example/ns/tatarus/sa/approval-verifier",
                )
                .unwrap(),
                subject_map: SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/token-service")
                    .unwrap(),
            };
            let km = SoftwareKeyStore::create(&dir.path().join("km"), policy).unwrap();
            struct HardwareManager<'a>(&'a SoftwareKeyStore);
            impl KeyManager for HardwareManager<'_> {
                fn custody(&self) -> KeyCustody {
                    KeyCustody::Hardware
                }
                fn root_public_key(
                    &self,
                    class: RootKeyClass,
                ) -> Result<tatarus_crypto::PublicKey, tatarus_crypto::KeyManagerError>
                {
                    self.0.root_public_key(class)
                }
                fn sign_with_root(
                    &self,
                    class: RootKeyClass,
                    caller: &SpiffeId,
                    message: &[u8],
                ) -> Result<Vec<u8>, tatarus_crypto::KeyManagerError> {
                    self.0.sign_with_root(class, caller, message)
                }
                fn derive(
                    &self,
                    master: tatarus_crypto::DerivationMaster,
                    caller: &SpiffeId,
                    info: &[&[u8]],
                ) -> Result<tatarus_crypto::Secret<32>, tatarus_crypto::KeyManagerError>
                {
                    self.0.derive(master, caller, info)
                }
            }
            let manager = HardwareManager(&km);
            let roots: Vec<TrustRoot> = RootKeyClass::ALL
                .into_iter()
                .map(|class| TrustRoot {
                    class,
                    key: manager.root_public_key(class).unwrap(),
                    not_before: now,
                    not_after: now.plus(hour.saturating_mul(24)),
                })
                .collect();
            let document = TrustRootsDocument::new(
                TrustDomain::parse("corp.example").unwrap(),
                1,
                KeyCustody::Hardware,
                roots,
                Vec::new(),
            );
            let bytes = document.to_canonical_bytes().unwrap();
            let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
            let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
            let enrolment_cert = issue_key_certificate(
                &manager,
                RootKeyClass::Enrolment,
                &enrolment,
                CertificateRequest {
                    class: WorkingKeyClass::EnrolmentSigning,
                    key: enrolment_key.public_key(),
                    subject: enrolment.clone(),
                    pod_uid: None,
                    issued_at: now,
                    not_before: now,
                    not_after: now.plus(hour.saturating_mul(10)),
                },
            )
            .unwrap();
            let engine = SpiffeId::parse("spiffe://corp.example/ns/gateway/sa/engine").unwrap();
            let stranger = SpiffeId::parse("spiffe://corp.example/ns/finance/sa/agent").unwrap();
            let mut nodes = std::collections::BTreeMap::new();
            for subject in [&engine, &stranger] {
                let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
                let chain = issue_node_certificate(
                    &enrolment_key,
                    &enrolment_cert,
                    NodeCertificateRequest {
                        key: key.public_key(),
                        subject: subject.clone(),
                        pod_uid: None,
                        issued_at: now,
                        not_before: now,
                        not_after: now.plus(hour.saturating_mul(9)),
                    },
                )
                .unwrap();
                nodes.insert(subject.clone(), (key, chain));
            }
            Self {
                _dir: dir,
                now,
                roots,
                engine,
                stranger,
                nodes,
            }
        }

        fn verified(
            &self,
            node: &SpiffeId,
            statement: &tatarus_wal::Statement,
        ) -> tatarus_wal::VerifiedRecord {
            use std::sync::Arc;
            use tatarus_core::{Clock, KeyCustody, ManualClock};
            use tatarus_crypto::Signer;
            use tatarus_wal::NodeSigner;

            let (key, chain) = self.nodes.get(node).unwrap();
            let signer: Arc<dyn Signer> = key.clone();
            let clock: &dyn Clock = &ManualClock::new(self.now);
            NodeSigner::new(
                signer,
                KeyCustody::Hardware,
                chain.clone(),
                &self.roots,
                self.now,
            )
            .unwrap()
            .sign(statement, clock)
            .unwrap()
            .verify_with_chain(chain, &self.roots, self.now)
            .unwrap()
        }

        fn intent(&self, node: &SpiffeId, n: u8) -> tatarus_wal::statement::DispatchIntent {
            use tatarus_core::{
                BackendName, Namespace, OperationId, ResourceUri, Sha256Digest, Subject, ToolName,
                Txn, UserHandle,
            };
            use tatarus_wal::statement::{BundleVersions, DispatchIntent};

            DispatchIntent {
                operation_id: OperationId::parse(&format!(
                    "op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a{n:04x}"
                ))
                .unwrap(),
                node: node.clone(),
                time: self.now,
                txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001").unwrap(),
                sub: Subject::User(UserHandle::from_bytes([7; 8])),
                actor: SpiffeId::parse("spiffe://corp.example/ns/finance/sa/specialist-agent")
                    .unwrap(),
                backend: BackendName::parse("payments-mcp").unwrap(),
                tool: ToolName::parse("refund.create").unwrap(),
                target: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
                request_digest: Sha256Digest::from_bytes([n; 32]),
                idempotency_key_digest: None,
                tool_pin: Sha256Digest::from_bytes([50; 32]),
                registry_version: 3,
                task_grant_digest: None,
                policy_bundle_versions: BundleVersions::new(
                    std::iter::once((Namespace::parse("platform").unwrap(), 4)).collect(),
                )
                .unwrap(),
                revocation_seq: 12,
                call_deadline: self.now.plus(std::time::Duration::from_secs(60)),
                high_impact: true,
                approval_h: None,
            }
        }
    }
}

//! `RMP-033` / ADR 0024: the identity-provider session the edge verified bounds a user's
//! trees. The Token Service keeps the session, polls its provider while it has a live tree,
//! ends its trees when the provider ends it, writes their end to the revocation list, and
//! never mints or renews past the last access token the session presented at the edge.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use support::{
    Phase1World, T0, cnf_for, edge_peer, name, pod, scopes, service_root, spiffe, tls_peer,
};
use tatarus_core::limits::delegation::TOKEN_MAX_TTL;
use tatarus_core::{Namespace, Subject, UnixMillis, UserHandle};
use tatarus_idp_events::Unavailable;
use tatarus_token_service::{
    ENDED_SESSION_RETENTION, EdgeSession, ExchangeCaller, ExchangeRequest, Expectation,
    IntrospectionReply, Introspector, IssuerName, MintError, MintedToken, NoAnswer, RenewalRequest,
    RevocationSet, RootMintRequest, SessionKey, SessionPolicy, SessionRefusal, SessionSweep,
    Signals, TokenService, TreeEnding, TreeRevocationSink, Withdrawn,
};

const IDP: &str = "https://idp.example.com";
const CLIENT: &str = "tatarus-token-service";
const ISSUER: &str = "okta-prod";
const HOUR: Duration = Duration::from_secs(3600);
const MINUTE: Duration = Duration::from_secs(60);

fn issuer() -> IssuerName {
    IssuerName::parse(ISSUER).unwrap()
}

fn finance() -> Namespace {
    Namespace::parse("finance").unwrap()
}

/// The edge's view of `person`'s session `key`.
fn edge_session(key: &str, person: &str) -> EdgeSession {
    EdgeSession {
        key: SessionKey::parse(key).unwrap(),
        issuer: issuer(),
        expect: Expectation::new(IDP, person, CLIENT).unwrap(),
    }
}

fn reply(status: u16, body: &str) -> IntrospectionReply {
    IntrospectionReply {
        status,
        content_type: Some("application/json".to_owned()),
        body: body.as_bytes().to_vec(),
    }
}

fn active(person: &str) -> IntrospectionReply {
    reply(
        200,
        &format!(r#"{{"active":true,"sub":"{person}","iss":"{IDP}","client_id":"{CLIENT}"}}"#),
    )
}

fn inactive() -> IntrospectionReply {
    reply(200, r#"{"active":false}"#)
}

/// A provider whose answers are scripted; past the script it does not answer.
#[derive(Default)]
struct Provider {
    script: Mutex<VecDeque<Result<IntrospectionReply, NoAnswer>>>,
}

impl Provider {
    fn answering(replies: impl IntoIterator<Item = Result<IntrospectionReply, NoAnswer>>) -> Self {
        Self {
            script: Mutex::new(replies.into_iter().collect()),
        }
    }
}

impl Introspector for Provider {
    fn introspect(&self, _session: &SessionKey) -> Result<IntrospectionReply, NoAnswer> {
        self.script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(NoAnswer))
    }
}

/// A revocation list that records what it is given, and can be made to refuse.
#[derive(Default)]
struct List {
    refuse: AtomicBool,
    endings: Mutex<Vec<TreeEnding>>,
}

impl TreeRevocationSink for List {
    fn end_trees(&self, ending: &TreeEnding) -> Result<(), Unavailable> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(Unavailable);
        }
        self.endings.lock().unwrap().push(ending.clone());
        Ok(())
    }
}

/// A service whose provider `okta-prod` is polled, with no pushed events, at the default
/// interval.
struct Edge {
    world: Phase1World,
    svc: TokenService,
    list: List,
}

impl Edge {
    fn new(signals: Signals) -> Self {
        let world = Phase1World::new();
        let mut svc = world.new_service();
        svc.set_session_policy(issuer(), SessionPolicy::with_defaults(signals));
        Self {
            world,
            svc,
            list: List::default(),
        }
    }

    fn user(&self, person: &str) -> UserHandle {
        self.svc
            .derive_user_handle(&self.world.km, &finance(), IDP, person)
            .unwrap()
    }

    /// A root request for `person` from the planner on pod `planner_pod`, toward the
    /// specialist, whose edge token expires at `ends_at`, under `session`.
    fn user_root(
        &self,
        person: &str,
        planner_pod: u32,
        ends_at: UnixMillis,
        session: Option<EdgeSession>,
    ) -> RootMintRequest {
        RootMintRequest {
            sub: Subject::User(self.user(person)),
            session_started_at: Some(T0),
            session_ends_at: Some(ends_at),
            session,
            ..service_root(
                &self.world,
                "planner-agent",
                &pod(planner_pod),
                cnf_for(b"planner"),
                "specialist-agent",
                &["a2a:invoke"],
            )
        }
    }

    fn mint(
        &mut self,
        request: RootMintRequest,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        self.svc
            .mint_root(request, &self.world.roots, &RevocationSet::new(), now)
    }

    /// The specialist exchanges `root` toward the payments backend at `now`.
    fn exchange(&mut self, root: &MintedToken, now: UnixMillis) -> Result<MintedToken, MintError> {
        let specialist = tls_peer(
            &self.world.transport_ca,
            &spiffe("finance", "specialist-agent"),
            &pod(2),
        );
        self.svc.exchange(
            ExchangeRequest {
                approval: None,
                subject_token: root.compact_jws.clone(),
                caller: ExchangeCaller::Direct(specialist),
                target_backend: name("payments-mcp"),
                target_tool: None,
                requested_scopes: scopes(&["payments:refund"]),
                operation_binding: None,
                canonical_request: None,
            },
            &self.world.roots,
            &RevocationSet::new(),
            now,
        )
    }

    /// The edge renews `root` at `now`.
    fn renew(&mut self, root: &MintedToken, now: UnixMillis) -> Result<MintedToken, MintError> {
        self.svc.renew(
            RenewalRequest {
                current_token: root.compact_jws.clone(),
                target_backend: name("specialist-agent"),
                caller: edge_peer(&self.world),
            },
            &self.world.roots,
            &RevocationSet::new(),
            now,
        )
    }

    fn sweep(&mut self, provider: &Provider, now: UnixMillis) -> SessionSweep {
        self.svc.check_due_sessions(provider, &self.list, now)
    }

    fn endings(&self) -> Vec<TreeEnding> {
        self.list.endings.lock().unwrap().clone()
    }
}

fn exp_of(token: &MintedToken) -> UnixMillis {
    UnixMillis::from_secs(token.claims.exp)
}

#[test]
fn a_user_root_without_a_session_is_minted_as_before() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let root = edge
        .mint(edge.user_root("alice", 1, T0.plus(HOUR), None), T0)
        .unwrap();
    assert_eq!(exp_of(&root), T0.plus(TOKEN_MAX_TTL));
    assert_eq!(edge.svc.store_size().sessions, 0);
    assert_eq!(edge.svc.next_session_check(T0), None);
}

#[test]
fn a_user_root_without_a_session_is_refused_where_sessions_are_required() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    edge.svc.require_edge_sessions(true);
    let refused = edge.mint(edge.user_root("alice", 1, T0.plus(HOUR), None), T0);
    assert!(
        matches!(refused, Err(MintError::SessionRequired)),
        "{refused:?}"
    );
    // A scheduled service's tree has no session, and is not asked for one.
    let service = service_root(
        &edge.world,
        "planner-agent",
        &pod(1),
        cnf_for(b"planner"),
        "specialist-agent",
        &["a2a:invoke"],
    );
    edge.mint(service, T0).unwrap();
}

#[test]
fn a_scheduled_service_names_no_session() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let request = RootMintRequest {
        session: Some(edge_session("sid-1", "scheduler")),
        ..service_root(
            &edge.world,
            "planner-agent",
            &pod(1),
            cnf_for(b"planner"),
            "specialist-agent",
            &["a2a:invoke"],
        )
    };
    let refused = edge.mint(request, T0);
    assert!(
        matches!(refused, Err(MintError::InvalidParameter(_))),
        "{refused:?}"
    );
    assert_eq!(edge.svc.store_size().sessions, 0);
}

#[test]
fn a_session_of_a_provider_without_a_policy_is_refused() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let mut session = edge_session("sid-1", "alice");
    session.issuer = IssuerName::parse("entra-prod").unwrap();
    let refused = edge.mint(edge.user_root("alice", 1, T0.plus(HOUR), Some(session)), T0);
    assert!(
        matches!(refused, Err(MintError::UnknownSessionIssuer(ref name)) if name.as_str() == "entra-prod"),
        "{refused:?}"
    );
    assert_eq!(edge.svc.store_size().sessions, 0);
}

#[test]
fn a_session_key_belongs_to_one_person() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    edge.mint(
        edge.user_root(
            "alice",
            1,
            T0.plus(HOUR),
            Some(edge_session("sid-1", "alice")),
        ),
        T0,
    )
    .unwrap();
    // Another person's root under alice's session key.
    let refused = edge.mint(
        edge.user_root("bob", 3, T0.plus(HOUR), Some(edge_session("sid-1", "bob"))),
        T0,
    );
    assert!(
        matches!(refused, Err(MintError::SessionIdentityMismatch)),
        "{refused:?}"
    );
    // Alice's own handle under an expectation for another subject at the provider.
    let refused = edge.mint(
        edge.user_root(
            "alice",
            3,
            T0.plus(HOUR),
            Some(edge_session("sid-1", "bob")),
        ),
        T0,
    );
    assert!(
        matches!(refused, Err(MintError::SessionIdentityMismatch)),
        "{refused:?}"
    );
    assert_eq!(edge.svc.store_size().sessions, 1);
}

#[test]
fn a_new_session_is_checked_at_once_and_then_every_interval() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    edge.mint(
        edge.user_root(
            "alice",
            1,
            T0.plus(HOUR),
            Some(edge_session("sid-1", "alice")),
        ),
        T0,
    )
    .unwrap();
    assert_eq!(edge.svc.next_session_check(T0), Some(T0));

    let provider = Provider::answering([Ok(active("alice"))]);
    let sweep = edge.sweep(&provider, T0);
    assert_eq!(
        sweep,
        SessionSweep {
            checked: 1,
            ..SessionSweep::default()
        }
    );
    assert_eq!(edge.svc.next_session_check(T0), Some(T0.plus(MINUTE)));
    // Not due yet: nothing is checked, and the provider is not called.
    let sweep = edge.sweep(&provider, T0.plus(Duration::from_secs(30)));
    assert_eq!(sweep.checked, 0);
    assert!(provider.script.lock().unwrap().is_empty());
}

#[test]
fn a_provider_that_only_pushes_is_not_polled() {
    let mut edge = Edge::new(Signals::PushOnly);
    let root = edge
        .mint(
            edge.user_root(
                "alice",
                1,
                T0.plus(HOUR),
                Some(edge_session("sid-1", "alice")),
            ),
            T0,
        )
        .unwrap();
    assert_eq!(edge.svc.next_session_check(T0), None);
    assert_eq!(edge.svc.store_size().sessions, 1);
    let sweep = edge.sweep(&Provider::default(), T0.plus(HOUR));
    assert_eq!(sweep.checked, 0);
    // The tree's own end still holds for the first token.
    assert_eq!(exp_of(&root), T0.plus(TOKEN_MAX_TTL));
}

#[test]
fn a_push_only_session_cannot_renew_past_the_last_edge_token() {
    let mut edge = Edge::new(Signals::PushOnly);
    let session = edge_session("sid-1", "alice");
    let first = edge
        .mint(
            edge.user_root("alice", 1, T0.plus(HOUR), Some(session.clone())),
            T0,
        )
        .unwrap();
    // A later access token is shorter. It is the last one presented, so it
    // bounds every tree of the session, including the one opened under the
    // longer token. A lost push must not leave that tree renewable until
    // the longer end.
    let short_end = T0.plus(Duration::from_secs(40));
    let second = edge
        .mint(
            edge.user_root("alice", 3, short_end, Some(session)),
            T0.plus(Duration::from_secs(10)),
        )
        .unwrap();
    assert_eq!(exp_of(&second), short_end);
    let near = T0.plus(Duration::from_secs(20));
    let renewed = edge.renew(&first, near).unwrap();
    assert_eq!(exp_of(&renewed), short_end);
    // Past the last edge token, with no poll to extend it, the earlier tree stops.
    let refused = edge.exchange(&first, short_end.plus(Duration::from_secs(1)));
    assert!(
        matches!(
            refused,
            Err(MintError::SessionRefused(SessionRefusal::EdgeTokenExpired {
                expired_at,
                failed_check: None,
            })) if expired_at == short_end
        ),
        "{refused:?}"
    );
}

#[test]
fn an_ended_session_ends_its_trees_at_once() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let session = edge_session("sid-1", "alice");
    let root = edge
        .mint(
            edge.user_root("alice", 1, T0.plus(HOUR), Some(session.clone())),
            T0,
        )
        .unwrap();
    let txn = root.claims.txn.clone();
    let t1 = T0.plus(Duration::from_secs(30));

    let sweep = edge.sweep(&Provider::answering([Ok(inactive())]), t1);
    assert_eq!(
        sweep,
        SessionSweep {
            checked: 1,
            sessions_ended: 1,
            trees_ended: 1,
            ..SessionSweep::default()
        }
    );
    // The list is told, as transaction entries of the person's trees.
    let endings = edge.endings();
    assert_eq!(endings.len(), 1);
    assert_eq!(endings[0].trees, vec![txn.clone()]);
    assert_eq!(endings[0].user, edge.user("alice"));
    assert_eq!(endings[0].tenant, finance());
    assert_eq!(endings[0].issuer, issuer());

    // No token of the tree is minted or renewed from now, by the session's name.
    let refused = edge.exchange(&root, t1);
    assert!(
        matches!(
            refused,
            Err(MintError::SessionRefused(SessionRefusal::SessionEnded { at })) if at == t1
        ),
        "{refused:?}"
    );
    let refused = edge.renew(&root, t1);
    assert!(
        matches!(
            refused,
            Err(MintError::SessionRefused(SessionRefusal::SessionEnded { at })) if at == t1
        ),
        "{refused:?}"
    );
    // The tree record ends with the session: the next drop takes it.
    assert_eq!(edge.svc.drop_ended_trees(t1), 1);
    assert_eq!(edge.svc.store_size().trees, 0);

    // A new tree under the ended session is refused, as long as the session is remembered.
    let refused = edge.mint(
        edge.user_root("alice", 3, T0.plus(HOUR), Some(session.clone())),
        t1,
    );
    assert!(
        matches!(
            refused,
            Err(MintError::SessionRefused(
                SessionRefusal::SessionEnded { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(edge.svc.store_size().sessions, 1);
    let later = t1.plus(ENDED_SESSION_RETENTION);
    assert_eq!(
        edge.sweep(&Provider::default(), later),
        SessionSweep {
            sessions_dropped: 1,
            ..SessionSweep::default()
        }
    );
    assert_eq!(edge.svc.store_size().sessions, 0);
}

#[test]
fn an_ending_the_list_cannot_take_is_written_again() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let root = edge
        .mint(
            edge.user_root(
                "alice",
                1,
                T0.plus(HOUR),
                Some(edge_session("sid-1", "alice")),
            ),
            T0,
        )
        .unwrap();
    edge.list.refuse.store(true, Ordering::SeqCst);
    let sweep = edge.sweep(&Provider::answering([Ok(inactive())]), T0);
    assert_eq!(sweep.sessions_ended, 1);
    assert_eq!(sweep.endings_pending, 1);
    assert!(edge.endings().is_empty());
    // Meanwhile the trees are ended here, and the host is asked to sweep again at once.
    assert!(matches!(
        edge.exchange(&root, T0),
        Err(MintError::SessionRefused(
            SessionRefusal::SessionEnded { .. }
        ))
    ));
    assert_eq!(edge.svc.next_session_check(T0), Some(T0));

    edge.list.refuse.store(false, Ordering::SeqCst);
    let sweep = edge.sweep(&Provider::default(), T0.plus(Duration::from_secs(5)));
    assert_eq!(sweep.endings_pending, 0);
    assert_eq!(sweep.checked, 0);
    assert_eq!(edge.endings().len(), 1);
    assert_eq!(edge.endings()[0].trees, vec![root.claims.txn.clone()]);
}

#[test]
fn a_failed_check_is_not_proof_of_life() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let root = edge
        .mint(
            edge.user_root(
                "alice",
                1,
                T0.plus(HOUR),
                Some(edge_session("sid-1", "alice")),
            ),
            T0,
        )
        .unwrap();
    // No answer: the session is under the expiry rule, whose bound is the edge token's expiry,
    // which the tree's end already respects. The tree goes on until then.
    let sweep = edge.sweep(&Provider::default(), T0);
    assert_eq!(sweep.checked, 1);
    assert_eq!(sweep.sessions_ended, 0);
    // The child is cut only by its parent's expiry, as any child is.
    let child = edge
        .exchange(&root, T0.plus(Duration::from_secs(10)))
        .unwrap();
    assert_eq!(exp_of(&child), exp_of(&root));
    // A later answer that disagrees with the session is a failed check too, not an end.
    let sweep = edge.sweep(
        &Provider::answering([Ok(active("mallory"))]),
        T0.plus(MINUTE),
    );
    assert_eq!(sweep.checked, 1);
    assert_eq!(sweep.sessions_ended, 0);
}

#[test]
fn the_last_edge_token_presented_bounds_every_tree_of_the_session() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let session = edge_session("sid-1", "alice");
    let first = edge
        .mint(
            edge.user_root("alice", 1, T0.plus(HOUR), Some(session.clone())),
            T0,
        )
        .unwrap();
    // The session presents a shorter token at the edge: a second tree opens under it.
    let short_end = T0.plus(Duration::from_secs(40));
    let second = edge
        .mint(
            edge.user_root("alice", 3, short_end, Some(session.clone())),
            T0.plus(Duration::from_secs(10)),
        )
        .unwrap();
    assert_eq!(edge.svc.store_size().sessions, 1);
    assert_eq!(exp_of(&second), short_end);

    // Tokens of the first tree, whose own end is an hour out, now stop at the shorter token.
    let near = T0.plus(Duration::from_secs(20));
    let child = edge.exchange(&first, near).unwrap();
    assert_eq!(exp_of(&child), short_end);
    let renewed = edge.renew(&first, near).unwrap();
    assert_eq!(exp_of(&renewed), short_end);
    let child = edge.exchange(&second, near).unwrap();
    assert_eq!(exp_of(&child), short_end);

    // Past it, with no check proving the session alive, nothing is minted.
    let refused = edge.exchange(&first, short_end.plus(Duration::from_secs(1)));
    assert!(
        matches!(
            refused,
            Err(MintError::SessionRefused(SessionRefusal::EdgeTokenExpired {
                expired_at,
                failed_check: None,
            })) if expired_at == short_end
        ),
        "{refused:?}"
    );
}

#[test]
fn a_tree_that_ends_leaves_its_session_and_a_session_without_trees_goes() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let root = edge
        .mint(
            edge.user_root(
                "alice",
                1,
                T0.plus(HOUR),
                Some(edge_session("sid-1", "alice")),
            ),
            T0,
        )
        .unwrap();
    let tree_end = UnixMillis::from_secs(root.claims.exp).plus(15 * MINUTE);
    assert_eq!(edge.svc.store_size().sessions, 1);
    assert!(edge.svc.drop_ended_trees(T0.plus(HOUR)) >= 1);
    assert_eq!(edge.svc.store_size().sessions, 0);
    assert_eq!(edge.svc.next_session_check(tree_end), None);
    // The session is recreated from the edge's claims when the person opens another tree.
    edge.mint(
        edge.user_root(
            "alice",
            3,
            T0.plus(2 * HOUR),
            Some(edge_session("sid-1", "alice")),
        ),
        T0.plus(HOUR),
    )
    .unwrap();
    assert_eq!(edge.svc.store_size().sessions, 1);
}

#[test]
fn an_edge_session_debugs_without_its_key_or_subject() {
    let session = edge_session("sid-secret-1", "alice@example.com");
    let text = format!("{session:?}");
    assert!(!text.contains("sid-secret-1"), "{text}");
    assert!(!text.contains("alice"), "{text}");
    assert!(text.contains("okta-prod"), "{text}");
}

#[test]
fn a_root_taken_back_leaves_no_session_and_no_live_tree_behind() {
    // A root whose record could not be written is taken back. The session it registered with its
    // tree goes with it when no other tree holds it, and stays, with the other tree, when one does.
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let ends = T0.plus(HOUR);
    let alice = edge_session("sid-alice", "alice");
    let first = edge
        .mint(edge.user_root("alice", 1, ends, Some(alice.clone())), T0)
        .unwrap();
    assert_eq!(edge.svc.store_size().sessions, 1);
    assert!(edge.svc.next_session_check(T0).is_some());

    assert_eq!(edge.svc.withdraw(&first, T0), Withdrawn::Root);
    assert_eq!(edge.svc.store_size().sessions, 0);
    assert_eq!(edge.svc.store_size().trees, 0);
    // Nothing is left to poll, and the sweep has nothing to end for it.
    assert_eq!(edge.svc.next_session_check(T0), None);

    // Two trees under one session: taking one back leaves the session with the other.
    let kept = edge
        .mint(edge.user_root("alice", 2, ends, Some(alice.clone())), T0)
        .unwrap();
    let taken = edge
        .mint(edge.user_root("alice", 3, ends, Some(alice)), T0)
        .unwrap();
    assert_eq!(edge.svc.store_size().sessions, 1);
    assert_eq!(edge.svc.withdraw(&taken, T0), Withdrawn::Root);
    assert_eq!(edge.svc.store_size().sessions, 1);
    assert_eq!(edge.svc.store_size().trees, 1);
    assert!(edge.svc.txn_record(&kept.claims.txn).is_some());

    // The session still ends the tree that is left, which the provider ending it must do.
    let provider = Provider::answering([Ok(inactive())]);
    let swept = edge.sweep(&provider, T0.plus(Duration::from_secs(10 * 60)));
    assert_eq!(swept.trees_ended, 1, "{swept:?}");
    assert_eq!(edge.endings().len(), 1);
    assert_eq!(edge.endings()[0].trees, vec![kept.claims.txn]);
}

#[test]
fn a_new_root_removes_expired_trees_from_their_sessions_without_a_separate_sweep() {
    let mut edge = Edge::new(Signals::Neither);
    let old = edge.user_root(
        "alice",
        1,
        T0.plus(MINUTE),
        Some(edge_session("sid-1", "alice")),
    );
    edge.mint(old, T0).unwrap();
    let current = edge.user_root("bob", 3, T0.plus(HOUR), Some(edge_session("sid-2", "bob")));
    edge.mint(current, T0.plus(MINUTE)).unwrap();
    assert_eq!(edge.svc.store_size().trees, 1);
    assert_eq!(edge.svc.store_size().sessions, 1);
}

#[test]
fn an_inactive_probe_ends_the_surviving_tree_after_the_first_root_is_withdrawn() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let session = edge_session("sid-1", "alice");
    let root =
        |edge: &Edge, pod| edge.user_root("alice", pod, T0.plus(HOUR), Some(session.clone()));
    let first = edge.mint(root(&edge, 1), T0).unwrap();
    let probe = edge.svc.session_probe(&session.key, T0).unwrap();
    // The second tree joined the same session before the first root's log write failed.
    let second = edge.mint(root(&edge, 3), T0).unwrap();
    assert_eq!(edge.svc.withdraw(&first, T0), Withdrawn::Root);
    edge.svc.record_session_observation(probe.check(
        &Provider::answering([Ok(inactive())]),
        &tatarus_core::ManualClock::new(T0),
    ));
    assert!(matches!(
        edge.exchange(&second, T0),
        Err(MintError::SessionRefused(
            SessionRefusal::SessionEnded { .. }
        ))
    ));
    let ending = edge.svc.pending_session_ending(&session.key).unwrap();
    assert!(ending.deliver(&edge.list).is_some());
    assert_eq!(edge.endings()[0].trees, vec![second.claims.txn]);
}

#[test]
fn an_inactive_probe_cannot_end_a_recreated_session_at_the_same_tick() {
    let mut edge = Edge::new(Signals::IntrospectionOnly);
    let session = edge_session("sid-1", "alice");
    let root =
        |edge: &Edge, pod| edge.user_root("alice", pod, T0.plus(HOUR), Some(session.clone()));
    let first = edge.mint(root(&edge, 1), T0).unwrap();
    let probe = edge.svc.session_probe(&session.key, T0).unwrap();
    assert_eq!(edge.svc.withdraw(&first, T0), Withdrawn::Root);
    assert_eq!(edge.svc.store_size().sessions, 0);
    // Same identity, generation and due time, but the previous session was already gone.
    let second = edge.mint(root(&edge, 3), T0).unwrap();
    edge.svc.record_session_observation(probe.check(
        &Provider::answering([Ok(inactive())]),
        &tatarus_core::ManualClock::new(T0),
    ));
    assert!(edge.svc.pending_session_ending(&session.key).is_none());
    assert!(edge.svc.session_probe(&session.key, T0).is_some());
    edge.exchange(&second, T0).unwrap();
}

#[test]
fn a_provider_answer_at_its_timeout_cannot_extend_an_older_tree() {
    use tatarus_core::ManualClock;

    struct Late(ManualClock);
    impl Introspector for Late {
        fn introspect(&self, _: &SessionKey) -> Result<IntrospectionReply, NoAnswer> {
            self.0.advance(Duration::from_secs(10));
            Ok(active("alice"))
        }
    }

    let mut edge = Edge::new(Signals::IntrospectionOnly);
    // Both checks must finish while the original 60-second token is
    // cryptographically valid. Only session expiry should stop its renewal.
    edge.svc.set_session_policy(
        issuer(),
        SessionPolicy::new(
            Signals::IntrospectionOnly,
            Duration::from_secs(30),
            Duration::from_secs(10),
        )
        .unwrap(),
    );
    let session = edge_session("sid-1", "alice");
    let first = edge
        .mint(
            edge.user_root("alice", 1, T0.plus(HOUR), Some(session.clone())),
            T0,
        )
        .unwrap();
    let expires = T0.plus(Duration::from_secs(35));
    edge.mint(
        edge.user_root("alice", 3, expires, Some(session.clone())),
        T0,
    )
    .unwrap();
    let late = Late(ManualClock::new(T0));
    let check = edge.svc.session_probe(&session.key, T0).unwrap();
    edge.svc
        .record_session_observation(check.check(&late, &late.0));
    assert!(matches!(
        edge.exchange(&first, expires),
        Err(MintError::SessionRefused(
            SessionRefusal::EdgeTokenExpired {
                failed_check: Some(_),
                ..
            }
        ))
    ));
    assert!(
        edge.svc
            .due_session_keys(T0.plus(Duration::from_secs(39)))
            .is_empty()
    );
    assert_eq!(
        edge.svc.due_session_keys(T0.plus(Duration::from_secs(40))),
        vec![session.key.clone()]
    );
    let check = edge
        .svc
        .session_probe(&session.key, T0.plus(Duration::from_secs(40)))
        .unwrap();
    let clock = ManualClock::new(T0.plus(Duration::from_secs(40)));
    edge.svc
        .record_session_observation(check.check(&Provider::default(), &clock));
    assert!(matches!(
        edge.renew(&first, T0.plus(Duration::from_secs(41))),
        Err(MintError::SessionRefused(
            SessionRefusal::EdgeTokenExpired {
                failed_check: Some(_),
                ..
            }
        ))
    ));
}

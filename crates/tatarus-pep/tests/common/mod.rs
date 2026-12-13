//! Fixtures shared by the integration tests: one ordinary call, and scripted
//! dependencies that record the order in which they were asked.

// Each test file uses a different part of this module, and helpers outside
// `#[test]` functions assert, which the workspace lints allow only inside
// test functions.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tatarus_core::{
    ActionClass, ActionClasses, Effect, OperationId, RouteId, SpiffeId, Subject, TicketId, TraceId,
    Txn,
};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Allowed, Call, CallTag, Caller, Cleared, EchoedTag, EngineAnswer,
    EngineReply, Forward, Freshness, Port, PortFailure, Ports, PresentedToken, Reservation,
    RevocationView, RouteRules, Ruling, Target, TargetKind, TokenAnswer, TokenFacts, Verdict,
    authenticate, decide,
};

pub(crate) const TRACE: &str = "0af7651916cd43dd8448eb211c80319c";
pub(crate) const OTHER_TRACE: &str = "ffffffffffffffffffffffffffffffff";
pub(crate) const TOKEN: &str = "delegation-token.secret-token-text.for-tests";
pub(crate) const PAYLOAD: &str = "canonical request with next-hop-credential";
pub(crate) const RESERVATION: Reservation = Reservation(41);
pub(crate) const FAILURES: [PortFailure; 3] = [
    PortFailure::Unavailable,
    PortFailure::DeadlineExceeded,
    PortFailure::Malformed,
];
pub(crate) const ORDER: [&str; 5] = [
    "verify_token",
    "revocation",
    "admit",
    "route_rules",
    "engine",
];
pub(crate) const ALL_STATES: [Freshness; 6] = [
    Freshness::Fresh,
    Freshness::Warning,
    Freshness::Restricted,
    Freshness::SustainedPartition,
    Freshness::Contained,
    Freshness::Unverified,
];

/// What the Engine sends back for a request that carried `tag`.
pub(crate) fn echo(tag: CallTag) -> EchoedTag {
    EchoedTag::from_wire(tag.wire())
}

/// The tag of a reply about some other call.
pub(crate) fn not_echo(tag: CallTag) -> EchoedTag {
    EchoedTag::from_wire(tag.wire().wrapping_add(1))
}

/// A copy in `freshness` that lists nothing and knew the call's tree before
/// it went quiet.
pub(crate) fn copy_in(freshness: Freshness) -> Port<RevocationView> {
    Ok(RevocationView {
        listed: false,
        freshness,
        tree_predates_heartbeat: true,
    })
}

pub(crate) fn audience() -> tatarus_core::ResourceUri {
    tatarus_core::ResourceUri::parse("https://tools.example.org").unwrap()
}

pub(crate) fn trace() -> TraceId {
    TraceId::parse(TRACE).unwrap()
}

pub(crate) fn txn() -> Txn {
    Txn::parse("del-123e4567-e89b-42d3-a456-426614174000").unwrap()
}

pub(crate) fn subject() -> Subject {
    Subject::parse("usr_0123456789abcdef").unwrap()
}

pub(crate) fn facts() -> TokenFacts {
    TokenFacts::new(txn(), subject())
}

pub(crate) fn operation() -> OperationId {
    OperationId::parse("op-123e4567-e89b-42d3-a456-426614174001").unwrap()
}

pub(crate) fn other_operation() -> OperationId {
    OperationId::parse("op-123e4567-e89b-42d3-a456-426614174009").unwrap()
}

pub(crate) fn ticket() -> TicketId {
    TicketId::parse("apr-123e4567-e89b-42d3-a456-426614174002").unwrap()
}

pub(crate) fn workload() -> Caller {
    Caller::Workload {
        id: SpiffeId::parse("spiffe://example.org/ns/support/sa/assistant").unwrap(),
        instance: None,
    }
}

pub(crate) fn edge_user() -> Caller {
    Caller::EdgeUser { subject: subject() }
}

/// A read-only tool that is not high-impact: on a live tree, the call every
/// ladder state still runs except a node that never verified a heartbeat.
pub(crate) fn harmless_tool() -> Target {
    Target {
        audience: Some(audience()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::ReadOnly,
    }
}

/// A tool in every high-impact class that deletes things.
pub(crate) fn dangerous_tool() -> Target {
    Target {
        audience: Some(audience()),
        kind: TargetKind::Tool,
        classes: ActionClasses::most_dangerous(),
        effect: Effect::Destructive,
    }
}

pub(crate) fn every_target() -> Vec<Target> {
    let class_sets = [
        ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        ActionClasses::from_recorded(Some(&[ActionClass::ProductionDatabase])),
        ActionClasses::from_recorded(Some(&[
            ActionClass::InternalRecord,
            ActionClass::ExternalSink,
        ])),
        ActionClasses::most_dangerous(),
    ];
    let mut targets = Vec::new();
    for kind in [TargetKind::Model, TargetKind::Tool, TargetKind::Agent] {
        for classes in &class_sets {
            for effect in [Effect::ReadOnly, Effect::Additive, Effect::Destructive] {
                targets.push(Target {
                    audience: Some(audience()),
                    kind,
                    classes: classes.clone(),
                    effect,
                });
            }
        }
    }
    targets
}

pub(crate) fn call(caller: Option<Caller>, token: bool, target: Target) -> Call<'static> {
    Call {
        trace_id: trace(),
        route: RouteId::parse("tools").unwrap(),
        caller,
        token: token.then(|| PresentedToken::new(TOKEN)),
        target,
    }
}

/// A workload with a token, calling a harmless tool.
pub(crate) fn ordinary_call() -> Call<'static> {
    call(Some(workload()), true, harmless_tool())
}

pub(crate) fn allow(target: Target) -> EngineAnswer<&'static str> {
    EngineAnswer::Allow(Allowed {
        operation: operation(),
        target,
        payload: PAYLOAD,
        request_digest: tatarus_crypto::sha256(PAYLOAD.as_bytes()),
        policy_version: tatarus_crypto::sha256(b"policy"),
        registry_version: 7,
    })
}

/// Scripted dependencies. Every field starts at the answer that allows.
#[derive(Debug, Clone)]
pub(crate) struct Script {
    pub(crate) token: Port<TokenAnswer>,
    pub(crate) revocation: Port<RevocationView>,
    pub(crate) admission: Port<AdmissionAnswer>,
    pub(crate) rules: Port<RouteRules>,
    pub(crate) engine: Port<EngineAnswer<&'static str>>,
    /// Whether the Engine's reply carries the tag of the call it was asked
    /// about. `false` scripts a reply about some other call.
    pub(crate) echo: bool,
    /// The current revocation answer after the Engine replies.
    pub(crate) at_dispatch: Port<RevocationView>,
    pub(crate) asked: Vec<&'static str>,
}

impl Script {
    pub(crate) fn allowing() -> Self {
        Self {
            token: Ok(TokenAnswer::Valid(facts())),
            revocation: copy_in(Freshness::Fresh),
            admission: Ok(AdmissionAnswer::Admitted(RESERVATION)),
            rules: Ok(RouteRules::Pass),
            engine: Ok(allow(harmless_tool())),
            echo: true,
            at_dispatch: copy_in(Freshness::Fresh),
            asked: Vec::new(),
        }
    }

    /// The token facts the later ports must be shown for `call`.
    fn expected_facts(&self, call: &Call<'_>) -> Option<TokenFacts> {
        match (&call.caller, &self.token) {
            (Some(Caller::Workload { .. }), Ok(TokenAnswer::Valid(facts))) => Some(facts.clone()),
            _ => None,
        }
    }
}

impl Ports<&'static str> for Script {
    fn verify_token(&mut self, call: &Call<'_>) -> Port<TokenAnswer> {
        assert!(
            call.token.is_some(),
            "the verifier is asked only about a token"
        );
        self.asked.push("verify_token");
        self.token.clone()
    }

    fn revocation(&mut self, call: &Call<'_>, token: Option<&TokenFacts>) -> Port<RevocationView> {
        assert_eq!(token, self.expected_facts(call).as_ref());
        self.asked.push("revocation");
        self.revocation
    }

    fn admit(&mut self, call: &Call<'_>, token: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        assert_eq!(token, self.expected_facts(call).as_ref());
        self.asked.push("admit");
        self.admission
    }

    fn route_rules(&mut self, _: &Call<'_>) -> Port<RouteRules> {
        self.asked.push("route_rules");
        self.rules
    }

    fn engine(
        &mut self,
        call: &Call<'_>,
        admitted: &Admitted<'_>,
    ) -> Port<EngineReply<&'static str>> {
        assert_eq!(admitted.token(), self.expected_facts(call).as_ref());
        assert_eq!(
            Ok(admitted.freshness()),
            self.revocation.map(|view| view.freshness),
            "the Engine is told the freshness gate 2 saw"
        );
        assert_eq!(
            Ok(admitted.tree_is_live()),
            self.revocation
                .map(|view| admitted.token().is_some() && view.tree_predates_heartbeat),
            "the Engine is told whether the tree counts as live"
        );
        self.asked.push("engine");
        let tag = if self.echo {
            echo(admitted.tag())
        } else {
            not_echo(admitted.tag())
        };
        self.engine
            .clone()
            .map(|answer| EngineReply { tag, answer })
    }

    fn revocation_at_dispatch(
        &mut self,
        call: &Call<'_>,
        token: Option<&TokenFacts>,
        operation: &OperationId,
        target: &Target,
    ) -> Port<RevocationView> {
        assert_eq!(token, self.expected_facts(call).as_ref());
        assert_eq!(self.asked.last(), Some(&"engine"));
        let Ok(EngineAnswer::Allow(allowed)) = &self.engine else {
            panic!("dispatch lookup requires an allow");
        };
        assert_eq!(operation, &allowed.operation);
        assert_eq!(target, &allowed.target);
        self.at_dispatch
    }
}

/// Gates 1 to 3 for a workload call with a token, every answer allowing.
pub(crate) fn admitted_in<'c>(call: &'c Call<'c>, freshness: Freshness) -> Admitted<'c> {
    authenticate(call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(facts()))))
        .unwrap()
        .revocation(copy_in(freshness))
        .unwrap()
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap()
        .route_rules(Ok(RouteRules::Pass))
        .unwrap()
}

pub(crate) fn admitted<'c>(call: &'c Call<'c>) -> Admitted<'c> {
    admitted_in(call, Freshness::Fresh)
}

pub(crate) fn run(call: &Call<'_>, mut script: Script) -> (Verdict, Vec<&'static str>) {
    let verdict = decide(call, &mut script);
    (verdict, script.asked)
}

/// The Engine's reply and then the node's revocation copy as it is `now`,
/// the way an adapter that drives the steps reports them.
pub(crate) fn engine_then<P: AsRef<[u8]>>(
    step: Admitted<'_>,
    reply: Port<EngineReply<P>>,
    now: Port<RevocationView>,
) -> Verdict {
    match step.engine(reply) {
        Ruling::Allow(cleared) => match cleared.revocation(now) {
            Ok(forward) => Verdict::Forward(forward),
            Err(refused) => Verdict::Refuse(refused),
        },
        Ruling::Refuse(refused) => Verdict::Refuse(refused),
        Ruling::Pause(paused) => Verdict::Pause(paused),
    }
}

/// The step after an Engine allow of `target` that carries the call's tag.
pub(crate) fn cleared<'c>(step: Admitted<'c>, target: Target) -> Cleared<'c, &'static str> {
    let reply = Ok(EngineReply {
        tag: echo(step.tag()),
        answer: allow(target),
    });
    match step.engine(reply) {
        Ruling::Allow(cleared) => cleared,
        other @ (Ruling::Refuse(_) | Ruling::Pause(_)) => panic!("not allowed: {other:?}"),
    }
}

/// A forward for an ordinary call whose Engine resolved `target`.
pub(crate) fn forward_to(target: Target) -> Forward {
    let script = Script {
        engine: Ok(allow(target)),
        ..Script::allowing()
    };
    match run(&ordinary_call(), script).0 {
        Verdict::Forward(forward) => forward,
        other @ (Verdict::Refuse(_) | Verdict::Pause(_)) => panic!("not forwarded: {other:?}"),
    }
}

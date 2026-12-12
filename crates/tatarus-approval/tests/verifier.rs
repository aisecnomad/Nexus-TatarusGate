//! Exercise the own-origin application with real Registry and ES256 checks.
#![allow(clippy::unwrap_used)]
mod common;

use common::{ORIGIN, T0, TestWorld, build_es256_assertion, self_hold};
use tatarus_approval::{
    ApprovalError, AssertionResponse, CHALLENGE_TTL, CodeMode, DisplayInput, EntryCodeKey,
    ExclusionContext, IndependentNoticeView, NoticeCode, RelyingParty, SigningPageCode, Ticket,
    TicketProgress, TicketState,
    verifier::{Context, Counters, Delivery, Handler, Login, Notifier},
};
use tatarus_core::{ManualClock, Namespace, PersonId, RuleId, UnixMillis};
use tatarus_crypto::{Secret, b64url_encode, sha256};
use tatarus_registry::CredentialId;

const RULE: &str = "finance::transfer";

struct Site {
    world: TestWorld,
    tenant: Namespace,
    person: PersonId,
    clock: ManualClock,
    exclusions: ExclusionContext,
    key: EntryCodeKey,
    rule: RuleId,
}

impl Site {
    fn new() -> Self {
        let tenant = Namespace::parse("finance").unwrap();
        let key = EntryCodeKey::derive_for_timestamp(&Secret::new(&[4; 32]), &tenant, T0).unwrap();
        Self {
            world: TestWorld::new(),
            tenant,
            key,
            person: PersonId::parse("person:requester").unwrap(),
            clock: ManualClock::new(T0),
            exclusions: ExclusionContext::default(),
            rule: RuleId::parse(RULE).unwrap(),
        }
    }

    fn context(&self) -> Context<'_> {
        Context {
            login: Login {
                origin: ORIGIN,
                tenant: &self.tenant,
                person: &self.person,
                session: sha256(b"first login"),
                expires: T0.plus(common::HOUR),
            },
            registry: &self.world.registry,
            exclusions: &self.exclusions,
            clock: &self.clock,
            entry_key: Some(&self.key),
        }
    }

    fn ticket(&self) -> Ticket {
        let spec = self
            .world
            .default_spec(vec![self_hold(RULE, CodeMode::Entry)]);
        Ticket::register(spec, &self.world.registry, &self.exclusions).unwrap()
    }

    fn handler(&self) -> Handler {
        Handler::new(
            self.ticket(),
            DisplayInput {
                preview_summary: Some("preview-rows-v1".to_owned()),
                ..DisplayInput::default()
            },
            self.world.rp.clone(),
        )
        .unwrap()
    }
}

#[derive(Default)]
struct Channel {
    sent: Option<Delivery>,
    code: Option<tatarus_approval::EntryCode>,
    receipt: Option<(Delivery, UnixMillis)>,
    confirm: bool,
}

impl Notifier for Channel {
    fn deliver(
        &mut self,
        expected: &Delivery,
        notice: &IndependentNoticeView,
    ) -> Option<(Delivery, UnixMillis)> {
        self.sent = Some(expected.clone());
        if let NoticeCode::Entry(code) = &notice.code {
            self.code = Some(code.clone());
        }
        if self.confirm {
            Some((expected.clone(), T0))
        } else {
            self.receipt.clone()
        }
    }
}

#[derive(Default)]
struct Counts {
    last: u32,
    writes: u32,
    lost: bool,
}

impl Counters for Counts {
    fn current(&self, _: &CredentialId) -> Option<u32> {
        Some(self.last)
    }
    fn advance(&mut self, _: &CredentialId, previous: u32, next: u32) -> bool {
        if self.last != previous || self.lost {
            return false;
        }
        self.last = next;
        self.writes = self.writes.saturating_add(1);
        true
    }
}

#[test]
fn reject_before_disclosure_on_wrong_origin_tenant_login_or_eligibility() {
    let site = Site::new();
    let mut handler = site.handler();
    let mut ctx = site.context();
    let mut channel = Channel::default();
    let tenant = Namespace::parse("different").unwrap();
    let person = PersonId::parse("person:alice").unwrap();
    let mut revoked = ExclusionContext::default();
    revoked.live_revoked_people.insert(site.person.clone());
    ctx.login.origin = "https://broker.eval.example";
    assert!(handler.open(&ctx, &site.rule, &mut channel).is_err());
    ctx = site.context();
    ctx.login.tenant = &tenant;
    assert!(handler.open(&ctx, &site.rule, &mut channel).is_err());
    ctx = site.context();
    ctx.login.person = &person;
    assert!(handler.open(&ctx, &site.rule, &mut channel).is_err());
    ctx = site.context();
    ctx.login.expires = T0;
    assert!(handler.open(&ctx, &site.rule, &mut channel).is_err());
    ctx = site.context();
    ctx.exclusions = &revoked;
    assert!(handler.open(&ctx, &site.rule, &mut channel).is_err());
    assert!(channel.sent.is_none());
    assert!(
        Handler::new(
            site.ticket(),
            DisplayInput::default(),
            RelyingParty::new(ORIGIN, "eval.example").unwrap()
        )
        .is_err()
    );
}

#[test]
fn missing_replayed_wrong_recipient_and_stale_delivery_never_open_a_page() {
    let site = Site::new();
    let mut handler = site.handler();
    let ctx = site.context();
    let mut channel = Channel::default();
    assert_eq!(
        handler.open(&ctx, &site.rule, &mut channel).err(),
        Some(ApprovalError::ApproverUnavailable)
    );
    let previous = channel.sent.take().unwrap();
    channel.receipt = Some((previous.clone(), T0));
    assert!(handler.open(&ctx, &site.rule, &mut channel).is_err());
    assert_ne!(channel.sent.unwrap().nonce, previous.nonce);
    struct Modified(bool);
    impl Notifier for Modified {
        fn deliver(
            &mut self,
            expected: &Delivery,
            _: &IndependentNoticeView,
        ) -> Option<(Delivery, UnixMillis)> {
            let mut receipt = expected.clone();
            if self.0 {
                receipt.recipient = PersonId::parse("person:alice").unwrap();
            }
            Some((receipt, if self.0 { T0 } else { T0.minus(CHALLENGE_TTL) }))
        }
    }
    for mut channel in [Modified(false), Modified(true)] {
        assert!(handler.open(&ctx, &site.rule, &mut channel).is_err());
    }
    assert_eq!(handler.ticket().state(), &TicketState::Pending);
}

#[test]
fn verifies_bound_assertion_after_notice_and_refuses_replay_or_counter_loss() {
    for lost in [false, true] {
        let site = Site::new();
        let mut handler = site.handler();
        let ctx = site.context();
        let mut channel = Channel {
            confirm: true,
            ..Channel::default()
        };
        let page = handler.open(&ctx, &site.rule, &mut channel).unwrap();
        let code = channel.code.take().unwrap();
        assert!(matches!(
            page.view.code_widget,
            SigningPageCode::PromptForEntryCode
        ));
        assert!(!format!("{:?}", page.view).contains(code.expose()));
        let mut duplicate = Channel::default();
        assert!(handler.open(&ctx, &site.rule, &mut duplicate).is_err());
        assert!(duplicate.sent.is_none());
        let assertion = build_es256_assertion(
            &site.world.rp,
            &site.world.keys.requester,
            &page.challenge_id,
            handler.ticket().h(),
            0x05,
            1,
        );
        let id = b64url_encode(&[1; 16]);
        let response = AssertionResponse {
            credential_id: &id,
            authenticator_data: &assertion.auth_data,
            client_data_json: &assertion.client_data_json,
            signature: &assertion.signature_der,
        };
        let mut counters = Counts {
            lost,
            ..Counts::default()
        };
        let mut wrong = site.context();
        wrong.login.session = sha256(b"another login");
        assert_eq!(
            handler.submit(
                &wrong,
                page.challenge_id,
                &response,
                Some(code.expose()),
                &mut counters
            ),
            Err(ApprovalError::CallerMismatch)
        );
        wrong = site.context();
        wrong.login.origin = "https://broker.eval.example";
        assert!(
            handler
                .submit(
                    &wrong,
                    page.challenge_id,
                    &response,
                    Some(code.expose()),
                    &mut counters
                )
                .is_err()
        );
        assert_eq!(counters.writes, 0);
        let outcome = handler.submit(
            &ctx,
            page.challenge_id,
            &response,
            Some(code.expose()),
            &mut counters,
        );
        if lost {
            assert_eq!(outcome, Err(ApprovalError::ApproverUnavailable));
            assert_eq!(handler.ticket().state(), &TicketState::Pending);
        } else {
            assert_eq!(outcome, Ok(TicketProgress::AllRulesApproved));
            assert_eq!(counters.last, 1);
        }
        assert_eq!(
            handler.submit(
                &ctx,
                page.challenge_id,
                &response,
                Some(code.expose()),
                &mut counters
            ),
            Err(ApprovalError::ChallengeInvalid)
        );
        assert_eq!(counters.writes, u32::from(!lost));
        assert_eq!(handler.into_approved().is_ok(), !lost);
    }
}

#[test]
fn unscoped_key_cannot_release_a_notice() {
    let site = Site::new();
    let mut handler = site.handler();
    let mut ctx = site.context();
    let key = EntryCodeKey::from_secret(&Secret::new(&[2; 32]));
    ctx.entry_key = Some(&key);
    let mut channel = Channel {
        confirm: true,
        ..Channel::default()
    };
    assert!(handler.open(&ctx, &site.rule, &mut channel).is_err());
    assert!(channel.sent.is_none());
}

#[test]
fn a_clock_rollback_never_reactivates_an_expired_signing_session() {
    let site = Site::new();
    let mut handler = site.handler();
    let ctx = site.context();
    let mut channel = Channel {
        confirm: true,
        ..Channel::default()
    };
    let page = handler.open(&ctx, &site.rule, &mut channel).unwrap();
    let assertion = build_es256_assertion(
        &site.world.rp,
        &site.world.keys.requester,
        &page.challenge_id,
        handler.ticket().h(),
        0x05,
        1,
    );
    let id = b64url_encode(&[1; 16]);
    let response = AssertionResponse {
        credential_id: &id,
        authenticator_data: &assertion.auth_data,
        client_data_json: &assertion.client_data_json,
        signature: &assertion.signature_der,
    };
    let mut counters = Counts::default();
    let code = channel.code.unwrap();
    for now in [T0.plus(CHALLENGE_TTL), T0] {
        site.clock.set(now);
        assert!(
            handler
                .submit(
                    &ctx,
                    page.challenge_id,
                    &response,
                    Some(code.expose()),
                    &mut counters
                )
                .is_err()
        );
    }
    assert_eq!(counters.writes, 0);
    assert_eq!(handler.ticket().state(), &TicketState::Pending);
}

#[test]
fn only_the_bound_login_can_deny_a_live_page() {
    let site = Site::new();
    let mut handler = site.handler();
    let mut channel = Channel {
        confirm: true,
        ..Channel::default()
    };
    let page = handler
        .open(&site.context(), &site.rule, &mut channel)
        .unwrap();
    let mut wrong = site.context();
    wrong.login.session = sha256(b"another login");
    assert!(handler.deny(&wrong, page.challenge_id).is_err());
    assert_eq!(handler.ticket().state(), &TicketState::Pending);
    handler.deny(&site.context(), page.challenge_id).unwrap();
    assert!(matches!(
        handler.ticket().state(),
        TicketState::Denied { .. }
    ));
    assert!(handler.into_approved().is_err());
}

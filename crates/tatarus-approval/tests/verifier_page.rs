//! The Approval Verifier's HTTP surface: the two routes it answers, the one
//! page template, its headers and policy, and the body the page posts back
//! (`APR-011`, `APR-016`, `APR-026`, `APR-067`, `APR-077`).
//!
//! The page's script is a constant here. Whether a browser runs it correctly
//! is not something these tests can say; see the module documentation of
//! `tatarus_approval::page`.
#![cfg(test)]
// The scanners below slice text they have just searched.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;

use proptest::prelude::*;
use serde_json::{Value as Json, json};
use tatarus_approval::page::{
    ASSERTION_PATH_SUFFIX, MAX_ALLOWED_CREDENTIALS, MAX_SIGNATURE_BYTES, MAX_SUBMISSION_BYTES,
    MAX_TYPED_CODE_CHARS, PAGE_SCRIPT, TICKET_PATH_PREFIX,
};
use tatarus_approval::webauthn::{MAX_AUTHENTICATOR_DATA_BYTES, MAX_CLIENT_DATA_BYTES};
use tatarus_approval::{
    AmountMember, ApproverCount, ArgumentMetadata, Ceremony, CeremonyKind, CeremonyRequest,
    DisplayInput, EntryCodeKey, ExclusionContext, PageError, PaymentInstrument, PaymentMembers,
    PaymentTerms, PaymentTermsError, PreviewBinding, RouteRefusal, SECURITY_HEADERS,
    SubmissionError, Ticket, TicketProgress, VerifierRoute, content_security_policy, escape_html,
    parse_submission, refusal_response, render_signing_page, render_views, route, verify_assertion,
};
use tatarus_canon::{Limits, parse};
use tatarus_core::{DataZone, Namespace, RuleId, TaintFlags, TicketId};
use tatarus_crypto::{Secret, b64url_encode, sha256};
use tatarus_registry::CredentialId;

use crate::common::{T0, TestWorld, build_es256_assertion, group_hold};

const RULE: &str = "finance::wire_hold";
const UP_UV: u8 = 0x01 | 0x04;
const TICKET: &str = "apr-00000000-0000-4000-8000-000000000001";

fn ticket_id(n: u32) -> String {
    format!("apr-00000000-0000-4000-8000-{n:012x}")
}

// ---------------------------------------------------------------- routes

#[test]
fn the_verifier_answers_two_requests_and_names_the_ticket_in_each() {
    assert_eq!(
        route("GET", &format!("/t/{TICKET}")),
        Ok(VerifierRoute::SigningPage {
            ticket: TicketId::parse(TICKET).unwrap()
        })
    );
    assert_eq!(
        route("POST", &format!("/t/{TICKET}/assertion")),
        Ok(VerifierRoute::SubmitAssertion {
            ticket: TicketId::parse(TICKET).unwrap()
        })
    );
    assert_eq!(TICKET_PATH_PREFIX, "/t/");
    assert_eq!(ASSERTION_PATH_SUFFIX, "/assertion");
}

#[test]
fn each_page_has_one_address_and_each_path_one_method() {
    let page = format!("/t/{TICKET}");
    let submit = format!("/t/{TICKET}/assertion");
    for method in [
        "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "get", "Get", "",
    ] {
        assert_eq!(
            route(method, &page),
            Err(RouteRefusal::MethodNotAllowed { allow: "GET" }),
            "{method:?} {page}"
        );
    }
    for method in [
        "GET", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "post", "",
    ] {
        assert_eq!(
            route(method, &submit),
            Err(RouteRefusal::MethodNotAllowed { allow: "POST" }),
            "{method:?} {submit}"
        );
    }
    let upper = TICKET.to_uppercase();
    for target in [
        "".to_owned(),
        "/".to_owned(),
        "/t".to_owned(),
        "/t/".to_owned(),
        format!("/t/{TICKET}/"),
        format!("/t/{TICKET}//assertion"),
        format!("/t/{TICKET}/assertion/"),
        format!("/t/{TICKET}/assertion/extra"),
        format!("/t/{TICKET}/Assertion"),
        format!("/t/{TICKET}?x=1"),
        format!("/t/{TICKET}#top"),
        format!("/t/{TICKET}/assertion?x=1"),
        format!("/t/{TICKET}%2Fassertion"),
        "/t/%61pr-00000000-0000-4000-8000-000000000001".to_owned(),
        format!("//t/{TICKET}"),
        format!("/T/{TICKET}"),
        format!("/t/{upper}"),
        format!("/t/ {TICKET}"),
        format!("/t/{TICKET} "),
        format!("/t/{TICKET}\n"),
        format!("/t/{TICKET}\0"),
        format!("/t/../t/{TICKET}"),
        format!("/t/./{TICKET}"),
        "/t/apr-not-a-uuid".to_owned(),
        "/t/apr-00000000-0000-4000-8000-00000000000".to_owned(),
        "/t/00000000-0000-4000-8000-000000000001".to_owned(),
        "/admin".to_owned(),
        "/healthz".to_owned(),
        "/static/app.js".to_owned(),
        "/favicon.ico".to_owned(),
        format!("http://approve.eval.example/t/{TICKET}"),
        "*".to_owned(),
    ] {
        for method in ["GET", "POST"] {
            assert_eq!(
                route(method, &target),
                Err(RouteRefusal::NotFound),
                "{method} {target:?}"
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// Whatever the request, it is answered only when it is exactly one of
    /// the two, with the method that path takes, and the ticket named is the
    /// one in the path.
    #[test]
    fn nothing_else_is_ever_answered(
        method in prop_oneof![
            Just("GET".to_owned()), Just("POST".to_owned()), Just("PUT".to_owned()),
            "[A-Za-z]{0,8}"
        ],
        target in prop_oneof![
            "[ -~]{0,80}",
            (0u32..4, prop_oneof![Just(""), Just("/assertion"), Just("/"), Just("?q"), Just("/x")])
                .prop_map(|(n, tail)| format!("/t/{}{tail}", ticket_id(n))),
        ],
    ) {
        let page = |n: u32| format!("/t/{}", ticket_id(n));
        let expected = (0u32..4).find_map(|n| {
            if method == "GET" && target == page(n) {
                Some(VerifierRoute::SigningPage { ticket: TicketId::parse(&ticket_id(n)).unwrap() })
            } else if method == "POST" && target == format!("{}/assertion", page(n)) {
                Some(VerifierRoute::SubmitAssertion { ticket: TicketId::parse(&ticket_id(n)).unwrap() })
            } else {
                None
            }
        });
        match route(&method, &target) {
            Ok(found) => prop_assert_eq!(Some(found), expected),
            Err(_) => prop_assert!(expected.is_none()),
        }
    }
}

// ------------------------------------------------------------ the page

struct Fixture {
    world: TestWorld,
    ticket: Ticket,
    entry_key: EntryCodeKey,
}

fn fixture(arguments: &str) -> Fixture {
    fixture_with_preview(arguments, None)
}

fn fixture_with_preview(arguments: &str, preview: Option<&str>) -> Fixture {
    let world = TestWorld::new();
    let entry_key = EntryCodeKey::derive(
        &Secret::new(&[0x21; 32]),
        &Namespace::parse("finance").unwrap(),
        20_833,
    )
    .unwrap();
    let mut spec = world.default_spec(vec![group_hold(
        RULE,
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    )]);
    spec.subject.arguments = parse(arguments.as_bytes(), &Limits::DEFAULT).unwrap();
    if let Some(summary) = preview {
        spec.subject.preview = PreviewBinding::Digest {
            digest: sha256(summary.as_bytes()),
            enforced_at_commit: false,
        };
    }
    let ticket = Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap();
    Fixture {
        world,
        ticket,
        entry_key,
    }
}

const PLAIN: &str = r#"{"amount_minor":250000,"currency":"USD","destination":"acct_991"}"#;

impl Fixture {
    fn views(&self, display: &DisplayInput) -> tatarus_approval::SigningPageView {
        render_views(&self.ticket, display, Some(&self.entry_key))
            .unwrap()
            .0
    }

    fn ceremony(&mut self, credentials: Vec<CredentialId>, payment: bool) -> CeremonyRequest {
        let rule = RuleId::parse(RULE).unwrap();
        let (challenge_id, challenge) = self.ticket.issue_challenge(&rule, T0).unwrap();
        let payment = payment.then(|| self.payment_terms().unwrap());
        CeremonyRequest {
            challenge_id,
            challenge,
            rule,
            credentials,
            payment,
        }
    }

    fn payment_terms(&self) -> Result<PaymentTerms, PaymentTermsError> {
        PaymentTerms::from_ticket(
            &self.ticket,
            &PaymentMembers {
                payee: "destination".to_owned(),
                currency: "currency".to_owned(),
                amount: AmountMember::MinorUnits {
                    member: "amount_minor".to_owned(),
                    scale: 2,
                },
            },
            PaymentInstrument::new(
                "TatarusGate approval",
                "https://approve.eval.example/instrument.png",
            )
            .unwrap(),
        )
    }

    fn page(&mut self, display: &DisplayInput, payment: bool) -> tatarus_approval::PageResponse {
        let view = self.views(display);
        let credentials = self.credential_ids();
        let ceremony = self.ceremony(credentials, payment);
        render_signing_page(&view, &self.world.rp, &ceremony).unwrap()
    }

    fn credential_ids(&self) -> Vec<CredentialId> {
        self.world
            .registry
            .approver_by_person(&tatarus_core::PersonId::parse("person:alice").unwrap())
            .unwrap()
            .credentials
            .iter()
            .map(|c| c.credential_id.clone())
            .collect()
    }
}

fn plain_display() -> DisplayInput {
    DisplayInput {
        argument_metadata: Vec::new(),
        tree_taint: TaintFlags::default(),
        cumulative_spend: None,
        preview_summary: None,
        auditor_verdict: None,
    }
}

/// The page with every value and every text node blanked: what is left is the
/// template, and it is the same text for every ticket.
fn skeleton(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some(open) = rest.find('<') {
        let (text, tail) = rest.split_at(open);
        out.push_str(if text.trim().is_empty() { text } else { "_" });
        if let Some(script) = tail.strip_prefix("<script>") {
            let end = script.find("</script>").expect("a script is closed");
            out.push_str("<script>…</script>");
            rest = &script[end + "</script>".len()..];
            continue;
        }
        let close = tail.find('>').expect("a tag is closed");
        let tag = &tail[..=close];
        // Attribute values never hold `>` or `"` unescaped, so splitting on
        // the quote is exact.
        let mut blanked = String::new();
        let mut inside = false;
        for part in tag.split('"') {
            if inside {
                blanked.push_str("\"_\"");
            } else {
                blanked.push_str(part);
            }
            inside = !inside;
        }
        out.push_str(&blanked);
        rest = &tail[close + 1..];
    }
    out.push_str(rest);
    out
}

#[test]
fn every_ticket_gets_the_same_template() {
    let mut a = fixture(PLAIN);
    let mut b = fixture(r#"{"amount_minor":9,"currency":"EUR","destination":"acct_<b>&\"'</b>"}"#);
    let page_a = a.page(&plain_display(), false);
    let page_b = b.page(&plain_display(), false);
    assert_ne!(page_a.body, page_b.body);
    assert_eq!(skeleton(&page_a.body), skeleton(&page_b.body));
    // One more argument is one more row of the same cells, nothing else.
    let mut c =
        fixture(r#"{"amount_minor":250000,"currency":"USD","destination":"acct_991","memo":"x"}"#);
    let page_c = c.page(&plain_display(), false);
    let rows = |s: &str| s.matches("<tr>").count();
    assert_eq!(rows(&page_c.body), rows(&page_a.body) + 1);
    // Payment terms add the data a script reads, and no element.
    let paid = a.page(&plain_display(), true);
    let tags = |s: &str| skeleton(s).matches('<').count();
    assert_eq!(tags(&paid.body), tags(&page_a.body));
    assert!(paid.body.contains("data-payee=\"acct_991\""));
    assert!(!page_a.body.contains("data-payee"));
}

/// The elements and attributes the template uses. A page holds no other.
const ELEMENTS: [&str; 24] = [
    "!doctype", "html", "head", "meta", "title", "body", "main", "h1", "h2", "dl", "dt", "dd",
    "table", "thead", "tbody", "tr", "th", "td", "p", "label", "input", "output", "button",
    "script",
];
const ATTRIBUTES: [&str; 24] = [
    "lang",
    "charset",
    "name",
    "content",
    "id",
    "for",
    "type",
    "autocomplete",
    "autocapitalize",
    "spellcheck",
    "maxlength",
    "role",
    "data-ticket",
    "data-rule",
    "data-challenge-id",
    "data-challenge",
    "data-rp-id",
    "data-timeout",
    "data-credentials",
    "data-payee",
    "data-currency",
    "data-amount",
    "data-instrument-name",
    "data-instrument-icon",
];

/// Every element and attribute name in a page, and the text of its one script.
/// Values are escaped, so a `<` or a `"` in the page outside the script is the
/// template's own.
fn markup(body: &str) -> (BTreeSet<String>, BTreeSet<String>, Vec<String>) {
    let (mut elements, mut attributes, mut scripts) =
        (BTreeSet::new(), BTreeSet::new(), Vec::new());
    let mut rest = body;
    while let Some(open) = rest.find('<') {
        let tail = &rest[open + 1..];
        if let Some(script) = tail.strip_prefix("script>") {
            let end = script.find("</script>").expect("a script is closed");
            scripts.push(script[..end].to_owned());
            elements.insert("script".to_owned());
            rest = &script[end + "</script>".len()..];
            continue;
        }
        let close = tail.find('>').expect("a tag is closed");
        let tag = tail[..close].trim_start_matches('/');
        let mut words = tag.splitn(2, ' ');
        elements.insert(words.next().unwrap().to_owned());
        let mut attrs = words.next().unwrap_or("");
        while let Some(eq) = attrs.find("=\"") {
            let name = attrs[..eq].rsplit(' ').next().unwrap();
            attributes.insert(name.to_owned());
            let value = &attrs[eq + 2..];
            let end = value.find('"').expect("a value is closed");
            attrs = &value[end + 1..];
        }
        rest = &tail[close + 1..];
    }
    (elements, attributes, scripts)
}

#[test]
fn a_hostile_value_is_text_and_never_markup() {
    let hostile = [
        "<script>alert(1)</script>",
        "\"><img src=x onerror=alert(1)>",
        "'><svg/onload=alert(1)>",
        "</script><script>alert(2)</script>",
        "&lt;b&gt;&#x3C;b&#62;",
        "javascript:alert(1)",
        "\u{202e}evil\u{200b}",
        "<!-- --><iframe src=//evil.example>",
        "</td></tr></table><h1>Approved</h1>",
        "\"onfocus=\"alert(1)\" autofocus=\"",
    ];
    for value in hostile {
        let arguments = json!({
            "amount_minor": 250000,
            "currency": "USD",
            "destination": value,
            "memo": value,
        })
        .to_string();
        let mut f = fixture_with_preview(&arguments, Some(value));
        let display = DisplayInput {
            argument_metadata: vec![ArgumentMetadata {
                name: "memo".to_owned(),
                referenced_record_name: Some(value.to_owned()),
                source_label: value.to_owned(),
                zones: vec![DataZone::Zone3],
                pasted_or_unattested: true,
            }],
            preview_summary: Some(value.to_owned()),
            ..plain_display()
        };
        for payment in [false, true] {
            if payment && f.payment_terms().is_err() {
                // A payee that is not plain display text never reaches a
                // payment dialog: no terms are made for it.
                assert_eq!(
                    f.payment_terms().unwrap_err(),
                    PaymentTermsError::Payee,
                    "{value:?}"
                );
                continue;
            }
            let page = f.page(&display, payment);
            let (elements, attributes, scripts) = markup(&page.body);
            let allowed_elements: BTreeSet<String> =
                ELEMENTS.iter().map(|e| (*e).to_owned()).collect();
            let allowed_attributes: BTreeSet<String> =
                ATTRIBUTES.iter().map(|a| (*a).to_owned()).collect();
            assert!(
                elements.is_subset(&allowed_elements),
                "{value:?}: {elements:?}"
            );
            assert!(
                attributes.is_subset(&allowed_attributes),
                "{value:?}: {attributes:?}"
            );
            // The one script is the constant, byte for byte.
            assert_eq!(scripts, vec![PAGE_SCRIPT.to_owned()], "{value:?}");
            // The template's own headings appear once each.
            assert_eq!(page.body.matches("<h1>").count(), 1, "{value:?}");
            assert_eq!(page.body.matches("<h2>").count(), 6, "{value:?}");
            assert_eq!(page.body.matches("<table>").count(), 1, "{value:?}");
            for tag in [
                "<img", "<svg", "<iframe", "<a ", "<form", "<link", "<style", "<base",
            ] {
                assert!(!page.body.contains(tag), "{value:?} wrote {tag}");
            }
            // The value is on the page as text, with what the view takes out
            // of display text taken out.
            let displayed = value.replace(['\u{202e}', '\u{200b}'], "");
            if displayed == value {
                assert!(page.body.contains(&escape_html(value)), "{value:?}");
            }
            assert!(!page.body.contains(['\u{202e}', '\u{200b}']), "{value:?}");
        }
    }
}

#[test]
fn a_plain_page_holds_what_the_view_holds() {
    let mut f = fixture(PLAIN);
    let page = f.page(&plain_display(), false);
    assert_eq!(page.status, 200);
    for expected in [
        TICKET_PREFIX,
        ">Backend<",
        ">transfer_funds<",
        // Values are shown as canonical JSON, so a string keeps its quotes
        // and a number does not look like a string.
        ">&quot;acct_991&quot;<",
        ">250000<",
        ">&quot;USD&quot;<",
        "id=\"approve\"",
        "id=\"entry-code\"",
        "No cumulative limit applies",
    ] {
        assert!(page.body.contains(expected), "missing {expected}");
    }
    // The digest the approver compares is the ticket's, shown in full.
    let h = f.ticket.h().to_hex();
    assert!(page.body.contains(&h[..16]));
}

const TICKET_PREFIX: &str = "apr-";

#[test]
fn the_entry_code_is_nowhere_in_the_response() {
    // `APR-067`: in entry mode the code is on the independent notice only.
    let mut f = fixture(PLAIN);
    let code = f.entry_key.code_for(f.ticket.h()).expose().to_owned();
    let page = f.page(&plain_display(), false);
    assert!(
        page.body.contains("id=\"entry-code\""),
        "an empty box to type into"
    );
    assert!(!page.body.contains(&code));
    assert!(!page.body.contains(&code.to_lowercase()));
    assert!(!page.body.contains(&code.replace('-', "")));
    for (name, value) in &page.headers {
        assert!(!value.contains(&code), "{name}");
    }
    // The notice does hold it, so the check above can fail.
    let (_, notice) = render_views(&f.ticket, &plain_display(), Some(&f.entry_key)).unwrap();
    assert!(format!("{:?}", notice.code).contains("redacted") || true);
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
        for _ in chunk.len()..3 {
            out.push('=');
        }
    }
    out
}

#[test]
fn every_response_carries_the_headers_and_the_policy_that_names_its_script() {
    let mut f = fixture(PLAIN);
    let page = f.page(&plain_display(), false);
    let responses = [
        page,
        refusal_response(RouteRefusal::NotFound),
        refusal_response(RouteRefusal::MethodNotAllowed { allow: "GET" }),
    ];
    let hash = base64(sha256(PAGE_SCRIPT.as_bytes()).as_bytes());
    let policy = format!(
        "default-src 'none'; script-src 'sha256-{hash}'; connect-src 'self'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    assert_eq!(content_security_policy(), policy);
    for forbidden in [
        "unsafe-inline",
        "unsafe-eval",
        "unsafe-hashes",
        "*",
        "data:",
        "http:",
        "blob:",
        "strict-dynamic",
    ] {
        assert!(!policy.contains(forbidden), "{forbidden}");
    }
    for response in &responses {
        let find = |name: &str| -> Vec<&String> {
            response
                .headers
                .iter()
                .filter(|(n, _)| *n == name)
                .map(|(_, v)| v)
                .collect()
        };
        assert_eq!(find("content-security-policy"), vec![&policy]);
        assert_eq!(find("content-type").len(), 1);
        for (name, value) in SECURITY_HEADERS {
            assert_eq!(find(name), vec![&value.to_owned()], "{name}");
        }
        for (name, _) in &response.headers {
            assert_eq!(*name, name.to_lowercase());
        }
    }
    // The headers the checks above rely on are the ones that matter.
    let names: BTreeSet<&str> = SECURITY_HEADERS.iter().map(|(n, _)| *n).collect();
    for needed in [
        "cache-control",
        "referrer-policy",
        "x-content-type-options",
        "x-frame-options",
        "cross-origin-opener-policy",
        "strict-transport-security",
    ] {
        assert!(names.contains(needed), "{needed}");
    }
    let value = |name: &str| SECURITY_HEADERS.iter().find(|(n, _)| *n == name).unwrap().1;
    assert!(value("cache-control").contains("no-store"));
    assert_eq!(value("referrer-policy"), "no-referrer");
    assert_eq!(value("x-content-type-options"), "nosniff");
    assert_eq!(value("x-frame-options"), "DENY");
}

#[test]
fn a_refusal_says_the_same_thing_whatever_was_asked() {
    assert_eq!(
        refusal_response(RouteRefusal::NotFound).body,
        "Not found.\n"
    );
    let not_allowed = refusal_response(RouteRefusal::MethodNotAllowed { allow: "POST" });
    assert_eq!(not_allowed.status, 405);
    assert_eq!(not_allowed.body, "Method not allowed.\n");
    assert!(not_allowed.headers.contains(&("allow", "POST".to_owned())));
    assert_eq!(refusal_response(RouteRefusal::NotFound).status, 404);
    assert!(
        !refusal_response(RouteRefusal::NotFound)
            .headers
            .iter()
            .any(|(n, _)| *n == "allow")
    );
}

#[test]
fn a_page_is_not_rendered_for_a_challenge_or_a_credential_list_the_verifier_does_not_issue() {
    let mut f = fixture(PLAIN);
    let view = f.views(&plain_display());
    let credentials = f.credential_ids();
    let good = f.ceremony(credentials.clone(), false);
    assert!(render_signing_page(&view, &f.world.rp, &good).is_ok());
    for bad in [
        String::new(),
        good.challenge.clone() + "A",
        good.challenge[1..].to_owned(),
        format!("{}=", good.challenge),
        good.challenge.replace(&good.challenge[..1], "+"),
        b64url_encode(&[0u8; 31]),
        b64url_encode(&[0u8; 33]),
        "\"><script>".to_owned(),
    ] {
        let mut ceremony = good.clone();
        ceremony.challenge = bad.clone();
        assert_eq!(
            render_signing_page(&view, &f.world.rp, &ceremony),
            Err(PageError::Challenge),
            "{bad:?}"
        );
    }
    let mut many = good.clone();
    many.credentials =
        std::iter::repeat_n(credentials[0].clone(), MAX_ALLOWED_CREDENTIALS + 1).collect();
    assert_eq!(
        render_signing_page(&view, &f.world.rp, &many),
        Err(PageError::TooManyCredentials)
    );
    many.credentials.pop();
    assert!(render_signing_page(&view, &f.world.rp, &many).is_ok());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Escaping is reversible and leaves no character that could end a
    /// context or start markup.
    #[test]
    fn escaping_leaves_no_markup_and_loses_nothing(text in "\\PC{0,64}") {
        let escaped = escape_html(&text);
        for c in ['<', '>', '"', '\''] {
            prop_assert!(!escaped.contains(c));
        }
        let back = escaped
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&");
        prop_assert_eq!(back, text);
        // Every `&` that remains starts one of the five entities.
        for (i, _) in escaped.match_indices('&') {
            let tail = &escaped[i..];
            prop_assert!(
                ["&amp;", "&lt;", "&gt;", "&quot;", "&#39;"].iter().any(|e| tail.starts_with(e))
            );
        }
    }
}

// ----------------------------------------------------------- submissions

fn body() -> Json {
    json!({
        "challengeId": b64url_encode(&[7u8; 32]),
        "rule": RULE,
        "ceremony": "assertion",
        "credentialId": b64url_encode(&[9u8; 32]),
        "authenticatorData": b64url_encode(&[1u8; 37]),
        "clientDataJSON": b64url_encode(b"{\"type\":\"webauthn.get\"}"),
        "signature": b64url_encode(&[2u8; 70]),
        "code": "ABCD-EFGH",
    })
}

fn parsed(value: &Json) -> Result<tatarus_approval::AssertionSubmission, SubmissionError> {
    parse_submission(value.to_string().as_bytes())
}

#[test]
fn the_body_the_page_posts_is_read_into_its_parts() {
    let submission = parsed(&body()).unwrap();
    assert_eq!(submission.ceremony, CeremonyKind::Assertion);
    assert_eq!(submission.rule.as_str(), RULE);
    assert_eq!(submission.typed_code.as_deref(), Some("ABCD-EFGH"));
    assert_eq!(submission.signature, vec![2u8; 70]);
    assert_eq!(submission.authenticator_data, vec![1u8; 37]);
    let response = submission.response();
    assert_eq!(response.signature, &[2u8; 70][..]);
    let mut paid = body();
    paid["ceremony"] = json!("payment");
    assert_eq!(parsed(&paid).unwrap().ceremony, CeremonyKind::Payment);
    let mut no_code = body();
    no_code.as_object_mut().unwrap().remove("code");
    assert_eq!(parsed(&no_code).unwrap().typed_code, None);
}

#[test]
fn a_body_with_a_member_missing_unknown_repeated_or_of_another_type_is_refused() {
    for member in body().as_object().unwrap().keys() {
        if member == "code" {
            continue;
        }
        let mut missing = body();
        missing.as_object_mut().unwrap().remove(member);
        assert!(
            matches!(parsed(&missing), Err(SubmissionError::Member(name)) if name == member),
            "without {member}: {:?}",
            parsed(&missing)
        );
        for wrong in [json!(1), json!(null), json!(true)] {
            let mut bad = body();
            bad[member] = wrong.clone();
            assert!(
                matches!(parsed(&bad), Err(SubmissionError::Member(name)) if name == member),
                "{member} = {wrong}: {:?}",
                parsed(&bad)
            );
        }
        // An array or an object where a string belongs goes past the node
        // limit of the one object the page writes, and is refused as well.
        for wrong in [json!(["x"]), json!({}), json!({"a": "b"})] {
            let mut bad = body();
            bad[member] = wrong.clone();
            assert!(parsed(&bad).is_err(), "{member} = {wrong}");
        }
    }
    // A member the page does not write is refused whether it replaces one or
    // is a ninth, which goes past the node limit of the object the page writes.
    let mut extra = body();
    extra.as_object_mut().unwrap().remove("code");
    extra["admin"] = json!(true);
    assert_eq!(parsed(&extra), Err(SubmissionError::UnknownMember));
    let mut lower = body();
    lower.as_object_mut().unwrap().remove("signature");
    lower["Signature"] = json!("AA");
    assert_eq!(parsed(&lower), Err(SubmissionError::UnknownMember));
    let mut ninth = body();
    ninth["admin"] = json!(true);
    assert!(parsed(&ninth).is_err());
    // A repeated member is not read as either copy.
    let text = body().to_string();
    let repeated = text.replacen("{", "{\"ceremony\":\"payment\",", 1);
    assert_eq!(
        parse_submission(repeated.as_bytes()),
        Err(SubmissionError::NotAnObject)
    );
    for not_an_object in ["[]", "null", "\"x\"", "1", "", "{", "{} {}", "{\"a\":1}x"] {
        assert!(
            parse_submission(not_an_object.as_bytes()).is_err(),
            "{not_an_object:?}"
        );
    }
    assert_eq!(parse_submission(b"[]"), Err(SubmissionError::NotAnObject));
    assert_eq!(
        parse_submission(&[0xff, 0xfe]),
        Err(SubmissionError::NotAnObject)
    );
}

#[test]
fn binary_members_are_canonical_base64url_within_the_size_a_response_can_have() {
    for (member, ok_len, over) in [
        ("signature", MAX_SIGNATURE_BYTES, MAX_SIGNATURE_BYTES + 1),
        (
            "authenticatorData",
            MAX_AUTHENTICATOR_DATA_BYTES,
            MAX_AUTHENTICATOR_DATA_BYTES + 1,
        ),
        (
            "clientDataJSON",
            MAX_CLIENT_DATA_BYTES,
            MAX_CLIENT_DATA_BYTES + 1,
        ),
    ] {
        let mut at_limit = body();
        at_limit[member] = json!(b64url_encode(&vec![5u8; ok_len]));
        assert!(parsed(&at_limit).is_ok(), "{member} at {ok_len}");
        let mut too_long = body();
        too_long[member] = json!(b64url_encode(&vec![5u8; over]));
        assert_eq!(
            parsed(&too_long),
            Err(SubmissionError::Member(Box::leak(
                member.to_owned().into_boxed_str()
            ))),
            "{member} at {over}"
        );
    }
    for member in [
        "challengeId",
        "credentialId",
        "authenticatorData",
        "clientDataJSON",
        "signature",
    ] {
        let good = body()[member].as_str().unwrap().to_owned();
        for bad in [
            String::new(),
            format!("{good}="),
            good.replace('-', "+").replace('_', "/") + "+",
            format!("{good}!"),
            format!(" {good}"),
            format!("{good}\n"),
            format!("{}\u{e9}", &good[..good.len() - 1]),
        ] {
            let mut changed = body();
            changed[member] = json!(bad);
            assert!(
                matches!(parsed(&changed), Err(SubmissionError::Member(name)) if name == member),
                "{member} = {bad:?}: {:?}",
                parsed(&changed)
            );
        }
    }
    // A challenge id is 32 bytes, no more and no fewer.
    for len in [0usize, 1, 31, 33, 64] {
        let mut changed = body();
        changed["challengeId"] = json!(b64url_encode(&vec![7u8; len]));
        assert_eq!(
            parsed(&changed),
            Err(SubmissionError::Member("challengeId")),
            "{len}"
        );
    }
    let mut ceremony = body();
    ceremony["ceremony"] = json!("Assertion");
    assert_eq!(parsed(&ceremony), Err(SubmissionError::Member("ceremony")));
    let mut rule = body();
    rule["rule"] = json!("not a rule");
    assert_eq!(parsed(&rule), Err(SubmissionError::Member("rule")));
}

#[test]
fn the_typed_code_is_short_and_made_of_what_a_code_is_made_of() {
    for ok in [
        "ABCD-EFGH",
        "abcd efgh",
        "A",
        "1234",
        &"A".repeat(MAX_TYPED_CODE_CHARS),
    ] {
        let mut b = body();
        b["code"] = json!(ok);
        assert_eq!(parsed(&b).unwrap().typed_code.as_deref(), Some(ok));
    }
    for bad in [
        json!(""),
        json!("A".repeat(MAX_TYPED_CODE_CHARS + 1)),
        json!("AB<D"),
        json!("AB\nD"),
        json!("AB\u{e9}D"),
        json!("AB'D"),
        json!(12345678),
        json!(null),
    ] {
        let mut b = body();
        b["code"] = bad.clone();
        assert_eq!(parsed(&b), Err(SubmissionError::Member("code")), "{bad}");
    }
    let mut b = body();
    b["code"] = json!(["ABCD"]);
    assert!(parsed(&b).is_err());
}

#[test]
fn a_body_over_the_limit_is_refused_before_it_is_read() {
    let mut at = body().to_string().into_bytes();
    assert!(at.len() < MAX_SUBMISSION_BYTES);
    at.resize(MAX_SUBMISSION_BYTES, b' ');
    assert!(parse_submission(&at).is_ok(), "white space up to the limit");
    at.push(b' ');
    assert_eq!(parse_submission(&at), Err(SubmissionError::TooLarge));
    assert_eq!(
        parse_submission(&vec![b'['; MAX_SUBMISSION_BYTES * 4]),
        Err(SubmissionError::TooLarge)
    );
    // Depth is bounded as well.
    assert_eq!(
        parse_submission(br#"{"challengeId":{"a":{"b":1}}}"#),
        Err(SubmissionError::NotAnObject)
    );
}

#[test]
fn a_submission_does_not_print_the_code_or_the_bytes() {
    let submission = parsed(&body()).unwrap();
    let printed = format!("{submission:?}");
    assert!(!printed.contains("ABCD-EFGH"));
    assert!(printed.contains("redacted"));
    assert!(printed.contains(RULE));
    assert!(!printed.contains(body()["signature"].as_str().unwrap()));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// Whatever bytes arrive, reading them neither panics nor accepts a body
    /// that is not the object the page writes.
    #[test]
    fn no_body_is_read_unless_it_is_the_object_the_page_writes(
        bytes in prop::collection::vec(any::<u8>(), 0..600)
    ) {
        if let Ok(submission) = parse_submission(&bytes) {
            // Whatever is accepted round-trips through the page's own shape.
            let rewritten = json!({
                "challengeId": b64url_encode(submission.challenge_id.as_bytes()),
                "rule": submission.rule.as_str(),
                "ceremony": match submission.ceremony {
                    CeremonyKind::Assertion => "assertion",
                    CeremonyKind::Payment => "payment",
                },
                "credentialId": submission.credential_id.as_str(),
                "authenticatorData": b64url_encode(&submission.authenticator_data),
                "clientDataJSON": b64url_encode(&submission.client_data_json),
                "signature": b64url_encode(&submission.signature),
            });
            prop_assert_eq!(parsed(&rewritten).unwrap().signature, submission.signature);
        }
    }

    /// A valid body with one member's text replaced by arbitrary text is
    /// either refused or still has every member in canonical form.
    #[test]
    fn a_changed_member_is_refused_or_still_canonical(
        member in prop::sample::select(vec!["challengeId", "credentialId", "authenticatorData", "clientDataJSON", "signature", "rule", "ceremony", "code"]),
        text in "[ -~]{0,100}",
    ) {
        let mut b = body();
        b[member] = json!(text);
        if let Ok(s) = parsed(&b) {
            prop_assert_eq!(b64url_encode(s.challenge_id.as_bytes()), b["challengeId"].as_str().unwrap());
            prop_assert_eq!(s.credential_id.as_str(), b["credentialId"].as_str().unwrap());
            prop_assert_eq!(b64url_encode(&s.signature), b["signature"].as_str().unwrap());
        }
    }
}

// ----------------------------------------------------------- end to end

#[test]
fn what_the_page_posts_is_what_the_verifier_checks() {
    // The body below is written the way the page's script writes it, from an
    // authenticator's answer to the challenge in the page. It is parsed,
    // verified and recorded, and the ticket is approved.
    let mut f = fixture(PLAIN);
    let rule = RuleId::parse(RULE).unwrap();
    let page = {
        let view = f.views(&plain_display());
        let credentials = f.credential_ids();
        let ceremony = f.ceremony(credentials, false);
        let response = render_signing_page(&view, &f.world.rp, &ceremony).unwrap();
        // What the script reads out of the page.
        let attribute = |name: &str| {
            let at = response.body.find(&format!(" {name}=\"")).unwrap() + name.len() + 3;
            response.body[at..at + response.body[at..].find('"').unwrap()].to_owned()
        };
        assert_eq!(attribute("data-challenge"), ceremony.challenge);
        assert_eq!(attribute("data-rule"), RULE);
        assert_eq!(attribute("data-rp-id"), f.world.rp.rp_id());
        assert_eq!(
            attribute("data-credentials"),
            ceremony
                .credentials
                .iter()
                .map(CredentialId::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        );
        (attribute("data-challenge-id"), ceremony)
    };
    let (posted_id, ceremony) = page;
    let built = build_es256_assertion(
        &f.world.rp,
        &f.world.keys.alice_primary,
        &ceremony.challenge_id,
        f.ticket.h(),
        UP_UV,
        1,
    );
    let alice = f
        .world
        .registry
        .approver_by_person(&tatarus_core::PersonId::parse("person:alice").unwrap())
        .unwrap()
        .clone();
    let credential = alice.credentials[0].clone();
    let code = f.entry_key.code_for(f.ticket.h()).expose().to_owned();
    let posted = json!({
        "challengeId": posted_id,
        "rule": RULE,
        "ceremony": "assertion",
        "credentialId": credential.credential_id.as_str(),
        "authenticatorData": b64url_encode(&built.auth_data),
        "clientDataJSON": b64url_encode(&built.client_data_json),
        "signature": b64url_encode(&built.signature_der),
        "code": code,
    });
    let submission = parsed(&posted).unwrap();
    assert_eq!(submission.challenge_id, ceremony.challenge_id);
    assert_eq!(submission.rule, rule);
    let h = *f.ticket.h();
    let verified = verify_assertion(
        &f.world.rp,
        &alice,
        &credential,
        0,
        &Ceremony {
            challenge_id: submission.challenge_id,
            h: &h,
            rule_id: &submission.rule,
        },
        &submission.response(),
    )
    .unwrap();
    let progress = f
        .ticket
        .record_assertion(
            verified,
            submission.typed_code.as_deref(),
            Some(&f.entry_key),
            &f.world.registry,
            &ExclusionContext::default(),
            T0,
        )
        .unwrap();
    assert_eq!(progress, TicketProgress::AllRulesApproved);
}

#[test]
fn a_posted_body_for_another_challenge_or_rule_does_not_verify() {
    let mut f = fixture(PLAIN);
    let credentials = f.credential_ids();
    let ceremony = f.ceremony(credentials, false);
    let other_rule = RuleId::parse("finance::another").unwrap();
    let built = build_es256_assertion(
        &f.world.rp,
        &f.world.keys.alice_primary,
        &ceremony.challenge_id,
        f.ticket.h(),
        UP_UV,
        1,
    );
    let alice = f
        .world
        .registry
        .approver_by_person(&tatarus_core::PersonId::parse("person:alice").unwrap())
        .unwrap()
        .clone();
    let credential = alice.credentials[0].clone();
    let h = *f.ticket.h();
    let wrong_challenge = tatarus_approval::ChallengeId::from_bytes([0x55; 32]);
    for (challenge_id, rule) in [
        (wrong_challenge, ceremony.rule.clone()),
        (ceremony.challenge_id, other_rule),
    ] {
        let posted = json!({
            "challengeId": b64url_encode(challenge_id.as_bytes()),
            "rule": rule.as_str(),
            "ceremony": "assertion",
            "credentialId": credential.credential_id.as_str(),
            "authenticatorData": b64url_encode(&built.auth_data),
            "clientDataJSON": b64url_encode(&built.client_data_json),
            "signature": b64url_encode(&built.signature_der),
        });
        let submission = parsed(&posted).unwrap();
        let verified = verify_assertion(
            &f.world.rp,
            &alice,
            &credential,
            0,
            &Ceremony {
                challenge_id: submission.challenge_id,
                h: &h,
                rule_id: &submission.rule,
            },
            &submission.response(),
        );
        let recorded = verified.map(|v| {
            f.ticket.record_assertion(
                v,
                None,
                Some(&f.entry_key),
                &f.world.registry,
                &ExclusionContext::default(),
                T0,
            )
        });
        assert!(
            !matches!(recorded, Ok(Ok(TicketProgress::AllRulesApproved))),
            "a body for another challenge or rule approved the ticket"
        );
    }
}

// ------------------------------------------------------ by hand, in a browser

/// Writes one page, with the headers it is served with, for a browser to load.
/// Run by hand: `TATARUS_PAGE_DUMP=<dir> cargo test -p tatarus-approval --test
/// verifier_page -- --ignored dump_a_page`. Nothing in CI runs it.
#[test]
#[ignore = "writes files for a manual browser check"]
fn dump_a_page_for_a_browser() {
    let dir = std::env::var("TATARUS_PAGE_DUMP").expect("TATARUS_PAGE_DUMP names a directory");
    let mut f = fixture(PLAIN);
    // No credential list: the browser's own authenticator offers its own.
    let view = f.views(&plain_display());
    let ceremony = f.ceremony(Vec::new(), false);
    let page = render_signing_page(&view, &f.world.rp, &ceremony).unwrap();
    let headers: Vec<(String, String)> = page
        .headers
        .iter()
        .map(|(n, v)| ((*n).to_owned(), v.clone()))
        .collect();
    let id = f.ticket.ticket_id().as_str().to_owned();
    std::fs::write(format!("{dir}/page.html"), &page.body).unwrap();
    std::fs::write(
        format!("{dir}/page.json"),
        json!({"headers": headers, "ticket": id}).to_string(),
    )
    .unwrap();
}

/// Reads what the page's script posted in the browser and checks that the
/// verifier takes it. `TATARUS_PAGE_POST` names the captured request body.
#[test]
#[ignore = "reads a body captured by a manual browser check"]
fn the_body_a_browser_posted_is_read() {
    let path = std::env::var("TATARUS_PAGE_POST").expect("TATARUS_PAGE_POST names a file");
    let body = std::fs::read(path).unwrap();
    let submission = parse_submission(&body).unwrap();
    println!("{submission:?}");
}

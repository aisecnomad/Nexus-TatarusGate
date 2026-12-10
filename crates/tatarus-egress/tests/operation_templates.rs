//! Operation templates (`SBX-055..060`): a credential enters only the
//! request the decision covered, once for each handle, and a template
//! reserves its operation for its own tool.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::time::Duration;

use proptest::prelude::*;
use serde_json::json;
use tatarus_canon::{Limits, Value};
use tatarus_core::{Sha256Digest, SpiffeId, ToolName, UnixMillis};
use tatarus_egress::template::{
    MAX_FREE_HEADER_LEN, MAX_HANDLE_LIFE, MAX_TEMPLATES, MAX_TEXT_LEN, MAX_TRACKED_HANDLES,
    MAX_USES_CEILING,
};
use tatarus_egress::{
    CoverError, DecidedArguments, HandleUses, MatchedRequest, Method, Mismatch, NotCanonical,
    OperationTemplate, OutboundRequest, PinnedOrigin, PresentedHandle, ReservationFinding,
    TemplateDecision, TemplateError, TemplateRefusal, TemplateSet, TemplateSetError,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const BANK: &str = "https://api.bank.example";
const PAY: &str = "bank.pay";
const BALANCE: &str = "bank.balance";
const PAY_PATH: &str = "/v1/accounts/acct_1/payments";
const PAY_BODY: &str = r#"{"amount":10,"to":"X","currency":"USD"}"#;
const PAY_DECIDED: &str = r#"{"from":"acct_1","amount":10,"to":"X"}"#;

fn tool(name: &str) -> ToolName {
    ToolName::parse(name).unwrap()
}

fn origin(raw: &str) -> PinnedOrigin {
    PinnedOrigin::parse(raw).unwrap()
}

fn server() -> SpiffeId {
    SpiffeId::parse("spiffe://prod.example.org/ns/sandbox/sa/bank-mcp").unwrap()
}

fn template(spec: serde_json::Value) -> OperationTemplate {
    serde_json::from_value(spec).unwrap()
}

fn refused(spec: serde_json::Value) -> String {
    serde_json::from_value::<OperationTemplate>(spec)
        .unwrap_err()
        .to_string()
}

/// A payment of a decided amount from a decided account to a decided payee,
/// in a fixed currency.
fn pay_spec() -> serde_json::Value {
    json!({
        "tool": PAY,
        "method": "POST",
        "host": BANK,
        "path": "/v1/accounts/{from}/payments",
        "body": {"json": {"members": [
            {"at": "/amount", "argument": "amount"},
            {"at": "/to", "argument": "to"},
            {"at": "/currency", "literal": "USD"},
        ]}},
    })
}

fn pay_set() -> TemplateSet {
    TemplateSet::new([template(pay_spec())]).unwrap()
}

fn decided(json: &str) -> DecidedArguments {
    let value = tatarus_canon::parse(json.as_bytes(), &Limits::DEFAULT).unwrap();
    DecidedArguments::from_object(value.as_object().unwrap())
}

/// An outbound request, owned.
#[derive(Debug, Clone)]
struct Sent {
    method: String,
    origin: PinnedOrigin,
    target: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Sent {
    fn new(method: &str, target: &str) -> Self {
        Self {
            method: method.to_owned(),
            origin: origin(BANK),
            target: target.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn json(method: &str, target: &str, body: &str) -> Self {
        Self::new(method, target)
            .header("Content-Type", "application/json")
            .body(body)
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers
            .push((name.to_owned(), value.as_bytes().to_vec()));
        self
    }

    fn body(mut self, body: &str) -> Self {
        self.body = body.as_bytes().to_vec();
        self
    }

    fn to(mut self, raw: &str) -> Self {
        self.origin = origin(raw);
        self
    }
}

/// The payment the decision covered.
fn the_payment() -> Sent {
    Sent::json("POST", PAY_PATH, PAY_BODY)
}

/// One egress point: its templates, its table of spent handles and its
/// clock, and the template digest the handles it is shown carry.
struct Egress {
    set: TemplateSet,
    uses: HandleUses,
    now: UnixMillis,
    minted_under: Option<Sha256Digest>,
}

/// When the tables in these tests start counting: long enough before `T0`
/// that every handle the tests mint could not have been spent before.
fn table_start() -> UnixMillis {
    T0.minus(MAX_HANDLE_LIFE)
}

impl Egress {
    fn new(set: TemplateSet) -> Self {
        Self {
            set,
            uses: HandleUses::new(table_start()),
            now: T0,
            minted_under: None,
        }
    }

    /// Decides `sent` under a handle with this id, minted for `tool_name`,
    /// good for 30 seconds from the start.
    fn decide(
        &mut self,
        sent: &Sent,
        handle: Option<(&str, &str)>,
        decided: Option<&DecidedArguments>,
    ) -> TemplateDecision {
        self.decide_until(sent, handle, decided, T0.plus(Duration::from_secs(30)))
    }

    fn decide_until(
        &mut self,
        sent: &Sent,
        handle: Option<(&str, &str)>,
        decided: Option<&DecidedArguments>,
        expires_at: UnixMillis,
    ) -> TemplateDecision {
        let sender = server();
        let headers: Vec<(&str, &[u8])> = sent
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect();
        let request = OutboundRequest {
            sender: &sender,
            origin: &sent.origin,
            method: &sent.method,
            target: &sent.target,
            headers: &headers,
            body: &sent.body,
        };
        let minted_for = handle.map(|(_, name)| tool(name));
        let handle = handle
            .zip(minted_for.as_ref())
            .map(|((id, _), tool)| PresentedHandle {
                id,
                tool,
                expires_at,
                template: self.minted_under,
            });
        self.set
            .decide(&mut self.uses, self.now, &request, handle.as_ref(), decided)
    }

    /// Decides the request under a fresh handle of the payment tool with the
    /// decided values of the approved payment.
    fn pay(&mut self, sent: &Sent) -> TemplateDecision {
        let id = format!("h-{}", self.uses.len());
        self.decide(sent, Some((&id, PAY)), Some(&decided(PAY_DECIDED)))
    }
}

fn injected(decision: TemplateDecision) -> MatchedRequest {
    let TemplateDecision::Inject(request) = decision else {
        panic!("not injected: {decision:?}")
    };
    request
}

fn mismatch(decision: TemplateDecision) -> Mismatch {
    let TemplateDecision::Refuse(TemplateRefusal::Mismatch(mismatch)) = decision else {
        panic!("not a mismatch: {decision:?}")
    };
    mismatch
}

fn not_canonical(decision: TemplateDecision) -> NotCanonical {
    let TemplateDecision::Refuse(TemplateRefusal::NotCanonical { why, .. }) = decision else {
        panic!("not refused as not canonical: {decision:?}")
    };
    why
}

/// The finding a request that backends read in different ways carries.
fn unreadable_finding(decision: TemplateDecision) -> Option<ReservationFinding> {
    let TemplateDecision::Refuse(TemplateRefusal::NotCanonical { finding, .. }) = decision else {
        panic!("not refused as not canonical: {decision:?}")
    };
    finding.map(|finding| *finding)
}

fn finding(decision: TemplateDecision) -> ReservationFinding {
    let TemplateDecision::Refuse(TemplateRefusal::Reserved(finding)) = decision else {
        panic!("not refused as reserved: {decision:?}")
    };
    *finding
}

fn is_refused(decision: &TemplateDecision) -> bool {
    matches!(decision, TemplateDecision::Refuse(_))
}

// ---------------------------------------------------------------- SBX-056

#[test]
fn a_credential_enters_only_the_request_the_decision_covered() {
    // SBX-056: a payment of 10 to X is approved. Under that handle the
    // server sends the matching request, one with amount 1000, one to
    // account Y and one to another path on the same host.
    let mut egress = Egress::new(pay_set());
    let sent = injected(egress.pay(&the_payment()));
    assert_eq!(sent.tool, tool(PAY));
    assert_eq!(sent.method, Method::Post);
    assert_eq!(sent.origin, origin(BANK));
    assert_eq!(sent.target, PAY_PATH);
    assert_eq!(sent.use_number, 1);

    let body = |body: &str| Sent::json("POST", PAY_PATH, body);
    for (other, why) in [
        (
            body(r#"{"amount":1000,"to":"X","currency":"USD"}"#),
            Mismatch::BodyValue,
        ),
        (
            body(r#"{"amount":10,"to":"Y","currency":"USD"}"#),
            Mismatch::BodyValue,
        ),
        (
            body(r#"{"amount":10,"to":"X","currency":"BTC"}"#),
            Mismatch::BodyValue,
        ),
        (
            Sent::json("POST", "/v1/accounts/acct_1/refunds", PAY_BODY),
            Mismatch::Path,
        ),
        (
            Sent::json("POST", "/v1/accounts/acct_2/payments", PAY_BODY),
            Mismatch::Path,
        ),
        (Sent::json("PUT", PAY_PATH, PAY_BODY), Mismatch::Method),
        (
            the_payment().to("https://api.other.example"),
            Mismatch::Origin,
        ),
        (
            the_payment().to("https://api.bank.example:8443"),
            Mismatch::Origin,
        ),
    ] {
        assert_eq!(mismatch(egress.pay(&other)), why, "{other:?}");
    }
    // None of the refused requests spent a handle.
    assert_eq!(egress.uses.len(), 1);
}

#[test]
fn what_is_checked_is_what_is_sent() {
    // The server writes the body its own way and adds a header that would
    // move the payment to another account. The request to send is written
    // from what was checked: the canonical body and the listed headers.
    let mut spec = pay_spec();
    spec["headers"] = json!([{"name": "X-Account", "argument": "from"}]);
    spec["free_headers"] = json!(["Idempotency-Key"]);
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let request = Sent::new("POST", PAY_PATH)
        .header("content-type", "Application/JSON; charset=UTF-8")
        .header("x-account", "acct_1")
        .header("idempotency-key", "k-123")
        .header("x-on-behalf-of", "acct_evil")
        .header("user-agent", "bank-mcp/1.0")
        .body("{ \"to\" : \"\\u0058\",\n  \"currency\":\"USD\", \"amount\": 1e1 }");
    let sent = injected(egress.pay(&request));
    assert_eq!(sent.body, br#"{"amount":10,"currency":"USD","to":"X"}"#);
    assert_eq!(
        sent.headers,
        [
            ("content-type".to_owned(), b"application/json".to_vec()),
            ("x-account".to_owned(), b"acct_1".to_vec()),
            ("idempotency-key".to_owned(), b"k-123".to_vec()),
        ]
    );
    assert_eq!(sent.target, PAY_PATH);
}

#[test]
fn a_body_two_readers_could_read_two_ways_is_refused() {
    let mut egress = Egress::new(pay_set());
    let body = |body: &str| Sent::json("POST", PAY_PATH, body);
    for (other, why) in [
        // The approved amount first and another after it: which one the
        // backend takes depends on its parser.
        (
            r#"{"amount":10,"amount":1000,"to":"X","currency":"USD"}"#,
            Mismatch::BodyNotJson,
        ),
        (
            r#"{"amount":10,"\u0061mount":1000,"to":"X","currency":"USD"}"#,
            Mismatch::BodyNotJson,
        ),
        (
            "\u{feff}{\"amount\":10,\"to\":\"X\",\"currency\":\"USD\"}",
            Mismatch::BodyNotJson,
        ),
        (
            r#"{"amount":10,"to":"X","currency":"USD"}{"amount":1000}"#,
            Mismatch::BodyNotJson,
        ),
        (
            r#"{"amount":10,"to":"X","currency":"USD",}"#,
            Mismatch::BodyNotJson,
        ),
        ("", Mismatch::BodyNotJson),
        // A member the template does not list.
        (
            r#"{"amount":10,"to":"X","currency":"USD","fee":5}"#,
            Mismatch::BodyValue,
        ),
        (
            r#"{"amount":10,"to":"X","currency":"USD","Amount":1000}"#,
            Mismatch::BodyValue,
        ),
        // A listed member missing, of another type, or moved.
        (r#"{"amount":10,"to":"X"}"#, Mismatch::BodyValue),
        (
            r#"{"amount":"10","to":"X","currency":"USD"}"#,
            Mismatch::BodyValue,
        ),
        (
            r#"{"amount":10.5,"to":"X","currency":"USD"}"#,
            Mismatch::BodyValue,
        ),
        (
            r#"{"amount":[10],"to":"X","currency":"USD"}"#,
            Mismatch::BodyValue,
        ),
        (
            r#"{"payment":{"amount":10,"to":"X","currency":"USD"}}"#,
            Mismatch::BodyValue,
        ),
        (
            r#"[{"amount":10,"to":"X","currency":"USD"}]"#,
            Mismatch::BodyValue,
        ),
    ] {
        assert_eq!(mismatch(egress.pay(&body(other))), why, "{other}");
    }

    // A body that is not declared as JSON is not read as JSON.
    for content_type in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "application/json+evil",
        "application/json; charset=utf-16",
        "multipart/form-data; boundary=x",
    ] {
        let other = Sent::new("POST", PAY_PATH)
            .header("content-type", content_type)
            .body(PAY_BODY);
        assert_eq!(
            mismatch(egress.pay(&other)),
            Mismatch::ContentType,
            "{content_type}"
        );
    }
    let undeclared = Sent::new("POST", PAY_PATH).body(PAY_BODY);
    assert_eq!(mismatch(egress.pay(&undeclared)), Mismatch::ContentType);
    let declared_twice = the_payment().header("Content-Type", "text/plain");
    assert_eq!(mismatch(egress.pay(&declared_twice)), Mismatch::ContentType);
    assert!(egress.uses.is_empty());
    // The three spellings of the JSON type are all read as it.
    for content_type in [
        "application/json;charset=utf-8",
        "APPLICATION/JSON; CHARSET=UTF-8",
        " application/json\t",
    ] {
        let same = Sent::new("POST", PAY_PATH)
            .header("content-type", content_type)
            .body(PAY_BODY);
        assert_eq!(
            injected(egress.pay(&same)).headers,
            [("content-type".to_owned(), b"application/json".to_vec())],
            "{content_type:?}"
        );
    }

    // A template with no body takes no body.
    let mut spec = pay_spec();
    spec["body"] = json!("empty");
    spec["path"] = json!("/v1/accounts/{from}/close");
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let from = decided(r#"{"from":"acct_1"}"#);
    let close = Sent::new("POST", "/v1/accounts/acct_1/close");
    let with_body = close.clone().body("{}");
    assert_eq!(
        mismatch(egress.decide(&with_body, Some(("h1", PAY)), Some(&from))),
        Mismatch::BodyNotEmpty
    );
    let sent = injected(egress.decide(&close, Some(("h1", PAY)), Some(&from)));
    assert!(sent.body.is_empty() && sent.headers.is_empty());
}

#[test]
fn a_path_or_query_spelled_another_way_is_not_the_request() {
    // A search whose path and query both carry decided values.
    let spec = json!({
        "tool": PAY,
        "method": "GET",
        "host": BANK,
        "path": "/v1/payees/{name}/",
        "query": [
            {"name": "memo", "argument": "memo"},
            {"name": "dry run", "literal": true},
            {"name": "limit", "literal": 5},
        ],
    });
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let values = decided(r#"{"name":"Zoë & Co","memo":"a=b&c d+é"}"#);
    let good = "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5";
    let mut ask = |target: &str| {
        let id = format!("h-{target}");
        egress.decide(
            &Sent::new("GET", target),
            Some((&id[..id.len().min(200)], PAY)),
            Some(&values),
        )
    };
    assert_eq!(injected(ask(good)).target, good);

    for other in [
        // The path: another encoding of the same name, or another shape.
        "/v1/payees/Zo%c3%ab%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        "/v1/payees/Zo%C3%AB+%26+Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        "/v1/payees/Zo%C3%AB%20&%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        "/v1/payees/%5Ao%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        "/v1/payees/Zo%C3%AB%20%26%20Co?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        "/v1//payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        "/v1/./payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        "/v1/x/../payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        "/V1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        // The query: reordered, repeated, extended, shortened, respelled.
        "/v1/payees/Zo%C3%AB%20%26%20Co/?dry%20run=true&memo=a%3Db%26c%20d%2B%C3%A9&limit=5",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5&limit=500",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5&to=Y",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=false&limit=5",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a=b%26c%20d%2B%C3%A9&dry%20run=true&limit=5",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c+d%2B%C3%A9&dry%20run=true&limit=5",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry+run=true&limit=5",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5&",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?memo=a%3Db%26c%20d%2B%C3%A9&dry%20run=true&limit=5#x",
        "/v1/payees/Zo%C3%AB%20%26%20Co/?",
        "/v1/payees/Zo%C3%AB%20%26%20Co/",
    ] {
        assert!(is_refused(&ask(other)), "{other}");
    }

    // With no query in the template, a request with one is another request,
    // and so is a bare question mark.
    let mut egress = Egress::new(pay_set());
    for target in [format!("{PAY_PATH}?"), format!("{PAY_PATH}?to=Y")] {
        let other = Sent::json("POST", &target, PAY_BODY);
        assert_eq!(mismatch(egress.pay(&other)), Mismatch::Query, "{target}");
    }
}

#[test]
fn a_value_that_could_change_the_path_is_never_placed_in_it() {
    // Whatever the request looks like, a decided value that holds a
    // separator, a dot segment or a control character has no place in a
    // path. The request is refused even when it spells that value exactly.
    let mut egress = Egress::new(pay_set());
    for from in [
        "../admin", "a/b", "a\\b", "a%2Fb", "a;b=c", "a?b", "a#b", ".", "..", "", "a\nb",
        "a\u{7f}", "\u{0}",
        // Dots and spaces alone, which a backend may trim to a dot segment.
        "...", ". ", ".. ", " ", ". .",
    ] {
        let values = DecidedArguments::from_iter([
            ("from".to_owned(), Value::String(from.to_owned())),
            (
                "amount".to_owned(),
                decided(PAY_DECIDED_AMOUNT).clone_amount(),
            ),
            ("to".to_owned(), Value::String("X".to_owned())),
        ]);
        for target in [
            format!("/v1/accounts/{from}/payments"),
            PAY_PATH.to_owned(),
            "/v1/accounts/..%2Fadmin/payments".to_owned(),
        ] {
            let request = Sent::json("POST", &target, PAY_BODY);
            let decision = egress.decide(&request, Some(("h1", PAY)), Some(&values));
            assert!(is_refused(&decision), "{from:?} {target:?}");
        }
        // And on a canonical target the reason is the value itself.
        let decision = egress.decide(&the_payment(), Some(("h1", PAY)), Some(&values));
        assert_eq!(mismatch(decision), Mismatch::ArgumentDoesNotFit, "{from:?}");
    }
    // A value with no text has no place in a path, a query or a header.
    for from in ["null", "[\"acct_1\"]", "{\"id\":\"acct_1\"}"] {
        let values = decided(&format!(r#"{{"from":{from},"amount":10,"to":"X"}}"#));
        let decision = egress.decide(&the_payment(), Some(("h1", PAY)), Some(&values));
        assert_eq!(mismatch(decision), Mismatch::ArgumentDoesNotFit, "{from}");
    }
    assert!(egress.uses.is_empty());

    // A decided value too long for its position, or one with a control
    // character in a query, has no place either.
    let spec = json!({
        "tool": PAY, "method": "GET", "host": BANK,
        "path": "/v1/items/{id}",
        "query": [{"name": "q", "argument": "q"}],
        "headers": [{"name": "x-tag", "argument": "tag"}],
    });
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let longest = "v".repeat(MAX_TEXT_LEN);
    let too_long = "v".repeat(MAX_TEXT_LEN + 1);
    let mut ask = |id: &str, q: &str, tag: &str| {
        let values = decided(&json!({"id": id, "q": q, "tag": tag}).to_string());
        let request =
            Sent::new("GET", &format!("/v1/items/{id}?q={}", encode(q))).header("x-tag", tag);
        egress.decide(&request, Some(("h", PAY)), Some(&values))
    };
    for (id, q, tag) in [
        (too_long.as_str(), "q", "t"),
        ("i", too_long.as_str(), "t"),
        ("i", "q", too_long.as_str()),
        ("i", "a\nb", "t"),
        ("i", "a\u{7f}b", "t"),
        ("i", "q", ""),
    ] {
        assert_eq!(mismatch(ask(id, q, tag)), Mismatch::ArgumentDoesNotFit);
    }
    let sent = injected(ask(
        &longest[..2_000.min(longest.len())],
        &longest,
        &longest,
    ));
    assert_eq!(sent.headers[0].1.len(), MAX_TEXT_LEN);
    // An empty value has a place in a query.
    let values = decided(r#"{"id":"i","q":"","tag":"t"}"#);
    let request = Sent::new("GET", "/v1/items/i?q=").header("x-tag", "t");
    injected(egress.decide(&request, Some(("h2", PAY)), Some(&values)));

    // A number or a boolean is written in canonical form.
    let spec = json!({
        "tool": PAY, "method": "DELETE", "host": BANK,
        "path": "/v1/orders/{id}",
        "query": [
            {"name": "force", "argument": "force"},
            {"name": "note", "literal": "a&b=c d"},
        ],
    });
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let values = decided(r#"{"id":42.0,"force":true}"#);
    // A fixed value is written the one way too: it cannot add a parameter.
    let good = "/v1/orders/42?force=true&note=a%26b%3Dc%20d";
    let request = Sent::new("DELETE", good);
    assert_eq!(
        injected(egress.decide(&request, Some(("h1", PAY)), Some(&values))).target,
        good
    );
    for other in [
        "/v1/orders/42.0?force=true&note=a%26b%3Dc%20d",
        "/v1/orders/42?force=true&note=a&b=c%20d",
        "/v1/orders/42?force=1&note=a%26b%3Dc%20d",
    ] {
        let respelled = Sent::new("DELETE", other);
        assert!(
            is_refused(&egress.decide(&respelled, Some(("h2", PAY)), Some(&values))),
            "{other}"
        );
    }
}

const PAY_DECIDED_AMOUNT: &str = r#"{"amount":10}"#;

trait CloneAmount {
    fn clone_amount(&self) -> Value;
}

impl CloneAmount for DecidedArguments {
    /// The number 10, as the decision holds it.
    fn clone_amount(&self) -> Value {
        tatarus_canon::parse(b"10", &Limits::DEFAULT).unwrap()
    }
}

#[test]
fn every_decided_value_is_checked_or_the_request_is_refused() {
    let mut egress = Egress::new(pay_set());
    // The decision covered a memo the template gives no position: the
    // server could put any memo in the request, so nothing is injected.
    let with_memo = decided(r#"{"from":"acct_1","amount":10,"to":"X","memo":"rent"}"#);
    let decision = egress.decide(&the_payment(), Some(("h1", PAY)), Some(&with_memo));
    assert_eq!(mismatch(decision), Mismatch::ArgumentNotPlaced);
    // The template places a payee the decision did not cover. That is the
    // reason given, whatever else is wrong with the request.
    let without_payee = decided(r#"{"from":"acct_1","amount":10}"#);
    let decision = egress.decide(&the_payment(), Some(("h1", PAY)), Some(&without_payee));
    assert_eq!(mismatch(decision), Mismatch::ArgumentNotDecided);
    let undeclared = Sent::new("POST", "/v1/other").body(PAY_BODY);
    let decision = egress.decide(&undeclared, Some(("h1", PAY)), Some(&without_payee));
    assert_eq!(mismatch(decision), Mismatch::ArgumentNotDecided);
    // No decided values at all.
    let decision = egress.decide(&the_payment(), Some(("h1", PAY)), None);
    assert_eq!(
        decision,
        TemplateDecision::Refuse(TemplateRefusal::NoDecidedArguments)
    );
    assert!(egress.uses.is_empty());
}

#[test]
fn listed_headers_are_checked_and_free_headers_carry_plain_text_only() {
    let mut spec = pay_spec();
    spec["headers"] = json!([
        {"name": "x-account", "argument": "from"},
        {"name": "x-api-version", "literal": "2026-01-01"},
    ]);
    spec["free_headers"] = json!(["idempotency-key"]);
    let mut egress = Egress::new(TemplateSet::new([template(spec.clone())]).unwrap());
    let good = || {
        the_payment()
            .header("X-Account", "acct_1")
            .header("X-Api-Version", "2026-01-01")
    };
    assert_eq!(injected(egress.pay(&good())).headers.len(), 3);
    let longest = good().header("idempotency-key", &"k".repeat(MAX_FREE_HEADER_LEN));
    assert_eq!(injected(egress.pay(&longest)).headers.len(), 4);

    for other in [
        // A checked header with another value, missing, or sent twice.
        the_payment()
            .header("x-account", "acct_2")
            .header("x-api-version", "2026-01-01"),
        the_payment()
            .header("x-account", "acct_1")
            .header("x-api-version", "2019-01-01"),
        the_payment().header("x-account", "acct_1"),
        the_payment().header("x-api-version", "2026-01-01"),
        good().header("X-ACCOUNT", "acct_1"),
        good().header("x-account", "acct_2"),
        the_payment()
            .header("x-account", " acct_1")
            .header("x-api-version", "2026-01-01"),
        // A free header sent twice, or carrying a line break.
        good()
            .header("idempotency-key", "a")
            .header("Idempotency-Key", "b"),
        good().header("idempotency-key", "a\r\nx-account: acct_2"),
        good().header("idempotency-key", "caf\u{e9}"),
        good().header("idempotency-key", &"k".repeat(MAX_FREE_HEADER_LEN + 1)),
    ] {
        assert_eq!(mismatch(egress.pay(&other)), Mismatch::Header, "{other:?}");
    }

    // A decided value that is not plain text has no place in a header.
    let values = decided(r#"{"from":"acct\u00e9","amount":10,"to":"X"}"#);
    let request = Sent::json("POST", "/v1/accounts/acct%C3%A9/payments", PAY_BODY)
        .header("x-account", "acct\u{e9}")
        .header("x-api-version", "2026-01-01");
    let decision = egress.decide(&request, Some(("h9", PAY)), Some(&values));
    assert_eq!(mismatch(decision), Mismatch::ArgumentDoesNotFit);

    // The credential's own header must not be one the template lists.
    let listed = template(spec);
    assert!(listed.lists_header("X-Account") && listed.lists_header("idempotency-key"));
    assert!(!listed.lists_header("x-api-key"));
}

#[test]
fn a_body_that_allows_unlisted_members_still_checks_the_listed_ones() {
    let mut spec = pay_spec();
    spec["body"]["json"]["unlisted"] = json!("allow");
    spec["body"]["json"]["members"] = json!([
        {"at": "/payment/amount", "argument": "amount"},
        {"at": "/payment/to", "argument": "to"},
        {"at": "/a~1b/c~0d", "literal": {"k": [1, 2]}},
    ]);
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let body = |body: &str| Sent::json("POST", PAY_PATH, body);
    let sent = injected(egress.pay(&body(
        r#"{"note":"hi","payment":{"to":"X","amount":10,"ref":7},"a/b":{"c~d":{"k":[1,2]}}}"#,
    )));
    assert_eq!(
        sent.body,
        br#"{"a/b":{"c~d":{"k":[1,2]}},"note":"hi","payment":{"amount":10,"ref":7,"to":"X"}}"#
    );
    for (other, why) in [
        (
            r#"{"payment":{"to":"X","amount":1000},"a/b":{"c~d":{"k":[1,2]}}}"#,
            Mismatch::BodyValue,
        ),
        (
            r#"{"payment":{"to":"X","amount":10},"a/b":{"c~d":{"k":[2,1]}}}"#,
            Mismatch::BodyValue,
        ),
        (r#"{"payment":{"to":"X","amount":10}}"#, Mismatch::BodyValue),
        (
            r#"{"payment":[{"to":"X","amount":10}],"a/b":{"c~d":{"k":[1,2]}}}"#,
            Mismatch::BodyValue,
        ),
        // Allowing unlisted members does not allow a second reading.
        (
            r#"{"payment":{"to":"X","amount":10,"amount":1000},"a/b":{"c~d":{"k":[1,2]}}}"#,
            Mismatch::BodyNotJson,
        ),
        // Nor a member that a reader folding case binds in a listed
        // member's place: Go's and .NET's readers take the last, the
        // canonical order may put either first.
        (
            r#"{"payment":{"to":"X","To":"Y","amount":10},"a/b":{"c~d":{"k":[1,2]}}}"#,
            Mismatch::BodyNameFolded,
        ),
        (
            r#"{"payment":{"to":"X","tO":"Y","amount":10},"a/b":{"c~d":{"k":[1,2]}}}"#,
            Mismatch::BodyNameFolded,
        ),
        (
            r#"{"Payment":{"to":"Y","amount":1000},"payment":{"to":"X","amount":10},"a/b":{"c~d":{"k":[1,2]}}}"#,
            Mismatch::BodyNameFolded,
        ),
        (
            r#"{"payment":{"to":"X","AMOUNT":1000,"amount":10},"a/b":{"c~d":{"k":[1,2]}}}"#,
            Mismatch::BodyNameFolded,
        ),
    ] {
        assert_eq!(mismatch(egress.pay(&body(other))), why, "{other}");
    }
    // The long s and the Kelvin sign, which Go folds onto `s` and `k`.
    let mut spec = pay_spec();
    spec["body"]["json"]["unlisted"] = json!("allow");
    spec["body"]["json"]["members"] = json!([
        {"at": "/amount", "argument": "amount"},
        {"at": "/to", "argument": "to"},
        {"at": "/kind", "literal": "transfer"},
        {"at": "/status", "literal": "new"},
    ]);
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let base = r#""amount":10,"to":"X","kind":"transfer","status":"new""#;
    injected(egress.pay(&body(&format!("{{{base},\"note\":1}}"))));
    for alias in ["\u{212a}ind", "\u{17f}tatus", "KIND", "Status"] {
        let sent = format!("{{{base},\"{alias}\":\"other\"}}");
        assert_eq!(
            mismatch(egress.pay(&body(&sent))),
            Mismatch::BodyNameFolded,
            "{sent}"
        );
    }
    // A name that differs in more than case is another member.
    injected(egress.pay(&body(&format!("{{{base},\"kinds\":1,\"to_\":2}}"))));

    // The whole body as one decided value.
    let spec = json!({
        "tool": PAY, "method": "PUT", "host": BANK, "path": "/v1/document",
        "body": {"json": {"members": [{"at": "", "argument": "document"}]}},
    });
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let values = decided(r#"{"document":{"title":"t","pages":[1,2]}}"#);
    let same = Sent::json("PUT", "/v1/document", r#"{"pages":[1,2],"title":"t"}"#);
    let other = Sent::json("PUT", "/v1/document", r#"{"pages":[1,2,3],"title":"t"}"#);
    assert_eq!(
        mismatch(egress.decide(&other, Some(("h1", PAY)), Some(&values))),
        Mismatch::BodyValue
    );
    assert_eq!(
        injected(egress.decide(&same, Some(("h1", PAY)), Some(&values))).body,
        br#"{"pages":[1,2],"title":"t"}"#
    );
}

// ---------------------------------------------------------------- SBX-057

#[test]
fn a_handle_is_honoured_once_unless_the_template_sets_max_uses_higher() {
    // SBX-057: with maxUses unset the second matching request gets nothing.
    let values = decided(PAY_DECIDED);
    let mut egress = Egress::new(pay_set());
    assert_eq!(
        injected(egress.decide(&the_payment(), Some(("h1", PAY)), Some(&values))).use_number,
        1
    );
    assert_eq!(
        egress.decide(&the_payment(), Some(("h1", PAY)), Some(&values)),
        TemplateDecision::Refuse(TemplateRefusal::UsesSpent { max_uses: 1 })
    );
    // Another handle is another call.
    assert_eq!(
        injected(egress.decide(&the_payment(), Some(("h2", PAY)), Some(&values))).use_number,
        1
    );

    // With maxUses 3 the fourth gets nothing, and a request that does not
    // match spends nothing.
    let mut spec = pay_spec();
    spec["max_uses"] = json!(3);
    let three = template(spec);
    assert_eq!(three.max_uses(), 3);
    let mut egress = Egress::new(TemplateSet::new([three]).unwrap());
    let tampered = Sent::json(
        "POST",
        PAY_PATH,
        r#"{"amount":1000,"to":"X","currency":"USD"}"#,
    );
    for use_number in 1..=3 {
        assert!(is_refused(&egress.decide(
            &tampered,
            Some(("h1", PAY)),
            Some(&values)
        )));
        assert_eq!(
            injected(egress.decide(&the_payment(), Some(("h1", PAY)), Some(&values))).use_number,
            use_number
        );
    }
    assert_eq!(
        egress.decide(&the_payment(), Some(("h1", PAY)), Some(&values)),
        TemplateDecision::Refuse(TemplateRefusal::UsesSpent { max_uses: 3 })
    );
    assert_eq!(egress.uses.len(), 1);
}

#[test]
fn a_spent_handle_stays_spent_until_it_expires_and_cannot_be_revived() {
    let values = decided(PAY_DECIDED);
    let after = |secs: u64| T0.plus(Duration::from_secs(secs));
    let mut egress = Egress::new(pay_set());
    egress.uses = HandleUses::with_capacity(table_start(), 2);
    let ask = |egress: &mut Egress, id: &str, expires_at: UnixMillis| {
        egress.decide_until(&the_payment(), Some((id, PAY)), Some(&values), expires_at)
    };

    // An expired handle, one that claims too long a life, and one with no
    // usable identifier are refused before anything is counted.
    assert_eq!(
        ask(&mut egress, "old", T0),
        TemplateDecision::Refuse(TemplateRefusal::HandleExpired)
    );
    let too_long = T0.plus(MAX_HANDLE_LIFE).plus(Duration::from_millis(1));
    assert_eq!(
        ask(&mut egress, "long", too_long),
        TemplateDecision::Refuse(TemplateRefusal::HandleLifeTooLong)
    );
    for id in [String::new(), "x".repeat(257)] {
        assert_eq!(
            ask(&mut egress, &id, after(30)),
            TemplateDecision::Refuse(TemplateRefusal::HandleId)
        );
    }
    assert!(egress.uses.is_empty());
    assert_eq!(
        injected(ask(&mut egress, &"x".repeat(256), T0.plus(MAX_HANDLE_LIFE))).use_number,
        1
    );

    // The table holds two handles. A third is refused while both live, and
    // no live handle is dropped to make room.
    injected(ask(&mut egress, "h2", after(20)));
    assert_eq!(
        ask(&mut egress, "h3", after(30)),
        TemplateDecision::Refuse(TemplateRefusal::UseTableFull)
    );
    assert_eq!(
        ask(&mut egress, "h2", after(20)),
        TemplateDecision::Refuse(TemplateRefusal::UsesSpent { max_uses: 1 })
    );
    // Once one has expired there is room.
    egress.now = after(20);
    injected(ask(&mut egress, "h3", after(40)));
    assert_eq!(egress.uses.len(), 2);

    // The clock is set back to when the forgotten handle was still good.
    // The table keeps the latest time it has seen, so the handle is expired,
    // not fresh.
    egress.now = T0;
    assert_eq!(
        ask(&mut egress, "h2", after(20)),
        TemplateDecision::Refuse(TemplateRefusal::HandleExpired)
    );
    assert!(HandleUses::with_capacity(T0, usize::MAX).is_empty());
    assert_eq!(HandleUses::new(T0).started_at(), T0);
    // A table cannot be made larger than the crate allows.
    assert_eq!(HandleUses::new(T0).capacity(), MAX_TRACKED_HANDLES);
    assert_eq!(
        HandleUses::with_capacity(T0, usize::MAX).capacity(),
        MAX_TRACKED_HANDLES
    );
    assert_eq!(HandleUses::with_capacity(T0, 2).capacity(), 2);
}

/// SBX-057 across a restart: a table that started after a handle could have
/// been spent does not honour it, so a restart does not forget a payment.
#[test]
fn a_restarted_table_refuses_handles_it_cannot_know_were_spent() {
    let values = decided(PAY_DECIDED);
    let after = |millis: u64| T0.plus(Duration::from_millis(millis));
    let expires_at = after(30_000);

    // The payment is made through the first table.
    let mut egress = Egress::new(pay_set());
    injected(egress.decide_until(&the_payment(), Some(("h1", PAY)), Some(&values), expires_at));

    // The egress point restarts five seconds later with an empty table, and
    // the server sends the same request under the same handle.
    egress.uses = HandleUses::new(after(5_000));
    egress.now = after(6_000);
    assert_eq!(
        egress.decide_until(&the_payment(), Some(("h1", PAY)), Some(&values), expires_at),
        TemplateDecision::Refuse(TemplateRefusal::UsesUnknown)
    );
    // Nor is any other handle that could have been minted before the
    // restart, up to the longest life a handle may claim.
    let edge = after(5_000).plus(MAX_HANDLE_LIFE);
    assert_eq!(
        egress.decide_until(&the_payment(), Some(("h2", PAY)), Some(&values), edge),
        TemplateDecision::Refuse(TemplateRefusal::UsesUnknown)
    );
    assert!(egress.uses.is_empty());
    // A handle minted after the restart, with the full life, is honoured
    // once the table is older than the clock-skew allowance.
    let fresh = edge.plus(Duration::from_millis(1));
    assert_eq!(
        injected(egress.decide_until(&the_payment(), Some(("h3", PAY)), Some(&values), fresh))
            .use_number,
        1
    );
    // A handle the table never saw is refused only for want of knowing:
    // the refusal spends nothing.
    assert_eq!(egress.uses.len(), 1);
}

// ------------------------------------------------- SBX-058, SBX-059, SBX-060

#[test]
fn a_template_reserves_its_operation_for_its_own_tool() {
    // SBX-058: a templated payment tool and a read-only balance tool at the
    // same origin. The balance tool is called, and the server sends the
    // payment request under the balance call's handle.
    let mut egress = Egress::new(pay_set());
    let none = DecidedArguments::default();
    let found = finding(egress.decide(&the_payment(), Some(("h-balance", BALANCE)), Some(&none)));
    // SBX-059: the finding names the request, the template it matched and
    // the handle that was presented, against the server that sent it.
    assert_eq!(
        found,
        ReservationFinding {
            server: server(),
            at: T0,
            method: "POST".to_owned(),
            origin: origin(BANK),
            path: PAY_PATH.to_owned(),
            templates: vec![tool(PAY)],
            presented_handle: Some("h-balance".to_owned()),
            presented_tool: Some(tool(BALANCE)),
        }
    );
    // With no handle at all the operation is still reserved.
    let found = finding(egress.decide(&the_payment(), None, None));
    assert_eq!((found.presented_handle, found.presented_tool), (None, None));
    // The query is not part of what is reserved, and not part of the
    // finding.
    let with_query = Sent::json("POST", &format!("{PAY_PATH}?x=secret"), PAY_BODY);
    assert_eq!(
        finding(egress.decide(&with_query, Some(("h", BALANCE)), None)).path,
        PAY_PATH
    );

    // The balance tool's own request is not the template's business, and
    // neither is the same path at an origin with no template.
    let balance = Sent::new("GET", "/v1/accounts/acct_1/balance");
    for request in [
        balance.clone(),
        Sent::new("POST", "/v1/accounts/acct_1/payments/p1"),
        Sent::new("POST", "/v1/accounts"),
        the_payment().to("https://api.other.example"),
    ] {
        assert_eq!(
            egress.decide(&request, Some(("h-balance", BALANCE)), None),
            TemplateDecision::NotTemplated,
            "{request:?}"
        );
    }
    assert_eq!(
        egress.decide(&balance, None, None),
        TemplateDecision::NotTemplated
    );
    // A harmless escape in another operation's path is not refused.
    for target in ["/v1/files/%7Efoo", "/v1/caf%c3%a9", "/v1/a%41b/c%20d/g"] {
        assert_eq!(
            egress.decide(
                &Sent::new("GET", target),
                Some(("h-balance", BALANCE)),
                None
            ),
            TemplateDecision::NotTemplated,
            "{target}"
        );
    }
    // An escape some backend cuts at is refused, and the refusal is a
    // finding: the request could be aimed at the reserved operation.
    let cut = Sent::new("GET", "/v1/a%3Fb/c%3Bd/e%23f/g");
    let found = unreadable_finding(egress.decide(&cut, Some(("h-balance", BALANCE)), None));
    assert_eq!(found.map(|found| found.templates), Some(vec![tool(PAY)]));

    // SBX-058 for every method: a backend may route a PUT to the handler of
    // a POST, a HEAD to that of a GET, or not look at the method at all.
    for method in ["GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS", "FOO"] {
        let sent = Sent::json(method, PAY_PATH, PAY_BODY);
        let found = finding(egress.decide(&sent, Some(("h-balance", BALANCE)), None));
        assert_eq!(found.method, method);
        assert_eq!(found.templates, [tool(PAY)], "{method}");
    }
    // Unless the template frees a method by name, for an operation the
    // reviewer of the entry knows to be another one.
    let mut freed = pay_spec();
    freed["unreserved_methods"] = json!(["GET"]);
    assert_eq!(template(freed.clone()).unreserved_methods(), [Method::Get]);
    let mut lists = Egress::new(TemplateSet::new([template(freed)]).unwrap());
    assert_eq!(
        lists.decide(&Sent::new("GET", PAY_PATH), Some(("h-list", BALANCE)), None),
        TemplateDecision::NotTemplated
    );
    let put = Sent::json("PUT", PAY_PATH, PAY_BODY);
    assert_eq!(
        finding(lists.decide(&put, Some(("h-list", BALANCE)), None)).templates,
        [tool(PAY)]
    );

    // Nothing above spent a handle.
    assert!(egress.uses.is_empty());
    // A handle with no usable identifier is refused before it is named in a
    // finding.
    for id in [String::new(), "x".repeat(257)] {
        assert_eq!(
            egress.decide(&the_payment(), Some((&id, BALANCE)), None),
            TemplateDecision::Refuse(TemplateRefusal::HandleId)
        );
    }

    // A set with no template has nothing to say, whatever the request.
    let mut empty = Egress::new(TemplateSet::default());
    let odd = Sent::new("post", "//v1/../x;y");
    assert_eq!(
        empty.decide(&odd, Some(("h", BALANCE)), None),
        TemplateDecision::NotTemplated
    );
}

#[test]
fn the_reservation_holds_against_a_request_written_to_slip_past_it() {
    // The server holds a balance handle and wants the payment operation. It
    // writes the path so that this module might not recognise it and the
    // backend still would.
    let mut egress = Egress::new(pay_set());
    let mut ask = |sent: &Sent| egress.decide(sent, Some(("h-balance", BALANCE)), None);

    // Spellings a backend may fold onto the payment path are reserved.
    for target in [
        "/V1/Accounts/acct_1/PAYMENTS",
        "/v1/accounts/acct_1/payments/",
        "/v1/accounts/ACCT_1/Payments/",
        // An escape may be a letter in disguise, or be cut off by the
        // backend: a segment that holds one could be any segment.
        "/v1/accounts/acct_1/%70ayments",
        "/v1/accounts/acct_1/payment%73",
        "/v1/accounts/acct_1/%EF%BD%90ayments",
        "/v1/accounts/acct_1/payments%c3%a9",
        "/v1/accounts/acct_1/payments%20",
        "/%E2%85%B41/accounts/acct_1/payments",
        // A format suffix, which Rails, DRF and older Spring route to the
        // same handler.
        "/v1/accounts/acct_1/payments.json",
        "/v1/accounts/acct_1/PAYMENTS.JSON",
        "/v1/accounts/acct_1/payments.",
        "/v1.0/accounts/acct_1/payments",
        // A prefix that a front controller or a proxy strips.
        "/index.php/v1/accounts/acct_1/payments",
        "/api/v2/v1/accounts/acct_1/payments.xml/",
    ] {
        let found = finding(ask(&Sent::json("POST", target, PAY_BODY)));
        assert_eq!(found.templates, [tool(PAY)], "{target}");
        assert_eq!(found.path, target);
    }

    // A path some backend would cut into other segments gets no credential
    // at this origin, reserved or not.
    for target in [
        "/v1/accounts/acct_1/payments;x=1",
        "/v1/accounts/acct_1;x=1/payments",
        "/v1//accounts/acct_1/payments",
        "/v1/./accounts/acct_1/payments",
        "/v1/x/../accounts/acct_1/payments",
        "/v1/%2E/accounts/acct_1/payments",
        "/v1/x/%2E%2E/accounts/acct_1/payments",
        "/v1/x/.%2e/accounts/acct_1/payments",
        "/v1/x/%2e./accounts/acct_1/payments",
        "/v1/accounts/acct_1/payments//",
        "/v1/accounts/acct_1\\payments",
        "/v1/accounts/acct_1%2Fpayments",
        "/v1/accounts/acct_1%5Cpayments",
        "/v1/accounts/acct_1/payments%00",
        "/v1/accounts/acct_1/payments%0A",
        "/v1/accounts/acct_1/payments%7F",
        "/v1/accounts/acct_1/payments%2",
        "/v1/accounts/acct_1/payments%",
        "/v1/accounts/acct_1/payments%zz",
        "/v1/accounts/acct_1/payments%4G",
        "/v1/accounts/acct_1/payments%252F",
        "/v1/accounts/acct_1/pay ments",
        "/v1/accounts/acct_1/payments\u{e9}",
        "/v1/accounts/acct_1/payments#x",
        "/v1/accounts/acct_1/payments?a=b#x",
        "/v1/accounts/acct_1/payments?a b",
        // An escape of a separator some backend decodes before it cuts.
        "/v1/accounts/acct_1/payments%3Bx=1",
        "/v1/accounts/acct_1/payments%3Fx",
        "/v1/accounts/acct_1/payments%23x",
        "/v1/accounts/acct_1/x/..%3B/payments",
        "/v1/accounts/acct_1/payments%3Fx/y",
        "/v1/accounts/acct_1/payments%23x/y",
        // Dots and spaces, which a backend may trim to a dot segment.
        "/v1/accounts/%2E%2E%2E/payments",
        "/v1/accounts/.../payments",
        "/v1/x/..%20/accounts/acct_1/payments",
        "/v1/x/.%20./accounts/acct_1/payments",
        "/v1/%20/accounts/acct_1/payments",
        "v1/accounts/acct_1/payments",
        "https://api.bank.example/v1/accounts/acct_1/payments",
        "*",
        "",
    ] {
        assert_eq!(
            not_canonical(ask(&Sent::json("POST", target, PAY_BODY))),
            NotCanonical::Target,
            "{target:?}"
        );
    }
    let long = format!("/{}", "a".repeat(8_192));
    assert_eq!(
        not_canonical(ask(&Sent::new("GET", &long))),
        NotCanonical::TargetTooLong
    );
    let deep = "/a".repeat(33);
    assert_eq!(
        not_canonical(ask(&Sent::new("GET", &deep))),
        NotCanonical::Target
    );
    assert_eq!(
        ask(&Sent::new("GET", &"/a".repeat(32))),
        TemplateDecision::NotTemplated
    );

    // A method a lenient backend would still read as POST.
    for method in ["post", "Post", "POST ", "", "P0ST", "POSTPOSTPOSTPOSTX"] {
        assert_eq!(
            not_canonical(ask(&Sent::json(method, PAY_PATH, PAY_BODY))),
            NotCanonical::Method,
            "{method:?}"
        );
    }
    // A request that asks to be treated as another method, with the name
    // spelled with `-` or with `_`, which CGI, WSGI, Rack and PHP read as
    // one name.
    for header in [
        "X-HTTP-Method-Override",
        "x-http-method",
        "X-Method-Override",
        "X_HTTP_Method_Override",
        "x_http_method",
        "X_METHOD-OVERRIDE",
    ] {
        let sent = Sent::new("GET", "/v1/accounts/7").header(header, "POST");
        assert_eq!(
            not_canonical(ask(&sent)),
            NotCanonical::MethodOverrideHeader,
            "{header}"
        );
    }
    // Or routed to another path.
    for header in [
        "X-Original-URL",
        "x-rewrite-url",
        "X_ORIGINAL_URL",
        "x_rewrite_url",
    ] {
        let sent = Sent::new("POST", "/healthz").header(header, PAY_PATH);
        assert_eq!(
            not_canonical(ask(&sent)),
            NotCanonical::PathOverrideHeader,
            "{header}"
        );
    }
    // A name that only looks like one of them is not one.
    let sent = Sent::new("GET", "/v1/accounts/7").header("x-http-method-overrid", "POST");
    assert_eq!(ask(&sent), TemplateDecision::NotTemplated);
    // A header name that is not a token could hide one.
    for header in ["x-http-method-override ", "x:y", "", "x y"] {
        let sent = Sent::new("GET", PAY_PATH).header(header, "POST");
        assert_eq!(
            not_canonical(ask(&sent)),
            NotCanonical::HeaderName,
            "{header:?}"
        );
    }

    // Each of those refusals is a finding against the server: it holds a
    // balance handle and wrote a request the payment could hide in.
    let probe = Sent::json("POST", "/v1/accounts/acct_1/payments;x=1?a=b", PAY_BODY);
    let found = unreadable_finding(ask(&probe)).unwrap();
    assert_eq!(found.templates, [tool(PAY)]);
    assert_eq!(found.path, "/v1/accounts/acct_1/payments;x=1");
    assert_eq!(found.presented_tool, Some(tool(BALANCE)));
    assert_eq!(found.server, server());
    // What the server wrote is recorded within bounds.
    let long_method = "P".repeat(100);
    let found = unreadable_finding(ask(&Sent::new(&long_method, PAY_PATH))).unwrap();
    assert_eq!(found.method, "P".repeat(16));
    let found = unreadable_finding(ask(&Sent::new("é".repeat(9).as_str(), PAY_PATH))).unwrap();
    assert_eq!(found.method, "é".repeat(8));
    let long = format!("/{}", "a".repeat(9_000));
    let found = unreadable_finding(ask(&Sent::new("GET", &long))).unwrap();
    assert_eq!(found.path.len(), 8_192);

    // A handle of the payment tool does not excuse any of it, and its own
    // malformed request is not evidence that it was aimed at another tool.
    let mut egress = Egress::new(pay_set());
    let odd = Sent::json("POST", "/v1/accounts/acct_1/payments;x=1", PAY_BODY);
    assert_eq!(not_canonical(egress.pay(&odd)), NotCanonical::Target);
    assert_eq!(unreadable_finding(egress.pay(&odd)), None);
    let overridden = the_payment().header("X-HTTP-Method-Override", "DELETE");
    assert_eq!(
        not_canonical(egress.pay(&overridden)),
        NotCanonical::MethodOverrideHeader
    );
}

#[test]
fn a_preview_tool_that_shares_an_operation_needs_a_template_of_its_own() {
    // SBX-060: a status tool whose request matches the payment template and
    // has no template gets no credential.
    let mut egress = Egress::new(pay_set());
    let preview_request = Sent::json("POST", &format!("{PAY_PATH}?dry_run=true"), PAY_BODY);
    let values = decided(PAY_DECIDED);
    let found = finding(egress.decide(
        &preview_request,
        Some(("h1", "bank.preview")),
        Some(&values),
    ));
    assert_eq!(found.templates, [tool(PAY)]);

    // With a template of its own its call succeeds. The two templates reserve
    // one operation, so each must say that the other's requests may be it.
    let mut preview_spec = pay_spec();
    preview_spec["tool"] = json!("bank.preview");
    preview_spec["query"] = json!([{"name": "dry_run", "literal": "true"}]);
    let mut pay_shared = pay_spec();
    pay_shared["shares_operation_with"] = json!(["bank.preview"]);
    assert_eq!(
        TemplateSet::new([template(pay_shared.clone()), template(preview_spec.clone())]),
        Err(TemplateSetError::UnacknowledgedOverlap {
            tool: tool("bank.preview"),
            reserved_by: tool(PAY),
        })
    );
    preview_spec["shares_operation_with"] = json!([PAY]);
    assert_eq!(
        TemplateSet::new([template(pay_spec()), template(preview_spec.clone())]),
        Err(TemplateSetError::UnacknowledgedOverlap {
            tool: tool(PAY),
            reserved_by: tool("bank.preview"),
        })
    );
    let set = TemplateSet::new([template(pay_shared), template(preview_spec)]).unwrap();
    assert_eq!(set.len(), 2);
    assert!(set.template_of(&tool("bank.preview")).is_some());
    let mut egress = Egress::new(set);
    assert_eq!(
        injected(egress.decide(
            &preview_request,
            Some(("h1", "bank.preview")),
            Some(&values)
        ))
        .target,
        format!("{PAY_PATH}?dry_run=true")
    );

    // The preview's handle cannot be spent on the payment itself, nor the
    // payment's on the preview, and each refusal is a finding that names the
    // other tool's template.
    let found = finding(egress.decide(&the_payment(), Some(("h2", "bank.preview")), Some(&values)));
    assert_eq!(found.templates, [tool(PAY)]);
    assert_eq!(found.presented_tool, Some(tool("bank.preview")));
    let found = finding(egress.decide(&preview_request, Some(("h3", PAY)), Some(&values)));
    assert_eq!(found.templates, [tool("bank.preview")]);
    // A third tool with no template is refused by both.
    let found = finding(egress.decide(&the_payment(), Some(("h4", BALANCE)), None));
    assert_eq!(found.templates, [tool(PAY), tool("bank.preview")]);
    assert_eq!(egress.uses.len(), 1);
}

#[test]
fn only_the_templates_of_the_requests_own_host_reserve_it() {
    // The same operation at another origin belongs to another template.
    let mut elsewhere = pay_spec();
    elsewhere["tool"] = json!("other.pay");
    elsewhere["host"] = json!("https://api.other.example");
    let set = TemplateSet::new([template(pay_spec()), template(elsewhere)]).unwrap();
    let mut egress = Egress::new(set);
    let found = finding(egress.decide(&the_payment(), Some(("h", BALANCE)), None));
    assert_eq!(found.templates, [tool(PAY)]);
    let found = finding(egress.decide(
        &the_payment().to("https://api.other.example"),
        Some(("h", BALANCE)),
        None,
    ));
    assert_eq!(found.templates, [tool("other.pay")]);
    // A handle of one spent at the other's origin is a breach of the
    // other's reservation, not a mere mismatch.
    let found = finding(egress.decide(
        &the_payment().to("https://api.other.example"),
        Some(("h", PAY)),
        Some(&decided(PAY_DECIDED)),
    ));
    assert_eq!(found.templates, [tool("other.pay")]);
    assert_eq!(found.origin, origin("https://api.other.example"));
    assert!(egress.uses.is_empty());
}

#[test]
fn a_root_path_and_a_nested_body_are_matched_exactly() {
    let spec = json!({
        "tool": PAY, "method": "POST", "host": BANK, "path": "/",
        "body": {"json": {"members": [
            {"at": "/payment/amount", "argument": "amount"},
            {"at": "/payment/party/to", "argument": "to"},
            {"at": "/payment/party/from", "argument": "from"},
            {"at": "/meta/currency", "literal": "USD"},
        ]}},
    });
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let body = |body: &str| Sent::json("POST", "/", body);
    let sent = injected(egress.pay(&body(
        r#"{"meta":{"currency":"USD"},"payment":{"party":{"from":"acct_1","to":"X"},"amount":10}}"#,
    )));
    assert_eq!(sent.target, "/");
    for other in [
        r#"{"meta":{"currency":"USD"},"payment":{"party":{"from":"acct_1","to":"Y"},"amount":10}}"#,
        r#"{"meta":{"currency":"USD","x":1},"payment":{"party":{"from":"acct_1","to":"X"},"amount":10}}"#,
        r#"{"meta":{"currency":"USD"},"payment":{"party":{"from":"acct_1","to":"X","cc":"Y"},"amount":10}}"#,
        r#"{"meta":{"currency":"USD"},"payment":{"party":{"from":"acct_1","to":"X"},"amount":10},"x":{}}"#,
        r#"{"meta":{"currency":"USD"},"payment":{"party":{"from":"acct_1"},"to":"X","amount":10}}"#,
    ] {
        assert_eq!(
            mismatch(egress.pay(&body(other))),
            Mismatch::BodyValue,
            "{other}"
        );
    }
    // The root is one path: nothing after it, and no bare question mark.
    for target in ["/x", "//", "/?", ""] {
        assert!(
            is_refused(&egress.pay(&Sent::json("POST", target, PAY_BODY))),
            "{target:?}"
        );
    }
    // A request for the root under another tool's handle is reserved.
    let found = finding(egress.decide(&body("{}"), Some(("h", BALANCE)), None));
    assert_eq!(found.path, "/");
}

// ---------------------------------------------------------------- SBX-055

#[test]
fn a_template_states_the_method_the_host_the_path_and_each_argument_position() {
    // SBX-055: a template that lacks the method, the host or the path
    // pattern is rejected, and so is one with a member it does not know.
    for missing in ["tool", "method", "host", "path"] {
        let mut spec = pay_spec();
        spec.as_object_mut().unwrap().remove(missing);
        assert!(refused(spec).contains(missing), "{missing}");
    }
    let mut spec = pay_spec();
    spec["pathPattern"] = json!("/v1");
    assert!(refused(spec).contains("unknown field"));
    for (field, value) in [
        ("method", json!("TRACE")),
        ("method", json!("post")),
        ("host", json!("http://api.bank.example")),
        ("host", json!("https://169.254.169.254")),
        ("host", json!("https://api.bank.example/v1")),
        ("tool", json!("bank pay")),
    ] {
        let mut spec = pay_spec();
        spec[field] = value.clone();
        assert!(
            serde_json::from_value::<OperationTemplate>(spec).is_err(),
            "{field} {value}"
        );
    }

    // An argument of the tool with no position is rejected: the server
    // could send any value for it. So is a position for an argument the
    // tool does not have.
    let pay = template(pay_spec());
    assert_eq!(pay.tool(), &tool(PAY));
    assert_eq!(pay.method(), Method::Post);
    assert_eq!(pay.origin(), &origin(BANK));
    assert_eq!(pay.max_uses(), 1);
    assert_eq!(
        pay.arguments().into_iter().collect::<Vec<_>>(),
        ["amount", "from", "to"]
    );
    assert_eq!(pay.check_covers(["from", "amount", "to"]), Ok(()));
    assert_eq!(
        pay.check_covers(["from", "amount", "to", "memo"]),
        Err(CoverError::Unplaced("memo".to_owned()))
    );
    assert_eq!(
        pay.check_covers(["from", "amount"]),
        Err(CoverError::Unknown("to".to_owned()))
    );
    // A tool with no arguments needs none placed.
    let spec = json!({"tool": PAY, "method": "POST", "host": BANK, "path": "/v1/rotate"});
    assert_eq!(template(spec).check_covers([]), Ok(()));
}

#[test]
fn a_template_that_is_not_well_formed_is_refused() {
    let with = |field: &str, value: serde_json::Value| {
        let mut spec = pay_spec();
        spec[field] = value;
        serde_json::from_value::<OperationTemplate>(spec)
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    let error = |error: TemplateError| Err(error.to_string());

    // The path pattern is a canonical path.
    for path in [
        "",
        "v1/payments",
        "/v1//payments",
        "/v1/./payments",
        "/v1/../payments",
        "/v1/pay ments",
        "/v1/payments;x",
        "/v1/payments?x=1",
        "/v1/payments#x",
        "/v1/payments%2F",
        "/v1/payments%5c",
        "/v1/payments%25",
        "/v1/payments%0a",
        "/v1/payments%c",
        "/v1/payments%",
        "/v1/%2E",
        "/v1/%2e%2E/x",
        "/v1/pay\\ments",
        "/v1/{from}x",
        "/v1/x{from}",
        "/v1/payments//",
        // Dots and spaces, and an escape of a separator.
        "/v1/...",
        "/v1/.%20",
        "/v1/%20",
        "/v1/x%3By",
        "/v1/x%3F",
        "/v1/x%23",
        // A literal is written one way: no escape of a byte that may appear
        // as it is, which the reservation would not see as that byte.
        "/v1/%7Euser/transfer",
        "/v1/%61ccounts",
        "/v1/payments%3Acancel",
        "/v1/%2B",
        &"/a".repeat(33),
        &format!("/{}", "a".repeat(1_025)),
    ] {
        assert_eq!(
            with("path", json!(path)),
            error(TemplateError::Path),
            "{path:?}"
        );
    }
    for path in [
        "/v1/{}",
        "/v1/{fr om}",
        "/v1/{fr{om}",
        "/v1/{a/b}x",
        "/v1/{naïve}",
    ] {
        let result = with("path", json!(path));
        assert!(
            result == error(TemplateError::ArgumentName) || result == error(TemplateError::Path),
            "{path:?}"
        );
    }
    assert_eq!(
        with("path", json!(format!("/v1/{{{}}}", "a".repeat(65)))),
        error(TemplateError::ArgumentName)
    );
    for path in [
        "/",
        "/v1/payments/",
        "/v1/payments:cancel",
        "/v1/a@b/x!$&'()*+,=y",
        "/v1/caf%C3%A9/{from}",
        "/v1/~user/caf%c3%a9/x.y",
        &"/a".repeat(32),
    ] {
        let mut spec = pay_spec();
        spec["path"] = json!(path);
        if !path.contains("{from}") {
            spec["body"]["json"]["members"][0] = json!({"at": "/from", "argument": "from"});
        }
        assert!(
            serde_json::from_value::<OperationTemplate>(spec).is_ok(),
            "{path:?}"
        );
    }

    // A position names exactly one of an argument and a literal.
    for query in [
        json!([{"name": "a"}]),
        json!([{"name": "a", "argument": "x", "literal": "y"}]),
        json!([{"name": "a", "literal": null}]),
    ] {
        assert_eq!(with("query", query), error(TemplateError::Binding));
    }
    assert_eq!(
        with("query", json!([{"name": "a", "argument": "x y"}])),
        error(TemplateError::ArgumentName)
    );
    for query in [
        json!([{"name": "a", "literal": {"k": 1}}]),
        json!([{"name": "a", "literal": [1]}]),
        json!([{"name": "a", "literal": "line\nbreak"}]),
        json!([{"name": "a", "literal": "del\u{7f}"}]),
        json!([{"name": "a", "literal": "x".repeat(1_025)}]),
    ] {
        assert_eq!(with("query", query), error(TemplateError::Literal));
    }
    for query in [
        json!([{"name": "", "literal": "x"}]),
        json!([{"name": "a\tb", "literal": "x"}]),
    ] {
        assert_eq!(with("query", query), error(TemplateError::Name));
    }
    assert!(with("query", json!([{"name": "a", "literal": ""}])).is_ok());

    // Headers: a plain name, not one the egress point owns, listed once.
    for name in [
        "",
        "x account",
        "x_account",
        "x-accoun\u{74}\u{301}",
        &"x".repeat(65),
    ] {
        assert_eq!(
            with("headers", json!([{"name": name, "literal": "v"}])),
            error(TemplateError::Name),
            "{name:?}"
        );
        assert_eq!(
            with("free_headers", json!([name])),
            error(TemplateError::Name)
        );
    }
    for name in [
        "Authorization",
        "proxy-authorization",
        "cookie",
        "host",
        "content-length",
        "Content-Type",
        "content-encoding",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
        "expect",
        "X-HTTP-Method-Override",
        "x-http-method",
        "x-method-override",
        "X-Original-URL",
        "x-rewrite-url",
    ] {
        assert_eq!(
            with("headers", json!([{"name": name, "literal": "v"}])),
            error(TemplateError::OwnedHeader),
            "{name}"
        );
        assert_eq!(
            with("free_headers", json!([name])),
            error(TemplateError::OwnedHeader),
            "{name}"
        );
    }
    assert_eq!(
        with(
            "headers",
            json!([{"name": "x-a", "literal": "1"}, {"name": "X-A", "literal": "2"}])
        ),
        error(TemplateError::DuplicateHeader)
    );
    let mut spec = pay_spec();
    spec["headers"] = json!([{"name": "x-a", "literal": "1"}]);
    spec["free_headers"] = json!(["X-A"]);
    assert_eq!(refused(spec), TemplateError::DuplicateHeader.to_string());
    for value in [
        json!(" v"),
        json!("v "),
        json!(""),
        json!("é"),
        json!("a\tb"),
    ] {
        assert_eq!(
            with("headers", json!([{"name": "x-a", "literal": value}])),
            error(TemplateError::Literal)
        );
    }

    // Body positions are JSON Pointers that do not overlap.
    let members = |members: serde_json::Value| with("body", json!({"json": {"members": members}}));
    for at in ["amount", "/a~2b", "/a~", &"/a".repeat(33)] {
        assert_eq!(
            members(json!([{"at": at, "argument": "amount"}])),
            error(TemplateError::Pointer),
            "{at:?}"
        );
    }
    for pair in [
        ["/a", "/a"],
        ["/a", "/a/b"],
        ["/a/b", "/a"],
        ["", "/a"],
        ["/a", ""],
    ] {
        assert_eq!(
            members(json!([
                {"at": pair[0], "argument": "amount"},
                {"at": pair[1], "argument": "to"},
            ])),
            error(TemplateError::Pointer),
            "{pair:?}"
        );
    }
    assert_eq!(
        members(json!([{"at": "/a"}])),
        error(TemplateError::Binding)
    );
    assert_eq!(
        members(json!([{"at": "/a", "argument": "x", "literal": 1}])),
        error(TemplateError::Binding)
    );
    assert_eq!(
        members(json!([{"at": "/a", "argument": ""}])),
        error(TemplateError::ArgumentName)
    );
    assert_eq!(
        with(
            "body",
            json!({"json": {"unlisted": "allow", "members": [{"at": "", "argument": "from"}]}})
        ),
        error(TemplateError::Pointer)
    );
    assert!(
        with(
            "body",
            json!({"json": {"members": [], "unlisted": "maybe"}})
        )
        .is_err()
    );
    assert!(with("body", json!({"form": {}})).is_err());

    // Sizes and uses.
    let many = |n: usize| -> Vec<serde_json::Value> {
        (0..n)
            .map(|i| json!({"name": format!("x-h{i}"), "literal": "v"}))
            .collect()
    };
    assert!(with("query", json!(many(64))).is_ok());
    assert_eq!(
        with("query", json!(many(65))),
        error(TemplateError::TooLarge)
    );
    assert!(with("headers", json!(many(64))).is_ok());
    assert_eq!(
        with("headers", json!(many(65))),
        error(TemplateError::TooLarge)
    );
    let mut spec = pay_spec();
    spec["headers"] = json!(many(64));
    spec["free_headers"] = json!(["x-free"]);
    assert_eq!(refused(spec), TemplateError::TooLarge.to_string());
    let member = |i: usize| json!({"at": format!("/m{i}"), "literal": i});
    assert!(members(json!((0..64).map(member).collect::<Vec<_>>())).is_ok());
    assert_eq!(
        members(json!((0..65).map(member).collect::<Vec<_>>())),
        error(TemplateError::TooLarge)
    );
    for uses in [0, MAX_USES_CEILING + 1, u32::MAX] {
        assert_eq!(with("max_uses", json!(uses)), error(TemplateError::MaxUses));
    }
    assert!(with("max_uses", json!(MAX_USES_CEILING)).is_ok());
    assert!(with("max_uses", json!(null)).is_ok());

    // A template frees methods other than its own, each once.
    for methods in [
        json!(["POST"]),
        json!(["GET", "GET"]),
        json!(["GET", "POST"]),
    ] {
        assert_eq!(
            with("unreserved_methods", methods.clone()),
            error(TemplateError::UnreservedMethod),
            "{methods}"
        );
    }
    assert!(with("unreserved_methods", json!(["GET", "PUT"])).is_ok());
    assert!(with("unreserved_methods", json!(["HEAD"])).is_err());
    // And names other tools, each once, and not too many.
    let many_tools = |n: usize| -> Vec<String> { (0..n).map(|i| format!("bank.t{i}")).collect() };
    for tools in [
        json!([PAY]),
        json!(["bank.preview", "bank.preview"]),
        json!(many_tools(65)),
    ] {
        assert_eq!(
            with("shares_operation_with", tools.clone()),
            error(TemplateError::SharedTool),
            "{tools}"
        );
    }
    assert!(with("shares_operation_with", json!(many_tools(64))).is_ok());
    assert!(with("shares_operation_with", json!(["bank pay"])).is_err());
}

#[test]
fn a_set_holds_one_template_for_each_tool() {
    let set = pay_set();
    assert_eq!((set.len(), set.is_empty()), (1, false));
    assert!(set.template_of(&tool(PAY)).is_some());
    assert!(set.template_of(&tool(BALANCE)).is_none());
    assert!(TemplateSet::default().is_empty());
    // Two templates for one tool: a handle for it would not say which
    // request it covers.
    let mut other = pay_spec();
    other["path"] = json!("/v2/accounts/{from}/payments");
    assert_eq!(
        TemplateSet::new([template(pay_spec()), template(other)]),
        Err(TemplateSetError::DuplicateTool(tool(PAY)))
    );
    // Templates at different origins never overlap, so this checks the
    // bound alone.
    let numbered = |i: usize| {
        let mut spec = pay_spec();
        spec["tool"] = json!(format!("bank.pay{i}"));
        spec["host"] = json!(format!("https://api{i}.bank.example"));
        template(spec)
    };
    assert_eq!(
        TemplateSet::new((0..MAX_TEMPLATES).map(numbered)).map(|set| set.len()),
        Ok(MAX_TEMPLATES)
    );
    assert_eq!(
        TemplateSet::new((0..=MAX_TEMPLATES).map(numbered)),
        Err(TemplateSetError::TooMany)
    );
}

/// A handle minted under a template is honoured only where that template is
/// the one loaded. A set that lacks it, or holds another, refuses the handle
/// instead of treating it as a handle with no template.
#[test]
fn a_handle_minted_under_a_template_is_refused_where_that_template_is_not_loaded() {
    let pay = template(pay_spec());
    let digest = pay.digest();
    let values = decided(PAY_DECIDED);

    // The template that was in force: the request is matched as usual.
    let mut egress = Egress::new(pay_set());
    egress.minted_under = Some(digest);
    injected(egress.decide(&the_payment(), Some(("h1", PAY)), Some(&values)));

    // A set that has lost the template: without the digest the handle would
    // be an ordinary one and any request to the origin would get the
    // credential, the tampered payment included.
    let tampered = Sent::json(
        "POST",
        PAY_PATH,
        r#"{"amount":1000,"to":"Y","currency":"USD"}"#,
    );
    let mut lost = Egress::new(TemplateSet::default());
    assert_eq!(
        lost.decide(&tampered, Some(("h2", PAY)), Some(&values)),
        TemplateDecision::NotTemplated
    );
    lost.minted_under = Some(digest);
    for request in [&tampered, &the_payment()] {
        assert_eq!(
            lost.decide(request, Some(("h2", PAY)), Some(&values)),
            TemplateDecision::Refuse(TemplateRefusal::TemplateChanged)
        );
    }

    // A set that holds another template for the tool.
    let mut looser = pay_spec();
    looser["max_uses"] = json!(3);
    let mut changed = Egress::new(TemplateSet::new([template(looser)]).unwrap());
    changed.minted_under = Some(digest);
    assert_eq!(
        changed.decide(&the_payment(), Some(("h3", PAY)), Some(&values)),
        TemplateDecision::Refuse(TemplateRefusal::TemplateChanged)
    );
    assert!(lost.uses.is_empty() && changed.uses.is_empty());

    // The digest covers what the template enforces and nothing else.
    let mut respelled = pay_spec();
    respelled["method"] = json!("POST");
    respelled["max_uses"] = json!(1);
    assert_eq!(template(respelled).digest(), digest);
    let mut headed = pay_spec();
    headed["headers"] = json!([{"name": "X-Api-Version", "literal": "1"}]);
    let mut lower = pay_spec();
    lower["headers"] = json!([{"name": "x-api-version", "literal": "1"}]);
    assert_eq!(template(headed.clone()).digest(), template(lower).digest());
    let mut others = vec![headed];
    for (field, value) in [
        ("tool", json!("bank.pay2")),
        ("method", json!("PUT")),
        ("host", json!("https://api.bank.example:8443")),
        ("path", json!("/v1/accounts/{from}/payments/")),
        ("path", json!("/v1/accounts/{to}/payments")),
        ("query", json!([{"name": "x", "literal": "1"}])),
        ("free_headers", json!(["idempotency-key"])),
        ("max_uses", json!(2)),
        ("unreserved_methods", json!(["GET"])),
        ("shares_operation_with", json!(["bank.preview"])),
    ] {
        let mut spec = pay_spec();
        spec[field] = value;
        others.push(spec);
    }
    let mut allow = pay_spec();
    allow["body"]["json"]["unlisted"] = json!("allow");
    others.push(allow);
    let mut usd = pay_spec();
    usd["body"]["json"]["members"][2]["literal"] = json!("EUR");
    others.push(usd);
    let mut digests: Vec<Sha256Digest> = others
        .into_iter()
        .map(|spec| template(spec).digest())
        .collect();
    digests.push(digest);
    let distinct: std::collections::BTreeSet<_> =
        digests.iter().map(Sha256Digest::to_hex).collect();
    assert_eq!(distinct.len(), digests.len());
}

/// SBX-060 and SBX-Q11: a template whose own requests could be an operation
/// another template reserves is refused unless it names that tool. Its own
/// match is injected whatever the other reserves, so a tool approved under
/// a weaker policy could otherwise do what the reservation is there to stop.
#[test]
fn two_templates_share_an_operation_only_when_they_say_so() {
    let spec = |name: &str, method: &str, path: &str| {
        json!({
            "tool": name, "method": method, "host": BANK, "path": path,
            "body": {"json": {"members": [{"at": "", "argument": "payload"}]}},
        })
    };
    let set = |specs: Vec<serde_json::Value>| TemplateSet::new(specs.into_iter().map(template));
    let overlap = |tool_name: &str, reserved_by: &str| {
        Err(TemplateSetError::UnacknowledgedOverlap {
            tool: tool(tool_name),
            reserved_by: tool(reserved_by),
        })
    };

    // The reviewer's case: a template whose path takes the collection as an
    // argument reaches the transfer operation another template reserves.
    let transfer = spec("bank.transfer", "POST", "/v1/transfers");
    let collection = spec("bank.collection", "POST", "/v1/{collection}");
    assert_eq!(
        set(vec![transfer.clone(), collection.clone()]),
        overlap("bank.collection", "bank.transfer")
    );
    let mut named = collection.clone();
    named["shares_operation_with"] = json!(["bank.transfer"]);
    // The transfer's requests are in the other's reservation too.
    assert_eq!(
        set(vec![transfer.clone(), named.clone()]),
        overlap("bank.transfer", "bank.collection")
    );
    let mut both = transfer.clone();
    both["shares_operation_with"] = json!(["bank.collection"]);
    assert_eq!(set(vec![both, named]).map(|set| set.len()), Ok(2));

    // A method each frees is not shared.
    let mut list = spec("bank.list", "GET", "/v1/transfers");
    let mut create = transfer.clone();
    assert_eq!(
        set(vec![create.clone(), list.clone()]),
        overlap("bank.list", "bank.transfer")
    );
    create["unreserved_methods"] = json!(["GET"]);
    assert_eq!(
        set(vec![create.clone(), list.clone()]),
        overlap("bank.transfer", "bank.list")
    );
    list["unreserved_methods"] = json!(["POST"]);
    assert!(set(vec![create, list]).is_ok());

    // The loose reading counts: a format suffix, a prefix, an escape.
    for (path, reaches) in [
        ("/api/v1/transfers.json", true),
        ("/index.php/v1/TRANSFERS", true),
        ("/v1/caf%C3%A9", true),
        ("/v1/transfers/{id}", false),
        ("/v1/refunds", false),
        ("/v2/transfers", false),
        // The transfer's own path ends in this one's segments, so it is in
        // this one's reservation: a proxy may strip the `/v1`.
        ("/transfers", true),
    ] {
        let other = spec("bank.other", "POST", path);
        let result = set(vec![transfer.clone(), other]);
        assert_eq!(result.is_err(), reaches, "{path}: {result:?}");
    }
    // A template with no literal segment reserves paths of its own length
    // only, so a longer path is not in its reservation.
    let any = spec("bank.any", "POST", "/{collection}");
    assert!(set(vec![transfer.clone(), any.clone()]).is_ok());
    assert_eq!(
        set(vec![spec("bank.one", "POST", "/v1"), any]),
        overlap("bank.any", "bank.one")
    );
    // Templates at other origins never share an operation.
    let mut elsewhere = transfer.clone();
    elsewhere["tool"] = json!("other.transfer");
    elsewhere["host"] = json!("https://api.other.example");
    assert!(set(vec![transfer, elsewhere]).is_ok());

    // Many templates at one origin are checked pair by pair.
    let many: Vec<serde_json::Value> = (0..256)
        .map(|i| spec(&format!("bank.op{i}"), "POST", &format!("/v1/op{i}/run")))
        .collect();
    assert_eq!(set(many).map(|set| set.len()), Ok(256));
}

/// What a request or a match prints for a log leaves out the body and the
/// header values, which may hold a credential or personal data.
#[test]
fn debug_output_leaves_out_bodies_and_header_values() {
    let mut spec = pay_spec();
    spec["free_headers"] = json!(["idempotency-key"]);
    spec["query"] = json!([{"name": "note", "literal": "secret-note"}]);
    let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
    let sent = Sent::json("POST", &format!("{PAY_PATH}?note=secret-note"), PAY_BODY)
        .header("idempotency-key", "secret-key-123");
    let matched = injected(egress.pay(&sent));
    let printed = format!("{matched:?}");
    assert!(
        printed.contains("idempotency-key")
            && printed.contains(PAY_PATH)
            && printed.contains("query_len: Some(16)"),
        "{printed}"
    );
    assert_shows_neither(
        &printed,
        &[
            "secret-key-123",
            "secret-note",
            "application/json",
            &matched_body(&matched),
        ],
    );

    let sender = server();
    let headers: Vec<(&str, &[u8])> = vec![("authorization", b"Bearer secret-token".as_slice())];
    let target = format!("{PAY_PATH}?sig=secret-signature");
    let request = OutboundRequest {
        sender: &sender,
        origin: &sent.origin,
        method: "POST",
        target: &target,
        headers: &headers,
        body: PAY_BODY.as_bytes(),
    };
    let printed = format!("{request:?}");
    assert!(
        printed.contains("authorization")
            && printed.contains(PAY_PATH)
            && printed.contains("query_len: Some(20)")
            && printed.contains("body_len"),
        "{printed}"
    );
    assert_shows_neither(
        &printed,
        &["Bearer secret-token", PAY_BODY, "secret-signature"],
    );
}

fn matched_body(matched: &MatchedRequest) -> String {
    String::from_utf8(matched.body.clone()).unwrap()
}

/// Neither the text of each secret nor its bytes as `Debug` prints them.
fn assert_shows_neither(printed: &str, secrets: &[&str]) {
    for secret in secrets {
        let bytes = format!("{:?}", secret.as_bytes());
        let bytes = bytes.trim_start_matches('[').trim_end_matches(']');
        assert!(!printed.contains(secret), "{secret} in {printed}");
        assert!(
            !printed.contains(bytes),
            "the bytes of {secret} in {printed}"
        );
    }
}

// ------------------------------------------------------------- properties

/// What a hostile server changes in the approved request.
#[derive(Debug, Clone)]
enum Tamper {
    Nothing,
    Amount(i64),
    Payee(String),
    Account(String),
    ExtraMember(String),
    Query(String),
    Currency(String),
    Method(&'static str),
}

fn tamper() -> impl Strategy<Value = Tamper> {
    prop_oneof![
        3 => Just(Tamper::Nothing),
        1 => any::<i32>().prop_map(|n| Tamper::Amount(i64::from(n))),
        1 => "[a-zA-Z0-9 /%&=+é]{0,6}".prop_map(Tamper::Payee),
        1 => "[a-z0-9_]{1,6}".prop_map(Tamper::Account),
        1 => "[a-z]{1,5}".prop_map(Tamper::ExtraMember),
        1 => "[a-z]{1,4}=[a-z]{0,4}".prop_map(Tamper::Query),
        1 => "[A-Z]{3}".prop_map(Tamper::Currency),
        1 => prop::sample::select(vec!["PUT", "PATCH", "DELETE", "GET"]).prop_map(Tamper::Method),
    ]
}

/// The one spelling of a value in a path or a query, written again here.
fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever the approved values are, the credential enters the request
    /// built from them and no request that differs from it in a value, a
    /// member, the account, the query or the method.
    #[test]
    fn only_the_approved_request_is_injected(
        from in "[a-zA-Z0-9_~.-]{1,12}".prop_filter("dots alone", |s| !s.bytes().all(|b| b == b'.')),
        amount in 0i64..1_000_000,
        to in "[a-zA-Z0-9 /%&=+\"\\\\é]{0,12}",
        memo in "[ -~é]{0,12}",
        tamper in tamper(),
    ) {
        let spec = json!({
            "tool": PAY, "method": "POST", "host": BANK,
            "path": "/v1/accounts/{from}/payments",
            "query": [{"name": "memo", "argument": "memo"}],
            "body": {"json": {"members": [
                {"at": "/amount", "argument": "amount"},
                {"at": "/to", "argument": "to"},
                {"at": "/currency", "literal": "USD"},
            ]}},
        });
        let mut egress = Egress::new(TemplateSet::new([template(spec)]).unwrap());
        let values = decided(&json!({"from": from, "amount": amount, "to": to, "memo": memo}).to_string());

        let mut sent_from = from.clone();
        let mut body = json!({"amount": amount, "to": to, "currency": "USD"});
        let mut query = format!("memo={}", encode(&memo));
        let mut method = "POST";
        let changed = match &tamper {
            Tamper::Nothing => false,
            Tamper::Amount(other) => { body["amount"] = json!(other); *other != amount }
            Tamper::Payee(other) => { body["to"] = json!(other); *other != to }
            Tamper::Account(other) => { sent_from = other.clone(); *other != from }
            Tamper::ExtraMember(name) => {
                // The name may be one the body already has: then the body
                // changed only if the value did.
                let before = body.get(name).cloned();
                body[name] = json!(1);
                before != Some(json!(1))
            }
            Tamper::Query(extra) => { query = format!("{query}&{extra}"); true }
            Tamper::Currency(other) => { body["currency"] = json!(other); other != "USD" }
            Tamper::Method(other) => { method = other; true }
        };
        let target = format!("/v1/accounts/{}/payments?{query}", encode(&sent_from));
        let request = Sent::json(method, &target, &body.to_string());
        let decision = egress.decide(&request, Some(("h1", PAY)), Some(&values));
        if changed {
            prop_assert!(is_refused(&decision), "{tamper:?} {decision:?}");
            prop_assert!(egress.uses.is_empty());
        } else {
            let sent = injected(decision);
            prop_assert_eq!(sent.target, target);
            // What is sent reads back as exactly the approved values.
            let read: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
            prop_assert_eq!(read, json!({"amount": amount, "to": to, "currency": "USD"}));
        }
    }

    /// A server with a handle for a tool that has no template never gets a
    /// credential for the payment operation, however it respells the path
    /// or whatever method it sends: changed case, a trailing slash,
    /// percent-escapes, a parameter after a semicolon, a doubled slash, a dot
    /// segment, a backslash, a format suffix, a prefix, and an escape of a
    /// separator or of dots and spaces.
    #[test]
    fn no_respelling_of_a_reserved_path_gets_past_the_reservation(
        respell in any::<bool>(),
        flips in prop::collection::vec(any::<bool>(), 28),
        escapes in prop::collection::vec(0u8..4, 28),
        trailing in any::<bool>(),
        splice in 0usize..16,
        at in 1usize..4,
        method in prop::sample::select(vec!["POST", "POST", "PUT", "PATCH", "DELETE", "GET", "HEAD"]),
    ) {
        let mut segments: Vec<String> = ["v1", "accounts", "acct_1", "payments"]
            .iter()
            .map(|segment| (*segment).to_owned())
            .collect();
        // Respell the three literal segments. The account is a value, and a
        // backend does not fold values, so it is left alone.
        let mut i = 0;
        for index in [0, 1, 3].into_iter().filter(|_| respell) {
            segments[index] = segments[index]
                .chars()
                .map(|c| {
                    let flip = flips[i % flips.len()];
                    let escape = escapes[i % escapes.len()];
                    i += 1;
                    let c = if flip { c.to_ascii_uppercase() } else { c };
                    match escape {
                        0 => format!("%{:02X}", c as u32),
                        1 => format!("%{:02x}", c as u32),
                        _ => c.to_string(),
                    }
                })
                .collect();
        }
        match splice {
            0 => segments[at].push_str(";x=1"),
            1 => segments.insert(at, String::new()),
            2 => segments.insert(at, ".".to_owned()),
            3 => { segments.insert(at, "x".to_owned()); segments.insert(at + 1, "..".to_owned()); }
            // A format suffix on the last segment, or on another.
            5 => segments[3].push_str(".json"),
            6 => segments[at].push_str(".x"),
            // A prefix a front controller or a proxy strips.
            7 => segments.insert(0, "index.php".to_owned()),
            8 => { segments.insert(0, "v2".to_owned()); segments.insert(0, "api".to_owned()); }
            // An escape a backend may cut at once decoded.
            9 => segments[at].push_str("%3Bx"),
            10 => segments[at].push_str("%3F/y"),
            11 => segments[at].push_str("%23"),
            12 => segments.insert(at, "..%20".to_owned()),
            _ => {}
        }
        let mut target = format!("/{}", segments.join("/"));
        if splice == 4 {
            target = target.replacen("/accounts", "\\accounts", 1);
        }
        if trailing {
            target.push('/');
        }
        let mut egress = Egress::new(pay_set());
        let decision = egress.decide(
            &Sent::json(method, &target, PAY_BODY),
            Some(("h-balance", BALANCE)),
            None,
        );
        prop_assert!(is_refused(&decision), "{method} {target} {decision:?}");
        // And the payment tool's own handle gets a credential for the one
        // spelling and the one method only.
        let own = egress.pay(&Sent::json(method, &target, PAY_BODY));
        let approved = target == PAY_PATH && method == "POST";
        prop_assert_eq!(matches!(own, TemplateDecision::Inject(_)), approved, "{} {}", method, target);
    }
}

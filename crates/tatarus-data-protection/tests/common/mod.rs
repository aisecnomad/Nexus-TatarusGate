#![allow(dead_code)]
#![cfg(test)]

//! A shared world for the integration tests of `tatarus-data-protection`:
//! the destinations of the specification's two tables, sample values built at
//! run time, and helpers that look through a message the way a capture at the
//! destination would.
//!
//! Synthetic credentials are put together from pieces here and are not
//! written out whole in any source file, so that a secret scanner reading
//! this repository finds nothing to report and a reader sees at once which
//! values are fakes.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;
use tatarus_core::{BackendName, ManualClock, PersonId, TrustTier, UnixMillis};
use tatarus_data_protection::destination::{Destination, Target};
use tatarus_data_protection::profile::{
    EntitySpan, NamedEntityProfile, NamedEntitySetting, ProfileUnavailable,
};
use tatarus_data_protection::protect::{Backend, Forward, Outcome, Protector, Refusal, Route};
use tatarus_data_protection::setting::{Edition, Setting};

pub(crate) fn clock() -> ManualClock {
    ManualClock::new(UnixMillis::EPOCH)
}

pub(crate) fn protector() -> Protector {
    Protector::new().expect("the verification pin is accepted")
}

pub(crate) fn tier(n: u8) -> Option<TrustTier> {
    Some(TrustTier::new(n).expect("a tier from 0 to 3"))
}

/// Core's defaults with the named-entity profile switched off, so that a
/// test of the pattern profile does not need an engine. A route that leaves
/// the profile at its default refuses on external destinations while no
/// engine is supplied; `profiles.rs` tests that.
pub(crate) fn core_route() -> Route {
    Route {
        setting: Setting::defaults(Edition::Core),
        named_entity: NamedEntitySetting::Off,
    }
}

/// Enterprise's defaults, named-entity profile off, for the same reason.
pub(crate) fn enterprise_route() -> Route {
    Route {
        setting: Setting::defaults(Edition::Enterprise),
        named_entity: NamedEntitySetting::Off,
    }
}

/// A route that takes the defaults of `edition` as they stand, the
/// named-entity profile included.
pub(crate) fn default_route(edition: Edition) -> Route {
    Route::new(Setting::defaults(edition))
}

/// A named-entity engine that finds the names it was given, wherever they
/// occur, and counts how often it was asked.
#[derive(Debug, Clone)]
pub(crate) struct NameFinder {
    pub(crate) names: Vec<String>,
    pub(crate) calls: Arc<AtomicUsize>,
}

impl NameFinder {
    pub(crate) fn new(names: &[&str]) -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                names: names.iter().map(|n| (*n).to_owned()).collect(),
                calls: Arc::clone(&calls),
            },
            calls,
        )
    }
}

impl NamedEntityProfile for NameFinder {
    fn find(&self, text: &str) -> Result<Vec<EntitySpan>, ProfileUnavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut spans = Vec::new();
        for name in &self.names {
            for (start, matched) in text.match_indices(name.as_str()) {
                spans.push(EntitySpan {
                    start,
                    end: start.saturating_add(matched.len()),
                });
            }
        }
        Ok(spans)
    }
}

// ---- Destinations -------------------------------------------------------

pub(crate) fn destination(
    target: Target,
    domain_approved: bool,
    tier: Option<TrustTier>,
) -> Destination {
    Destination {
        target,
        domain_approved,
        tier,
    }
}

/// An internal tool in an approved processing domain, at tier 0.
pub(crate) fn internal_tool() -> Destination {
    destination(Target::InternalTool, true, tier(0))
}

/// A model route inside the deployment, in an approved domain.
pub(crate) fn internal_model() -> Destination {
    destination(Target::ModelRoute { external: false }, true, tier(0))
}

/// A model route outside the deployment.
pub(crate) fn external_model() -> Destination {
    destination(Target::ModelRoute { external: true }, true, tier(0))
}

/// Every kind of credential this crate has a rule for, each in a sentence or
/// a structure the way it turns up, with a name for failure messages.
pub(crate) fn credentials() -> Vec<(&'static str, String)> {
    vec![
        (
            "cloud access key",
            format!("aws_access_key_id = {}", cloud_key()),
        ),
        ("private key block", private_key_block()),
        ("bearer token", format!("Authorization: {}", bearer_token())),
        ("json web token", format!("session token {}", jwt())),
        ("github token", format!("export GH={}", github_token())),
        (
            "connection string",
            format!("cannot connect to {} (timeout)", connection_string()),
        ),
        (
            "assigned password",
            "DB_PASSWORD = \"Zx9!kLm2#pQr7\"".to_owned(),
        ),
    ]
}

/// The part of each credential in `credentials` that must not survive: what
/// a capture would search for.
pub(crate) fn credential_values() -> Vec<String> {
    vec![
        cloud_key(),
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAq7BFUpkGp3".to_owned(),
        "q8Zr1TnVw3KxLp9dFy7HcBs2mGeU4jAo".to_owned(),
        jwt_signature(),
        github_token(),
        "Tr0ub4dor-9x2Wq".to_owned(),
        "Zx9!kLm2#pQr7".to_owned(),
    ]
}

/// The destinations that do not leave content inside an approved domain.
pub(crate) fn inside() -> Vec<(&'static str, Destination)> {
    vec![
        ("internal tool, tier 0", internal_tool()),
        (
            "internal tool, tier 1",
            destination(Target::InternalTool, true, tier(1)),
        ),
        ("internal model route", internal_model()),
    ]
}

/// The kinds of destination that `DAT-015` lists, and the tier 3 case, each
/// with a name for failure messages.
pub(crate) fn crossings() -> Vec<(&'static str, Destination)> {
    vec![
        (
            "external egress",
            destination(Target::ExternalEgress, true, tier(0)),
        ),
        (
            "external model route",
            destination(Target::ModelRoute { external: true }, true, tier(0)),
        ),
        (
            "unapproved model route",
            destination(Target::ModelRoute { external: false }, false, tier(0)),
        ),
        (
            "tier 2 destination",
            destination(Target::InternalTool, true, tier(2)),
        ),
        (
            "tier 3 destination",
            destination(Target::InternalTool, true, tier(3)),
        ),
        (
            "memory write",
            destination(Target::MemoryWrite, true, tier(0)),
        ),
    ]
}

/// Every destination there is, inside or across.
pub(crate) fn every_destination() -> Vec<(&'static str, Destination)> {
    let mut all = inside();
    all.extend(crossings());
    all.push((
        "internal tool, domain not approved",
        destination(Target::InternalTool, false, tier(0)),
    ));
    all.push((
        "internal tool, no recorded tier",
        destination(Target::InternalTool, true, None),
    ));
    all
}

// ---- Sample values ------------------------------------------------------

/// An email address that no one has.
pub(crate) fn email() -> String {
    ["canary.alice", "@", "example.org"].concat()
}

/// A second one, for tests that need two distinct values.
pub(crate) fn other_email() -> String {
    ["canary.bob", "@", "example.net"].concat()
}

/// A test card number with a valid checksum, as a payment processor
/// documents it.
pub(crate) fn card() -> String {
    ["4111", "1111", "1111", "1111"].concat()
}

/// The same number as it is usually typed.
pub(crate) fn card_spaced() -> String {
    ["4111", "1111", "1111", "1111"].join(" ")
}

/// A documented example IBAN, which has a valid check digit.
pub(crate) fn iban() -> String {
    ["GB82", "WEST", "1234", "5698", "7654", "32"].concat()
}

/// A national identifier of the US Social Security form.
pub(crate) fn national_id() -> String {
    ["123", "45", "6789"].join("-")
}

/// An AWS access key identifier. This is the example value of the vendor's
/// own documentation.
pub(crate) fn cloud_key() -> String {
    ["AKIA", "IOSFODNN7EXAMPLE"].concat()
}

/// A GitHub personal access token of the documented shape.
pub(crate) fn github_token() -> String {
    ["ghp", "_", &"a1B2".repeat(9)].concat()
}

/// A bearer token of the kind an `Authorization` header carries.
pub(crate) fn bearer_token() -> String {
    ["Bearer ", "q8Zr1TnV", "w3KxLp9d", "Fy7HcBs2", "mGeU4jAo"].concat()
}

/// A JSON web token: a made-up header (`{"alg":"HS256"}`), payload
/// (`{"sub":"1234567890"}`) and signature, with no key behind them. Put
/// together from pieces so that it is not written out whole in this file.
pub(crate) fn jwt() -> String {
    [
        "eyJhbGciOiJIUzI1NiJ9",
        ".",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        ".",
        jwt_signature().as_str(),
    ]
    .concat()
}

/// The last part of `jwt`.
pub(crate) fn jwt_signature() -> String {
    ["dozjgNryP4J3jVmNHl0w5N_X", "gL0n3I9PlFUP0THsR8U"].concat()
}

/// A PEM private key block with a body that is not a key.
pub(crate) fn private_key_block() -> String {
    let label = ["RSA", " ", "PRIVATE", " ", "KEY"].concat();
    let body = [
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAq7BFUpkGp3+LQmlQ",
        "Yx2eqzDV+xeG8kx/sQFV18S5JhzGeIJNA72wSeJ1w8eC9xqIhYOW7ZpJ2XGzGO6q",
        "pdnEcVYVnQIDAQAB",
    ]
    .join("\n");
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----")
}

/// A connection string with a password in it.
pub(crate) fn connection_string() -> String {
    [
        "postgres://svc_app:",
        "Tr0ub4dor-9x2Wq",
        "@db.internal:5432/orders",
    ]
    .concat()
}

// ---- Looking at what comes out -----------------------------------------

/// All the text of a JSON value that a destination would read: every key,
/// every string and the text of every number, one per line. A capture of the
/// wire form would hold these (some of them escaped), so a value that is in
/// none of these is not in the message.
pub(crate) fn text_of(value: &Value) -> String {
    fn walk(value: &Value, out: &mut String) {
        match value {
            Value::Null | Value::Bool(_) => {}
            Value::Number(n) => {
                out.push_str(&n.to_string());
                out.push('\n');
            }
            Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            Value::Object(map) => {
                for (k, v) in map {
                    out.push_str(k);
                    out.push('\n');
                    walk(v, out);
                }
            }
        }
    }
    let mut out = String::new();
    walk(value, &mut out);
    out
}

/// Whether `needle` is in the message in clear, in the decoded text or in the
/// wire form.
pub(crate) fn in_clear(value: &Value, needle: &str) -> bool {
    text_of(value).contains(needle)
        || serde_json::to_string(value)
            .expect("a JSON value serialises")
            .contains(needle)
}

pub(crate) fn forwarded(outcome: Outcome) -> Forward {
    match outcome {
        Outcome::Forward(forward) => forward,
        Outcome::Refuse(refusal) => panic!("expected the message to go on, got {refusal:?}"),
    }
}

pub(crate) fn refused(outcome: Outcome) -> Refusal {
    match outcome {
        Outcome::Refuse(refusal) => refusal,
        Outcome::Forward(forward) => panic!("expected a refusal, got {forward:?}"),
    }
}

pub(crate) fn backend(name: &str, owner: Option<&str>) -> Backend {
    Backend {
        name: BackendName::parse(name).expect("a backend name"),
        owner: owner.map(|o| PersonId::parse(o).expect("a person id")),
    }
}

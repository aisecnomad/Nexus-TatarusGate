//! The Registry's cumulative limit on a tool: the running totals each call of
//! the tool is under, and the amount the call spends, read from the canonical
//! bytes of its request (specification, *High-impact actions*, "Limits are
//! cumulative"). How the mint reserves them is in `running_totals.rs`.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::time::Duration;

use proptest::prelude::*;
use tatarus_canon::{Limits, Number, Object, Value, parse, to_canonical_bytes};
use tatarus_core::{BackendName, Namespace, OperationId, Reason, Sha256Digest, ToolName};
use tatarus_token::{Counter, Limit, LimitError, SpendError, ToolLimit};

/// 2^53 - 1, the largest integer every JSON reader holds exactly.
const MAX_SAFE: u64 = 9_007_199_254_740_991;
/// 2^53, from which the parser refuses every number below 10^21.
const TWO_53: f64 = 9_007_199_254_740_992.0;
const ARGUMENT: &str = "amount_minor";
const DAY: Duration = Duration::from_secs(86_400);

struct Names {
    namespace: Namespace,
    backend: BackendName,
    tool: ToolName,
}

impl Names {
    fn new(namespace: &str, backend: &str, tool: &str) -> Self {
        Self {
            namespace: Namespace::parse(namespace).unwrap(),
            backend: BackendName::parse(backend).unwrap(),
            tool: ToolName::parse(tool).unwrap(),
        }
    }

    /// The limit the Registry of tenant `acme` sets on `transfer_funds`: at
    /// most 5,000.00 a day.
    fn transfer() -> Self {
        Self::new("acme", "erp-billing", "transfer_funds")
    }

    fn limit(&self, window: Duration) -> ToolLimit<'_> {
        ToolLimit {
            namespace: &self.namespace,
            backend: &self.backend,
            tool: &self.tool,
            argument: ARGUMENT,
            ceiling: 500_000,
            window,
        }
    }
}

/// The canonical bytes of the request written as `text`.
fn canonical(text: &str) -> Vec<u8> {
    to_canonical_bytes(&parse(text.as_bytes(), &Limits::DEFAULT).unwrap())
}

/// The canonical bytes of a call of `tool` with `arguments`, written as JSON.
fn call(tool: &str, arguments: &str) -> Vec<u8> {
    canonical(&format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#
    ))
}

/// The canonical bytes of a call of `transfer_funds` whose amount is `amount`.
fn call_with(amount: Number) -> Vec<u8> {
    let mut arguments = Object::new();
    arguments.insert(ARGUMENT, Value::Number(amount)).unwrap();
    arguments.insert("currency", Value::from("EUR")).unwrap();
    let mut params = Object::new();
    params
        .insert("name", Value::from("transfer_funds"))
        .unwrap();
    params
        .insert("arguments", Value::Object(arguments))
        .unwrap();
    let mut request = Object::new();
    request.insert("jsonrpc", Value::from("2.0")).unwrap();
    request
        .insert("id", Value::Number(Number::from_u64(7).unwrap()))
        .unwrap();
    request.insert("method", Value::from("tools/call")).unwrap();
    request.insert("params", Value::Object(params)).unwrap();
    to_canonical_bytes(&Value::Object(request))
}

// ---------------------------------------------------------------------------
// The running totals.

#[test]
fn the_registrys_limit_puts_each_call_under_its_users_and_its_agents_running_totals() {
    let names = Names::transfer();
    let limits = names.limit(DAY).limits().unwrap();
    assert_eq!(
        limits.iter().map(Limit::counter).collect::<Vec<_>>(),
        [Counter::User, Counter::Agent],
        "no total over every user: under the same ceiling it would bind before either"
    );
    for limit in &limits {
        assert_eq!(limit.id().as_str(), "tool:acme/erp-billing/transfer_funds");
        assert_eq!(limit.ceiling(), 500_000);
        assert_eq!(limit.window(), DAY);
    }
}

#[test]
fn each_tenant_backend_and_tool_keeps_its_own_totals() {
    let names = [
        Names::new("acme", "erp-billing", "transfer_funds"),
        Names::new("globex", "erp-billing", "transfer_funds"),
        Names::new("acme", "erp-payroll", "transfer_funds"),
        Names::new("acme", "erp-billing", "refund"),
        Names::new("acme", "erp-billing", "transfer_funds.v2"),
    ];
    let ids: BTreeSet<String> = names
        .iter()
        .map(|names| {
            names.limit(DAY).limits().unwrap()[0]
                .id()
                .as_str()
                .to_owned()
        })
        .collect();
    assert_eq!(ids.len(), names.len(), "{ids:?}");
}

#[test]
fn the_longest_names_still_make_a_limit() {
    let names = Names::new(&"n".repeat(63), &"b".repeat(63), &"t".repeat(128));
    // The longest name of a tool's limit fits under the bound, or `limits`
    // would have refused it.
    let limits = names.limit(DAY).limits().unwrap();
    assert_eq!(limits[0].id().as_str().len(), 261);
}

#[test]
fn a_window_of_no_length_makes_no_limit() {
    let names = Names::transfer();
    assert_eq!(
        names.limit(Duration::ZERO).limits().unwrap_err(),
        LimitError::EmptyWindow
    );
}

// ---------------------------------------------------------------------------
// The amount.

#[test]
fn the_amount_is_the_argument_in_the_bytes_that_will_be_forwarded() {
    let names = Names::transfer();
    let limit = names.limit(DAY);
    let cases = [
        (r#"{"amount_minor":125000,"currency":"EUR"}"#, 125_000),
        (r#"{"amount_minor":1}"#, 1),
        (r#"{"amount_minor":9007199254740991}"#, MAX_SAFE),
        // The canonical form writes every spelling of a number one way, and
        // that way is what the backend receives.
        (r#"{"amount_minor":1.25e5}"#, 125_000),
        (r#"{"amount_minor":125000.0}"#, 125_000),
        // Only the argument itself counts, not a member of the same name
        // deeper in the arguments.
        (r#"{"memo":{"amount_minor":1},"amount_minor":300}"#, 300),
    ];
    for (arguments, amount) in cases {
        assert_eq!(
            limit.amount(&call("transfer_funds", arguments)),
            Ok(amount),
            "{arguments}"
        );
    }
}

#[test]
fn an_amount_that_is_not_a_whole_positive_number_of_minor_units_is_refused() {
    let names = Names::transfer();
    let limit = names.limit(DAY);
    for amount in [
        "0",
        "-0",
        "-1",
        "-125000",
        "0.5",
        "1250.75",
        // From 10^21 the canonical form has an exponent, and the value is a
        // double that stands for many integers.
        "1e21",
        "1e300",
        r#""125000""#,
        r#""1250.00""#,
        "null",
        "true",
        "[125000]",
        r#"{"value":125000}"#,
    ] {
        let arguments = format!(r#"{{"amount_minor":{amount}}}"#);
        assert_eq!(
            limit.amount(&call("transfer_funds", &arguments)),
            Err(SpendError::NotAnAmount),
            "{amount}"
        );
    }
}

#[test]
fn a_call_that_names_no_amount_is_refused() {
    let names = Names::transfer();
    let limit = names.limit(DAY);
    for arguments in [
        r#"{"currency":"EUR"}"#,
        // Another name. A spelling that differs only in case is refused as
        // ambiguous instead (below).
        r#"{"amount":125000}"#,
        r#"{"memo":{"amount_minor":125000}}"#,
        "{}",
        "[125000]",
        "null",
    ] {
        assert_eq!(
            limit.amount(&call("transfer_funds", arguments)),
            Err(SpendError::NoAmount),
            "{arguments}"
        );
    }
    let without = canonical(
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"transfer_funds"}}"#,
    );
    assert_eq!(limit.amount(&without), Err(SpendError::NoAmount));
}

#[test]
fn an_amount_that_a_reader_ignoring_case_could_take_from_another_member_is_refused() {
    // A backend that matches member names ignoring case, as Go's
    // `encoding/json` does, binds every spelling below to one field and keeps
    // the last, which here is the 900,000.
    let names = Names::transfer();
    let camel = ToolLimit {
        argument: "amountMinor",
        ..names.limit(DAY)
    };
    assert_eq!(
        camel.amount(&call("transfer_funds", r#"{"amountMinor":1}"#)),
        Ok(1)
    );
    for arguments in [
        r#"{"amountMinor":1,"amountminor":900000}"#,
        r#"{"AMOUNTMINOR":900000,"amountMinor":1}"#,
        r#"{"amountminor":900000}"#,
    ] {
        assert_eq!(
            camel.amount(&call("transfer_funds", arguments)),
            Err(SpendError::Ambiguous),
            "{arguments}"
        );
    }

    // Go also folds the Kelvin sign with `k` and the long s with `s`.
    let risk = ToolLimit {
        argument: "risk_amount",
        ..names.limit(DAY)
    };
    let kelvin = char::from_u32(0x212A).unwrap();
    let long_s = char::from_u32(0x017F).unwrap();
    for variant in [format!("ris{kelvin}_amount"), format!("ri{long_s}k_amount")] {
        let arguments = format!(r#"{{"risk_amount":1,"{variant}":900000}}"#);
        assert_eq!(
            risk.amount(&call("transfer_funds", &arguments)),
            Err(SpendError::Ambiguous),
            "{arguments}"
        );
    }

    // Names that only look alike to a reader that ignores something other
    // than case are the schema's to refuse (a closed object), not this one's.
    assert_eq!(
        risk.amount(&call(
            "transfer_funds",
            r#"{"risk_amount":1,"risk-amount":900000}"#
        )),
        Ok(1)
    );
}

#[test]
fn envelope_case_fold_ambiguity_is_rejected() {
    let names = Names::transfer();
    let limit = names.limit(DAY);
    for text in [
        r#"{"Method":"tools/list","id":7,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":1},"name":"transfer_funds"}}"#,
        r#"{"Params":{"arguments":{"amount_minor":999},"name":"transfer_funds"},"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":1},"name":"transfer_funds"}}"#,
        r#"{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"Name":"other","arguments":{"amount_minor":1},"name":"transfer_funds"}}"#,
        r#"{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"Arguments":{"amount_minor":999},"arguments":{"amount_minor":1},"name":"transfer_funds"}}"#,
    ] {
        assert_eq!(
            limit.amount(&canonical(text)),
            Err(SpendError::Ambiguous),
            "{text}"
        );
    }
}

#[test]
fn only_the_canonical_bytes_of_one_value_are_read() {
    let names = Names::transfer();
    let limit = names.limit(DAY);
    let good = call("transfer_funds", r#"{"amount_minor":125000}"#);
    assert_eq!(limit.amount(&good), Ok(125_000));

    let mut trailing = good.clone();
    trailing.push(b'\n');
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(&good);
    // `amount\u005fminor`, the argument's name with `_` written as an escape.
    let backslash = char::from(0x5C_u8);
    let escaped = format!(
        r#"{{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{{"amount{backslash}u005fminor":125000}},"name":"transfer_funds"}}}}"#
    );
    assert!(escaped.contains(&format!("amount{backslash}u005fminor")));
    let not_canonical: [&[u8]; 10] = [
        // Whitespace, and members out of order.
        br#"{"id":7, "jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":125000},"name":"transfer_funds"}}"#,
        br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"transfer_funds","arguments":{"amount_minor":125000}}}"#,
        // A number, and a name, spelled another way than the canonical form.
        br#"{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":125000.0},"name":"transfer_funds"}}"#,
        escaped.as_bytes(),
        // 2^53, which no reader holds exactly: the parser refuses it however
        // it is written, so it is never in the canonical form of a request.
        br#"{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":9007199254740992},"name":"transfer_funds"}}"#,
        // The argument twice: a reader that kept the first would see 1.
        br#"{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":1,"amount_minor":125000},"name":"transfer_funds"}}"#,
        &trailing,
        &bom,
        b"amount_minor=125000",
        b"",
    ];
    for bytes in not_canonical {
        assert_eq!(
            limit.amount(bytes),
            Err(SpendError::NotCanonical),
            "{}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn only_a_call_of_the_limited_tool_is_read() {
    let names = Names::transfer();
    let limit = names.limit(DAY);
    for text in [
        // Another tool, or none.
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"refund","arguments":{"amount_minor":125000}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"Transfer_funds","arguments":{"amount_minor":125000}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{"amount_minor":125000}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":7,"arguments":{"amount_minor":125000}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call"}"#,
        // Another method, or none.
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"name":"transfer_funds","arguments":{"amount_minor":125000}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"params":{"name":"transfer_funds","arguments":{"amount_minor":125000}}}"#,
        // A batch, which is not one request.
        r#"[{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"transfer_funds","arguments":{"amount_minor":125000}}}]"#,
        r#""tools/call""#,
    ] {
        assert_eq!(
            limit.amount(&canonical(text)),
            Err(SpendError::NotThisTool),
            "{text}"
        );
    }
}

#[test]
fn the_spend_carries_the_digest_of_the_very_bytes_its_amount_is_read_from() {
    let names = Names::transfer();
    let limit = names.limit(DAY);
    let operation = OperationId::from_random([0x7C; 16]);
    // Already in canonical form, so these are the bytes that are forwarded.
    let text = r#"{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"amount_minor":125000,"currency":"EUR"},"name":"transfer_funds"}}"#;
    assert_eq!(canonical(text), text.as_bytes());

    let spend = limit.spend(&operation, text.as_bytes()).unwrap();
    assert_eq!(spend.operation, &operation);
    assert_eq!(spend.amount, 125_000);
    // SHA-256 of `text`, computed outside the crate by two tools.
    assert_eq!(
        spend.request,
        Sha256Digest::from_hex("ec857e0f322524831f41862847195373520c1b9db4f1673fb82c260e84c1936f")
            .unwrap()
    );

    // Another request for the same amount has another digest.
    let other = call(
        "transfer_funds",
        r#"{"amount_minor":125000,"currency":"USD"}"#,
    );
    let spend_other = limit.spend(&operation, &other).unwrap();
    assert_eq!(spend_other.amount, spend.amount);
    assert_ne!(spend_other.request, spend.request);

    // A request whose amount cannot be read has no spend, for the same
    // reason.
    for bytes in [
        call("transfer_funds", r#"{"amount_minor":0}"#),
        call("transfer_funds", r#"{"currency":"EUR"}"#),
        call("pay", r#"{"amount_minor":1}"#),
        br#"{ "id":7 }"#.to_vec(),
    ] {
        assert_eq!(
            limit.spend(&operation, &bytes).unwrap_err(),
            limit.amount(&bytes).unwrap_err()
        );
    }
}

#[test]
fn every_refusal_is_a_policy_error() {
    for error in [
        SpendError::NotCanonical,
        SpendError::NotThisTool,
        SpendError::Ambiguous,
        SpendError::NoAmount,
        SpendError::NotAnAmount,
    ] {
        assert_eq!(error.reason(), Reason::PolicyError, "{error:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever integer a call carries, the amount read is that integer when
    /// it is from 1 to 2^53 - 1, and the call is refused otherwise.
    #[test]
    fn an_integer_is_read_exactly_or_refused(amount in any::<u64>()) {
        let names = Names::transfer();
        let number = match Number::from_u64(amount) {
            Ok(number) => number,
            // Above 2^53 - 1 the call can only carry the nearest double.
            #[allow(clippy::cast_precision_loss)]
            Err(_) => Number::from_f64(amount as f64).unwrap(),
        };
        let read = names.limit(DAY).amount(&call_with(number));
        let expected = match amount {
            0 => Err(SpendError::NotAnAmount),
            1..=MAX_SAFE => Ok(amount),
            // From 2^53 the canonical form is plain digits that the parser
            // refuses, so such bytes are never the canonical form of a
            // request, and are not read.
            _ => Err(SpendError::NotCanonical),
        };
        prop_assert_eq!(read, expected);
    }

    /// Whatever number a call carries, the amount read is a whole number of
    /// minor units from 1 to 2^53 - 1 equal to it, or the call is refused.
    #[test]
    fn a_number_is_read_only_when_it_is_a_whole_positive_safe_integer(x in any::<f64>()) {
        prop_assume!(x.is_finite());
        let names = Names::transfer();
        let read = names.limit(DAY).amount(&call_with(Number::from_f64(x).unwrap()));
        #[allow(clippy::cast_precision_loss)]
        let expected = if (TWO_53..1e21).contains(&x.abs()) {
            // The parser refuses these, so they are never in the canonical
            // form of a request (see the integer property).
            Err(SpendError::NotCanonical)
        } else if x.fract() == 0.0 && (1.0..=MAX_SAFE as f64).contains(&x) {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let whole = x as u64;
            Ok(whole)
        } else {
            Err(SpendError::NotAnAmount)
        };
        prop_assert_eq!(read, expected);
    }
}

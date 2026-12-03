#![cfg(test)]
mod common;
use common::*;
use serde_json::json;
use tatarus_policy::{PlatformFloor, TeamPolicy, evaluate};

fn try_team(policies: &str) -> Result<TeamPolicy, String> {
    let schema = schema();
    TeamPolicy::load(namespace("finance"), &source(&schema, policies, 2)).map_err(|e| e.to_string())
}

const HEAD: &str = r#"forbid (principal, action == Tatarus::Action::"tools/call", resource)"#;

#[test]
fn probe_loads() {
    let cases = [
        // subset blind spot: b present, a missing
        (
            "subset",
            r#"when { (context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000"))) || !(context.input has note) }"#,
        ),
        // unrelated disjunct
        (
            "or-boundary",
            r#"when { (context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000"))) || context.boundary }"#,
        ),
        (
            "baseline-guarded",
            r#"when { context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000")) }"#,
        ),
    ];
    for (name, cond) in cases {
        let text = format!("@id(\"f\") {HEAD} {cond};");
        let r = try_team(&text);
        println!("{name}: loads={}", r.is_ok());
        if let Err(e) = r {
            println!("   err={e}");
        }
    }
}

fn outcome(d: tatarus_policy::Decision) -> &'static str {
    match d {
        tatarus_policy::Decision::Allow(_) => "ALLOW",
        tatarus_policy::Decision::Deny(_) => "DENY",
        tatarus_policy::Decision::RequireApproval(_) => "HOLD",
    }
}

#[test]
fn demo_fail_open() {
    // subset: forbid refunds over 500, or refunds without a note
    let subset = format!(
        "@id(\"f\") {HEAD} when {{ (context.input has amount_usd && context.input.amount_usd.greaterThan(decimal(\"500.0000\"))) || !(context.input has note) }};"
    );
    let st = store("", &[("finance", &format!("{PERMIT_REFUNDS}{subset}"))]);
    let mut over = input();
    over.context.input = json!({"amount_usd": decimal("9000.0000"), "note": "x"});
    over.context.arg_zones = json!({"amount_usd": 2, "note": 2});
    println!("subset over500+note : {}", outcome(evaluate(&st, &over)));
    let mut omitted = input();
    omitted.context.input = json!({"note": "x"});
    omitted.context.arg_zones = json!({"note": 2});
    println!(
        "subset amount omitted+note : {}",
        outcome(evaluate(&st, &omitted))
    );

    let ob = format!(
        "@id(\"f\") {HEAD} when {{ (context.input has amount_usd && context.input.amount_usd.greaterThan(decimal(\"500.0000\"))) || context.boundary }};"
    );
    let st = store("", &[("finance", &format!("{PERMIT_REFUNDS}{ob}"))]);
    println!("or-boundary over500 : {}", outcome(evaluate(&st, &over)));
    println!("or-boundary omitted : {}", outcome(evaluate(&st, &omitted)));

    // permit with unless limit
    let pu = r#"@id("allow-refunds-upto-100") permit (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.name == "issue_refund" }
        unless { context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("100.0000")) };"#;
    let st = store("", &[("finance", pu)]);
    let mut big = input();
    big.context.input = json!({"amount_usd": decimal("9000.0000")});
    big.context.arg_zones = json!({"amount_usd": 2});
    println!("permit-unless over100 : {}", outcome(evaluate(&st, &big)));
    println!(
        "permit-unless omitted : {}",
        outcome(evaluate(&st, &input()))
    );
}

fn balanced(lo: usize, hi: usize) -> String {
    if hi - lo == 1 {
        return format!("context.input has k{lo}");
    }
    let mid = (lo + hi) / 2;
    format!("({} && {})", balanced(lo, mid), balanced(mid, hi))
}

#[test]
fn dos_probe() {
    for n in [8192usize, 16384, 32768] {
        let cond = balanced(0, n);
        let text = format!("@id(\"f\") {HEAD} when {{ {cond} }};");
        let t = std::time::Instant::now();
        let r = try_team(&text);
        println!(
            "n={n} bytes={} elapsed={:?} ok={}",
            text.len(),
            t.elapsed(),
            r.is_ok()
        );
    }
}

#[test]
fn dos_attrib() {
    use std::str::FromStr;
    for n in [8192usize, 32768] {
        let cond = balanced(0, n);
        let text = format!("@id(\"f\") {HEAD} when {{ {cond} }};");
        let t = std::time::Instant::now();
        let ps = cedar_policy::PolicySet::from_str_with_depth_limit(&text, 128).unwrap();
        println!("n={n} parse={:?}", t.elapsed());
        let t = std::time::Instant::now();
        let p = ps.policies().next().unwrap();
        let j = p.to_json().unwrap();
        println!("n={n} to_json={:?}", t.elapsed());
        let t = std::time::Instant::now();
        let v = serde_json::to_string(&j).unwrap();
        println!("n={n} json={:?} len={}", t.elapsed(), v.len());
        let _ = cedar_policy::PolicySet::from_str("").unwrap();
    }
}

fn balanced10(lo: usize, hi: usize) -> String {
    if hi - lo == 1 {
        return format!("context.input has k{}", lo % 10);
    }
    let mid = (lo + hi) / 2;
    format!("({} && {})", balanced10(lo, mid), balanced10(mid, hi))
}

#[test]
fn dos_ten_paths() {
    for n in [16384usize, 65536] {
        let cond = balanced10(0, n);
        let text = format!("@id(\"f\") {HEAD} when {{ {cond} }};");
        let t = std::time::Instant::now();
        let r = try_team(&text);
        println!(
            "ten n={n} bytes={} elapsed={:?} ok={}",
            text.len(),
            t.elapsed(),
            r.is_ok()
        );
    }
}

#[test]
fn schema_probe() {
    use tatarus_policy::{BASE_SCHEMA, PolicySchema};
    let without = BASE_SCHEMA.replacen("    trust_domain: String,\n", "", 1);
    assert_ne!(without, BASE_SCHEMA);
    println!("without: {:?}", PolicySchema::parse(&without).err().map(|e| e.to_string()));
    let optional = BASE_SCHEMA.replacen("trust_domain: String,", "trust_domain?: String,", 1);
    println!("optional: {:?}", PolicySchema::parse(&optional).err().map(|e| e.to_string()));
    let longt = BASE_SCHEMA.replacen("trust_domain: String,", "trust_domain: Long,", 1);
    println!("long: {:?}", PolicySchema::parse(&longt).err().map(|e| e.to_string()));
}

#[test]
fn non_canonical_details() {
    let st = store("", &[("finance", PERMIT_REFUNDS)]);
    let mut c = input();
    c.context.input = json!({"note": 1.5});
    println!("float: {:?}", match evaluate(&st, &c) { tatarus_policy::Decision::Deny(d) => format!("{:?}", d.detail()), _ => "other".into() });
    let mut c = input();
    c.context.input = json!([]);
    println!("array: {:?}", match evaluate(&st, &c) { tatarus_policy::Decision::Deny(d) => format!("{:?}", d.detail()), _ => "other".into() });
    let mut c = input();
    c.context.arg_zones = json!({"note": 9_007_199_254_740_993_i64});
    println!("big zone: {:?}", match evaluate(&st, &c) { tatarus_policy::Decision::Deny(d) => format!("{:?}", d.detail()), _ => "other".into() });
}

#[test]
fn preserve_order_probe() {
    let v: serde_json::Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
    println!("order_preserved: {}", v.to_string());
}

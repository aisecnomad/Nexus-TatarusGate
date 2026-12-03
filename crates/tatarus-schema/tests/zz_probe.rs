#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::print_stdout, missing_docs)]
mod common;
use serde_json::{json, Map};
use tatarus_schema::{compile, validate, Limits};

fn rss_kb() -> usize {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find(|l| l.starts_with("VmHWM")).map(|l| l.split_whitespace().nth(1).unwrap().parse().unwrap()).unwrap_or(0)
}

#[test]
fn memo_cost() {
    for (targets, values) in [(250usize, 10_000usize), (500, 10_000), (1000, 10_000)] {
        let mut defs = Map::new();
        let mut refs = Vec::new();
        for i in 0..targets {
            defs.insert(format!("a{i}"), json!(true));
            refs.push(json!({"$ref": format!("#/$defs/a{i}")}));
        }
        let schema = json!({"$defs": defs, "items": {"allOf": refs}});
        let bytes = tatarus_canon::to_canonical_bytes(&common::val(schema.clone())).len();
        let c = compile(&common::val(schema), &Limits { max_schema_bytes: 1 << 20, ..Limits::DEFAULT }).unwrap();
        let inst: Vec<serde_json::Value> = (0..values).map(|n| json!(n % 7)).collect();
        let v = common::val(json!(inst));
        let before = rss_kb();
        let t = std::time::Instant::now();
        assert!(validate(&c, &v).is_ok());
        println!("targets={targets} values={values} schema_bytes={bytes} time={:?} rss_before={}MB rss_peak={}MB", t.elapsed(), before/1024, rss_kb()/1024);
    }
}

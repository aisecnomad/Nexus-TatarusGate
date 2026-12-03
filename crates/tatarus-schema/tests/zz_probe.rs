#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::print_stdout)]
mod common;
use serde_json::{json, Map};
use tatarus_schema::{compile, policy_type, to_cedar_type, Limits, PolicyType};

fn count(ty: &PolicyType) -> usize {
    match ty {
        PolicyType::Record(f) => f.iter().map(|(_, t, _)| 1 + count(t)).sum(),
        PolicyType::Set(e) => count(e),
        _ => 0,
    }
}

#[test]
fn blowup() {
    for q in [5usize, 10, 20, 40, 80] {
        let mut props = Map::new();
        for i in 0..q {
            props.insert(format!("p{i}"), json!({"$ref": "#/$defs/D"}));
        }
        let schema = json!({
            "type": "object",
            "properties": props.clone(),
            "$defs": {"D": {"type": "object", "properties": props}}
        });
        let v = common::val(schema);
        let t = std::time::Instant::now();
        let c = compile(&v, &Limits::DEFAULT).unwrap();
        let ty = policy_type(&c);
        let n = count(&ty);
        println!("q={q} schema_bytes~{} attrs={n} cedar_len={} time={:?}", tatarus_canon::to_canonical_bytes(&v).len(), to_cedar_type(&ty).len(), t.elapsed());
    }
}

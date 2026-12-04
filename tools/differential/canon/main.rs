//! Differential run of two RFC 8785 canonicalizers (the `tatarus-canon` of this branch and the one on
//! another branch) on the same bytes. Exit status 1 when any input is accepted by one and refused by the
//! other, or when both accept and the output bytes differ. See tools/differential/README.md.
use std::collections::BTreeMap;

mod inputs;

fn mine(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let limits = mine::Limits::DEFAULT;
    let v = mine::parse(bytes, &limits).map_err(|e| format!("{e}"))?;
    Ok(mine::to_canonical_bytes(&v))
}
fn theirs(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let limits = theirs::Limits { max_bytes: 1 << 20, max_depth: 64 };
    theirs::canonicalize(bytes, &limits).map_err(|e| format!("{e}"))
}

/// The input as a Rust string literal on its own line, for DIFF_ALL=1; nothing otherwise.
fn shown(bytes: &[u8]) -> String {
    if std::env::var_os("DIFF_ALL").is_some() { format!("\n      INPUT {:?}", String::from_utf8_lossy(bytes)) } else { String::new() }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: diffcanon <rfc8785-input-dir> <jsontestsuite-test_parsing-dir>");
        std::process::exit(2);
    }
    let inputs = inputs::build_inputs(&args[1], &args[2]);
    let mut classes: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut agree = 0usize; let mut both_ok = 0usize; let mut both_err = 0usize;
    for (name, bytes) in &inputs {
        let (a, b) = (mine(bytes), theirs(bytes));
        match (&a, &b) {
            (Ok(x), Ok(y)) if x == y => { agree += 1; both_ok += 1; if name.starts_with("hand") || name.starts_with("deep") { println!("  ok   {name}  ->  {}", String::from_utf8_lossy(x).chars().take(70).collect::<String>()); } }
            (Ok(x), Ok(y)) => classes.entry("both accept, bytes differ").or_default().push(format!("{name}\n      mine   {}\n      theirs {}", String::from_utf8_lossy(x), String::from_utf8_lossy(y))),
            (Ok(x), Err(e)) => classes.entry("only mine accepts").or_default().push(format!("{name} -> {} | theirs: {e}{}", String::from_utf8_lossy(x).chars().take(60).collect::<String>(), shown(bytes))),
            (Err(e), Ok(y)) => classes.entry("only theirs accepts").or_default().push(format!("{name} -> {} | mine: {e}{}", String::from_utf8_lossy(y).chars().take(60).collect::<String>(), shown(bytes))),
            (Err(e1), Err(e2)) => { agree += 1; both_err += 1; if name.starts_with("hand") || name.starts_with("deep") { println!("  err  {name}  | mine: {e1} | theirs: {e2}"); } }
        }
    }
    println!("inputs: {}  agree: {} (both accept with identical bytes: {}, both refuse: {})", inputs.len(), agree, both_ok, both_err);
    // DIFF_ALL=1 lists every difference, each followed by its input as a Rust string literal, so that a script can
    // check what the differing inputs have in common.
    let all = std::env::var_os("DIFF_ALL").is_some();
    for (k, v) in &classes {
        println!("\n== {k}: {}", v.len());
        for line in v.iter().take(if all { usize::MAX } else { 25 }) { println!("  {line}"); }
        if !all && v.len() > 25 { println!("  ... {} more", v.len() - 25); }
    }
    if !classes.is_empty() {
        std::process::exit(1);
    }
}

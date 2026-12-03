//! Differential run of two RFC 8785 canonicalizers (the `tatarus-canon` of this branch and the one on
//! another branch) on the same bytes. Exit status 1 when any input is accepted by one and refused by the
//! other, or when both accept and the output bytes differ. See tools/differential/README.md.
use std::{collections::BTreeMap, fs, path::PathBuf};

fn mine(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let limits = mine::Limits::DEFAULT;
    let v = mine::parse(bytes, &limits).map_err(|e| format!("{e}"))?;
    Ok(mine::to_canonical_bytes(&v))
}
fn theirs(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let limits = theirs::Limits { max_bytes: 1 << 20, max_depth: 64 };
    theirs::canonicalize(bytes, &limits).map_err(|e| format!("{e}"))
}

fn files(dir: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.is_file()).collect();
    v.sort();
    v
}


struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn below(&mut self, n: u64) -> u64 { self.next() % n }
}
fn gen_number(r: &mut Rng) -> String {
    match r.below(6) {
        0 => format!("{}", (r.next() as i64) % 1_000_000),
        1 => format!("{}", r.next() as i64 >> r.below(63)),
        2 => { let f = f64::from_bits(r.next()); if f.is_finite() { format!("{:e}", f) } else { "0".into() } }
        3 => { let f = f64::from_bits(r.next()); if f.is_finite() { format!("{}", f) } else { "1".into() } }
        4 => format!("{}.{}e{}{}", r.below(100000), r.below(1000000), if r.below(2) == 0 { "+" } else { "-" }, r.below(330)),
        _ => format!("{}e{}", r.below(10), r.below(400) as i64 - 200),
    }
}
fn gen_string(r: &mut Rng) -> String {
    let mut out = String::from("\"");
    for _ in 0..r.below(8) {
        match r.below(7) {
            0 => out.push_str(&format!("\\u{:04x}", r.below(0x10000))),
            1 => { let c = 0x10000 + r.below(0x100000) as u32; let c = c - 0x10000; out.push_str(&format!("\\u{:04x}\\u{:04x}", 0xD800 + (c >> 10), 0xDC00 + (c & 0x3FF))); }
            2 => out.push(['\\', '"', '/', 'b', 'f', 'n', 'r', 't'][r.below(8) as usize]).to_owned(),
            3 => out.push(char::from_u32(0x80 + r.below(0x7000) as u32).unwrap_or('x')),
            4 => out.push(char::from_u32(0x10000 + r.below(0x1000) as u32).unwrap_or('x')),
            _ => out.push((b'a' + r.below(26) as u8) as char),
        }
    }
    out.push('"');
    out
}
fn gen_value(r: &mut Rng, depth: u32) -> String {
    match if depth > 5 { r.below(4) } else { r.below(7) } {
        0 => gen_number(r), 1 => gen_string(r),
        2 => ["true", "false", "null"][r.below(3) as usize].to_string(),
        3 => gen_number(r),
        4 | 5 => { let n = r.below(5); format!("[{}]", (0..n).map(|_| gen_value(r, depth + 1)).collect::<Vec<_>>().join(",")) }
        _ => { let n = r.below(5); format!("{{{}}}", (0..n).map(|i| format!("{}:{}", { let k = gen_string(r); if r.below(8) == 0 { k } else { format!("\"k{}{}\"", i, r.below(50)) } }, gen_value(r, depth + 1))).collect::<Vec<_>>().join(",")) }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: diffcanon <rfc8785-input-dir> <jsontestsuite-test_parsing-dir>");
        std::process::exit(2);
    }
    let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
    for p in files(&args[1]) {
        inputs.push((format!("jcs/{}", p.file_name().unwrap().to_string_lossy()), fs::read(&p).unwrap()));
    }
    for p in files(&args[2]) {
        inputs.push((format!("jts/{}", p.file_name().unwrap().to_string_lossy()), fs::read(&p).unwrap()));
    }
    // Mutations: deterministic byte edits of every suite file.
    let base = inputs.clone();
    for (name, bytes) in &base {
        if bytes.is_empty() || bytes.len() > 4096 { continue; }
        for (k, &repl) in [b'"', b'\\', b'0', b'-', b'e', b'}', b'\n', 0xC3, 0x00, 0xFF].iter().enumerate() {
            let pos = (k * 7 + bytes.len() / 3) % bytes.len();
            let mut m = bytes.clone();
            m[pos] = repl;
            inputs.push((format!("mut{k}/{name}"), m));
        }
    }
    // Hand-made hostile numbers and strings.
    for (i, s) in [
        "1e400", "-1e400", "1E+2", "0.0000001", "123456789012345678901234567890", "-0", "-0.0", "0e0",
        "9007199254740993", "9007199254740992", "1.7976931348623157e308", "5e-324", "2e-324", "100000000000000000000", "1e21", "1e-7", "0.000001",
        "\"\\ud800\"", "\"\\udc00\\ud800\"", "\"\\ud83d\\ude00\"", "\"\u{0000}\"", "{\"a\":1,\"a\":2}", "{\"a\":1,\"\\u0061\":2}",
        "[1,]", "[01]", "[+1]", "[.5]", "[1.]", "{\"\\u00e9\":1,\"e\\u0301\":2}", "\"\\/\"", "\"\\u007f\"", "\"\\u2028\"",
        "nul", "NaN", "Infinity", "[1 2]", " \t\n\r1", "\u{feff}1",
    ].iter().enumerate() {
        inputs.push((format!("hand{i}:{s}"), s.as_bytes().to_vec()));
    }
    inputs.push(("deep65".into(), format!("{}{}", "[".repeat(65), "]".repeat(65)).into_bytes()));
    inputs.push(("deep64".into(), format!("{}{}", "[".repeat(64), "]".repeat(64)).into_bytes()));
    inputs.push(("deep63".into(), format!("{}{}", "[".repeat(63), "]".repeat(63)).into_bytes()));

    let mut rng = Rng(0x9E3779B97F4A7C15);
    for i in 0..300_000 { inputs.push((format!("gen{i}"), gen_value(&mut rng, 0).into_bytes())); }
    let mut classes: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut agree = 0usize; let mut both_ok = 0usize; let mut both_err = 0usize;
    for (name, bytes) in &inputs {
        let (a, b) = (mine(bytes), theirs(bytes));
        match (&a, &b) {
            (Ok(x), Ok(y)) if x == y => { agree += 1; both_ok += 1; if name.starts_with("hand") || name.starts_with("deep") { println!("  ok   {name}  ->  {}", String::from_utf8_lossy(x).chars().take(70).collect::<String>()); } }
            (Ok(x), Ok(y)) => classes.entry("both accept, bytes differ").or_default().push(format!("{name}\n      mine   {}\n      theirs {}", String::from_utf8_lossy(x), String::from_utf8_lossy(y))),
            (Ok(x), Err(e)) => classes.entry("only mine accepts").or_default().push(format!("{name} -> {} | theirs: {e}", String::from_utf8_lossy(x).chars().take(60).collect::<String>())),
            (Err(e), Ok(y)) => classes.entry("only theirs accepts").or_default().push(format!("{name} -> {} | mine: {e}", String::from_utf8_lossy(y).chars().take(60).collect::<String>())),
            (Err(e1), Err(e2)) => { agree += 1; both_err += 1; if name.starts_with("hand") || name.starts_with("deep") { println!("  err  {name}  | mine: {e1} | theirs: {e2}"); } }
        }
    }
    println!("inputs: {}  agree: {} (both accept with identical bytes: {}, both refuse: {})", inputs.len(), agree, both_ok, both_err);
    for (k, v) in &classes {
        println!("\n== {k}: {}", v.len());
        for line in v.iter().take(25) { println!("  {line}"); }
        if v.len() > 25 { println!("  ... {} more", v.len() - 25); }
    }
    if !classes.is_empty() {
        std::process::exit(1);
    }
}

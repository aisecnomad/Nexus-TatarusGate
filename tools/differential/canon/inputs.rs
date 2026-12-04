//! The inputs both canonicalizer runs share: the RFC 8785 test documents, JSONTestSuite, byte mutations of
//! both, hand-written hostile cases and 300,000 generated documents from a fixed seed.
use std::{fs, path::PathBuf};

pub fn files(dir: &str) -> Vec<PathBuf> {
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

/// The ways one sender can write a number of 2^53 or more in magnitude, for doubles from a fixed
/// seed. A reader that keeps integers exact, one that reads doubles and one that reads decimals
/// can differ on exactly these, so each spelling is an input: the exact digits, the exact digits with
/// a fraction, the shortest digits with an exponent, the shortest digits as plain digits, and the exact
/// digits with the last digit changed by one.
fn large_number_inputs(r: &mut Rng, out: &mut Vec<(String, Vec<u8>)>) {
    for i in 0..30_000 {
        // Biased exponents 1076 to 1090 are 2^53 up to 2^67; the rest reach the top of the range.
        let exponent = if r.below(10) < 7 { 1076 + r.below(15) } else { 1091 + r.below(955) };
        let bits = (r.below(2) << 63) | (exponent << 52) | (r.next() & 0x000F_FFFF_FFFF_FFFF);
        let x = f64::from_bits(bits);
        if !x.is_finite() { continue; }
        let exact = format!("{x:.0}");
        let shortest = format!("{x:e}");
        // `{:e}` is `d.ddde<k>`: the digits and the exponent give the plain-digit form.
        let (mantissa, exp) = shortest.split_once('e').unwrap();
        let negative = mantissa.starts_with('-');
        let digits: String = mantissa.chars().filter(|c| c.is_ascii_digit()).collect();
        let k: i64 = exp.parse().unwrap();
        let mut forms = vec![
            ("exact", exact.clone()),
            ("exact.0", format!("{exact}.0")),
            ("shortest-e", shortest.clone()),
            ("shortest-E+", shortest.replace('e', "E+").replace("E+-", "E-")),
        ];
        if k < 21 && k + 1 >= digits.len() as i64 {
            let zeros = "0".repeat((k + 1) as usize - digits.len());
            forms.push(("canonical-digits", format!("{}{digits}{zeros}", if negative { "-" } else { "" })));
        }
        // The exact digits with the last digit moved by one: another integer, the same double or not.
        let mut tweaked = exact.clone().into_bytes();
        if let Some(last) = tweaked.last_mut() { *last = if *last == b'9' { b'8' } else { *last + 1 }; }
        forms.push(("exact-last-digit+1", String::from_utf8(tweaked).unwrap()));
        for (label, text) in forms {
            for wrapped in [format!("[{text}]"), format!("{{\"n\":{text}}}")] {
                out.push((format!("num{i}:{label}:{wrapped}"), wrapped.into_bytes()));
            }
        }
    }
}

/// The documents of `tests/fixtures/numbers/vectors.json` (in the checkout under test), read with the
/// crate under test: the file is plain JSON of this repository.
fn vector_inputs(jcs_dir: &str, out: &mut Vec<(String, Vec<u8>)>) {
    let path = std::path::Path::new(jcs_dir).join("../../numbers/vectors.json");
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let file = mine::parse(&bytes, &mine::Limits::DEFAULT).expect("the vectors file is JSON");
    let mut i = 0;
    while let Some(text) = file.pointer(&format!("/vectors/{i}/input")).and_then(|v| v.as_str()) {
        out.push((format!("vector{i}:{text}"), text.as_bytes().to_vec()));
        i += 1;
    }
    assert!(i > 0, "no vectors in {}", path.display());
}

/// Every input, in a fixed order. `jcs_dir` holds the RFC 8785 input documents and `jts_dir` the
/// JSONTestSuite `test_parsing` files.
pub fn build_inputs(jcs_dir: &str, jts_dir: &str) -> Vec<(String, Vec<u8>)> {
    let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
    for p in files(jcs_dir) {
        inputs.push((format!("jcs/{}", p.file_name().unwrap().to_string_lossy()), fs::read(&p).unwrap()));
    }
    for p in files(jts_dir) {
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

    // Hand-made large numbers beyond what the generator writes: literals that mean the same as their
    // canonical form with many digits (a Go implementation bounds the length of such a literal at 64
    // characters), and the exponent extremes.
    for (i, s) in [
        "[1.00000000000000000000000000000000000000000000000000000000000000000000e30]",
        "[0.00000000000000000000000000000000000000000000000000000000000000000001e100]",
        "[1e0000000000000000000030]",
        "[10000000000000000000000000000000e-2]",
        "[1e9999999999999999999999]", "[1e-9999999999999999999999]", "[0.1e400]", "[9007199254740992e0]",
    ].iter().enumerate() {
        inputs.push((format!("big{i}:{s}"), s.as_bytes().to_vec()));
    }
    vector_inputs(jcs_dir, &mut inputs);

    let mut rng = Rng(0x9E3779B97F4A7C15);
    for i in 0..300_000 { inputs.push((format!("gen{i}"), gen_value(&mut rng, 0).into_bytes())); }
    large_number_inputs(&mut Rng(0x2545F4914F6CDD1D), &mut inputs);
    inputs
}

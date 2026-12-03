//! Reads one IEEE-754 bit pattern per line (16 hex digits) and prints its
//! RFC 8785 serialisation. Used by `tools/differential/es-numbers.mjs` to
//! compare this crate against a JavaScript engine, the reference for RFC 8785.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{self, BufRead, Write};

use tatarus_canon::{Number, Value, canonical_string};

fn main() {
    let stdin = io::stdin();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        let bits = u64::from_str_radix(line.trim(), 16).expect("hex bits");
        let value = f64::from_bits(bits);
        let text = match Number::from_f64(value) {
            Ok(n) => canonical_string(&Value::Number(n)).expect("serialise"),
            Err(_) => "nonfinite".to_owned(),
        };
        writeln!(out, "{line} {text}").expect("stdout");
    }
}

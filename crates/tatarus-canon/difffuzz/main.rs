//! Differential-fuzz helper for `tatarus-canon` (plan slice 4).
//!
//! Test-only: gated behind the non-default `difffuzz` feature so it never
//! ships in a product build. Protocol, one case per line in each
//! direction: stdin lines are base64 of the raw input bytes; stdout lines
//! are `accept <base64 canonical bytes>` or `refuse <error-class>`, where
//! the class is the shared corpus taxonomy
//! (`contracts/jcs/corpus/README.md`). The driver is
//! `contracts/jcs/difffuzz/difffuzz.py`.

use std::io::{BufRead, Write};

use tatarus_canon::{Limits, ParseError, parse, to_canonical_bytes};

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c.wrapping_sub(b'A'))),
            b'a'..=b'z' => Some(u32::from(c.wrapping_sub(b'a')).wrapping_add(26)),
            b'0'..=b'9' => Some(u32::from(c.wrapping_sub(b'0')).wrapping_add(52)),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|c| *c != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut acc = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c)? << 18u32.wrapping_sub(6u32.wrapping_mul(u32::try_from(i).ok()?));
        }
        out.push(u8::try_from(acc >> 16).ok()?);
        if chunk.len() > 2 {
            out.push(u8::try_from((acc >> 8) & 0xff).ok()?);
        }
        if chunk.len() > 3 {
            out.push(u8::try_from(acc & 0xff).ok()?);
        }
    }
    Some(out)
}

fn b64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            u32::from(*chunk.first().unwrap_or(&0)),
            u32::from(*chunk.get(1).unwrap_or(&0)),
            u32::from(*chunk.get(2).unwrap_or(&0)),
        ];
        let acc = (b[0] << 16) | (b[1] << 8) | b[2];
        let idx = [
            (acc >> 18) & 63,
            (acc >> 12) & 63,
            (acc >> 6) & 63,
            acc & 63,
        ];
        for (i, n) in idx.iter().enumerate() {
            if i <= chunk.len() {
                if let Some(c) = ALPHABET.get(usize::try_from(*n).unwrap_or(0)) {
                    out.push(char::from(*c));
                }
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn error_class(err: &ParseError) -> &'static str {
    match err {
        ParseError::TooLarge { .. } => "size-cap",
        ParseError::ByteOrderMark => "bom",
        ParseError::InvalidUtf8 { .. } => "invalid-utf8",
        ParseError::TooDeep { .. } => "depth",
        ParseError::TooManyNodes { .. } => "node-cap",
        ParseError::DuplicateKey { .. } => "duplicate-key",
        ParseError::NumberOutOfRange { .. } => "unsafe-number",
        ParseError::Syntax { .. } => "syntax",
        ParseError::TrailingData { .. } => "trailing-data",
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            std::process::exit(2);
        };
        let line = line.trim();
        // "-" is the empty input, whose base64 is the empty string.
        let Some(raw) = (if line == "-" {
            Some(Vec::new())
        } else {
            b64_decode(line)
        }) else {
            std::process::exit(2);
        };
        let reply = match parse(&raw, &Limits::DEFAULT) {
            Ok(value) => format!("accept {}", b64_encode(&to_canonical_bytes(&value))),
            Err(err) => format!("refuse {}", error_class(&err)),
        };
        if writeln!(stdout, "{reply}").is_err() {
            std::process::exit(2);
        }
    }
}

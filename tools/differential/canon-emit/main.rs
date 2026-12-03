//! Writes every shared canonicalization input and this branch's result for it to one file, for a runner
//! in another language (tools/differential/go-jcs). Record, all integers little-endian:
//!   u32 name length, name, u32 input length, input, u8 status (1 accepted, 0 refused),
//!   u32 output length, output (the canonical bytes when accepted, the refusal reason as text when refused).
use std::{
    fs::File,
    io::{BufWriter, Write},
};

mod inputs;

fn mine(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let limits = mine::Limits::DEFAULT;
    let v = mine::parse(bytes, &limits).map_err(|e| format!("{e}"))?;
    Ok(mine::to_canonical_bytes(&v))
}

fn put(out: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(bytes.len()).expect("inputs are far below 4 GiB");
    out.write_all(&len.to_le_bytes())?;
    out.write_all(bytes)
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: emit <rfc8785-input-dir> <jsontestsuite-test_parsing-dir> <output-file>");
        std::process::exit(2);
    }
    let all = inputs::build_inputs(&args[1], &args[2]);
    let mut out = BufWriter::new(File::create(&args[3])?);
    for (name, bytes) in &all {
        put(&mut out, name.as_bytes())?;
        put(&mut out, bytes)?;
        match mine(bytes) {
            Ok(canonical) => {
                out.write_all(&[1])?;
                put(&mut out, &canonical)?;
            }
            Err(reason) => {
                out.write_all(&[0])?;
                put(&mut out, reason.as_bytes())?;
            }
        }
    }
    out.flush()?;
    eprintln!("emit: {} inputs written to {}", all.len(), args[3]);
    Ok(())
}

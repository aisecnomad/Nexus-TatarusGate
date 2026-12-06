//! Prints what `tatarus_net::classify` says about each address on standard
//! input.
//!
//! One IP address per line in, one `address<TAB>class` line out, in the same
//! order. A line that is not an IP address ends the run with an error: a
//! comparison that skipped an input would hide a disagreement.
//!
//! This exists for `tools/differential/egress/compare.py`, which feeds it a
//! large corpus and compares the answers with Python's `ipaddress` module. It
//! is not part of the crate's API.

use std::io::{self, BufRead, BufWriter, Write};
use std::net::IpAddr;

fn main() -> io::Result<()> {
    let mut out = BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        let text = line.trim();
        let address: IpAddr = text.parse().map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{text:?} is not an IP address: {error}"),
            )
        })?;
        writeln!(out, "{address}\t{:?}", tatarus_net::classify(address))?;
    }
    out.flush()
}

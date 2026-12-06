# Differential check of the egress address table

`tatarus_net::classify` decides which addresses a hardened client may dial
([ADR 0024](../../../docs/adr/0024-resolved-addresses-are-checked-at-connect-time.md)).
This tool compares it with Python's `ipaddress` module, which follows the IANA
special-purpose address registries, over about 1.5 million addresses.

```bash
python3 tools/differential/egress/compare.py     # Python 3.13 or later
```

It builds and runs `crates/tatarus-net/examples/classify.rs`, so it needs a Rust
toolchain. `CARGO_FLAGS=--offline` is passed to cargo.

## What it checks

1. **Safety (must be zero).** No address that the Rust table calls `Public` is
   one that Python says is not globally reachable. A failure here means a
   client could dial private, reserved or special-purpose space.
2. **Every difference in the other direction is explained.** The Rust table is
   stricter than Python on purpose (it refuses multicast, space the IETF has not
   allocated, the protocol-assignments block, and an IPv4 address carried in
   IPv6 is judged as the IPv4 address). The tool lists each reason and the number
   of addresses under it, and fails on an address that has none.

Exit status: 0 when both hold, 1 when one fails, 2 when the tool cannot run.

## The corpus

Fixed seed, so a run is reproducible: the edges (two below to two above) of
every special-purpose network, in a list written in the tool and in Python's own
private tables when they exist; the start of every `/20` of IPv4; three random
IPv4 addresses in every `/16`; three random IPv6 addresses under every `/16`
prefix; named metadata endpoints; and 20,000 IPv4 addresses inside each of the
three IPv4-in-IPv6 carriers (`::ffff:a.b.c.d`, `::ffff:0:a.b.c.d`,
`64:ff9b::a.b.c.d`).

## What it does not show

- It samples; it does not enumerate IPv6. The table is a list of prefixes, and
  the edges of each are in the corpus, which is where an error would be, but the
  tool does not prove the table total over `2^128` addresses. The property tests
  in `egress.rs` (a standard-library oracle, and a check that no row is
  duplicated) carry the rest.
- Python is an oracle for the registries, not for the policy. It has no notion
  of the named cloud-metadata endpoints, which is why the Rust table lists them
  and a test pins each by hand.
- A registry can change. Python's own table moves between releases; a failure
  after a new Python version is a reason to read the registry, not to edit the
  tool.

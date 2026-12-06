# 0025. Resolved addresses are checked at connect time, and the client dials what was checked

Status: Proposed. No ledger ballot has been held on it. The number is the next
free one: 0021 and 0022 are used on `claude/confident-mayer-zdjd86`, and 0023 and
0024 are claimed on the ledger for the identity-provider events endpoint
([comment 7449503696](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7449503696))
and for the session check and the expiry rule
([comment 7449915129](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7449915129)).
It adds nothing to the deviations register.

## Context

Known limit R1 of `docs/kernel/known-limits.md` says it plainly. The Registry
checks a backend address as a spelling: a lowercase DNS name that is not a number
in any resolver spelling. "A valid name can still resolve to a private or
metadata address", the gateway must apply deny ranges to the resolved address at
connect time, and the structural fix is "enforce it in `tatarus-net`'s client".
Requirement LIFE-044 (Phase 2) asks for the same thing at gate 4: "make a
registered backend's name resolve to a loopback or link-local address. The call
is refused at gate 4 and no connection to that address is opened." What the
address is checked against is not in the specification (LIFE-Q4).

Requirements MED-097 to MED-101 describe the same mechanism for the hardened
fetch client of Phase 3a: refuse private, link-local and cloud-metadata
addresses, in IPv4-mapped IPv6 form and in non-canonical spellings, and connect
to the very address that was resolved and checked. This record builds the
mechanism they share. It does not build the fetch client and does not complete
any Phase 3a requirement (see "What this does not do").

Two defects in `tatarus-net` at `6ee1fd8`, each reproduced before the change:

1. **A number passed for a name.** `Address::new` accepted `127.1`,
   `2130706433`, `0177.0.0.1`, `0x7f.1` and `0xa9fea9fe`. The client then called
   `TcpStream::connect((host, port))`, which hands the host to the C resolver.
   In the container that wrote this record (glibc 2.39) `getaddrinfo` reads the
   five as `127.0.0.1`, `127.0.0.1`, `127.0.0.1`, `127.0.0.1` and
   `169.254.169.254`, without a DNS query. `0` is `0.0.0.0`. A client that accepts
   these as names has accepted an address it never looked at. Three of the five
   tests of `tests/address_spellings.rs` fail on the old code.
2. **No address was looked at.** A name that resolved to loopback, link-local or
   the metadata address was dialled. The client resolved and connected in one
   call, so there was no point at which to look.

## Decision

1. **`Address::new` refuses a host that ends in a number.** The last
   dot-separated label of a host may not be all decimal digits, or `0x` followed
   by hexadecimal digits. This is the WHATWG URL rule ("ends in a number") and
   RFC 3696's rule that a top-level label is not all numeric. It is a superset of
   what `inet_aton` reads (`1.2.3.4.5` is refused although the C resolver would
   not read it as an address), which is the safe direction. A canonical IPv4 or
   IPv6 literal is still an address, and the host is kept in one canonical form.
2. **`classify(IpAddr) -> AddressClass`** says what an address is, from the IANA
   IPv4 and IPv6 special-purpose address registries, as a table of prefixes where
   the longest match wins and nothing depends on row order. The classes are
   `Public`, `Private` (RFC 1918, the shared address space of RFC 6598, unique
   local), `Loopback`, `LinkLocal`, `CloudMetadata`, `Unspecified`, `Multicast`
   and `Reserved`. Five named endpoints are `CloudMetadata`, so that a report
   says what was aimed at: `169.254.169.254`, `169.254.170.2`, `168.63.129.16`,
   `100.100.100.200` and `fd00:ec2::254`. An IPv4 address carried in IPv6
   (mapped `::ffff:0:0/96`, translated `::ffff:0:0:0/96`, NAT64
   `64:ff9b::/96`) has the class of the carried address, or the greater of the
   two. Every IPv6 address outside `2000::/3` that no row names is `Reserved`,
   as is the local-use NAT64 prefix, because what it carries cannot be told.
3. **`EgressPolicy` can permit only three classes.** `Public` always;
   `Private` and `Loopback` by choice. `LinkLocal`, `CloudMetadata`,
   `Unspecified`, `Multicast` and `Reserved` are never permitted: no constructor
   says otherwise, and `AddressClass::is_always_refused` is tested to be exactly
   the set that no constructor permits. There is no `Default`, so a deployment
   writes the choice down: `public_only()` for a client that calls outside the
   cluster, `public_and_private()` for a gateway that calls backends inside it,
   and `.with_loopback()` for tests and single-host development.
4. **`EgressGuard::resolve_checked(&Address)`** resolves a name once, cuts the
   answer to 32 addresses, checks every one, and returns them with the caller's
   port. A resolver does not choose the port. A literal address is checked and
   returned with no resolver call. **If any address in an answer is refused, the
   whole answer is refused.** A mixed answer is the shape of an attack, and a
   client that quietly used the permitted half would hide it.
5. **`Client::hardened(source, guard)`** connects to exactly the returned socket
   addresses (`TcpStream::connect(&[SocketAddr])`), and to nothing it resolves
   later. This closes DNS rebinding (MED-101). A refusal is
   `ClientError::AddressRefused`, which is a "nothing was sent" outcome like every
   failure before the handshake. A resolver failure or an empty answer is
   `ClientError::Connect`.
6. **`Client::new` does not change.** It has 32 call sites. It keeps connecting by
   name with no check, so that this change is additive. **A gateway adapter must
   build its client with `Client::hardened`.** No adapter exists yet, so nothing in
   the workspace is protected by the guard until one does.
7. **The resolver is a trait**, `Resolve`, with the operating system's resolver as
   `SystemResolver`. The trait exists so that a test can give a name one answer
   and then another and show that the client asks once and dials what it checked.

## Consequences

- **R1 is half closed.** The guard exists and is tested end to end. Nothing
  constructs a hardened client in production, so the limit stays open in
  `known-limits.md` with that sentence.
- **A pooled connection is not re-checked.** It was checked when it was opened
  and it ends when its certificate or the trust bundle does. A name that later
  points somewhere else keeps the old, already-vetted connection until then. A
  connection opened afterwards is resolved and checked again.
- **Space the IETF has not allocated is refused.** If a new global unicast block
  is allocated outside `2000::/3`, a legitimate backend there is refused until
  the table is updated. This is the intended direction of the failure. 6to4
  (`2002::/16`) and Teredo (`2001::/32`) are refused, not decoded.
- **The list of named metadata endpoints is not complete.** A provider can put
  one in space this module calls public or private, and a deployment that runs
  there must also deny it in the network. The module says so in its own
  documentation.
- **The policy is not a network policy.** It judges what a name resolves to
  inside this process. A node-level egress rule is still needed against anything
  that opens a socket some other way.
- **Cost.** About 30 table rows, a resolver trait, and a 32-address ceiling. No
  new dependency: the standard library and `tokio` already in the crate.

## What this does not do

- It does not decide which names may be called. The Registry does.
- MED-096 is not met: nothing fails a build when a code path opens an outbound
  connection by another route.
- MED-100 is not met: nothing lets a Registry listing lift a refusal, and
  MED-Q16 asks whether a listing may lift the block for link-local or metadata
  space. Until it is answered nothing can: those classes are unrepresentable as
  permitted, which is the safe reading.
- MED-103 and MED-102 are untouched. The client does not follow redirects, which
  its own tests already show.
- It has not been run against a real DNS server. The tests use a scripted
  resolver, and one test uses the system resolver for `localhost`.
- It does not map a refusal to a gate-4 status code or reason (LIFE-Q4).

## How it was checked

Each number below is from a run on the commit that adds this record.

- **Tests that fail before.** `tests/address_spellings.rs` (5 tests, 3 fail on
  the old `Address::new`) uses a parser for the `inet_aton` grammar written for
  the test, and checks it agrees with what the C resolver returned. The unit
  tests of `src/egress.rs` (12) and the loopback tests of
  `tests/loopback/egress.rs` (14) are new.
- **No connection is the instrument's finding, not the client's word.** The
  refusal tests listen on a socket and ask the kernel afterwards whether
  anything connected. A TCP handshake to a loopback listener finishes before
  `connect` returns, so the check has no timing in it, and a control test shows
  it counts connections that are made.
- **Table edits.** `cargo-mutants` cannot edit a `const`, so a test does: for
  every row it deletes the row, gives it each other class, widens it, halves it
  either way, moves it one block, and for IPv6 flips the carrier flag; and it
  requires a hand-written known answer to fail for every edit that changes what
  any address is. "Changes what any address is" is decided exactly, by comparing
  the two tables at the start of every stretch between row edges. The first run
  found 28 such edits that nothing noticed (for example, nothing pinned the last
  address of `192.0.2.0/24` or the first address past `2002::/16`); 21 answers
  were added, and none survives. The test also asserts that it can fail.
- **`cargo-mutants` 27.1.** `egress.rs`: 37 mutants, 20 caught, 17 unviable (a
  `Default::default()` of a type with no `Default`), 0 missed. The first run, 43
  mutants, missed 4: one test gap (`is_always_refused` was only checked in one
  direction), one gap in the `Debug` output, and two `>` to `>=` mutants that
  are equivalent given a table with no duplicate prefix, which the code was
  restructured to remove. `client.rs`, the changed lines: 10 mutants, 5 caught,
  5 unviable, 0 missed.
- **Hand-made mutants of the wiring** that `cargo-mutants` cannot make (it does
  not delete statements): connect by name after checking, skip the guard, skip
  the 32-address cut, keep the resolver's port, skip a refused address instead
  of refusing the answer, skip the check of a literal, send a literal to the
  resolver, report a refusal as a connect failure, and allow a host that ends in
  a number again. Each was applied to the real source in turn and the tests of
  the crate were run; all nine failed at least one test, and the source was
  restored byte for byte afterwards.
- **Differential against Python's `ipaddress`** (`tools/differential/egress`):
  1,502,011 addresses, among them every edge of every special-purpose network and
  the start of every `/20` of IPv4. No address is `Public` here and not global
  there. 255,054 are stricter here, each with a stated reason: IPv6 outside
  global unicast space (169,580), IPv4 multicast (77,825), an IPv4 address that
  is not public carried in IPv6 (6,852), IPv6 multicast (772), the
  protocol-assignments block (18), the deprecated 6to4 relay block (4), two
  anycast addresses inside `192.0.0.0/24`, and the Azure host-agent address. The
  tool exits non-zero if either count is wrong, and removing the `10.0.0.0/8` row
  makes it report 4,930 unsafe addresses.

## Alternatives considered

- **Check the name only, in `Address::new`.** Closes defect 1 and nothing else:
  a valid name resolves to anything.
- **Resolve to check, then connect by name.** The textbook race. The second
  resolution can answer differently, which is DNS rebinding.
- **Re-check inside a custom connector of `hyper-util`.** The client already
  opens its own TCP connection, so the guard sits where the connection is made.
- **Use a crate for the prefix table** (`ipnet`, `cidr`) **or the standard
  library's `is_global`.** `is_global` is not stable. A crate adds supply-chain
  surface for 30 rows that a test, an oracle in Python and a table-edit check now
  cover.
- **Do it in the network only** (an egress rule, a service mesh policy). It is
  required as well, and it cannot say that the loopback address a name resolved
  to was a mistake in the Registry.
- **Make `Client::new` hardened by default.** It is the right end state. It
  changes the behaviour of 32 call sites, most of them tests that dial
  `127.0.0.1`, and needs the adapter first.

## Open questions

- Whether `Client::new` becomes crate-private, or deprecated, once an adapter
  exists.
- MED-Q16, above: what a Registry listing may lift.
- LIFE-Q4: what a gate-4 refusal of an address answers.
- The status and reason of `AddressRefused` is not defined anywhere. The error
  is a "nothing was sent" outcome, and the adapter chooses what a caller sees.

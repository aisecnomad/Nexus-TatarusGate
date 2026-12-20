//! The gRPC wire server for unmodified Envoy's `ext_authz` and `ext_proc` filters.
//!
//! `tatarus-envoy` holds the logic Envoy's two filters call into: the gate state machines, the
//! header mutation, the conformance audit of the filter configuration. It has no listener. This
//! crate is the listener. It speaks the two gRPC methods Envoy calls, over mutual TLS 1.3 with
//! SPIFFE identities, and drives `tatarus-envoy` from what arrives, so that an Envoy nobody has
//! modified enforces the same gates as the native fork.
//!
//! It is hand-rolled on `hyper` HTTP/2 and `prost`, with no `tonic` and no `protoc`: Envoy's
//! use of gRPC is two methods and a fixed set of messages, and every extra layer is surface
//! that sits in front of the gates.
//!
//! # Layers
//!
//! | Module | What it does |
//! |---|---|
//! | [`proto`] | The Envoy v3 messages the two methods use, as `prost` types. Field numbers were read from `go-control-plane` and are checked by golden vectors that implementation produced. |
//! | [`grpc`] | gRPC as far as Envoy uses it: length-prefixed messages under a size cap, status and trailers, `grpc-timeout`, and a refusal for everything else. |
//! | [`translate`] | What the messages mean. The only place a Check is read into an [`AuthzRequest`] and the only place an answer is built. |
//! | [`claims`] | The single-use [`ClaimId`] that joins one request's Check to its `Process` stream. |
//! | [`stream`] | One `Process` stream as events and answers, with every message capped and every wait bounded. |
//! | [`shell`] | Who may speak, how much it will carry, and the seam to the enforcement: [`Shell`] and the [`Enforcement`] trait. |
//! | [`path`] | The reference enforcement, [`EnvoyPath`]: the gates of `tatarus-envoy` driven from the wire, over an [`Assembly`] the deployment supplies. |
//!
//! # The life of one request
//!
//! ```text
//!  Envoy                          this server
//!    | -- Check (ext_authz) ---->   peer on the allowlist? permit? gates 1 to 3
//!    | <- allow: headers to remove + claim in dynamic metadata
//!    |    or deny: the refusal, with a token for it (see below)
//!    |
//!    | -- Process (ext_proc) --->   claim redeemed once, by the Check's own workload
//!    |    request headers           cross-checked against the Check
//!    |    request body (whole)      gates 4 to 7: the Engine's body and the exchanged
//!    | <- body + credential            credential replace the caller's, or a refusal
//!    |    response headers
//!    |    response body (whole)     gate 8: inspect and record
//!    | <- the released body         or a refusal that replaces it
//! ```
//!
//! A refusal at the Check is not the end of that request's conversation with the server.
//! Envoy encodes the local reply of a denial through every filter, `ext_proc` among them, so for
//! a denied request Envoy opens a `Process` stream whose first message is the *response*
//! headers of the refusal, with no request and no claim. The server passes that stream if,
//! and only if, it carries the token the Check's denial was given: an HMAC over the workload,
//! the status and the body of the refusal, and the moment it stops being good. Anything else
//! that starts with response headers is refused. Without this, stock Envoy replaces every
//! refusal with the bare `503` of its `status_on_error`, and the caller cannot tell a policy
//! denial from an outage or a rate limit from a fault. The reasoning and its limits are in the
//! private `echo` module's documentation.
//!
//! # Properties that hold by construction
//!
//! 1. **Only an allowlisted Envoy is answered.** The peer's SPIFFE ID, from its certificate and
//!    from nothing it says, must be on [`ShellConfig::envoy_peers`] before the method is even
//!    classified. A peer that is not gets `PERMISSION_DENIED` for every path, so the allowlist
//!    cannot be used to learn what the server offers.
//! 2. **The join cannot be forged, guessed, replayed or borrowed.** The claim is 128 random
//!    bits, removed when it is shown, bound to the SPIFFE ID and pod instance that made the
//!    Check, and destroyed if a different peer shows it.
//! 3. **Nothing is allowed by default.** A verdict that is lost, late or never made is a `503`
//!    refusal. A stream that fails, ends early or breaks a bound ends with a refusal and gives
//!    back what the Check reserved.
//! 4. **Everything is bounded.** Permits for Checks and, apart from them, for streams that
//!    carry a refusal back; a size cap on every message, declared before it is buffered; a
//!    deadline on every wait; a capacity on the claim table; an unread answer cannot be queued
//!    for ever.
//! 5. **What Envoy reports replaces what the operator attests.** The body modes and the
//!    observability flag on the stream are checked against what the gates expect, so a filter
//!    changed behind the operator's back is refused and not trusted.
//! 6. **Nothing that can carry a credential or a request body prints.** The messages, claims
//!    and tokens redact in `Debug`, and refusals reach the caller as ADR 0015 closed reasons
//!    with no free text.
//!
//! # What has been checked, and against what
//!
//! - **Encoders that share nothing with this crate.** `tests/golden.rs` builds every answer
//!   with this crate's own builders and compares it byte for byte with the one `go-control-plane`
//!   produces for the same input (vectors in `tests/golden/`, regenerated with the Go program in
//!   `interop/`).
//! - **A real gRPC client.** `interop/` holds a `grpc-go` client that drives the live server over
//!   mutual TLS with eleven adversarial checks. It runs from a test that needs a Go toolchain:
//!   `cargo test -p tatarus-envoy-grpc --lib interop -- --ignored`.
//! - **Stock Envoy 1.40.2.** The live tests in `path/tests/wire/envoy_live.rs` start the Envoy
//!   executable whose SHA-256 the stock-Envoy rehearsal in `examples/envoy-baseline` pins
//!   (the test refuses any other), configured as a governed route, in front of this server and
//!   a backend. They need the binary: set `TATARUS_ENVOY_BIN` and run
//!   `cargo test -p tatarus-envoy-grpc --lib envoy_live -- --ignored`.
//!
//! Running the live Envoy found four things the specification and the unit tests could not.
//! The first three are handled in the server. The fourth is a setting of the filter, and
//! both of its values are tested:
//!
//! - Envoy sends the local reply of an `ext_authz` denial through `ext_proc` (the echo above).
//! - Envoy's `ext_authz` client reads a denial's header values from `value` and ignores
//!   `raw_value`, so a denial written with `raw_value` reached the caller with empty headers.
//!   Denials use text values, `ext_proc` mutations keep `raw_value`.
//! - Envoy refuses a processor's removal of any `x-envoy-` header, present or not, and with
//!   `mutation_rules.disallow_is_error` (which the audit requires) that is a `503` for the whole
//!   call. The names to remove are those the stream shows, since the Check's answer had Envoy
//!   remove the others, so a client that sends `x-envoy-` headers is stripped and served.
//! - Envoy's `ext_authz` writes a Check's headers in one of two forms, and by default it is
//!   not the form the backend is sent. Each name has one text value: lines of one name are
//!   joined by a comma, and a value that is not text is rewritten. With
//!   `encode_raw_headers: true` the Check carries every line as bytes. The server reads
//!   either. A governed route should set the raw form, so that what is decided on is what is
//!   sent. In the default form a header value that is not text passes the Check altered and
//!   is refused on the stream, which the caller sees as Envoy's own `503`.
//!
//! The live tests also confirm what the design depends on: `protocol_config` is populated;
//! a header mutation with a body replacement and its `content-length` is applied; an
//! `ImmediateResponse` sent while the response is held reaches the caller; the claim travels
//! in dynamic metadata from `ext_authz` to `ext_proc`; and a request refused at the Check, an
//! Engine refusal, a refusal for a credential that could not be minted and a response gate 8
//! withholds each reach the caller as the refusal, never as what was behind it.
//!
//! # What this crate does not do
//!
//! - **It ships no production [`Assembly`].** [`EnvoyPath`] is the part of the driver that does
//!   not vary; who the caller is, which backend a route is bound to and which services answer
//!   each gate are the deployment's. The Receipt WAL ports and `SentCall` dispatch in
//!   `tatarus-extproc` are not wired to it, so the intent, the exchange and the accounting of a
//!   call that may have reached the backend are as good as the ports the assembly supplies.
//! - **The two calls of a request must reach the same process.** The claim table and the key of
//!   the refusal tokens are in memory. Run one server per Envoy, or route both Envoy clusters to
//!   the same replica. A stream that reaches another process finds no claim and is refused: safe,
//!   but a source of `503`s behind a round-robin balancer.
//! - **Envoy's own local replies are not passed.** A `413`, `408` or `504` Envoy makes by itself
//!   reaches the caller as the `503` of `status_on_error`, because nothing Envoy sends tells such
//!   a reply from a backend's response.
//! - **Requests with trailers are refused and responses with trailers are withheld.** Gate 8
//!   reads headers and body, and trailers would pass unread. This path has not been run against
//!   live Envoy.
//! - **A refusal's body is the ADR 0015 JSON**, not a JSON-RPC envelope.
//! - **`ServerLimits::request_timeout` should be at least [`ShellConfig::stream_deadline`]**,
//!   which in turn must cover the backend's time. A port that waits on a network must keep to
//!   its own deadline: the gates are synchronous and run under `block_in_place`, so the server
//!   needs a multi-threaded runtime.
//! - **Per-peer fairness is the connection caps of `tatarus-net`.** The permits are shared by
//!   all allowlisted Envoys.
//! - **Wire buffers are not wiped** once handed to HTTP/2. The credential the Token Service
//!   mints is zeroized where this crate holds it, and not in the transport.
//! - **A header that is not UTF-8 is refused**, not converted.
//! - **The certificate and principal Envoy forwards are Envoy's statement.** An allowlisted
//!   Envoy that is compromised is outside this crate's model.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

pub mod claims;
mod echo;
pub mod grpc;
pub mod path;
pub mod proto;
pub mod shell;
pub mod stream;
pub mod translate;

#[cfg(test)]
mod testing;

pub use claims::ClaimId;
pub use path::{Assembly, EnvoyPath, Identified, ResponseInspection, bearer_token, unsettled};
pub use shell::{ConfigError, Enforcement, Lane, LaneClosed, Shell, ShellConfig, Verdict};
pub use translate::{AuthzRequest, HeaderList};

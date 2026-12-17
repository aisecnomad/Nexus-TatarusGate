//! The Token Service's messages, and the client a gateway calls them with.
//!
//! ADR 0015 puts the Token Service behind JSON over mutual TLS 1.3 with SPIFFE identities. The
//! server is `tatarus-tokend`. What a caller of the service needs is only the messages and a
//! client that speaks them, and this crate is that and nothing more, so that a gateway process
//! does not link the code that mints, the keys' interfaces or the revocation view to ask for one
//! token.
//!
//! - [`wire`] holds the messages. Every request and answer is a type that denies unknown members,
//!   and an error is a [`Refusal`](tatarus_core::Refusal) with no free text.
//! - [`TokenServiceClient`] sends them over a [`tatarus_net::Client`] that has already proved the
//!   service's exact SPIFFE ID, reads the answer within the caller's deadline and a size bound,
//!   and checks the token it gets before handing it over: a compact token of the shape the
//!   service issues, at most one token lifetime long, whose scope is no wider than the scope
//!   asked for.
//!
//! What the client does not do is decide whether a token is the right one for a call. That needs
//! the call, and belongs to the caller: it compares [`Issued::audience`] and [`Issued::cnf`] with
//! the backend it means to send the token to and the key it will present it with.
//!
//! The client never retries. An exchange charges the delegation tree and writes a mint record, so
//! a request that may have arrived is not sent again without the caller's say-so
//! ([`CallError::NotSent`] is the one case in which nothing was sent).

mod client;
pub mod wire;
mod working_keys;

pub use client::{AnswerFault, CallError, Issued, TokenServiceClient};
pub use working_keys::{WorkingKeysError, verified_working_certificates};

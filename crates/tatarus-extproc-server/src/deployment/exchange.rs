//! The Token Service client this increment ships: none.
//!
//! The processing server asks the Token Service for a credential bound to
//! the route's backend only after the intent is on the write-ahead log. Until
//! the Token Service process and its wire client exist (the next increment
//! of the Release 1a path), the exchange answers that the service is
//! unavailable, and the pipeline refuses the call with its intent closed as
//! not sent. Nothing is forwarded on a made-up credential.

use tatarus_envoy::{ExchangedCredential, TokenExchangePort, TokenExchangeRequest};
use tatarus_pep::{Port, PortFailure};

/// A Token Service that is never reachable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoExchange;

impl TokenExchangePort for NoExchange {
    fn exchange(&mut self, _request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        Err(PortFailure::Unavailable)
    }
}

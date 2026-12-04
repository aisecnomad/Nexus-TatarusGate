#![forbid(unsafe_code)]
#![doc = "`TatarusGate` token validation: audience, expiry, key binding, revocation."]

pub mod exchange;
pub mod heartbeat;
pub mod revocation;
pub mod validator;

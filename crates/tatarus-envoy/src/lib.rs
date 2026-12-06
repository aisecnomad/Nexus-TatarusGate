//! Envoy external authorization and external processing adapter for
//! Nexus TatarusGate.
//!
//! This crate maps between Envoy's ext-authz protocol and the
//! TatarusGate enforcement pipeline. It:
//!
//! 1. **Parses** ext-authz check requests into the logical
//!    [`CheckRequest`] type.
//! 2. **Sanitises** incoming headers, stripping any `x-tatarus-*` forgery.
//! 3. **Builds** [`CheckResponse`] allow/deny messages that Envoy's filter
//!    can forward.
//!
//! # Design rules
//!
//! * **No I/O.** The crate consumes and produces plain types; the gRPC
//!   service layer is in a separate binary.
//! * **No secrets in Debug.** Bearer tokens are never stored whole.
//! * **Fail closed.** A missing or malformed field produces a deny.

pub mod adapter;
pub mod error;
pub mod headers;
pub mod request;
pub mod response;

pub use adapter::{CallerIdentity, ExtAuthzAdapter, PipelineInput};
pub use error::ExtAuthzError;
pub use headers::{
    HEADER_OPERATION_ID, HEADER_REASON, HEADER_STAGE, HEADER_SUBJECT, HEADER_TRACE_ID,
    TATARUS_HEADER_PREFIX, allow_headers, sanitize_incoming,
};
pub use request::CheckRequest;
pub use response::CheckResponse;

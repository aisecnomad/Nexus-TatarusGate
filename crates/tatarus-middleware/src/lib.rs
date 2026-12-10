//! Framework middleware adapter for Nexus TatarusGate.
//!
//! The middleware adapter is one of four enforcement point modes. It
//! runs in-process inside the agent's framework (e.g. LangChain,
//! CrewAI, Semantic Kernel) and intercepts tool calls before they
//! execute.
//!
//! # Assurance model
//!
//! Middleware mode is **cooperative**: the agent's process can bypass it,
//! so its receipts are marked lower assurance. High-impact actions on
//! remote targets must cross a gateway or a boundary sidecar. The
//! middleware adapter is for defence in depth, not as the sole control.
//!
//! # Data zone labelling
//!
//! The adapter can label content the agent assembles (e.g. a retrieved
//! document placed in a prompt). Its label can lower a zone and never
//! raise one, because code in the agent's process can change it.

mod config;
mod handshake;
mod intercept;
mod label;
mod receipt;

pub use config::{AdapterConfig, AdapterConfigError, AssuranceLevel, MIN_ENGINE_TIMEOUT_MS};
pub use handshake::{
    HandshakeError, HandshakeState, Registration, RegistrationAck,
};
pub use intercept::{Intercept, InterceptResult};
pub use label::{label_content, ContentLabel, LabelError};
pub use receipt::ReceiptMeta;

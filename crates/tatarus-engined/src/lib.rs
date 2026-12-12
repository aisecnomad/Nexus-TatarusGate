//! `tatarus-engined`: the Engine's egress authority as a process.
//!
//! The boundary sidecar (`tatarus-sidecar`) asks the Engine before any
//! egress: `POST /v1/egress/authorize` over a Unix socket, one HTTP/1.1
//! exchange per decision, with the destination, the kind of request and the
//! uid the agent runs as. This crate serves that endpoint. The decision
//! itself is [`tatarus_engine::egress`]; this crate does the I/O around it:
//!
//! - [`server`] binds the socket with [`tatarus_net::UdsListener`], admits
//!   only the configured sidecar uid by the kernel's peer credentials, reads
//!   a bounded request body, decodes the wire form ([`wire`]), asks the
//!   [`EgressAuthority`] and writes the wire answer. A request that is not
//!   a well-formed question gets a non-`200` status, which the sidecar reads
//!   as a protocol error (an outage, `503`), never as a decision.
//! - [`state`] is the [`EgressState`] implementation: a small signed JSON
//!   document that maps each agent uid to the delegation tree it serves, with
//!   the tree's taint and kill state, and the time of the last revocation
//!   heartbeat the writer of the document verified. The document is reread on
//!   `SIGHUP` and on a timer, and the node's place on the freshness ladder is
//!   the age of that heartbeat.
//! - [`config`] is the one JSON configuration file both subcommands read.
//! - [`log`] is the line-per-event logger on standard error.
//!
//! # What is decided here, and what is not
//!
//! Everything this process decides it decides locally and deterministically:
//! the destination class from its table, the tree from its state document,
//! the ladder from the document's heartbeat time, and the static taint floor.
//! It does not evaluate Cedar policy, consult the budget ledger, inspect
//! bodies or hold a live connection to the Revocation service: the document
//! is the Engine's view of those, written by whatever process holds that
//! view. See `docs/how-to/run-the-egress-authority.md` for the limits.

#![forbid(unsafe_code)]

pub mod config;
pub mod log;
pub mod server;
pub mod state;
pub mod wire;

pub use config::{
    Checked, Config, LogLevel, MAX_CONFIG_BYTES, ServeLimits, SocketConfig, SocketMode, StateConfig,
};
pub use server::{Engined, Recorder, TracingRecorder, serve_authority};
pub use state::{
    FileEgressState, MAX_STATE_BYTES, MAX_STATE_TREES, STATE_VERSION, StateBody, StateDocument,
    StateError, StateSummary, TaintDoc, TreeEntry, Verifier,
};
pub use tatarus_engine::egress::{EgressAuthority, EgressState};
pub use wire::{AUTHORIZE_PATH, MAX_REQUEST_BYTES, PROTOCOL_VERSION, WireError};

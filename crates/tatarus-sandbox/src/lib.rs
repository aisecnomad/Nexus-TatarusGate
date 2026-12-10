//! Sandboxed execution for Nexus TatarusGate: what a sandbox pod must look
//! like, the call handle that lets a credential be added to a sandboxed
//! server's outbound request, and the shim that binds a pod to one call at a
//! time (specification section "Sandboxed execution").
//!
//! No MCP server and no agent-written code runs inside an enforcement point.
//! A tool server runs in a pod of its own, holds no credential, and reaches
//! the outside only through the egress enforcement point. What confines a
//! hostile server is the isolation runtime, the system-call filter, the
//! read-only filesystem, the absence of credentials and an egress path it
//! cannot bypass. This crate holds the parts of that which are decisions:
//!
//! - [`profile`]: the rules a pod must meet before it is scheduled as a
//!   sandbox, as an allow-list over the pod specification.
//! - [`handle`]: the call handle, a token the Token Service signs for one
//!   call, one pod and one origin, and its verification.
//! - [`gate`]: the egress enforcement point's table of open calls, which
//!   withholds a credential once a call has ended or its tree was killed.
//! - [`shim`]: the `proxy_shim` state machine: one call at a time, the
//!   handle on that call's outbound connections, the pool flushed at the end.
//! - [`stdio`]: framing between Streamable HTTP and a stdio server that
//!   cannot be made to carry two messages as one.
//!
//! # What this crate is not
//!
//! It is a library. It schedules no pod, runs no admission webhook, opens no
//! socket and starts no process. It does not contain the isolation runtime,
//! and nothing here has been run against one: whether a hostile command is
//! contained is a property of Kata Containers, gVisor, the kernel and the
//! network policy of a real cluster, and this crate checks only that a pod
//! asks for them. Operation templates, which bind a high-impact handle to
//! one request, are not here either.
//!
//! # Rules the whole crate keeps
//!
//! Nothing reads a clock, the environment, a file or a socket: time is an
//! argument. A refusal is always the answer when a fact is missing. Every
//! value that stands for a passed check ([`handle::VerifiedCallHandle`],
//! [`gate::InjectionGrant`], [`profile::AdmittedSandbox`],
//! [`shim::OutboundConnection`]) has private fields, so it can only come
//! from the function that made the check.

pub mod gate;
pub mod handle;
pub mod profile;
pub mod shim;
pub mod stdio;

//! The `proxy_shim` call binding: one call at a time in a pod, the handle
//! presented on that call's outbound connections, and the connection pool
//! flushed when the call ends (`SBX-067` to `SBX-069`, `SBX-076`, `SBX-077`).
//!
//! A third-party server knows nothing about call handles. Under
//! `proxy_shim` a trusted shim in the pod receives the handle with the
//! inbound call and is the server's only way out: every outbound connection
//! the server opens goes through the shim, which presents the handle to the
//! egress enforcement point in `Proxy-Authorization`.
//!
//! What makes that sound is serial execution. While one call is open, every
//! outbound request from the pod belongs to that call. This module is the
//! state machine that keeps it so:
//!
//! - [`ProxyShim::begin_call`] refuses a second call while one is open, and
//!   refuses any call that does not come from the gateway.
//! - [`ProxyShim::open_outbound`] hands out the `Proxy-Authorization` value
//!   only while a call is open and before its deadline. Outside a call the
//!   server has no way out.
//! - Every outbound connection gets a number that is never used again, and
//!   the shim keeps the numbers of the open call only.
//!   [`ProxyShim::check_outbound`] refuses any other, so a pooled connection
//!   one user's call opened can never carry another user's request, even if
//!   the adapter failed to close it.
//! - [`ProxyShim::end_call`], [`ProxyShim::expire`] and [`ProxyShim::kill`]
//!   return the connections that must be closed.
//!
//! The module moves no bytes and opens no socket. The adapter that does must
//! strip [`SHIM_ONLY_REQUEST_HEADERS`] from what it passes to the server, and
//! must replace, never merge, any `Proxy-Authorization` the server sent.

use std::collections::BTreeSet;
use std::fmt;

use tatarus_core::{OperationId, SpiffeId, UnixMillis};

use crate::handle::{CallHandle, MAX_HANDLE_LIFETIME};

/// The request header the gateway carries the call handle in when it
/// forwards a call to a pod under `proxy_shim`.
pub const CALL_HANDLE_HEADER: &str = "tatarus-call-handle";

/// The authentication scheme of the `Proxy-Authorization` value the shim
/// presents to the egress enforcement point (`SBX-067`).
pub const PROXY_AUTH_SCHEME: &str = "Bearer";

/// Inbound request headers the shim consumes and never passes to the server.
/// Under `proxy_shim` the server holds no gateway-issued token at all
/// (`SBX-029`): not the handle, and not the bearer token of the inbound call.
pub const SHIM_ONLY_REQUEST_HEADERS: [&str; 3] =
    [CALL_HANDLE_HEADER, "authorization", "proxy-authorization"];

/// Whether an inbound header must be withheld from the server. Header names
/// compare without regard to ASCII case.
#[must_use]
pub fn is_shim_only_header(name: &str) -> bool {
    SHIM_ONLY_REQUEST_HEADERS
        .iter()
        .any(|held| held.eq_ignore_ascii_case(name))
}

/// Limits on one shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShimLimits {
    /// Most outbound connections open at once during one call.
    pub max_outbound_connections: usize,
}

impl ShimLimits {
    /// 64 outbound connections a call.
    pub const DEFAULT: Self = Self {
        max_outbound_connections: 64,
    };
}

impl Default for ShimLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why the shim refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ShimError {
    /// The inbound call did not come from the gateway.
    #[error("the caller is not the gateway")]
    NotGateway,
    /// A call is already open in this pod (`SBX-069`).
    #[error("a call is already open in this pod")]
    Busy,
    /// The pod was killed, or its call was, and the shim takes no more calls.
    #[error("the shim has been terminated")]
    Terminated,
    /// The call's deadline is not in the future, or is further away than a
    /// call may run.
    #[error("the call's deadline is not one a call may have")]
    Deadline,
    /// No call is open, so nothing the server sends can belong to one
    /// (`SBX-076`).
    #[error("no call is open")]
    NoOpenCall,
    /// The open call's deadline has passed.
    #[error("the open call's deadline has passed")]
    DeadlinePassed,
    /// The open call is not the one named.
    #[error("that is not the open call")]
    WrongCall,
    /// The connection was opened during an earlier call, or was never opened
    /// by this shim (`SBX-077`).
    #[error("the connection does not belong to the open call")]
    StaleConnection,
    /// The call already has as many outbound connections as it may.
    #[error("the call has too many outbound connections")]
    TooManyConnections,
}

/// One outbound connection the shim allowed. The number is private and never
/// reused: only [`ProxyShim::open_outbound`] makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutboundConnection {
    serial: u64,
}

/// The `Proxy-Authorization` value for one outbound connection. `Debug`
/// prints its length only.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuthorization(String);

impl ProxyAuthorization {
    /// The header value: the scheme, a space and the handle.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ProxyAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyAuthorization(<{} bytes>)", self.0.len())
    }
}

impl Drop for ProxyAuthorization {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// The connections the adapter must close now. Dropping this value without
/// closing them is a bug the type system cannot catch, so it is
/// `#[must_use]`; [`ProxyShim::check_outbound`] is the backstop.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "every connection listed here must be closed"]
pub struct PoolFlush {
    /// The call that ended.
    pub op: OperationId,
    /// Why it ended.
    pub cause: EndCause,
    /// Every outbound connection that was open during the call.
    pub close: Vec<OutboundConnection>,
}

/// Why a call ended at the shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndCause {
    /// The server's response was returned.
    Completed,
    /// The call's deadline passed (`SBX-020`).
    DeadlinePassed,
    /// The call's tree or the pod was killed (`SBX-040`).
    Killed,
}

#[derive(Debug)]
struct OpenCall {
    op: OperationId,
    handle: CallHandle,
    deadline: UnixMillis,
    connections: BTreeSet<OutboundConnection>,
}

#[derive(Debug)]
enum State {
    Idle,
    Open(OpenCall),
    Terminated,
}

/// The shim's call binding. See the module documentation.
#[derive(Debug)]
pub struct ProxyShim {
    gateway: SpiffeId,
    limits: ShimLimits,
    state: State,
    /// The number of the next outbound connection. It only grows.
    next_serial: u64,
}

impl ProxyShim {
    /// A shim that takes calls only from `gateway`, the SPIFFE ID of the
    /// enforcement point that forwards to this pod.
    #[must_use]
    pub const fn new(gateway: SpiffeId, limits: ShimLimits) -> Self {
        Self {
            gateway,
            limits,
            state: State::Idle,
            next_serial: 0,
        }
    }

    /// Whether a call is open.
    #[must_use]
    pub const fn is_busy(&self) -> bool {
        matches!(self.state, State::Open(_))
    }

    /// Opens a call. `peer` is the SPIFFE ID in the client certificate of the
    /// inbound connection; `handle` is the value of [`CALL_HANDLE_HEADER`].
    ///
    /// # Errors
    /// [`ShimError::NotGateway`] for any peer but the gateway,
    /// [`ShimError::Terminated`] after a kill, [`ShimError::Busy`] while a
    /// call is open, and [`ShimError::Deadline`] for a deadline that has
    /// passed or lies further ahead than [`MAX_HANDLE_LIFETIME`].
    pub fn begin_call(
        &mut self,
        peer: &SpiffeId,
        op: OperationId,
        handle: CallHandle,
        deadline: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), ShimError> {
        if peer != &self.gateway {
            return Err(ShimError::NotGateway);
        }
        match self.state {
            State::Terminated => return Err(ShimError::Terminated),
            State::Open(_) => return Err(ShimError::Busy),
            State::Idle => {}
        }
        if deadline <= now || deadline > now.plus(MAX_HANDLE_LIFETIME) {
            return Err(ShimError::Deadline);
        }
        self.state = State::Open(OpenCall {
            op,
            handle,
            deadline,
            connections: BTreeSet::new(),
        });
        Ok(())
    }

    /// Allows one outbound connection for the open call and returns the
    /// `Proxy-Authorization` value to present on it.
    ///
    /// # Errors
    /// [`ShimError::NoOpenCall`] outside a call (and after a kill),
    /// [`ShimError::DeadlinePassed`] at or after the deadline, and
    /// [`ShimError::TooManyConnections`] at the limit.
    pub fn open_outbound(
        &mut self,
        now: UnixMillis,
    ) -> Result<(OutboundConnection, ProxyAuthorization), ShimError> {
        let State::Open(call) = &mut self.state else {
            return Err(ShimError::NoOpenCall);
        };
        if now >= call.deadline {
            return Err(ShimError::DeadlinePassed);
        }
        if call.connections.len() >= self.limits.max_outbound_connections {
            return Err(ShimError::TooManyConnections);
        }
        // A number that could not be followed by a fresh one is not handed
        // out, so no two connections ever share one.
        let next = self
            .next_serial
            .checked_add(1)
            .ok_or(ShimError::TooManyConnections)?;
        let connection = OutboundConnection {
            serial: self.next_serial,
        };
        self.next_serial = next;
        call.connections.insert(connection);
        let value = format!("{PROXY_AUTH_SCHEME} {}", call.handle.expose());
        Ok((connection, ProxyAuthorization(value)))
    }

    /// Whether `connection` may carry bytes now. The adapter asks before it
    /// relays each request on a connection it kept open.
    ///
    /// # Errors
    /// [`ShimError::NoOpenCall`], [`ShimError::DeadlinePassed`], and
    /// [`ShimError::StaleConnection`] for a connection of another call.
    pub fn check_outbound(
        &self,
        connection: OutboundConnection,
        now: UnixMillis,
    ) -> Result<(), ShimError> {
        let State::Open(call) = &self.state else {
            return Err(ShimError::NoOpenCall);
        };
        if now >= call.deadline {
            return Err(ShimError::DeadlinePassed);
        }
        if !call.connections.contains(&connection) {
            return Err(ShimError::StaleConnection);
        }
        Ok(())
    }

    /// Records that the adapter closed an outbound connection.
    pub fn outbound_closed(&mut self, connection: OutboundConnection) {
        if let State::Open(call) = &mut self.state {
            call.connections.remove(&connection);
        }
    }

    /// Ends the open call after the server's response has been returned.
    ///
    /// # Errors
    /// [`ShimError::NoOpenCall`] when none is open and
    /// [`ShimError::WrongCall`] when the open call is another one.
    pub fn end_call(&mut self, op: &OperationId) -> Result<PoolFlush, ShimError> {
        match &self.state {
            State::Open(call) if &call.op == op => {}
            State::Open(_) => return Err(ShimError::WrongCall),
            State::Idle | State::Terminated => return Err(ShimError::NoOpenCall),
        }
        self.finish(State::Idle, EndCause::Completed)
            .ok_or(ShimError::NoOpenCall)
    }

    /// Ends the open call if its deadline has passed. The adapter calls this
    /// on a timer.
    pub fn expire(&mut self, now: UnixMillis) -> Option<PoolFlush> {
        match &self.state {
            State::Open(call) if now >= call.deadline => {
                self.finish(State::Idle, EndCause::DeadlinePassed)
            }
            State::Open(_) | State::Idle | State::Terminated => None,
        }
    }

    /// Ends the open call, if any, and takes no more calls: the pod or the
    /// call's tree was killed (`SBX-040`). The shim stays terminated; a new
    /// pod serves the next call.
    pub fn kill(&mut self) -> Option<PoolFlush> {
        self.finish(State::Terminated, EndCause::Killed)
            .or_else(|| {
                self.state = State::Terminated;
                None
            })
    }

    /// Replaces the state with `next` and, if a call was open, returns its
    /// flush. The handle is dropped here, which erases it.
    fn finish(&mut self, next: State, cause: EndCause) -> Option<PoolFlush> {
        if !matches!(self.state, State::Open(_)) {
            return None;
        }
        let State::Open(call) = std::mem::replace(&mut self.state, next) else {
            return None;
        };
        Some(PoolFlush {
            op: call.op,
            cause,
            close: call.connections.into_iter().collect(),
        })
    }
}

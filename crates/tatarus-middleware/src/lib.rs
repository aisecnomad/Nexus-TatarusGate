//! One-frame, peer-checked Linux transport for cooperative middleware.
#![cfg(target_os = "linux")]

pub mod hooks;
pub mod offline;

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{ToolName, Txn};
use tatarus_crypto::{b64url_encode, random};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 1 << 20;
const PARSE_LIMITS: Limits = Limits::new(MAX_FRAME, 32, 20_000);
const MAX_TTL: Duration = Duration::from_secs(900);
const MAX_SESSIONS: usize = 512;
const MAX_PEER_SESSIONS: usize = 64;
const MAX_SESSION_CALLS: usize = 200;
const MAX_CONNECTIONS: usize = 32;
const MAX_DEADLINE: Duration = Duration::from_secs(10);

/// Kernel-authenticated local account. Accounts sharing these credentials are
/// in the same trust boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    uid: u32,
    gid: u32,
}

impl Peer {
    /// UID reported by the Linux kernel on the accepted stream.
    #[must_use]
    pub const fn uid(self) -> u32 {
        self.uid
    }

    /// GID reported by the Linux kernel on the accepted stream.
    #[must_use]
    pub const fn gid(self) -> u32 {
        self.gid
    }
}

/// Kernel credentials of the exact hook connection. Keep process identity
/// out of framework session keys, which are deliberately account-scoped.
#[derive(Clone, Copy)]
pub struct HookPeer {
    account: Peer,
    pid: u32,
}

impl HookPeer {
    /// Obtain credentials from a connected Linux socket, never from the host event.
    ///
    /// # Errors
    /// Refuses missing process identity or an inaccessible socket.
    pub fn from_stream(stream: &UnixStream) -> Result<Self, ServerError> {
        let cred = stream.peer_cred().map_err(|_| ServerError::Peer)?;
        let pid = cred
            .pid()
            .and_then(|id| u32::try_from(id).ok())
            .filter(|id| *id != 0)
            .ok_or(ServerError::Peer)?;
        Ok(Self {
            account: Peer {
                uid: cred.uid(),
                gid: cred.gid(),
            },
            pid,
        })
    }

    /// Kernel process ID of the hook client.
    #[must_use]
    pub const fn pid(self) -> u32 {
        self.pid
    }

    /// Kernel account obtained with the process ID.
    #[must_use]
    pub const fn account(self) -> Peer {
        self.account
    }
}

/// Enrolled adapter protocols. Each name is still subject to authority lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Framework {
    /// LangGraph Python SDK.
    #[serde(rename = "langgraph")]
    LangGraph,
    /// OpenAI Agents Python SDK.
    OpenaiAgents,
    /// Google Agent Development Kit.
    GoogleAdk,
    /// CrewAI ReAct executor.
    #[serde(rename = "crewai")]
    CrewAi,
    /// Pydantic AI toolset.
    PydanticAi,
    /// AWS Strands.
    Strands,
    /// Vercel AI SDK local tools.
    VercelAi,
    /// Claude Code managed hook.
    ClaudeCode,
    /// Codex CLI managed hook.
    CodexCli,
    /// Gemini CLI managed hook.
    GeminiCli,
}

/// Trusted lookup tuple bound to one registered handle by the transport.
#[derive(Clone)]
pub struct Scope {
    /// Authenticated local caller.
    pub peer: Peer,
    /// Registered framework.
    pub framework: Framework,
    /// Gateway delegation tree authorized for this account.
    pub txn: Txn,
}

/// Route kind to resolve through trusted Engine configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Local function tool.
    Tool,
    /// Model invocation.
    Model,
    /// Native memory operation.
    Memory,
}

/// Local invocation boundary checked by the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Check the detached input before any execution.
    Before,
    /// Inspect the output before release.
    After,
}

/// Exact payload and correlation information for one Engine check.
pub struct Check<'a> {
    /// Opaque invocation identifier within this session.
    pub call_id: &'a str,
    /// Trusted-registry route lookup hint.
    pub name: &'a ToolName,
    /// Registered route kind.
    pub kind: Kind,
    /// Input or output check.
    pub phase: Phase,
    /// Validated transport JSON. Treat its content as untrusted.
    pub payload: &'a Value,
}

/// A restrictive decision for a cooperative invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// The live Engine and audit boundary permitted this check.
    Allow,
    /// No applicable permission.
    Deny,
    /// A signed approval is needed.
    RequireApproval,
    /// A required dependency failed.
    Outage,
}

impl Decision {
    const fn reason(self) -> &'static str {
        match self {
            Self::Allow => "allowed",
            Self::Deny => "policy_denied",
            Self::RequireApproval => "approval_required",
            Self::Outage => "dependency_unavailable",
        }
    }
}

/// Live authority supplied by the separate administrator-controlled Engine.
/// No policy, approval or identity assertions are accepted from the framework.
pub trait Authority: Send + Sync + 'static {
    /// Resolve the untrusted agent session against this authenticated peer's
    /// live gateway delegation. Check policy, freshness, session revocation,
    /// offline restrictions and receipts. Bind Before and After to the same
    /// input and invocation. Missing registration or unsupported agents deny.
    fn hook(&self, _peer: Peer, _event: &hooks::Event) -> impl Future<Output = Decision> + Send {
        async { Decision::Deny }
    }

    /// Override for managed workstation hooks that require a kernel PID.
    /// Existing account-scoped policies retain their admission and audit path.
    fn authenticated_hook(
        &self,
        peer: HookPeer,
        event: &hooks::Event,
    ) -> impl Future<Output = Decision> + Send {
        self.hook(peer.account(), event)
    }

    /// Refuses an unconfigured peer before the transport reads any bytes.
    fn accepts_peer(&self, peer: Peer) -> bool;

    /// Resolve and authenticate the requested tree for this peer and framework
    /// against live gateway state. Returns the remaining permitted lifetime.
    fn register(&self, scope: &Scope) -> impl Future<Output = Option<Duration>> + Send;

    /// Check the current tree and route state and commit cooperative audit
    /// evidence before returning Allow. After checks must inspect the result and
    /// persist any taint before releasing it. A disconnected client cannot
    /// prove a local operation committed.
    fn authorize(&self, scope: &Scope, check: Check<'_>) -> impl Future<Output = Decision> + Send;
}

/// Listener configuration or exchange failure. The daemon closes on any
/// transport error and never publishes peer or request contents.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// Trusted configuration supplied an invalid exchange deadline.
    #[error("invalid middleware deadline")]
    Configuration,
    /// The exchange did not complete before the absolute deadline.
    #[error("middleware deadline elapsed")]
    Deadline,
    /// The peer is not enrolled or its credentials are unavailable.
    #[error("middleware peer denied")]
    Peer,
    /// The request frame, fields or registration are invalid.
    #[error("middleware exchange refused")]
    Request,
    /// A local socket or entropy failure prevented a response.
    #[error("middleware transport unavailable")]
    Unavailable,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Hook {
        v: u8,
        request_id: String,
        event: hooks::Event,
    },
    Register {
        v: u8,
        request_id: String,
        framework: Framework,
        txn: Txn,
        adapter_version: String,
    },
    Check {
        v: u8,
        request_id: String,
        session: String,
        call_id: String,
        kind: Kind,
        name: ToolName,
        phase: Phase,
        #[serde(default, deserialize_with = "supplied")]
        input: Option<Value>,
        #[serde(default, deserialize_with = "supplied")]
        output: Option<Value>,
    },
}

fn supplied<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(decoder).map(Some)
}

#[derive(Serialize)]
#[serde(untagged)]
enum Reply<'a> {
    Registered {
        v: u8,
        request_id: &'a str,
        assurance: &'static str,
        outcome: &'static str,
        session: String,
        expires_in_ms: u64,
    },
    Checked {
        v: u8,
        request_id: &'a str,
        assurance: &'static str,
        decision: Decision,
        reason: &'static str,
    },
}

struct Registration {
    scope: Scope,
    expires_at: Instant,
    calls: BTreeMap<String, CallState>,
}

enum CallState {
    Checking,
    Allowed { kind: Kind, name: ToolName },
    Finished,
}

/// Shared bounded listener state. Create a fresh instance for the lifespan
/// of the daemon. Restart invalidates every outstanding handle.
pub struct Server<A> {
    authority: A,
    deadline: Duration,
    registrations: Mutex<BTreeMap<String, Registration>>,
    connections: Arc<Semaphore>,
}

impl<A: Authority> Server<A> {
    /// Construct the transport around the live authoritative Engine.
    ///
    /// # Errors
    /// Rejects an exchange deadline outside the supported range.
    pub fn new(authority: A, deadline: Duration) -> Result<Self, ServerError> {
        if deadline.is_zero() || deadline > MAX_DEADLINE {
            return Err(ServerError::Configuration);
        }
        Ok(Self {
            authority,
            deadline,
            registrations: Mutex::new(BTreeMap::new()),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    /// Serve an administrator-provisioned Unix listener. Filesystem ACLs and
    /// socket activation belong to the deployment. Saturation closes new
    /// connections, which framework clients interpret as an outage.
    ///
    /// # Errors
    /// Returns the listener's I/O error when it cannot accept a connection.
    pub async fn serve(self: Arc<Self>, listener: UnixListener) -> io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            if let Ok(permit) = Arc::clone(&self.connections).try_acquire_owned() {
                let server = Arc::clone(&self);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _result = server.exchange(stream).await;
                });
            }
        }
    }

    async fn exchange(&self, mut stream: UnixStream) -> Result<(), ServerError> {
        let credentials = stream.peer_cred().map_err(|_| ServerError::Peer)?;
        let peer = Peer {
            uid: credentials.uid(),
            gid: credentials.gid(),
        };
        if !self.authority.accepts_peer(peer) {
            return Err(ServerError::Peer);
        }
        timeout(self.deadline, self.exchange_frame(peer, &mut stream))
            .await
            .map_err(|_| ServerError::Deadline)?
    }

    async fn exchange_frame(&self, peer: Peer, stream: &mut UnixStream) -> Result<(), ServerError> {
        let length = usize::try_from(stream.read_u32().await.map_err(|_| ServerError::Request)?)
            .map_err(|_| ServerError::Request)?;
        if !(1..=MAX_FRAME).contains(&length) {
            return Err(ServerError::Request);
        }
        let mut body = Zeroizing::new(vec![0; length]);
        stream
            .read_exact(&mut body)
            .await
            .map_err(|_| ServerError::Request)?;
        let request: Request = parse_as(&body, &PARSE_LIMITS).map_err(|_| ServerError::Request)?;
        drop(body);
        let response = match request {
            Request::Hook {
                v: 1,
                request_id,
                event,
            } if transport_id(&request_id) && event.valid() => {
                let caller = HookPeer::from_stream(stream)?;
                if caller.account() != peer {
                    return Err(ServerError::Peer);
                }
                let decision = self.authority.authenticated_hook(caller, &event).await;
                serde_json::to_vec(&Reply::Checked {
                    v: 1,
                    request_id: &request_id,
                    assurance: "cooperative",
                    decision,
                    reason: decision.reason(),
                })
            }
            Request::Register {
                v: 1,
                request_id,
                framework,
                txn,
                adapter_version,
            } if transport_id(&request_id) && adapter_version == "1" => {
                let (session, expires_in_ms) = self
                    .register(Scope {
                        peer,
                        framework,
                        txn,
                    })
                    .await?;
                serde_json::to_vec(&Reply::Registered {
                    v: 1,
                    request_id: &request_id,
                    assurance: "cooperative",
                    outcome: "registered",
                    session,
                    expires_in_ms,
                })
            }
            Request::Check {
                v: 1,
                request_id,
                session,
                call_id,
                kind,
                name,
                phase,
                input,
                output,
            } if transport_id(&request_id) && transport_id(&call_id) && session_id(&session) => {
                let payload = match (phase, input.as_ref(), output.as_ref()) {
                    (Phase::Before, Some(input), None) => input,
                    (Phase::After, None, Some(output)) => output,
                    _ => return Err(ServerError::Request),
                };
                let decision = self
                    .check(
                        peer,
                        &session,
                        Check {
                            call_id: &call_id,
                            name: &name,
                            kind,
                            phase,
                            payload,
                        },
                    )
                    .await;
                serde_json::to_vec(&Reply::Checked {
                    v: 1,
                    request_id: &request_id,
                    assurance: "cooperative",
                    decision,
                    reason: decision.reason(),
                })
            }
            Request::Register { .. } | Request::Check { .. } | Request::Hook { .. } => {
                return Err(ServerError::Request);
            }
        }
        .map_err(|_| ServerError::Unavailable)?;
        let len = u32::try_from(response.len()).map_err(|_| ServerError::Unavailable)?;
        stream
            .write_u32(len)
            .await
            .map_err(|_| ServerError::Unavailable)?;
        stream
            .write_all(&response)
            .await
            .map_err(|_| ServerError::Unavailable)?;
        stream
            .shutdown()
            .await
            .map_err(|_| ServerError::Unavailable)?;
        Ok(())
    }

    async fn register(&self, scope: Scope) -> Result<(String, u64), ServerError> {
        let started = Instant::now();
        let ttl = self
            .authority
            .register(&scope)
            .await
            .ok_or(ServerError::Request)?;
        if ttl.is_zero() || ttl > MAX_TTL {
            return Err(ServerError::Request);
        }
        let expires_at = started.checked_add(ttl).ok_or(ServerError::Unavailable)?;
        let mut handles = self.registrations.lock().await;
        let now = Instant::now();
        handles.retain(|_, registration| registration.expires_at > now);
        let peer_count = handles
            .values()
            .filter(|entry| entry.scope.peer == scope.peer)
            .count();
        if handles.len() >= MAX_SESSIONS || peer_count >= MAX_PEER_SESSIONS || expires_at <= now {
            return Err(ServerError::Unavailable);
        }
        let expires_in_ms = u64::try_from(expires_at.saturating_duration_since(now).as_millis())
            .map_err(|_| ServerError::Unavailable)?;
        if expires_in_ms == 0 {
            return Err(ServerError::Unavailable);
        }
        let mut entropy = [0_u8; 32];
        random::fill(&mut entropy).map_err(|_| ServerError::Unavailable)?;
        let session = b64url_encode(&entropy);
        let std::collections::btree_map::Entry::Vacant(entry) = handles.entry(session.clone())
        else {
            return Err(ServerError::Unavailable);
        };
        entry.insert(Registration {
            scope,
            expires_at,
            calls: BTreeMap::new(),
        });
        Ok((session, expires_in_ms))
    }

    async fn check(&self, peer: Peer, handle: &str, check: Check<'_>) -> Decision {
        let scope = {
            let mut handles = self.registrations.lock().await;
            let Some(entry) = active(&mut handles, peer, handle) else {
                return Decision::Deny;
            };
            match check.phase {
                Phase::Before => {
                    if entry.calls.len() >= MAX_SESSION_CALLS
                        || entry.calls.contains_key(check.call_id)
                    {
                        return Decision::Deny;
                    }
                    entry
                        .calls
                        .insert(check.call_id.to_owned(), CallState::Checking);
                }
                Phase::After => {
                    let Some(state @ CallState::Allowed { .. }) =
                        entry.calls.get_mut(check.call_id)
                    else {
                        return Decision::Deny;
                    };
                    if !matches!(state, CallState::Allowed { kind, name } if *kind == check.kind && name == check.name)
                    {
                        return Decision::Deny;
                    }
                    *state = CallState::Finished;
                }
            }
            entry.scope.clone()
        };
        let phase = check.phase;
        let call_id = check.call_id;
        let kind = check.kind;
        let name = check.name;
        let decision = self.authority.authorize(&scope, check).await;
        let mut handles = self.registrations.lock().await;
        let Some(entry) = active(&mut handles, peer, handle) else {
            return Decision::Deny;
        };
        if phase == Phase::Before {
            let Some(state @ CallState::Checking) = entry.calls.get_mut(call_id) else {
                return Decision::Deny;
            };
            *state = if decision == Decision::Allow {
                CallState::Allowed {
                    kind,
                    name: name.clone(),
                }
            } else {
                CallState::Finished
            };
        }
        decision
    }
}

fn active<'a>(
    handles: &'a mut BTreeMap<String, Registration>,
    peer: Peer,
    handle: &str,
) -> Option<&'a mut Registration> {
    let entry = handles.get_mut(handle)?;
    (entry.scope.peer == peer && entry.expires_at > Instant::now()).then_some(entry)
}

fn transport_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn session_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

#[cfg(test)]
mod tests;

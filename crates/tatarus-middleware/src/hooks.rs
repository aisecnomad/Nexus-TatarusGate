//! Linux coding-agent hook translator. Success is a neutral return to
//! the host's remaining permission checks. Never override the host policy.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tatarus_canon::parse_as;
use tatarus_crypto::{random, sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::{Duration, MAX_FRAME, PARSE_LIMITS, ServerError};

/// Selected by the managed launcher, never by the event itself.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Agent {
    /// Claude Code pre-tool and post-tool events.
    ClaudeCode,
    /// Codex CLI pre-tool and post-tool events.
    CodexCli,
}

/// Untrusted correlation data and exact tool input. No caller-supplied
/// verdict, role, approval, token or transaction can accompany this request.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Managed adapter selected by the hook configuration.
    pub agent: Agent,
    /// Host-provided lookup hint, not evidence of identity.
    pub session: String,
    /// Invocation identifier, scoped to this peer and session.
    pub call: String,
    /// Untrusted working directory to check against the enrolled workspace.
    pub cwd: String,
    /// Host tool name. Resolve using the daemon's registered mapping.
    pub tool: String,
    /// Unmodified input at both stages.
    pub input: Value,
    /// Only a post-tool event can carry a result, including JSON null.
    pub stage: Stage,
}

/// Pre-execution and post-execution are distinct checks.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// No effect has been authorized yet.
    Before,
    /// The action already ran. Check the result before returning to the model.
    After(Value),
}

fn identifier(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

impl Event {
    pub(super) fn valid(&self) -> bool {
        identifier(&self.session)
            && identifier(&self.call)
            && identifier(&self.tool)
            && self.cwd.len() <= 4096
            && Path::new(&self.cwd).is_absolute()
            && !self.cwd.chars().any(char::is_control)
            && self.input.is_object()
    }

    fn parse(agent: Agent, expected: &str, raw: &[u8]) -> Option<Self> {
        let Value::Object(mut event) = parse_as(raw, &PARSE_LIMITS).ok()? else {
            return None;
        };
        if event.get("hook_event_name")?.as_str()? != expected {
            return None;
        }
        let stage = match (expected, event.remove("tool_response")) {
            ("PreToolUse", None) => Stage::Before,
            ("PostToolUse", Some(value)) => Stage::After(value),
            _ => return None,
        };
        let out = Self {
            agent,
            session: event.get("session_id")?.as_str()?.to_owned(),
            call: event.get("tool_use_id")?.as_str()?.to_owned(),
            cwd: event.get("cwd")?.as_str()?.to_owned(),
            tool: event.get("tool_name")?.as_str()?.to_owned(),
            input: event.remove("tool_input")?,
            stage,
        };
        out.valid().then_some(out)
    }
}

/// Validate and send one bounded hook event over an authenticated local socket.
/// An explicit, correlated allow is the only neutral return. The host keeps
/// all its native permission prompts. No local prompt can satisfy approval.
///
/// # Errors
/// Rejects malformed input, unsupported events, incorrect kernel peer, trailing
/// frames, timeouts, denials, approval requests and any transport failure.
pub async fn check(
    agent: Agent,
    expected: &str,
    socket: &Path,
    uid: u32,
    raw: &[u8],
) -> Result<(), ServerError> {
    if !socket.is_absolute() {
        return Err(ServerError::Request);
    }
    exchange(agent, expected, uid, raw, UnixStream::connect(socket)).await
}

async fn exchange(
    agent: Agent,
    expected: &str,
    uid: u32,
    raw: &[u8],
    connect: impl std::future::Future<Output = std::io::Result<UnixStream>>,
) -> Result<(), ServerError> {
    if raw.is_empty() || raw.len() > MAX_FRAME {
        return Err(ServerError::Request);
    }
    let event = Event::parse(agent, expected, raw).ok_or(ServerError::Request)?;
    let mut entropy = [0u8; 32];
    random::fill(&mut entropy).map_err(|_| ServerError::Unavailable)?;
    let digest = sha256(&entropy).to_hex();
    let id = digest.get(..32).ok_or(ServerError::Unavailable)?;
    let payload = Zeroizing::new(
        serde_json::to_vec(&json!({
            "v":1, "op":"hook", "request_id":id, "event":event
        }))
        .map_err(|_| ServerError::Request)?,
    );
    if payload.len() > MAX_FRAME {
        return Err(ServerError::Request);
    }
    let exchange = async {
        let mut stream = connect.await.map_err(|_| ServerError::Unavailable)?;
        if stream.peer_cred().map_err(|_| ServerError::Peer)?.uid() != uid {
            return Err(ServerError::Peer);
        }
        let size = u32::try_from(payload.len()).map_err(|_| ServerError::Request)?;
        stream
            .write_u32(size)
            .await
            .map_err(|_| ServerError::Unavailable)?;
        stream
            .write_all(&payload)
            .await
            .map_err(|_| ServerError::Unavailable)?;
        stream
            .shutdown()
            .await
            .map_err(|_| ServerError::Unavailable)?;
        let size = usize::try_from(
            stream
                .read_u32()
                .await
                .map_err(|_| ServerError::Unavailable)?,
        )
        .map_err(|_| ServerError::Request)?;
        if !(1..=1024).contains(&size) {
            return Err(ServerError::Request);
        }
        let mut raw = vec![0; size];
        stream
            .read_exact(&mut raw)
            .await
            .map_err(|_| ServerError::Unavailable)?;
        if stream
            .read(&mut [0u8; 1])
            .await
            .map_err(|_| ServerError::Unavailable)?
            != 0
        {
            return Err(ServerError::Request);
        }
        let reply: Value = parse_as(&raw, &PARSE_LIMITS).map_err(|_| ServerError::Request)?;
        if reply
            != json!({"v":1,"request_id":id,"assurance":"cooperative","decision":"allow","reason":"allowed"})
        {
            return Err(ServerError::Request);
        }
        Ok(())
    };
    timeout(Duration::from_secs(1), exchange)
        .await
        .map_err(|_| ServerError::Deadline)?
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{Authority, Check, Decision, Peer, Scope, Server};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Policy(AtomicUsize);
    impl Authority for Policy {
        fn accepts_peer(&self, _: Peer) -> bool {
            true
        }
        async fn register(&self, _: &Scope) -> Option<Duration> {
            None
        }
        async fn authorize(&self, _: &Scope, _: Check<'_>) -> Decision {
            Decision::Deny
        }
        async fn authenticated_hook(&self, caller: crate::HookPeer, event: &Event) -> Decision {
            assert_eq!(caller.pid(), std::process::id());
            self.0.fetch_add(1, Ordering::Relaxed);
            if event.session != "abc" || event.input != json!({"command":"hello"}) {
                return Decision::Deny;
            }
            match (&event.stage, event.tool.as_str()) {
                (Stage::Before, "Bash") => Decision::Allow,
                (Stage::Before, "Edit") => Decision::RequireApproval,
                (Stage::After(value), _) if value.is_null() => Decision::Allow,
                _ => Decision::Outage,
            }
        }
    }

    #[tokio::test]
    async fn translates_both_hosts_over_a_kernel_authenticated_pair() {
        let server = Server::new(Policy(AtomicUsize::new(0)), Duration::from_millis(500)).unwrap();
        for host in [Agent::ClaudeCode, Agent::CodexCli] {
            for (tool, result, permit) in [
                ("Bash", None, true),
                ("Edit", None, false),
                ("Other", None, false),
                ("Bash", Some(Value::Null), true),
                ("Bash", Some(json!("restricted")), false),
            ] {
                let stage = if result.is_some() {
                    "PostToolUse"
                } else {
                    "PreToolUse"
                };
                let mut value = json!({"hook_event_name":stage,"session_id":"abc","tool_use_id":"id","cwd":"/workspace",
                        "tool_name":tool,"tool_input":{"command":"hello"},"approval":"ignored"});
                if let Some(output) = result {
                    value
                        .as_object_mut()
                        .unwrap()
                        .insert("tool_response".to_owned(), output);
                }
                let (client, peer) = UnixStream::pair().unwrap();
                let uid = client.peer_cred().unwrap().uid();
                let input = serde_json::to_vec(&value).unwrap();
                let (decision, response) = tokio::join!(
                    exchange(host, stage, uid, &input, async { Ok(client) }),
                    server.exchange(peer)
                );
                response.unwrap();
                assert_eq!(decision.is_ok(), permit);
            }
        }
        assert_eq!(server.authority.0.load(Ordering::Relaxed), 10);
    }
}

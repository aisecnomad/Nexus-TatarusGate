//! Linux coding-agent hook translator. Success is a neutral return to
//! the host's remaining permission checks. Never override the host policy.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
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
    /// Cursor or Grok Build Agents Window, with generic tool hooks.
    Cursor,
    /// Grok Build Terminal UI.
    GrokBuild,
    /// Google Antigravity command hooks. After reports status only.
    Antigravity,
}

type Fields = Map<String, Value>;

/// The administrator chooses the dialect. Do not auto-detect by probing
/// untrusted keys or accepting an event in another dialect as a fallback.
struct Dialect {
    event: &'static str,
    before: &'static str,
    after: &'static str,
    session: &'static str,
    call: &'static str,
    name: &'static str,
    input: &'static str,
    output: &'static str,
}

impl Agent {
    const fn dialect(self) -> Dialect {
        let standard = Dialect {
            event: "hook_event_name",
            before: "PreToolUse",
            after: "PostToolUse",
            session: "session_id",
            call: "tool_use_id",
            name: "tool_name",
            input: "tool_input",
            output: "tool_response",
        };
        match self {
            Self::ClaudeCode | Self::CodexCli => standard,
            Self::Cursor => Dialect {
                before: "preToolUse",
                after: "postToolUse",
                session: "conversation_id",
                output: "tool_output",
                ..standard
            },
            Self::GrokBuild => Dialect {
                event: "hookEventName",
                before: "pre_tool_use",
                after: "post_tool_use",
                session: "sessionId",
                call: "toolUseId",
                name: "toolName",
                input: "toolInput",
                output: "toolResult",
            },
            Self::Antigravity => Dialect {
                event: "hookEventName",
                session: "conversationId",
                call: "id",
                name: "name",
                input: "args",
                output: "error",
                ..standard
            },
        }
    }
}

// Grok also emits Claude-compatible aliases. Do not accept different
// arguments, identities or results for the same event.
fn complete_grok_event(event: &Fields, expected: &str) -> bool {
    event.get("toolInputTruncated") == Some(&Value::Bool(false))
        && match expected {
            "PreToolUse" => !event.contains_key("toolResultTruncated"),
            "PostToolUse" => event.get("toolResultTruncated") == Some(&Value::Bool(false)),
            _ => false,
        }
        && event.get("hook_event_name").is_none_or(|v| v == expected)
        && [
            ("session_id", "sessionId"),
            ("tool_name", "toolName"),
            ("tool_use_id", "toolUseId"),
            ("tool_input", "toolInput"),
            ("tool_response", "toolResult"),
        ]
        .iter()
        .all(|(alias, native)| {
            event
                .get(*alias)
                .is_none_or(|v| event.get(*native) == Some(v))
        })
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
    /// Post-tool result or an explicit status-only marker for Antigravity.
    pub stage: Stage,
}

/// Pre-execution and post-execution are distinct checks.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// No effect has been authorized yet.
    Before,
    /// The action already ran. A status-only marker cannot authorize output release.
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
            // Both the native translator and the daemon validate this wire shape.
            && match (&self.stage, self.agent) {
                (Stage::Before, _) => true,
                (Stage::After(output), Agent::Cursor) => output.is_string(),
                (Stage::After(output), Agent::Antigravity) => output.as_object().is_some_and(|status| {
                    status.len() == 2
                        && status.get("output_available") == Some(&Value::Bool(false))
                        && status.get("failed").is_some_and(Value::is_boolean)
                }),
                (Stage::After(_), Agent::ClaudeCode | Agent::CodexCli | Agent::GrokBuild) => true,
            }
    }

    fn parse(agent: Agent, expected: &str, raw: &[u8]) -> Option<Self> {
        let Value::Object(mut event) = parse_as(raw, &PARSE_LIMITS).ok()? else {
            return None;
        };
        let dialect = agent.dialect();
        let name = event.get(dialect.event)?.as_str()?;
        let native = if agent == Agent::GrokBuild {
            if !complete_grok_event(&event, expected) {
                return None;
            }
            match expected {
                "PreToolUse" => dialect.before,
                "PostToolUse" => dialect.after,
                _ => return None,
            }
        } else {
            expected
        };
        if name != native {
            return None;
        }
        let result = event.remove(dialect.output);
        let stage = if native == dialect.before && result.is_none() {
            Stage::Before
        } else if native == dialect.after {
            match agent {
                Agent::Antigravity => {
                    // The host supplies optional error text, never the output.
                    // Record status only, and keep private errors off the wire.
                    let failed = match result {
                        Some(Value::String(error)) => !error.is_empty(),
                        None => false,
                        _ => return None,
                    };
                    Stage::After(json!({"output_available":false, "failed":failed}))
                }
                Agent::ClaudeCode | Agent::CodexCli | Agent::Cursor | Agent::GrokBuild => {
                    Stage::After(result?)
                }
            }
        } else {
            return None;
        };
        let session = event.get(dialect.session)?.as_str()?.to_owned();
        let cwd = event.get("cwd")?.as_str()?.to_owned();
        let tool = if agent == Agent::Antigravity {
            event.get_mut("toolCall")?.as_object_mut()?
        } else {
            &mut event
        };
        let out = Self {
            agent,
            session,
            call: tool.get(dialect.call)?.as_str()?.to_owned(),
            cwd,
            tool: tool.get(dialect.name)?.as_str()?.to_owned(),
            input: tool.remove(dialect.input)?,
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
        async fn hook(&self, _: Peer, event: &Event) -> Decision {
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod dialect_tests {
    use super::*;
    use crate::{Authority, Check, Decision, Peer, Scope, Server};

    struct Enrolled(Agent);
    impl Authority for Enrolled {
        fn accepts_peer(&self, _: Peer) -> bool {
            true
        }
        async fn register(&self, _: &Scope) -> Option<Duration> {
            None
        }
        async fn authorize(&self, _: &Scope, _: Check<'_>) -> Decision {
            Decision::Deny
        }
        async fn hook(&self, _: Peer, event: &Event) -> Decision {
            if event.agent != self.0
                || event.session != "s"
                || event.call != "c"
                || event.cwd != "/project"
                || event.tool != "Read"
                || event.input != json!({"path":"note"})
            {
                return Decision::Deny;
            }
            match &event.stage {
                Stage::Before => Decision::Allow,
                Stage::After(value) if self.0 == Agent::Antigravity => {
                    if *value == json!({"output_available":false,"failed":false}) {
                        Decision::Allow
                    } else {
                        Decision::Deny
                    }
                }
                Stage::After(value) if value == "public" => Decision::Allow,
                Stage::After(_) => Decision::Deny,
            }
        }
    }

    async fn allowed(agent: Agent, stage: &str, value: &Value) -> bool {
        let server = Server::new(Enrolled(agent), Duration::from_millis(500)).unwrap();
        let (client, peer) = UnixStream::pair().unwrap();
        let uid = client.peer_cred().unwrap().uid();
        let payload = serde_json::to_vec(value).unwrap();
        let (decision, response) = tokio::join!(
            exchange(agent, stage, uid, &payload, async { Ok(client) }),
            server.exchange(peer)
        );
        response.unwrap();
        decision.is_ok()
    }

    fn refused(agent: Agent, stage: &str, value: &Value) {
        let bytes = serde_json::to_vec(value).unwrap();
        assert!(Event::parse(agent, stage, &bytes).is_none());
    }

    #[tokio::test]
    async fn cursor_checks_both_stages_with_native_ids_and_requires_actual_output() {
        let agent = Agent::Cursor;
        let mut value = json!({"hook_event_name":"preToolUse","conversation_id":"s","cwd":"/project",
            "tool_use_id":"c","tool_name":"Read","tool_input":{"path":"note"}});
        assert!(allowed(agent, "preToolUse", &value).await);
        refused(agent, "postToolUse", &value);
        refused(Agent::CodexCli, "PreToolUse", &value);
        let obj = value.as_object_mut().unwrap();
        obj.insert("tool_output".into(), json!("public"));
        refused(agent, "preToolUse", &value);
        value
            .as_object_mut()
            .unwrap()
            .insert("hook_event_name".into(), json!("postToolUse"));
        assert!(allowed(agent, "postToolUse", &value).await);
        value
            .as_object_mut()
            .unwrap()
            .insert("tool_output".into(), json!("private"));
        assert!(!allowed(agent, "postToolUse", &value).await);
        value
            .as_object_mut()
            .unwrap()
            .insert("tool_output".into(), json!({"redacted":true}));
        refused(agent, "postToolUse", &value);
    }

    #[tokio::test]
    async fn grok_rejects_different_alias_values_and_truncated_frames() {
        let agent = Agent::GrokBuild;
        let mut value = json!({"hookEventName":"pre_tool_use","hook_event_name":"PreToolUse",
            "sessionId":"s","session_id":"s","cwd":"/project","toolUseId":"c",
            "toolName":"Read","toolInput":{"path":"note"},"toolInputTruncated":false});
        assert!(allowed(agent, "PreToolUse", &value).await);
        for (key, replacement) in [
            ("tool_input", json!({"path":"other"})),
            ("toolInputTruncated", json!(true)),
            ("session_id", json!("forged")),
            ("tool_response", json!("early")),
            ("hook_event_name", json!("PostToolUse")),
        ] {
            let mut altered = value.clone();
            altered
                .as_object_mut()
                .unwrap()
                .insert(key.into(), replacement);
            refused(agent, "PreToolUse", &altered);
        }
        let obj = value.as_object_mut().unwrap();
        obj.insert("hookEventName".into(), json!("post_tool_use"));
        obj.insert("hook_event_name".into(), json!("PostToolUse"));
        obj.insert("toolResult".into(), json!("public"));
        refused(agent, "PostToolUse", &value);
        value
            .as_object_mut()
            .unwrap()
            .insert("toolResultTruncated".into(), json!(false));
        assert!(allowed(agent, "PostToolUse", &value).await);
        value
            .as_object_mut()
            .unwrap()
            .insert("toolResultTruncated".into(), json!(true));
        refused(agent, "PostToolUse", &value);
    }

    #[tokio::test]
    async fn antigravity_correlates_the_inner_call_and_only_reports_completion_status() {
        let agent = Agent::Antigravity;
        let mut value = json!({"hookEventName":"PreToolUse","conversationId":"s","cwd":"/project",
            "toolCall":{"id":"c","name":"Read","args":{"path":"note"}}});
        assert!(allowed(agent, "PreToolUse", &value).await);
        value
            .as_object_mut()
            .unwrap()
            .insert("hookEventName".into(), json!("PostToolUse"));
        assert!(allowed(agent, "PostToolUse", &value).await);
        value
            .as_object_mut()
            .unwrap()
            .insert("error".into(), json!("private"));
        assert!(!allowed(agent, "PostToolUse", &value).await);
        let event =
            Event::parse(agent, "PostToolUse", &serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(!serde_json::to_string(&event).unwrap().contains("private"));
    }
}

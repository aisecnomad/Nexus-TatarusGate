//! Managed Linux translator for pre-tool and post-tool command hooks.
use std::process::ExitCode;

#[cfg(target_os = "linux")]
use tatarus_middleware::hooks::Agent;

#[cfg(target_os = "linux")]
fn permitted(agent: Agent, stage: &str, config: &[std::ffi::OsString]) -> Option<()> {
    use std::io::Read;
    use std::sync::mpsc;
    use std::time::Duration;
    use tatarus_middleware::hooks::check;
    use zeroize::Zeroizing;

    let [path, uid] = config else {
        return None;
    };
    let uid = uid.to_str()?.parse::<u32>().ok()?;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .spawn(move || {
            let mut bytes = Zeroizing::new(Vec::new());
            if std::io::stdin()
                .take((1 << 20) + 1)
                .read_to_end(&mut bytes)
                .is_ok()
            {
                let _sent = tx.send(bytes);
            }
        })
        .ok()?;
    let raw = rx.recv_timeout(Duration::from_secs(1)).ok()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    runtime
        .block_on(check(agent, stage, path.as_ref(), uid, &raw))
        .ok()
}

#[cfg(target_os = "linux")]
fn translate() -> Option<()> {
    use std::io::Write;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [host, stage, config @ ..] = args.as_slice() else {
        return None;
    };
    let agent = match host.to_str()? {
        "claude-code" => Agent::ClaudeCode,
        "codex-cli" => Agent::CodexCli,
        "cursor" => Agent::Cursor,
        "grok-build" => Agent::GrokBuild,
        "antigravity" => Agent::Antigravity,
        _ => return None,
    };
    let stage = stage.to_str()?;
    let allowed = permitted(agent, stage, config).is_some();
    // The managed launcher fixes the dialect, even when stdin is invalid.
    // Grok's terminal gate takes an empty success. The other two require
    // a response field. Never request automatic approval or edit the input.
    let reply = match (agent, stage, allowed) {
        (Agent::Cursor, "preToolUse", true) => r#"{"permission":"allow"}"#,
        (Agent::Cursor, "preToolUse", false) => r#"{"permission":"deny"}"#,
        (Agent::GrokBuild, "PreToolUse", true) => return Some(()),
        (Agent::Antigravity, "PreToolUse", true) => r#"{"decision":"allow"}"#,
        (Agent::GrokBuild | Agent::Antigravity, "PreToolUse", false) => r#"{"decision":"deny"}"#,
        (Agent::Cursor | Agent::GrokBuild | Agent::Antigravity, _, true) => "{}",
        (Agent::ClaudeCode | Agent::CodexCli, _, true) => return Some(()),
        (_, _, false) => return None,
    };
    let mut out = std::io::stdout().lock();
    out.write_all(reply.as_bytes()).ok()?;
    out.flush().ok()?;
    // Cursor and Grok also enforce exit 2. Antigravity consumes a JSON
    // decision on successful execution, including a hard denial.
    (allowed || agent == Agent::Antigravity).then_some(())
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    if translate().is_some() {
        return ExitCode::SUCCESS;
    }
    // Never echo input or daemon text.
    let _message = std::io::Write::write_all(
        &mut std::io::stderr(),
        b"TatarusGate could not authorize this tool event.\n",
    );
    ExitCode::from(2)
}

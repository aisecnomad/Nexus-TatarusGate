//! Managed Linux translator for Claude Code and Codex CLI.
use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn permitted() -> Option<()> {
    use std::io::Read;
    use std::sync::mpsc;
    use std::time::Duration;
    use tatarus_middleware::hooks::{Agent, check};
    use zeroize::Zeroizing;

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [host, stage, path, uid] = args.as_slice() else {
        return None;
    };
    let agent = match host.to_str()? {
        "claude-code" => Agent::ClaudeCode,
        "codex-cli" => Agent::CodexCli,
        _ => return None,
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
        .block_on(check(agent, stage.to_str()?, path.as_ref(), uid, &raw))
        .ok()
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    if permitted().is_some() {
        return ExitCode::SUCCESS;
    }
    // Exit 2 is the common blocking result. Never echo input or daemon text.
    let _message = std::io::Write::write_all(
        &mut std::io::stderr(),
        b"TatarusGate could not authorize this tool event.\n",
    );
    ExitCode::from(2)
}

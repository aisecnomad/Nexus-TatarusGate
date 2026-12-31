//! Capacity preflight uses the running authority's verified head without writing a kill.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{Value, json};
use tatarus_revocation_state::revocation::Head;

struct AuthorityProcess(Child);

impl Drop for AuthorityProcess {
    fn drop(&mut self) {
        let _killed = self.0.kill();
        let _reaped = self.0.wait();
    }
}

#[test]
fn capacity_preflight_uses_verified_head_and_leaves_the_journal_unchanged() -> Result<()> {
    let work = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let cli = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tatarusctl"));
        command.current_dir(work.path());
        command
    };
    let checkpoint = |required: Option<&str>| {
        let mut command = cli();
        command.args([
            "revocation-checkpoint",
            "--dir",
            ".",
            "--cluster",
            "drill",
            "--key",
            "entry.pub",
            "--freshness-key",
            "freshness.pub",
        ]);
        if let Some(required) = required {
            command.args(["--require-free-slots", required]);
        }
        command.output()
    };

    let impossible = checkpoint(Some("63201"))?;
    assert!(!impossible.status.success());
    assert!(impossible.stdout.is_empty());
    assert!(String::from_utf8_lossy(&impossible.stderr).contains("holds at most 63200 records"));

    for (key, pin) in [
        ("entry.key", "entry.pub"),
        ("freshness.key", "freshness.pub"),
    ] {
        assert!(
            cli()
                .args(["init-key", "--secret", key, "--public", pin])
                .status()?
                .success()
        );
    }
    assert!(
        cli()
            .args(["init-journal", "--journal", "journal"])
            .status()?
            .success()
    );
    let mut authority = AuthorityProcess(
        cli()
            .args([
                "serve",
                "--dir",
                ".",
                "--journal",
                "journal",
                "--cluster",
                "drill",
                "--key",
                "entry.key",
                "--freshness-key",
                "freshness.key",
            ])
            .stdout(Stdio::null())
            .spawn()?,
    );
    let started = Instant::now();
    while !work.path().join("operator.sock").exists() {
        assert!(
            authority.0.try_wait()?.is_none(),
            "authority exited before opening its socket"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "authority did not open its socket"
        );
        thread::sleep(Duration::from_millis(10));
    }

    // The signed journal head alone cannot attest the authority's configured
    // capacity. An incorrect larger plan must not overstate available slots.
    let budget = work.path().join("budget.json");
    fs::write(
        &budget,
        br#"{"max_entries":65536,"reserved_bytes":536870912}"#,
    )?;
    let mismatched = cli()
        .args([
            "revocation-checkpoint",
            "--dir",
            ".",
            "--cluster",
            "drill",
            "--key",
            "entry.pub",
            "--freshness-key",
            "freshness.pub",
            "--journal-budget",
            "budget.json",
            "--require-free-slots",
            "65536",
        ])
        .output()?;
    assert!(!mismatched.status.success());
    assert!(mismatched.stdout.is_empty());
    assert!(String::from_utf8_lossy(&mismatched.stderr).contains("capacity"));
    let legacy_empty = checkpoint(None)?;
    assert!(!legacy_empty.status.success());
    assert!(
        String::from_utf8_lossy(&legacy_empty.stderr).contains("journal has no revocation entries")
    );
    let empty_preflight = checkpoint(Some("63200"))?;
    assert!(
        empty_preflight.status.success(),
        "{}",
        String::from_utf8_lossy(&empty_preflight.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&empty_preflight.stdout)?,
        json!({
            "head": Head::default(),
            "capacity": 63_200,
            "free_slots": 63_200,
            "required_free_slots": 63_200,
            "automated_pool": 8_000,
            "emergency_reserve": 2_000,
            "conservative_drill_slots": 53_200,
        })
    );
    assert!(fs::read(work.path().join("journal"))?.is_empty());

    let kill = cli()
        .args([
            "kill",
            "--dir",
            ".",
            "--cluster",
            "drill",
            "--key",
            "entry.pub",
            "--tenant",
            "drill",
            "--kind",
            "transaction",
            "--value",
            "del-00000000-0000-4000-8000-000000000001",
            "--owner",
            "test",
            "--reason-code",
            "drill",
        ])
        .output()?;
    assert!(
        kill.status.success(),
        "{}",
        String::from_utf8_lossy(&kill.stderr)
    );
    let journal = fs::read(work.path().join("journal"))?;
    let too_full = checkpoint(Some("63200"))?;
    assert!(!too_full.status.success());
    assert!(too_full.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&too_full.stderr)
            .contains("only 63199 remain at verified sequence 1")
    );
    let exact = checkpoint(Some("63199"))?;
    let legacy = checkpoint(None)?;
    assert!(
        exact.status.success(),
        "{}",
        String::from_utf8_lossy(&exact.stderr)
    );
    assert!(legacy.status.success());
    let head = serde_json::from_slice::<Head>(&legacy.stdout)?;
    assert_eq!(head.sequence, 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&exact.stdout)?,
        json!({
            "head": head,
            "capacity": 63_200,
            "free_slots": 63_199,
            "required_free_slots": 63_199,
            "automated_pool": 8_000,
            "emergency_reserve": 2_000,
            "conservative_drill_slots": 53_199,
        })
    );
    assert_eq!(fs::read(work.path().join("journal"))?, journal);
    Ok(())
}

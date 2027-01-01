//! Check initial staging and replacement with a bare relative destination.

use std::fs;
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::process::Command;

#[test]
fn only_the_assigned_processor_can_stage_local_state() {
    let work = tempfile::tempdir().unwrap();
    let mut children = Vec::new();
    for pod in [
        "r1a-processor-0",
        "r1a-processor-1",
        "r1a-processor-2",
        "other-processor-0",
        "missing",
    ] {
        let private = work.path().join(pod);
        let mut command = Command::new(env!("CARGO_BIN_EXE_tatarusctl"));
        command
            .args(["stage-runtime", "--require-pod-name", "r1a-processor-0"])
            .arg("--mkdir")
            .arg(format!("0700:{}", private.display()))
            .stderr(std::process::Stdio::piped())
            .env_remove("TATARUS_STAGE_POD_NAME");
        if pod != "missing" {
            command.env("TATARUS_STAGE_POD_NAME", pod);
        }
        children.push((pod, private, command.spawn().unwrap()));
    }
    for (pod, private, child) in children {
        let output = child.wait_with_output().unwrap();
        let allowed = pod == "r1a-processor-0";
        assert_eq!(output.status.success(), allowed, "{pod}");
        assert_eq!(private.exists(), allowed, "{pod}");
    }
}

#[test]
fn check_socket_requires_every_peer_socket() {
    let work = tempfile::tempdir().unwrap();
    let opa = work.path().join("opa.sock");
    let ledger = work.path().join("ledger.sock");
    let _opa_listener = UnixListener::bind(&opa).unwrap();
    let _ledger_listener = UnixListener::bind(&ledger).unwrap();

    let run = || {
        Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
            .args(["check-socket", "--path"])
            .arg(&opa)
            .arg("--path")
            .arg(&ledger)
            .output()
            .unwrap()
    };
    assert!(run().status.success());

    fs::remove_file(&ledger).unwrap();
    let result = run();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("ledger.sock"));
}

#[test]
fn combined_probe_requires_its_own_loopback_listener() {
    let work = tempfile::tempdir().unwrap();
    let opa = work.path().join("opa.sock");
    let ledger = work.path().join("ledger.sock");
    let _opa_listener = UnixListener::bind(&opa).unwrap();
    let ledger_listener = UnixListener::bind(&ledger).unwrap();
    let tcp_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = tcp_listener.local_addr().unwrap().port().to_string();

    let run = || {
        Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
            .args(["check-socket", "--path"])
            .arg(&opa)
            .arg("--path")
            .arg(&ledger)
            .args(["--tcp-loopback-port", &port])
            .output()
            .unwrap()
    };
    assert!(run().status.success());

    drop(ledger_listener);
    fs::remove_file(&ledger).unwrap();
    let missing_peer = run();
    assert!(!missing_peer.status.success());
    assert!(String::from_utf8_lossy(&missing_peer.stderr).contains("ledger.sock"));

    let _ledger_listener = UnixListener::bind(&ledger).unwrap();
    drop(tcp_listener);
    let missing_listener = run();
    assert!(!missing_listener.status.success());
    assert!(String::from_utf8_lossy(&missing_listener.stderr).contains("loopback TCP listener"));

    let zero_port = Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
        .args(["check-socket", "--path"])
        .arg(&opa)
        .args(["--tcp-loopback-port", "0"])
        .output()
        .unwrap();
    assert!(!zero_port.status.success());
    assert!(String::from_utf8_lossy(&zero_port.stderr).contains("1..=65535"));

    let link_dir = work.path().join("link-dir");
    std::os::unix::fs::symlink(work.path(), &link_dir).unwrap();
    let via_symlink = Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
        .args(["check-socket", "--path"])
        .arg(link_dir.join("opa.sock"))
        .output()
        .unwrap();
    assert!(!via_symlink.status.success());
    assert!(String::from_utf8_lossy(&via_symlink.stderr).contains("not a real directory"));

    let regular = work.path().join("regular");
    fs::write(&regular, b"not-a-socket").unwrap();
    let not_socket = Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
        .args(["check-socket", "--path"])
        .arg(&regular)
        .output()
        .unwrap();
    assert!(!not_socket.status.success());
    assert!(String::from_utf8_lossy(&not_socket.stderr).contains("not a Unix domain socket"));
}

#[test]
fn copy_dir_accepts_a_bare_relative_destination() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("source");
    fs::create_dir(&src).unwrap();
    for (generation, target) in [
        ("first", "identity"),
        ("second", "identity"),
        ("third", "./identity"),
    ] {
        fs::write(src.join("cert"), generation).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
            .current_dir(work.path())
            .args(["stage-runtime", "--copy-dir", &format!("source:{target}")])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            fs::read_to_string(work.path().join("identity/cert")).unwrap(),
            generation
        );
    }
}

#[test]
fn relative_copy_does_not_normalize_unsafe_segments() {
    let work = tempfile::tempdir().unwrap();
    fs::create_dir(work.path().join("source")).unwrap();
    fs::write(work.path().join("source/cert"), b"new").unwrap();
    fs::create_dir(work.path().join("identity")).unwrap();
    fs::write(work.path().join("identity/cert"), b"old").unwrap();
    for target in [
        "identity/",
        "identity/.",
        "identity/../identity",
        "identity//nested",
        "././identity",
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
            .current_dir(work.path())
            .args(["stage-runtime", "--copy-dir", &format!("source:{target}")])
            .output()
            .unwrap();
        assert!(!result.status.success(), "unexpectedly accepted {target}");
        assert_eq!(fs::read(work.path().join("identity/cert")).unwrap(), b"old");
        assert!(!work.path().join("identity/nested").exists());
    }
}

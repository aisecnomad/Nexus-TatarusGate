//! Check initial staging and replacement with a bare relative destination.

use std::fs;
use std::process::Command;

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

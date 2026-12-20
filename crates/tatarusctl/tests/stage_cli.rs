//! Check initial staging and replacement with a bare relative destination.

use std::fs;
use std::process::Command;

#[test]
fn copy_dir_accepts_a_bare_relative_destination() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("source");
    fs::create_dir(&src).unwrap();
    for generation in ["first", "second"] {
        fs::write(src.join("cert"), generation).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
            .current_dir(work.path())
            .args(["stage-runtime", "--copy-dir", "source:identity"])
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

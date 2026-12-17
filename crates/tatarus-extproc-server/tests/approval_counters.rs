//! Actual filesystem durability and compare-and-swap boundaries for the
//! trusted approval host; no in-memory counter is substituted.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use tatarus_approval::verifier::Counters;
use tatarus_extproc_server::approval_host::DurableCounters;
use tatarus_registry::CredentialId;

fn credential() -> CredentialId {
    CredentialId::parse("AQEBAQEBAQEBAQEBAQEBAQ").unwrap()
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[test]
fn counters_survive_restart_and_a_stale_writer_cannot_advance() {
    let dir = private_dir();
    assert!(DurableCounters::open(dir.path()).is_err());
    let mut first = DurableCounters::create(dir.path()).unwrap();
    assert_eq!(first.current(&credential()), None);
    assert!(
        !first.advance(&credential(), 0, 1),
        "missing enrollment denies"
    );
    first.enroll(&credential()).unwrap();
    let mut second = DurableCounters::open(dir.path()).unwrap();
    assert_eq!(second.current(&credential()), Some(0));
    assert!(first.advance(&credential(), 0, 7));
    assert!(
        !second.advance(&credential(), 0, 8),
        "compare and persist is atomic"
    );
    assert_eq!(second.current(&credential()), Some(7));
    assert!(!second.advance(&credential(), 7, 6));
    assert!(!second.advance(&credential(), 7, 7));
    assert!(second.advance(&credential(), 7, 8));
    drop((first, second));
    let recovered = DurableCounters::open(dir.path()).unwrap();
    assert_eq!(recovered.current(&credential()), Some(8));
    assert!(
        recovered.enroll(&credential()).is_err(),
        "enrollment cannot reset"
    );
    assert!(
        DurableCounters::create(dir.path()).is_err(),
        "bootstrap cannot reset"
    );
    assert_eq!(
        DurableCounters::open(dir.path())
            .unwrap()
            .current(&credential()),
        Some(8)
    );
}

#[test]
fn authenticators_without_a_counter_are_supported_but_cannot_reset_a_counter() {
    let dir = private_dir();
    let mut store = DurableCounters::create(dir.path()).unwrap();
    store.enroll(&credential()).unwrap();
    assert!(store.advance(&credential(), 0, 0));
    assert!(store.advance(&credential(), 0, 1));
    assert!(!store.advance(&credential(), 1, 0));
    assert_eq!(store.current(&credential()), Some(1));
}

#[test]
fn partial_or_corrupt_journals_never_become_missing_enrollments() {
    for corruption in [b"partial".as_slice(), b"invalid\n".as_slice()] {
        let dir = private_dir();
        let store = DurableCounters::create(dir.path()).unwrap();
        store.enroll(&credential()).unwrap();
        let journal = dir.path().join("authenticator-counters.v1");
        let mut bytes = fs::read(&journal).unwrap();
        bytes.extend_from_slice(corruption);
        fs::write(&journal, bytes).unwrap();
        assert_eq!(store.current(&credential()), None);
        assert!(store.enroll(&credential()).is_err());
        assert!(DurableCounters::open(dir.path()).is_err());
        assert!(DurableCounters::create(dir.path()).is_err());
    }
}

#[test]
fn a_busy_counter_writer_fails_closed_without_waiting() {
    let dir = private_dir();
    let mut store = DurableCounters::create(dir.path()).unwrap();
    store.enroll(&credential()).unwrap();
    let file = fs::File::open(dir.path().join("authenticator-counters.v1")).unwrap();
    file.lock().unwrap();
    assert_eq!(store.current(&credential()), None);
    assert!(!store.advance(&credential(), 0, 1));
    file.unlock().unwrap();
    assert_eq!(store.current(&credential()), Some(0));
}

#[test]
fn competing_process_handles_cannot_both_spend_the_same_counter() {
    let dir = private_dir();
    let mut first = DurableCounters::create(dir.path()).unwrap();
    first.enroll(&credential()).unwrap();
    let mut second = DurableCounters::open(dir.path()).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let accepted = std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            barrier.wait();
            first.advance(&credential(), 0, 1)
        });
        let right = scope.spawn(|| {
            barrier.wait();
            second.advance(&credential(), 0, 2)
        });
        usize::from(left.join().unwrap())
            .checked_add(usize::from(right.join().unwrap()))
            .unwrap()
    });
    assert_eq!(accepted, 1);
    assert!(matches!(
        DurableCounters::open(dir.path())
            .unwrap()
            .current(&credential()),
        Some(1 | 2)
    ));
}

#[test]
fn shared_permissions_hardlinks_and_symlinks_are_refused() {
    let dir = private_dir();
    let store = DurableCounters::create(dir.path()).unwrap();
    store.enroll(&credential()).unwrap();
    drop(store);
    let journal = dir.path().join("authenticator-counters.v1");
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(DurableCounters::open(dir.path()).is_err());
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    let linked = dir.path().join("linked");
    fs::hard_link(&journal, &linked).unwrap();
    assert!(DurableCounters::open(dir.path()).is_err());
    fs::remove_file(&linked).unwrap();
    fs::rename(&journal, &linked).unwrap();
    symlink(&linked, &journal).unwrap();
    assert!(DurableCounters::open(dir.path()).is_err());
    fs::remove_file(&journal).unwrap();
    fs::rename(&linked, &journal).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o750)).unwrap();
    assert!(DurableCounters::open(dir.path()).is_err());
}

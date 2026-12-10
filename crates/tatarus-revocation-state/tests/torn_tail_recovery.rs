//! What a crash in the middle of an append leaves in a signed journal, and
//! what opening the journal does about it: one unterminated final line is
//! removed, unless it holds a complete record, which is kept and its newline
//! restored; anything else refuses as before, with the file untouched.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tatarus_crypto::SigningKey;
use tatarus_revocation_state::receipt::{self, Decision, DecisionReceipt, Spool};
use tatarus_revocation_state::revocation::{
    Authority, Head, Kill, Kind, Record, Selector, TailRepair,
};
use tatarus_revocation_state::signing_key_from_seed;

const CLUSTER: &str = "cluster-a";
const ENTRY_SEED: [u8; 32] = [61; 32];
/// The largest journal line, as `tatarus_revocation_state::signed` bounds it.
const MAX_RECORD_BYTES: usize = 8 * 1024;

fn entry_key() -> Result<SigningKey> {
    Ok(signing_key_from_seed(&ENTRY_SEED)?)
}

fn freshness_key() -> Result<SigningKey> {
    Ok(signing_key_from_seed(&[62; 32])?)
}

fn kill(value: &str) -> Kill {
    Kill::operator(
        Selector {
            tenant: "finance".into(),
            kind: Kind::Transaction,
            value: value.into(),
        },
        "operator-1",
        "drill",
    )
}

fn open(path: &Path) -> Result<Authority> {
    Authority::open(path, CLUSTER, entry_key()?, freshness_key()?)
}

fn head_of(record: &Record<Kill>) -> Head {
    Head {
        sequence: record.body.sequence,
        hash: Some(record.hash.clone()),
    }
}

fn append_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    OpenOptions::new()
        .append(true)
        .open(path)?
        .write_all(bytes)?;
    Ok(())
}

/// A journal of two kills, closed cleanly.
struct Fixture {
    path: PathBuf,
    /// The file after the first kill.
    first: Vec<u8>,
    /// The file after both.
    complete: Vec<u8>,
    /// The second record's line, newline included.
    second_line: Vec<u8>,
    first_head: Head,
    second_head: Head,
}

fn fixture(dir: &Path) -> Result<Fixture> {
    let path = dir.join("kills");
    Authority::initialize(&path)?;
    let mut authority = open(&path)?;
    let first_record = authority.kill(kill("txn-1"))?;
    let first = fs::read(&path)?;
    let second_record = authority.kill(kill("txn-2"))?;
    drop(authority);
    let complete = fs::read(&path)?;
    let second_line = complete
        .get(first.len()..)
        .context("the second record follows the first")?
        .to_vec();
    Ok(Fixture {
        path,
        first,
        complete,
        second_line,
        first_head: head_of(&first_record),
        second_head: head_of(&second_record),
    })
}

#[test]
fn open_removes_a_torn_trailing_record_and_the_chain_continues_from_the_last_complete_one()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let f = fixture(dir.path())?;

    // Every way the second record's write can be cut short of the whole
    // record: none of it was acknowledged, and it is removed.
    let record_bytes = f.second_line.len() - 1;
    for kept in 1..record_bytes {
        fs::write(
            &f.path,
            [f.first.as_slice(), &f.second_line[..kept]].concat(),
        )?;
        let mut authority = open(&f.path)?;
        assert_eq!(fs::read(&f.path)?, f.first, "{kept} bytes kept");
        assert_eq!(
            authority.tail_repair(),
            Some(TailRepair::Removed {
                bytes: u64::try_from(kept)?
            })
        );
        let next = authority.kill(kill("txn-2"))?;
        assert_eq!(next.body.sequence, 2, "{kept} bytes kept");
        assert_eq!(next.body.previous_hash, f.first_head.hash);
    }
    // The whole record without its newline is kept, and the newline restored:
    // keeping a kill that may not have been acknowledged is the safe direction.
    fs::write(
        &f.path,
        [f.first.as_slice(), &f.second_line[..record_bytes]].concat(),
    )?;
    let mut authority = open(&f.path)?;
    assert_eq!(fs::read(&f.path)?, f.complete);
    assert_eq!(authority.head(), &f.second_head);
    assert_eq!(
        authority.tail_repair(),
        Some(TailRepair::Restored {
            sequence: 2,
            replaced_bytes: 0
        })
    );
    assert_eq!(authority.kill(kill("txn-2"))?.body.sequence, 2);
    drop(authority);

    // A fragment after two complete records.
    fs::write(&f.path, &f.complete)?;
    append_bytes(&f.path, b"{\"body\":")?;
    let mut authority = open(&f.path)?;
    assert_eq!(fs::read(&f.path)?, f.complete);
    let third = authority.kill(kill("txn-3"))?;
    assert_eq!(third.body.sequence, 3);
    assert_eq!(third.body.previous_hash, f.second_head.hash);
    drop(authority);

    // A reader with the retained checkpoint finds the repaired journal whole,
    // and the manual repair has nothing left to remove.
    fs::write(&f.path, &f.complete)?;
    append_bytes(&f.path, b"{\"body\":")?;
    drop(Authority::open_with_checkpoint(
        &f.path,
        CLUSTER,
        entry_key()?,
        freshness_key()?,
        Some(&f.second_head),
    )?);
    assert_eq!(fs::read(&f.path)?, f.complete);
    let repair =
        Authority::repair_torn_tail(&f.path, CLUSTER, &entry_key()?.public_key(), &f.second_head)?;
    assert_eq!(repair.removed_bytes, 0);
    assert_eq!(repair.head, f.second_head);
    Ok(())
}

#[test]
fn one_damaged_byte_on_the_last_newline_does_not_erase_the_last_kill() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let f = fixture(dir.path())?;
    let record = &f.second_line[..f.second_line.len() - 1];
    for bit in 0..8 {
        // Each single-bit flip of the final newline: the record still verifies, and
        // opening keeps it and puts the newline back.
        let damaged = [f.first.as_slice(), record, &[b'\n' ^ (1 << bit)]].concat();
        fs::write(&f.path, &damaged)?;
        let authority = open(&f.path)?;
        assert_eq!(authority.head(), &f.second_head, "bit {bit}");
        assert_eq!(
            authority.tail_repair(),
            Some(TailRepair::Restored {
                sequence: 2,
                replaced_bytes: 1
            })
        );
        drop(authority);
        assert_eq!(fs::read(&f.path)?, f.complete, "bit {bit}");

        // A retained checkpoint at that record is found in it.
        fs::write(&f.path, &damaged)?;
        drop(Authority::open_with_checkpoint(
            &f.path,
            CLUSTER,
            entry_key()?,
            freshness_key()?,
            Some(&f.second_head),
        )?);
        assert_eq!(fs::read(&f.path)?, f.complete, "bit {bit}");

        // The operator's repair does the same and says so.
        fs::write(&f.path, &damaged)?;
        let repair = Authority::repair_torn_tail(
            &f.path,
            CLUSTER,
            &entry_key()?.public_key(),
            &f.first_head,
        )?;
        assert_eq!(repair.head, f.second_head);
        assert_eq!(repair.removed_bytes, 0);
        assert_eq!(repair.restored_sequence, Some(2));
        assert_eq!(fs::read(&f.path)?, f.complete, "bit {bit}");
    }

    // Damage that leaves the last record unreadable cannot be told from a torn
    // append, but a retained checkpoint at that record refuses before anything
    // is removed.
    let unreadable = [f.first.as_slice(), &record[..record.len() - 1], b"xx"].concat();
    fs::write(&f.path, &unreadable)?;
    let Err(refused) = Authority::open_with_checkpoint(
        &f.path,
        CLUSTER,
        entry_key()?,
        freshness_key()?,
        Some(&f.second_head),
    ) else {
        panic!("a checkpoint in the unreadable tail was not refused");
    };
    // The operator's drill (`examples/local_drill.py`) looks for these words.
    assert!(
        refused
            .to_string()
            .contains("retained revocation checkpoint"),
        "{refused:#}"
    );
    assert_eq!(fs::read(&f.path)?, unreadable, "the file was changed");
    Ok(())
}

#[test]
fn open_refuses_two_torn_lines_and_leaves_the_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let f = fixture(dir.path())?;
    for tail in [
        b"{\"body\":\n{\"body\":".as_slice(),
        b"\n{\"body\":",
        b"{\"body\":\n{\"body\":\n",
    ] {
        let bytes = [f.complete.as_slice(), tail].concat();
        fs::write(&f.path, &bytes)?;
        assert!(open(&f.path).is_err());
        assert_eq!(fs::read(&f.path)?, bytes);
    }
    Ok(())
}

#[test]
fn open_refuses_a_malformed_line_followed_by_a_valid_record() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let f = fixture(dir.path())?;
    for bytes in [
        [f.first.as_slice(), b"{}\n", f.second_line.as_slice()].concat(),
        // A torn line that a newline and a good record follow.
        [
            f.first.as_slice(),
            &f.second_line[..12],
            b"\n",
            f.second_line.as_slice(),
        ]
        .concat(),
    ] {
        fs::write(&f.path, &bytes)?;
        assert!(open(&f.path).is_err());
        assert_eq!(fs::read(&f.path)?, bytes);
    }
    Ok(())
}

#[test]
fn open_refuses_a_bad_signature_a_broken_chain_and_an_oversized_line() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let f = fixture(dir.path())?;
    let text = String::from_utf8(f.second_line.clone())?;
    let at = text.find("\"signature\":\"").unwrap() + "\"signature\":\"".len();
    let mut forged = f.second_line.clone();
    forged[at] = if forged[at] == b'0' { b'1' } else { b'0' };
    for bytes in [
        // A bad signature, alone and with a torn tail behind it.
        [f.first.as_slice(), &forged].concat(),
        [f.first.as_slice(), &forged, b"{\"body\":"].concat(),
        // The first record again: a sequence replay.
        [f.complete.as_slice(), &f.first].concat(),
        // The second record without the first: a predecessor mismatch.
        f.second_line.clone(),
        // An unterminated line as long as the largest record is not a torn
        // append.
        [f.complete.as_slice(), &vec![b'x'; MAX_RECORD_BYTES]].concat(),
    ] {
        fs::write(&f.path, &bytes)?;
        assert!(open(&f.path).is_err());
        assert_eq!(fs::read(&f.path)?, bytes);
    }
    Ok(())
}

#[test]
fn a_receipt_spool_removes_a_torn_receipt_while_a_reader_refuses_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("receipts");
    let key = signing_key_from_seed(&[63; 32])?;
    let public = key.public_key();
    let receipt = DecisionReceipt {
        time_unix_ms: 1_796_309_511_000,
        trace_id: "a".repeat(32),
        txn: "txn-1".into(),
        target: "target-1".into(),
        decision: Decision::Deny,
        reason_code: "revoked".into(),
        arguments_hmac: None,
    };
    let mut spool = Spool::open(&path, "node-a", signing_key_from_seed(&[63; 32])?)?;
    let first = spool.append(receipt.clone())?;
    drop(spool);
    let complete = fs::read(&path)?;
    append_bytes(&path, b"{\"body\":{\"domain\":")?;

    assert!(receipt::verify(&path, "node-a", &public, None).is_err());
    let mut spool = Spool::open(&path, "node-a", signing_key_from_seed(&[63; 32])?)?;
    assert_eq!(fs::read(&path)?, complete);
    let second = spool.append(receipt)?;
    assert_eq!(second.body.sequence, 2);
    assert_eq!(
        second.body.previous_hash.as_deref(),
        Some(first.hash.as_str())
    );
    drop(spool);
    let expected = receipt::Head {
        sequence: 2,
        hash: Some(second.hash),
    };
    assert_eq!(
        receipt::verify(&path, "node-a", &public, Some(&expected))?,
        expected
    );
    Ok(())
}

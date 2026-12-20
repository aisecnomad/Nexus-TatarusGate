//! Upgrade path for a database that applied erasure.sql and promotion.sql
//! before their input guards landed (`CA-H7`). Applying only the marked
//! section of derived.sql must leave every earlier definer function identical
//! to a fresh migration, keep the grants an operator made, never re-create the
//! legal hold that holds.sql dropped, and change nothing when applied again.

use super::{DATABASE, Database};

const UPGRADED: &str = "tatarus_upgrade";
const DERIVED: &str = include_str!("../../sql/derived.sql");
const SECTION_MARKER: &str = "-- For an existing derived table, apply from here";
const PRE_GUARD: &str = include_str!("pre_guard_functions.sql");
const SHARED_FUNCTIONS: [&str; 6] = [
    "tatarus_memory.lock_subject(text,text)",
    "tatarus_memory.lock_partition(bytea)",
    "tatarus_memory.put(bytea,bytea,text,bytea)",
    "tatarus_memory.promote(text,text,bytea,bytea,text,bytea,bytea,bytea,text,bytea,bigint)",
    "tatarus_memory.put_with_lineage(bytea,bytea,text,bytea,bytea[],bytea[])",
    "tatarus_memory.promote_with_lineage(text,text,bytea,bytea,text,bytea,bytea,bytea,text,bytea,bigint,bytea[],bytea[])",
];
const THREE_ARGUMENT_HOLD: &str = "tatarus_memory.set_legal_hold(text,text,boolean)";

fn upgrade_section() -> &'static str {
    let start = DERIVED.find(SECTION_MARKER).unwrap();
    &DERIVED[start..]
}

fn definitions(db: &Database, database: &str) -> Vec<String> {
    SHARED_FUNCTIONS
        .iter()
        .map(|function| {
            db.sql(
                database,
                &format!("SELECT pg_get_functiondef('{function}'::regprocedure)"),
            )
        })
        .collect()
}

fn assert_no_public_execute(db: &Database, database: &str) {
    for function in SHARED_FUNCTIONS {
        assert_eq!(
            db.sql(
                database,
                &format!("SELECT has_function_privilege('public', '{function}', 'EXECUTE')"),
            )
            .trim(),
            "f",
            "{function} is executable by PUBLIC in {database}"
        );
    }
}

/// Fails unless the two subject locks that collide without length framing
/// occupy `expected` distinct advisory locks.
fn assert_subject_locks(db: &Database, database: &str, expected: u8) {
    db.sql(
        database,
        &format!(
            "DO $$
            DECLARE held bigint;
            BEGIN
                PERFORM tatarus_memory.lock_subject('a:b', 'c');
                PERFORM tatarus_memory.lock_subject('a', 'b:c');
                SELECT count(*) INTO held FROM pg_locks
                    WHERE locktype = 'advisory' AND pid = pg_backend_pid();
                IF held <> {expected} THEN
                    RAISE EXCEPTION 'subject locks occupy % advisory locks', held;
                END IF;
            END $$"
        ),
    );
}

/// Fails unless `statement` is refused with `invalid_parameter_value`.
fn assert_refused(db: &Database, database: &str, statement: &str) {
    db.sql(
        database,
        &format!(
            "DO $$
            BEGIN
                {statement};
                RAISE EXCEPTION 'an unguarded call was accepted';
            EXCEPTION WHEN invalid_parameter_value THEN NULL;
            END $$"
        ),
    );
}

pub(super) fn upgrade_section_rehardens_earlier_functions(db: &Database) {
    // A fresh database already holds the hardened bodies: the section is a
    // no-op there, keeps the writer's grants and does not bring back the
    // three-argument legal hold that holds.sql dropped.
    let fresh = definitions(db, DATABASE);
    db.sql(DATABASE, upgrade_section());
    assert_eq!(definitions(db, DATABASE), fresh);
    assert_eq!(
        db.sql(
            DATABASE,
            &format!("SELECT to_regprocedure('{THREE_ARGUMENT_HOLD}') IS NULL"),
        )
        .trim(),
        "t"
    );
    assert_eq!(
        db.sql(
            DATABASE,
            "SELECT has_function_privilege('tatarus_writer',
                'tatarus_memory.put(bytea,bytea,text,bytea)', 'EXECUTE')",
        )
        .trim(),
        "t"
    );
    assert_no_public_execute(db, DATABASE);
    assert_subject_locks(db, DATABASE, 2);

    // A database migrated before the guards landed, without holds.sql yet.
    db.sql("postgres", &format!("CREATE DATABASE {UPGRADED}"));
    db.sql(UPGRADED, include_str!("../../sql/memory.sql"));
    db.sql(UPGRADED, include_str!("../../sql/erasure.sql"));
    db.sql(UPGRADED, include_str!("../../sql/promotion.sql"));
    db.sql(UPGRADED, DERIVED);
    db.sql(UPGRADED, PRE_GUARD);
    db.sql(
        UPGRADED,
        "GRANT USAGE ON SCHEMA tatarus_memory TO tatarus_writer;
        GRANT EXECUTE ON FUNCTION tatarus_memory.put(bytea, bytea, text, bytea) TO tatarus_writer",
    );
    assert_ne!(definitions(db, UPGRADED), fresh);
    assert_subject_locks(db, UPGRADED, 1);
    db.sql(
        UPGRADED,
        "SELECT tatarus_memory.lock_partition('\\x00'::bytea)",
    );

    db.sql(UPGRADED, upgrade_section());
    assert_eq!(definitions(db, UPGRADED), fresh);
    assert_subject_locks(db, UPGRADED, 2);
    assert_refused(
        db,
        UPGRADED,
        "PERFORM tatarus_memory.lock_subject(NULL, 'usr_0000000000000001')",
    );
    assert_refused(
        db,
        UPGRADED,
        "PERFORM tatarus_memory.lock_partition('\\x00'::bytea)",
    );
    assert_refused(
        db,
        UPGRADED,
        "PERFORM tatarus_memory.put('\\x00'::bytea, sha256('p'::bytea), 'test', 'sealed'::bytea)",
    );
    assert_refused(
        db,
        UPGRADED,
        "PERFORM tatarus_memory.set_legal_hold('finance', NULL, true)",
    );
    // An empty destination key is refused before any lock is taken.
    db.sql(
        UPGRADED,
        "DO $$
        DECLARE held bigint;
        BEGIN
            IF tatarus_memory.promote('finance', 'usr_0000000000000001',
                   sha256('src'::bytea), sha256('a'::bytea), 'test', 'sealed'::bytea,
                   sha256('dst'::bytea), sha256('b'::bytea), '', 'sealed'::bytea,
                   9000000000000) IS DISTINCT FROM -1 THEN
                RAISE EXCEPTION 'promotion accepted an empty destination key';
            END IF;
            SELECT count(*) INTO held FROM pg_locks
                WHERE locktype = 'advisory' AND pid = pg_backend_pid();
            IF held <> 0 THEN
                RAISE EXCEPTION 'refused promotion took % advisory locks', held;
            END IF;
        END $$",
    );
    assert_eq!(
        db.sql(
            UPGRADED,
            "SELECT has_function_privilege('tatarus_writer',
                'tatarus_memory.put(bytea,bytea,text,bytea)', 'EXECUTE')",
        )
        .trim(),
        "t",
        "replacing a function must keep the operator's grant"
    );
    assert_no_public_execute(db, UPGRADED);
    assert_eq!(
        db.sql(
            UPGRADED,
            &format!("SELECT has_function_privilege('public', '{THREE_ARGUMENT_HOLD}', 'EXECUTE')"),
        )
        .trim(),
        "f"
    );

    // Applying the section again changes nothing.
    db.sql(UPGRADED, upgrade_section());
    assert_eq!(definitions(db, UPGRADED), fresh);
}

//! The fixture owner provisions logins. Each decision runs in an independent
//! database session under the indicated login with only reviewer privileges.

use super::{DATABASE, Database, UserHandle};

pub(super) fn migrate_and_check(db: &Database) {
    db.sql(
        DATABASE,
        "
        CREATE ROLE reviewer_a LOGIN;
        GRANT USAGE ON SCHEMA tatarus_memory TO reviewer_a;
        GRANT EXECUTE ON FUNCTION tatarus_memory.set_legal_hold(text,text,boolean) TO reviewer_a;
        INSERT INTO tatarus_memory.legal_hold VALUES ('finance','usr_0000000000000001',true);
    ",
    );
    db.sql(DATABASE, include_str!("../../sql/holds.sql"));
    // A pre-upgrade grant must never allow one reviewer to clear a migrated case.
    db.sql(
        DATABASE,
        "SET SESSION AUTHORIZATION reviewer_a;
        DO $$ BEGIN
            PERFORM tatarus_memory.set_legal_hold('finance','usr_0000000000000001',false);
        EXCEPTION WHEN undefined_function OR insufficient_privilege THEN NULL;
        END $$;",
    );
    assert_eq!(
        db.sql(
            DATABASE,
            "SELECT active FROM tatarus_memory.legal_hold
        WHERE tenant='finance' AND subject='usr_0000000000000001'"
        )
        .trim(),
        "t",
        "a lone reviewer must not clear a migrated hold"
    );
    db.sql(
        DATABASE,
        "
        CREATE ROLE reviewer_b LOGIN;
        CREATE ROLE reviewer_alias LOGIN;
        CREATE ROLE reviewer_mixed LOGIN;
        CREATE ROLE reviewer_ops LOGIN;
        GRANT USAGE ON SCHEMA tatarus_memory TO reviewer_b,reviewer_alias,reviewer_mixed,reviewer_ops;
        GRANT EXECUTE ON FUNCTION tatarus_memory.set_legal_hold(text,text,uuid,boolean)
            TO reviewer_a,reviewer_b,reviewer_alias,reviewer_mixed,reviewer_ops;
        INSERT INTO tatarus_memory.hold_reviewer (tenant,login,person,valid_until) VALUES
            ('finance','reviewer_a'::regrole,'person:a',clock_timestamp()+interval '1 hour'),
            ('finance','reviewer_alias'::regrole,'person:a',clock_timestamp()+interval '1 hour'),
            ('finance','reviewer_mixed'::regrole,'PeRsOn:A',clock_timestamp()+interval '1 hour'),
            ('finance','reviewer_b'::regrole,'person:b',clock_timestamp()+interval '1 hour'),
            ('ops','reviewer_ops'::regrole,'person:c',clock_timestamp()+interval '1 hour');
    ",
    );
    // Keep actor, request and an existing case fixed while changing the tenant.
    let other = UserHandle::from_bytes([6; 8]);
    place(db, &other, 10);
    let ident = other.as_str();
    let accepted = db.sql(DATABASE, &format!("SET SESSION AUTHORIZATION reviewer_ops;
        SELECT tatarus_memory.set_legal_hold('ops','{ident}','00000000-0000-0000-0000-000000000010',true);
        SELECT tatarus_memory.set_legal_hold('ops','{ident}','00000000-0000-0000-0000-000000000010',false);"));
    assert_eq!(accepted.trim(), "placed\npending");
    db.sql(DATABASE, &format!("SET SESSION AUTHORIZATION reviewer_ops;
        DO $$ BEGIN
            PERFORM tatarus_memory.set_legal_hold('finance','{ident}','00000000-0000-0000-0000-000000000010',false);
            RAISE EXCEPTION 'cross-tenant vote accepted';
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END $$;"));
    db.sql(DATABASE, "SET SESSION AUTHORIZATION reviewer_a;
        DO $$ BEGIN
            PERFORM tatarus_memory.set_legal_hold('finance','usr_0000000000000002','00000000-0000-0000-0000-000000000010',false);
            RAISE EXCEPTION 'wrong subject accepted';
        EXCEPTION WHEN invalid_parameter_value THEN NULL;
        END $$;");
    assert_eq!(events(db, 10), "placed");
    request_lift(db, &other, 10);
    // Revocation before the second vote invalidates the first approval.
    db.sql(
        DATABASE,
        "DELETE FROM tatarus_memory.hold_reviewer WHERE login='reviewer_a'::regrole",
    );
    // Even an insert by the fixture owner cannot choose the grant or its start.
    // Both attempts must leave the revoked registration absent.
    db.sql(
        DATABASE,
        "DO $$
        BEGIN
            BEGIN
                INSERT INTO tatarus_memory.hold_reviewer
                    (tenant,login,person,valid_until,grant_id)
                SELECT tenant,login,person,clock_timestamp()+interval '1 hour',grant_id
                  FROM tatarus_memory.hold_receipt
                  WHERE tenant='finance' AND event='pending'
                    AND case_id='00000000-0000-0000-0000-000000000010';
                RAISE EXCEPTION 'caller-supplied grant accepted';
            EXCEPTION WHEN invalid_parameter_value THEN NULL;
            END;
            BEGIN
                INSERT INTO tatarus_memory.hold_reviewer
                    (tenant,login,person,valid_until,valid_from)
                VALUES ('finance','reviewer_a'::regrole,'person:a',
                        clock_timestamp()+interval '1 hour',clock_timestamp());
                RAISE EXCEPTION 'caller-supplied start accepted';
            EXCEPTION WHEN invalid_parameter_value THEN NULL;
            END;
        END $$;",
    );
    assert_eq!(decide(db, &other, 10, "reviewer_b", false), "pending");
    db.sql(
        DATABASE,
        "INSERT INTO tatarus_memory.hold_reviewer (tenant,login,person,valid_until)
        VALUES ('finance','reviewer_a'::regrole,'person:a',clock_timestamp()+interval '1 hour')",
    );
    assert_eq!(decide(db, &other, 10, "reviewer_b", false), "pending");
    assert_eq!(decide(db, &other, 10, "reviewer_a", false), "lifted");
    assert_eq!(events(db, 10), "placed,pending,pending,lifted");
    assert_eq!(
        db.sql(
            DATABASE,
            "SELECT string_agg(login::regrole::text,',' ORDER BY sequence),
                    count(DISTINCT grant_id)
             FROM tatarus_memory.hold_receipt WHERE tenant='finance'
             AND case_id='00000000-0000-0000-0000-000000000010'"
        )
        .trim(),
        "reviewer_a,reviewer_a,reviewer_b,reviewer_a|3"
    );
    // Distinct sessions for the same person can contribute only one vote.
    place(db, &other, 16);
    std::thread::scope(|s| {
        let first = s.spawn(|| decide(db, &other, 16, "reviewer_a", false));
        let alias = s.spawn(|| decide(db, &other, 16, "reviewer_alias", false));
        assert_eq!(first.join().unwrap(), "pending");
        assert_eq!(alias.join().unwrap(), "pending");
    });
    assert_eq!(events(db, 16), "placed,pending");
    complete_lift(db, &other, 16);
    // Two sessions starting together must produce a single transition.
    place(db, &other, 11);
    std::thread::scope(|s| {
        let a = s.spawn(|| decide(db, &other, 11, "reviewer_a", false));
        let b = s.spawn(|| decide(db, &other, 11, "reviewer_b", false));
        let mut results = [a.join().unwrap(), b.join().unwrap()];
        results.sort();
        assert_eq!(results, ["lifted", "pending"]);
    });
    assert_eq!(events(db, 11), "placed,pending,lifted");
    db.sql(DATABASE, &format!("SET SESSION AUTHORIZATION reviewer_a;
        DO $$ BEGIN
            PERFORM tatarus_memory.set_legal_hold('finance','{ident}','00000000-0000-0000-0000-000000000011',true);
            RAISE EXCEPTION 'closed case reused';
        EXCEPTION WHEN invalid_parameter_value THEN NULL;
        END $$;"));
    // A late second reviewer starts a fresh vote. Age the fixture in place
    // under the fixture owner to avoid a five-minute wall-clock sleep.
    place(db, &other, 12);
    request_lift(db, &other, 12);
    db.sql(
        DATABASE,
        "UPDATE tatarus_memory.hold_reviewer SET valid_from=valid_from - interval '1 hour';
        UPDATE tatarus_memory.hold_receipt SET recorded_at=recorded_at-interval '6 minutes'
         WHERE tenant='finance' AND case_id='00000000-0000-0000-0000-000000000012'",
    );
    assert_eq!(decide(db, &other, 12, "reviewer_b", false), "pending");
    assert_eq!(decide(db, &other, 12, "reviewer_a", false), "lifted");
    assert_eq!(events(db, 12), "placed,pending,pending,lifted");
    // A distinct login and different ASCII case still identify one person.
    place(db, &other, 13);
    assert_eq!(decide(db, &other, 13, "reviewer_mixed", false), "pending");
    assert_eq!(decide(db, &other, 13, "reviewer_a", false), "pending");
    assert_eq!(events(db, 13), "placed,pending");
    complete_lift(db, &other, 13);

    // During a clock rollback, B's earlier vote is temporarily in the future.
    // Once it is valid again, prefer it to the newer alias of A.
    place(db, &other, 15);
    assert_eq!(decide(db, &other, 15, "reviewer_b", false), "pending");
    db.sql(DATABASE, "UPDATE tatarus_memory.hold_receipt SET recorded_at=recorded_at+interval '1 minute'
        WHERE event='pending' AND tenant='finance' AND case_id='00000000-0000-0000-0000-000000000015'");
    assert_eq!(decide(db, &other, 15, "reviewer_mixed", false), "pending");
    db.sql(
        DATABASE,
        "UPDATE tatarus_memory.hold_receipt SET recorded_at=recorded_at-interval '1 minute'
        WHERE person='person:b' AND event='pending' AND tenant='finance'
        AND case_id='00000000-0000-0000-0000-000000000015'",
    );
    assert_eq!(decide(db, &other, 15, "reviewer_a", false), "lifted");
    assert_eq!(events(db, 15), "placed,pending,pending,lifted");
    expire_while_waiting(db, &other);
}

// Hold the first reviewer's enrolment until the second session is actually
// waiting for its share lock. Expire it before the waiter can proceed.
fn expire_while_waiting(db: &Database, owner: &UserHandle) {
    place(db, owner, 14);
    request_lift(db, owner, 14);
    std::thread::scope(|s| {
        let holder = s.spawn(|| db.sql(DATABASE, "
        BEGIN;
        SELECT FROM tatarus_memory.hold_reviewer WHERE login='reviewer_a'::regrole FOR UPDATE;
        SELECT pg_advisory_xact_lock(366, 14);
        DO $$
        DECLARE
            deadline timestamptz := clock_timestamp() + interval '5 seconds';
        BEGIN
            WHILE NOT EXISTS (SELECT FROM pg_locks WHERE NOT granted
                AND pg_backend_pid() = ANY(pg_blocking_pids(pid))) LOOP
                IF clock_timestamp() >= deadline THEN RAISE EXCEPTION 'missing waiting reviewer'; END IF;
                PERFORM pg_sleep(0.01);
            END LOOP;
            UPDATE tatarus_memory.hold_reviewer SET valid_until=clock_timestamp()
                WHERE login='reviewer_a'::regrole;
        END $$;
        COMMIT;"));
        let start = std::time::Instant::now();
        while db
            .sql(DATABASE, "SELECT pg_try_advisory_xact_lock(366,14)")
            .trim()
            == "t"
        {
            assert!(start.elapsed() < std::time::Duration::from_secs(5));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let vote = decide(db, owner, 14, "reviewer_b", false);
        holder.join().unwrap();
        assert_eq!(vote, "pending");
    });
    assert_eq!(events(db, 14), "placed,pending,pending");
    db.sql(
        DATABASE,
        "
        DELETE FROM tatarus_memory.hold_reviewer WHERE login='reviewer_a'::regrole;
        INSERT INTO tatarus_memory.hold_reviewer (tenant,login,person,valid_until)
        VALUES ('finance','reviewer_a'::regrole,'person:a',clock_timestamp()+interval '1 hour')",
    );
    assert_eq!(decide(db, owner, 14, "reviewer_a", false), "lifted");
}

fn decide(db: &Database, owner: &UserHandle, id: u8, login: &str, active: bool) -> String {
    let subject = owner.as_str();
    let query = format!(
        "SET SESSION AUTHORIZATION {login};
         SET lock_timeout = '1s';
         SELECT tatarus_memory.set_legal_hold('finance','{subject}','00000000-0000-0000-0000-{id:012}',{active})"
    );
    db.sql(DATABASE, &query).trim().to_owned()
}

fn events(db: &Database, id: u8) -> String {
    db.sql(
        DATABASE,
        &format!(
            "SELECT string_agg(event,',' ORDER BY sequence) FROM tatarus_memory.hold_receipt
        WHERE tenant='finance' AND case_id='00000000-0000-0000-0000-{id:012}'"
        ),
    )
    .trim()
    .to_owned()
}

pub(super) fn place(db: &Database, owner: &UserHandle, id: u8) {
    for _ in 0..2 {
        assert_eq!(decide(db, owner, id, "reviewer_a", true), "placed");
    }
    assert_eq!(events(db, id), "placed");
}

pub(super) fn request_lift(db: &Database, owner: &UserHandle, id: u8) {
    for login in ["reviewer_a", "reviewer_alias", "reviewer_a"] {
        assert_eq!(decide(db, owner, id, login, false), "pending");
    }
    assert_eq!(events(db, id), "placed,pending");
}

pub(super) fn complete_lift(db: &Database, owner: &UserHandle, id: u8) {
    for _ in 0..2 {
        assert_eq!(decide(db, owner, id, "reviewer_b", false), "lifted");
    }
    assert_eq!(events(db, id), "placed,pending,lifted");
}

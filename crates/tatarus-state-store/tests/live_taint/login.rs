//! The tenant binding names one exact login.
//!
//! Each call runs as the login under test through `SET SESSION AUTHORIZATION`,
//! which sets `session_user` as an authenticated login would.

use super::World;

const TREE: &str = "del-00000000-0000-4000-8000-000000000001";
const OTHER: &str = "del-00000000-0000-4000-8000-000000000002";
const EXPIRY: &str = "(extract(epoch FROM clock_timestamp()) * 1000)::bigint + 240000";
/// A fresh SQL expression for a 32-byte nonce. Each call is random, so no
/// nonce value is written into the test.
fn fresh_nonce() -> String {
    let bytes: [u8; 32] = tatarus_crypto::random::random_array().unwrap();
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("decode('{hex}', 'hex')")
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

fn open(tenant: &str, txn: &str) -> String {
    format!(
        "tatarus_taint.open_tree({}, {}, {EXPIRY})",
        literal(tenant),
        literal(txn)
    )
}

fn step(tenant: &str, event: &str, nonce: &str, timeout: &str) -> String {
    format!(
        "tatarus_taint.step({}, {}, 1, {}, {nonce}, {timeout}, false, false, '{{}}')",
        literal(tenant),
        literal(TREE),
        literal(event)
    )
}

/// An observe carries no nonce and no timeout, so it has no nonce argument.
fn observe_step(tenant: &str) -> String {
    format!(
        "tatarus_taint.step({}, {}, 1, {}, NULL, NULL, false, false, '{{}}')",
        literal(tenant),
        literal(TREE),
        literal("observe")
    )
}

/// A login with the documented tenant grants and no binding of its own.
fn provision(world: &World, login: &str) {
    let name = ident(login);
    world.query(&format!(
        "CREATE ROLE {name} LOGIN;
        GRANT USAGE ON SCHEMA tatarus_taint TO {name};
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA tatarus_taint TO {name}"
    ));
}

/// Make `call` as `login`, discarding its result.
fn as_login(world: &World, login: &str, call: &str) {
    world.query(&format!(
        "SET SESSION AUTHORIZATION {};
        DO $call$ BEGIN PERFORM {call}; END $call$",
        ident(login)
    ));
}

/// `call` made as `login` must fail with exactly `message`.
fn refused(world: &World, login: &str, call: &str, message: &str) {
    world.query(&format!(
        "SET SESSION AUTHORIZATION {};
        DO $check$ BEGIN
            PERFORM {call};
            RAISE EXCEPTION 'accepted: %', {};
        EXCEPTION WHEN raise_exception THEN
            IF SQLERRM <> {} THEN RAISE; END IF;
        END $check$",
        ident(login),
        literal(&format!("{login} {call}")),
        literal(message)
    ));
}

#[test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
fn the_binding_admits_only_the_exact_login() {
    let world = World::new();
    let nonce = fresh_nonce();
    as_login(&world, "tatarus_writer", &open("shop", TREE));
    let oid: u32 = world
        .query("SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'tatarus_writer'")
        .parse()
        .unwrap();

    // `regrole` input folds case, treats double quotes as identifier quoting,
    // strips spaces, and reads digits, octal after a leading zero, as an OID.
    // Each of these names would resolve to tatarus_writer there. None is
    // tatarus_writer. A member of tatarus_writer is not tatarus_writer either.
    world.query("CREATE ROLE writer_member LOGIN; GRANT tatarus_writer TO writer_member");
    for login in [
        "Tatarus_Writer".to_owned(),
        "\"tatarus_writer\"".to_owned(),
        " tatarus_writer ".to_owned(),
        oid.to_string(),
        format!("0{oid:o}"),
        "writer_member".to_owned(),
    ] {
        if login != "writer_member" {
            provision(&world, &login);
        } else {
            world.query(
                "GRANT USAGE ON SCHEMA tatarus_taint TO writer_member;
                GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA tatarus_taint TO writer_member",
            );
        }
        let observe = observe_step("shop");
        refused(&world, &login, &observe, "taint request refused");
        let begin = step("shop", "begin", &nonce, "60000");
        refused(&world, &login, &begin, "taint request refused");
        refused(&world, &login, &open("shop", OTHER), "tree refused");
    }
    assert_eq!(
        world.query(
            "SELECT count(*), max(revision), bool_or(untrusted OR sensitive)
            FROM tatarus_taint.tree WHERE tenant = 'shop'"
        ),
        "1|1|f"
    );
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "0");

    // A second login of the same tenant, whose name folds to tatarus_writer,
    // holds its own reads: each is recorded as itself and only its issuer can
    // finish it.
    let twin = "Tatarus_Writer";
    world.query(&format!(
        "INSERT INTO tatarus_taint.binding
        VALUES ((SELECT oid FROM pg_catalog.pg_roles WHERE rolname = {}), 'shop')",
        literal(twin)
    ));
    let (first, second) = (fresh_nonce(), fresh_nonce());
    as_login(
        &world,
        "tatarus_writer",
        &step("shop", "begin", &first, "60000"),
    );
    as_login(&world, twin, &step("shop", "begin", &second, "60000"));
    assert_eq!(
        world.query(
            "SELECT string_agg(r.rolname, ',' ORDER BY r.rolname COLLATE \"C\")
            FROM tatarus_taint.lease l JOIN pg_catalog.pg_roles r ON r.oid = l.issuer
            WHERE l.tenant = 'shop'"
        ),
        "Tatarus_Writer,tatarus_writer"
    );
    let finish_first = step("shop", "finish", &first, "NULL");
    let finish_second = step("shop", "finish", &second, "NULL");
    refused(&world, twin, &finish_first, "read refused");
    refused(&world, "tatarus_writer", &finish_second, "read refused");
    as_login(&world, twin, &finish_second);
    as_login(&world, "tatarus_writer", &finish_first);
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "0");

    // `regrole` input misreads these names: digits become an OID, capitals are
    // folded and a dot is a qualifier. Each login still passes its own binding,
    // and its lease is recorded under its own role.
    for (login, tenant) in [
        ("20001", "digits"),
        ("Svc_Collector", "mixed"),
        ("svc.reader", "dotted"),
    ] {
        provision(&world, login);
        world.query(&format!(
            "INSERT INTO tatarus_taint.binding
            VALUES ((SELECT oid FROM pg_catalog.pg_roles WHERE rolname = {}), {})",
            literal(login),
            literal(tenant)
        ));
        assert_eq!(
            world.query(&format!(
                "SET SESSION AUTHORIZATION {};
                DO $open$ BEGIN PERFORM {}; END $open$;
                SELECT pending FROM {}",
                ident(login),
                open(tenant, TREE),
                step(tenant, "begin", &nonce, "60000")
            )),
            "t"
        );
        assert_eq!(
            world.query(&format!(
                "SELECT l.issuer::oid = r.oid FROM tatarus_taint.lease l, pg_catalog.pg_roles r
                WHERE l.tenant = {} AND r.rolname = {}",
                literal(tenant),
                literal(login)
            )),
            "t"
        );
        assert_eq!(
            world.query(&format!(
                "SET SESSION AUTHORIZATION {};
                SELECT pending FROM {}",
                ident(login),
                step(tenant, "finish", &nonce, "NULL")
            )),
            "f"
        );
    }
}

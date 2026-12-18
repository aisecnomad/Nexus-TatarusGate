-- Install once after replay.sql, under the migration owner. The Token
-- Service writer gets EXECUTE only. This history has no automatic expiry.
BEGIN;
CREATE TABLE tatarus_proof.limited_mint (
    operation_key bytea PRIMARY KEY CHECK (octet_length(operation_key) = 32),
    mint_key bytea NOT NULL UNIQUE CHECK (octet_length(mint_key) = 32),
    user_key bytea NOT NULL CHECK (octet_length(user_key) = 32),
    agent_key bytea NOT NULL CHECK (octet_length(agent_key) = 32),
    reserved_ms bigint NOT NULL CHECK (reserved_ms > 0),
    amount numeric(20,0) NOT NULL CHECK (amount BETWEEN 0 AND 18446744073709551615)
);
REVOKE ALL ON tatarus_proof.limited_mint FROM PUBLIC;
CREATE INDEX limited_mint_user_window ON tatarus_proof.limited_mint (user_key, reserved_ms);
CREATE INDEX limited_mint_agent_window ON tatarus_proof.limited_mint (agent_key, reserved_ms);

CREATE FUNCTION tatarus_proof.assert_mint_durability()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_setting('fsync') <> 'on'
       OR current_setting('synchronous_commit') <> 'remote_apply'
       OR btrim(current_setting('synchronous_standby_names'), E' \t\r\n') = '' THEN
        RAISE EXCEPTION 'durable mint unavailable' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tatarus_proof.assert_mint_durability() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER enforce_mint_commit_durability
    AFTER INSERT OR UPDATE ON tatarus_proof.limited_mint
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION tatarus_proof.assert_mint_durability();

CREATE FUNCTION tatarus_proof.reserve_mint(
    op bytea, mint bytea, usr bytea, agent bytea,
    units numeric, cap numeric, window_ms bigint, expiry bigint
) RETURNS text LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    now_ms bigint;
    cutoff bigint;
BEGIN
    -- The SELECTs following the lock waits must see commits by earlier writers.
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('synchronous_commit') <> 'remote_apply'
       OR btrim(current_setting('synchronous_standby_names'), E' \t\r\n') = ''
       OR current_setting('fsync') <> 'on' THEN
        RAISE EXCEPTION 'unsupported mint session' USING ERRCODE = '55000';
    END IF;
    IF octet_length(op) <> 32 OR octet_length(mint) <> 32
       OR octet_length(usr) <> 32 OR octet_length(agent) <> 32
       OR usr = agent OR window_ms <= 0
       OR units NOT BETWEEN 0 AND 18446744073709551615
       OR cap NOT BETWEEN 0 AND 18446744073709551615
       OR scale(units) <> 0 OR scale(cap) <> 0 THEN
        RAISE EXCEPTION 'invalid mint reservation' USING ERRCODE = '22023';
    END IF;

    -- Different lock namespaces, always user before agent. Collisions only
    -- serialize unrelated requests. Each sum compares the full 32-byte key.
    PERFORM pg_advisory_xact_lock(3701, hashtext(encode(usr, 'hex')));
    PERFORM pg_advisory_xact_lock(3702, hashtext(encode(agent, 'hex')));
    now_ms := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
    IF expiry <= now_ms OR expiry > now_ms + 120000 THEN
        RAISE EXCEPTION 'invalid mint lifetime' USING ERRCODE = '22023';
    END IF;
    -- As in the local mint, check the totals before claiming the operation.
    cutoff := now_ms - window_ms;
    IF units + COALESCE((SELECT sum(amount) FROM tatarus_proof.limited_mint
            WHERE user_key = usr AND reserved_ms > cutoff), 0) > cap
       OR units + COALESCE((SELECT sum(amount) FROM tatarus_proof.limited_mint
            WHERE agent_key = agent AND reserved_ms > cutoff), 0) > cap THEN
        RETURN 'over_limit';
    END IF;
    -- One immutable mint row charges both dimensions, including a lost
    -- acknowledgement. An operation and a signed token can each win once.
    INSERT INTO tatarus_proof.limited_mint
        (operation_key, mint_key, user_key, agent_key, reserved_ms, amount)
        VALUES (op, mint, usr, agent, now_ms, units)
        ON CONFLICT DO NOTHING;
    RETURN CASE WHEN FOUND THEN 'reserved' ELSE 'duplicate' END;
END
$$;
REVOKE ALL ON FUNCTION tatarus_proof.reserve_mint(bytea,bytea,bytea,bytea,numeric,numeric,bigint,bigint) FROM PUBLIC;
COMMIT;

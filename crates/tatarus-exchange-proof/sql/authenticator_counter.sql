-- Install once after replay.sql, under the migration owner. The approval host
-- writer role gets EXECUTE only. Prevents WebAuthn authenticator rollback/cloning
-- across restarts and multi-replica hosts.
BEGIN;
CREATE TABLE tatarus_proof.authenticator_counter (
    rp_id text NOT NULL CHECK (length(rp_id) BETWEEN 1 AND 253),
    credential_id bytea NOT NULL CHECK (octet_length(credential_id) BETWEEN 1 AND 1024),
    sign_count bigint NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    updated_ms bigint NOT NULL CHECK (updated_ms > 0),
    PRIMARY KEY (rp_id, credential_id)
);
REVOKE ALL ON tatarus_proof.authenticator_counter FROM PUBLIC;

CREATE FUNCTION tatarus_proof.assert_authenticator_counter_durability()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_setting('fsync') <> 'on'
       OR current_setting('synchronous_commit') <> 'remote_apply'
       OR btrim(current_setting('synchronous_standby_names'), E' \t\r\n') = '' THEN
        RAISE EXCEPTION 'durable authenticator counter unavailable' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tatarus_proof.assert_authenticator_counter_durability() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER enforce_authenticator_counter_durability
    AFTER INSERT OR UPDATE ON tatarus_proof.authenticator_counter
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION tatarus_proof.assert_authenticator_counter_durability();

CREATE FUNCTION tatarus_proof.advance_authenticator_counter(
    p_rp_id text,
    p_credential_id bytea,
    p_next_count bigint
) RETURNS text LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    now_ms bigint;
    stored bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('synchronous_commit') <> 'remote_apply'
       OR btrim(current_setting('synchronous_standby_names'), E' \t\r\n') = ''
       OR current_setting('fsync') <> 'on' THEN
        RAISE EXCEPTION 'unsupported authenticator counter session' USING ERRCODE = '55000';
    END IF;

    IF length(p_rp_id) NOT BETWEEN 1 AND 253
       OR octet_length(p_credential_id) NOT BETWEEN 1 AND 1024
       OR p_next_count NOT BETWEEN 0 AND 4294967295 THEN
        RAISE EXCEPTION 'invalid authenticator counter update' USING ERRCODE = '22023';
    END IF;

    -- Serialize counter checks per (rp_id, credential_id).
    PERFORM pg_advisory_xact_lock(
        3704,
        hashtext(p_rp_id || ':' || encode(p_credential_id, 'hex'))
    );
    now_ms := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;

    SELECT sign_count INTO stored
    FROM tatarus_proof.authenticator_counter
    WHERE rp_id = p_rp_id AND credential_id = p_credential_id;

    IF FOUND THEN
        -- WebAuthn Level 3: if either stored or new counter is nonzero, the new
        -- counter MUST strictly exceed the stored value.
        IF (stored > 0 OR p_next_count > 0) AND p_next_count <= stored THEN
            RETURN 'rollback';
        END IF;
        UPDATE tatarus_proof.authenticator_counter
        SET sign_count = p_next_count, updated_ms = now_ms
        WHERE rp_id = p_rp_id AND credential_id = p_credential_id;
    ELSE
        INSERT INTO tatarus_proof.authenticator_counter
            (rp_id, credential_id, sign_count, updated_ms)
        VALUES
            (p_rp_id, p_credential_id, p_next_count, now_ms);
    END IF;
    RETURN 'advanced';
END
$$;
REVOKE ALL ON FUNCTION tatarus_proof.advance_authenticator_counter(text,bytea,bigint) FROM PUBLIC;
COMMIT;

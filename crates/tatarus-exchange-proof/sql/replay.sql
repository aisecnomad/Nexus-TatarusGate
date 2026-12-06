-- Install once as the migration owner in the Token Service database.
BEGIN;
CREATE SCHEMA tatarus_proof;
REVOKE ALL ON SCHEMA tatarus_proof FROM PUBLIC;

CREATE TABLE tatarus_proof.nonce (
    actor_hash bytea NOT NULL CHECK (octet_length(actor_hash) = 32),
    jti uuid NOT NULL,
    expires_ms bigint NOT NULL CHECK (expires_ms >= 0),
    PRIMARY KEY (actor_hash, jti)
);
CREATE INDEX nonce_expiry ON tatarus_proof.nonce (expires_ms);
CREATE TABLE tatarus_proof.collection (
    singleton boolean PRIMARY KEY CHECK (singleton),
    through_ms bigint NOT NULL CHECK (through_ms >= -1)
);
INSERT INTO tatarus_proof.collection VALUES (true, -1);

-- The shared row lock admits concurrent consumers and serializes collection
-- against admission. A retained watermark survives pruning and restart.
CREATE FUNCTION tatarus_proof.consume(actor text, nonce_id uuid, expiry bigint)
RETURNS boolean LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    watermark bigint;
BEGIN
    IF current_setting('fsync') <> 'on'
        OR current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'durable proof replay admission unavailable' USING ERRCODE = '55000';
    END IF;
    IF octet_length(actor) NOT BETWEEN 1 AND 2048 OR expiry < 0 THEN
        RAISE EXCEPTION 'invalid replay admission' USING ERRCODE = '22023';
    END IF;
    SELECT through_ms INTO STRICT watermark FROM tatarus_proof.collection
        WHERE singleton FOR SHARE;
    IF expiry <= watermark THEN
        RAISE EXCEPTION 'proof precedes the collection watermark' USING ERRCODE = '22023';
    END IF;
    INSERT INTO tatarus_proof.nonce (actor_hash, jti, expires_ms)
        VALUES (sha256(convert_to(actor, 'UTF8')), nonce_id, expiry)
        ON CONFLICT (actor_hash, jti) DO NOTHING;
    RETURN FOUND;
END
$$;

-- A privileged collector supplies its authenticated time. Each transaction
-- bounds its writes. Repeated calls at the same time drain a backlog.
CREATE FUNCTION tatarus_proof.collect(cutoff bigint)
RETURNS bigint LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    watermark bigint;
    removed bigint;
BEGIN
    IF cutoff < 0 THEN
        RAISE EXCEPTION 'invalid replay collection time' USING ERRCODE = '22023';
    END IF;
    UPDATE tatarus_proof.collection
        SET through_ms = greatest(through_ms, cutoff)
        WHERE singleton RETURNING through_ms INTO STRICT watermark;
    WITH expired AS (
        SELECT actor_hash, jti FROM tatarus_proof.nonce
            WHERE expires_ms <= watermark ORDER BY expires_ms LIMIT 10000
    )
    DELETE FROM tatarus_proof.nonce n USING expired e
        WHERE n.actor_hash = e.actor_hash AND n.jti = e.jti;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$$;

REVOKE ALL ON FUNCTION tatarus_proof.consume(text, uuid, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_proof.collect(bigint) FROM PUBLIC;
COMMIT;

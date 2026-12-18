-- Install once as the migration owner in the Token Service database.
-- Provision the dedicated writer and collector roles with mandatory commit
-- durability pinned at the role level (`TG-AUD-097`), e.g.:
--   ALTER ROLE proof_writer SET synchronous_commit = remote_apply;
--   ALTER ROLE proof_collector SET synchronous_commit = remote_apply;
-- To recover if an operator ever needs to inspect or repair the watermark
-- during an offline maintenance window, only the schema migration owner holds
-- direct UPDATE privileges on `tatarus_proof.collection`.
-- An installation created before expiries were bounded may hold rows whose
-- `expires_ms` lies far in the future. They are harmless to `collect()` but
-- cannot be collected; the owner repairs them offline, for example with
--   DELETE FROM tatarus_proof.nonce WHERE expires_ms >= 4102444800000;
-- and may then add the table's expiry CHECK constraint. Such an installation
-- also still holds the earlier `consume` and `collect` bodies, and an earlier
-- collection may have raised `tatarus_proof.collection.through_ms` far beyond
-- the present, so that every `consume` fails with "proof precedes the
-- collection watermark". In one offline transaction the owner pastes the two
-- `CREATE OR REPLACE FUNCTION` bodies below unchanged (the existing functions
-- keep their owner and the `REVOKE ALL ... FROM PUBLIC` and grants already in
-- place, so those statements are not repeated) and then lowers the watermark:
--   UPDATE tatarus_proof.collection SET through_ms = LEAST(through_ms,
--       (extract(epoch FROM pg_catalog.clock_timestamp()) * 1000)::bigint + 120000);
-- `consume` refuses any expiry beyond the database clock plus 120 s, so no
-- nonce it admits can expire beyond that mark and lowering the watermark to it
-- reopens none; the Token Service never supplies an expiry beyond one proof
-- lifetime past its own clock. A proof that expires at or below the lowered
-- mark is refused, so proofs issued in the first 60 s after the repair fail
-- closed and are retried with a fresh proof.
-- Two limits of the repair: a nonce that the earlier unbounded `consume`
-- admitted with a later expiry and the earlier `collect` already deleted is
-- gone, so a proof carrying it could be replayed once until its own expiry (the
-- watermark only protects proofs that expire at or before it); and a proof whose
-- expiry lies beyond the lowered mark is refused until the database clock
-- reaches it. Both are bounded by the proof lifetime; the repair does not undo
-- either.
BEGIN;
CREATE SCHEMA tatarus_proof;
REVOKE ALL ON SCHEMA tatarus_proof FROM PUBLIC;

CREATE TABLE tatarus_proof.nonce (
    actor_hash bytea NOT NULL CHECK (octet_length(actor_hash) = 32),
    jti uuid NOT NULL,
    expires_ms bigint NOT NULL CHECK (expires_ms >= 0 AND expires_ms < 4102444800000),
    PRIMARY KEY (actor_hash, jti)
);
CREATE INDEX nonce_expiry ON tatarus_proof.nonce (expires_ms);
CREATE TABLE tatarus_proof.collection (
    singleton boolean PRIMARY KEY CHECK (singleton),
    through_ms bigint NOT NULL CHECK (through_ms >= -1)
);
INSERT INTO tatarus_proof.collection VALUES (true, -1);

-- Enforces fsync and synchronous_commit AT COMMIT TIME via deferred constraint
-- triggers (`TG-AUD-097`), closing the gap where `SET LOCAL synchronous_commit
-- = off` after `consume()` / `collect()` and before `COMMIT` could weaken WAL
-- durability.
CREATE FUNCTION tatarus_proof.assert_commit_durability()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_setting('fsync') <> 'on'
        OR current_setting('synchronous_commit') NOT IN ('on', 'remote_apply')
        OR (current_setting('synchronous_commit') = 'remote_apply'
            AND btrim(current_setting('synchronous_standby_names'), E' \t\r\n') = '') THEN
        RAISE EXCEPTION 'durable proof replay commit unavailable' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;

-- The shared row lock admits concurrent consumers and serializes collection
-- against admission. A retained watermark survives pruning and restart. The
-- caller supplies the expiry, so it is bounded by the database clock: a proof
-- lives at most 60 s, and the extra 60 s absorbs clock disagreement between the
-- Token Service and the database.
CREATE OR REPLACE FUNCTION tatarus_proof.consume(actor text, nonce_id uuid, expiry bigint)
RETURNS boolean LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    watermark bigint;
BEGIN
    IF current_setting('fsync') <> 'on'
        OR current_setting('synchronous_commit') NOT IN ('on', 'remote_apply')
        OR (current_setting('synchronous_commit') = 'remote_apply'
            AND btrim(current_setting('synchronous_standby_names'), E' \t\r\n') = '') THEN
        RAISE EXCEPTION 'durable proof replay admission unavailable' USING ERRCODE = '55000';
    END IF;
    IF octet_length(actor) NOT BETWEEN 1 AND 2048 OR expiry < 0 THEN
        RAISE EXCEPTION 'invalid replay admission' USING ERRCODE = '22023';
    END IF;
    IF expiry > (extract(epoch FROM pg_catalog.clock_timestamp()) * 1000)::bigint + 120000 THEN
        RAISE EXCEPTION 'proof expiry beyond the token lifetime' USING ERRCODE = '22023';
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
-- bounds its writes and rejects cutoffs beyond the database clock plus 60 s
-- (`TG-AUD-066`) so an erroneous collector clock (e.g. year 2100) fails loudly.
-- A cutoff within that allowance is applied as the database clock itself: the
-- watermark never runs ahead of the present, so a collector that is up to 60 s
-- fast cannot make `consume` refuse proofs still in flight, and no nonce that
-- is still live is deleted. The cap never reads stored expiries, which a
-- caller influences.
CREATE OR REPLACE FUNCTION tatarus_proof.collect(cutoff bigint)
RETURNS bigint LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    now_ms bigint;
    watermark bigint;
    removed bigint;
BEGIN
    IF current_setting('fsync') <> 'on'
        OR current_setting('synchronous_commit') NOT IN ('on', 'remote_apply')
        OR (current_setting('synchronous_commit') = 'remote_apply'
            AND btrim(current_setting('synchronous_standby_names'), E' \t\r\n') = '') THEN
        RAISE EXCEPTION 'durable proof replay collection unavailable' USING ERRCODE = '55000';
    END IF;
    now_ms := (extract(epoch FROM pg_catalog.clock_timestamp()) * 1000)::bigint;
    IF cutoff < 0 OR cutoff > now_ms + 60000 THEN
        RAISE EXCEPTION 'invalid replay collection time' USING ERRCODE = '22023';
    END IF;
    UPDATE tatarus_proof.collection
        SET through_ms = greatest(through_ms, least(cutoff, now_ms))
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

CREATE CONSTRAINT TRIGGER enforce_nonce_commit_durability
    AFTER INSERT OR UPDATE ON tatarus_proof.nonce
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION tatarus_proof.assert_commit_durability();

CREATE CONSTRAINT TRIGGER enforce_collection_commit_durability
    AFTER INSERT OR UPDATE ON tatarus_proof.collection
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION tatarus_proof.assert_commit_durability();

REVOKE ALL ON FUNCTION tatarus_proof.assert_commit_durability() FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_proof.consume(text, uuid, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_proof.collect(bigint) FROM PUBLIC;
COMMIT;


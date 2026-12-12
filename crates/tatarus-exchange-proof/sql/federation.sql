-- Install after replay.sql as the same migration owner. Grant only the
-- dedicated writer EXECUTE on consume_federated(bytea,bigint). No table
-- grants. Reuse the existing collector, watermark, index and commit triggers.
BEGIN;
CREATE FUNCTION tatarus_proof.consume_federated(replay_key bytea, expiry bigint)
RETURNS boolean LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    watermark bigint;
    now_ms bigint;
BEGIN
    IF current_setting('fsync') <> 'on'
        OR current_setting('synchronous_commit') <> 'remote_apply'
        OR current_setting('synchronous_standby_names') = '' THEN
        RAISE EXCEPTION 'durable federation replay unavailable' USING ERRCODE = '55000';
    END IF;
    SELECT through_ms INTO STRICT watermark FROM tatarus_proof.collection
        WHERE singleton FOR SHARE;
    now_ms := (extract(epoch FROM pg_catalog.clock_timestamp()) * 1000)::bigint;
    -- The signed access-token profile allows an hour. The additional minute
    -- is for disagreement between the clocks, never token-validation leeway.
    IF octet_length(replay_key) <> 32 OR expiry <= greatest(now_ms, watermark)
        OR expiry > now_ms + 3660000 THEN
        RAISE EXCEPTION 'invalid federation replay admission' USING ERRCODE = '22023';
    END IF;
    -- The full key already covers namespace, issuer and provider token ID.
    -- Separate this space from hashed SPIFFE actors and UUID proof nonces.
    INSERT INTO tatarus_proof.nonce (actor_hash, jti, expires_ms)
        VALUES (sha256(convert_to('tatarusgate/federation/replay/v1/', 'UTF8') || replay_key),
                '00000000-0000-0000-0000-000000000000', expiry)
        ON CONFLICT (actor_hash, jti) DO NOTHING;
    RETURN FOUND;
END
$$;
REVOKE ALL ON FUNCTION tatarus_proof.consume_federated(bytea,bigint) FROM PUBLIC;
COMMIT;

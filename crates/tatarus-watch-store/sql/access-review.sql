-- One-time opt-in cutover after watch.sql. The migration owner is a
-- non-login role. Never give runtime roles ownership or BYPASSRLS.
BEGIN;

CREATE TABLE tatarus_watch.current_review (
    tenant text NOT NULL,
    jurisdiction text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    review bytea NOT NULL CHECK (octet_length(review) = 32),
    collector regrole NOT NULL,
    reader regrole NOT NULL CHECK (reader <> collector),
    reviewed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > reviewed_at),
    PRIMARY KEY (tenant, jurisdiction)
);

-- Keep signed documents in the control room's independent evidence store.
-- Only the commitment and deployment metadata live in the database.
CREATE TABLE tatarus_watch.review_history (LIKE tatarus_watch.current_review INCLUDING CONSTRAINTS,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    registrar regrole NOT NULL,
    PRIMARY KEY (tenant, jurisdiction, generation)
);

-- This is the private interface of the independently deployed review verifier.
-- Its login has no event, ledger, table, key or owner privileges.
CREATE FUNCTION tatarus_watch.publish_review(
    p_tenant text, p_jurisdiction text, p_generation bigint, p_digest bytea,
    p_collector text, p_reader text, p_start bigint, p_end bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' AS $$
DECLARE
    start_at timestamptz := to_timestamp(p_start / 1000.0);
    cutoff timestamptz := least(to_timestamp(p_end / 1000.0),
        date_trunc('quarter', start_at) + interval '3 months');
    writer_id regrole;
    reader_id regrole;
    registrar_id regrole;
    completed_at timestamptz;
BEGIN
    -- session_user is already a login name. Casting it to regrole would
    -- parse it again as a SQL identifier or numeric OID.
    SELECT oid INTO STRICT registrar_id FROM pg_catalog.pg_roles
        WHERE rolname = session_user;
    SELECT oid INTO STRICT writer_id FROM pg_roles
        WHERE rolname::text = p_collector AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls;
    SELECT oid INTO STRICT reader_id FROM pg_roles
        WHERE rolname::text = p_reader AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls;
    IF registrar_id IN (writer_id, reader_id)
       OR p_end IS NULL OR clock_timestamp() < start_at OR clock_timestamp() >= cutoff
       OR current_setting('synchronous_commit') NOT IN ('on','remote_apply')
       OR current_setting('fsync') <> 'on'
    THEN RAISE EXCEPTION 'watch review refused'; END IF;

    INSERT INTO tatarus_watch.current_review AS prior
        VALUES (p_tenant, p_jurisdiction, p_generation, p_digest, writer_id,
                reader_id, start_at, cutoff)
        ON CONFLICT (tenant, jurisdiction) DO UPDATE SET
            generation = excluded.generation, review = excluded.review,
            collector = excluded.collector, reader = excluded.reader,
            reviewed_at = excluded.reviewed_at, expires_at = excluded.expires_at
        WHERE prior.generation < excluded.generation;
    IF FOUND THEN
        INSERT INTO tatarus_watch.review_history
            (tenant, jurisdiction, generation, review, collector, reader, reviewed_at, expires_at, registrar)
            VALUES (p_tenant, p_jurisdiction, p_generation, p_digest, writer_id,
                    reader_id, start_at, cutoff, registrar_id);
    ELSIF NOT EXISTS (SELECT FROM tatarus_watch.current_review
            WHERE tenant = p_tenant AND jurisdiction = p_jurisdiction AND generation = p_generation
            AND review = p_digest AND collector = writer_id AND reader = reader_id
            AND reviewed_at = start_at AND expires_at = cutoff)
    THEN RAISE EXCEPTION 'watch review refused'; END IF;

    -- The upsert can wait for a collector or reader holding FOR SHARE.
    -- Recheck after all writes, including on an identical retry. Raising
    -- here rolls back the replacement and its history entry together.
    completed_at := clock_timestamp();
    IF completed_at < start_at OR completed_at >= cutoff
    THEN RAISE EXCEPTION 'watch review refused'; END IF;
END $$;

-- A new revision waits for earlier authorized operations. The application
-- additionally presents its locally verified digest at the transaction boundary.
CREATE FUNCTION tatarus_watch.review_allows(
    p_tenant text, p_jurisdiction text, p_writing boolean, p_digest bytea
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    grant_row tatarus_watch.current_review%ROWTYPE;
    login_id regrole;
    checked_at timestamptz;
BEGIN
    IF p_writing IS NULL THEN RETURN false; END IF;
    SELECT oid INTO STRICT login_id FROM pg_catalog.pg_roles
        WHERE rolname = session_user;
    -- A refused request must not hold a shared lock on another login's
    -- review and delay supersession. Recheck time after any lock wait.
    SELECT * INTO grant_row FROM tatarus_watch.current_review
        WHERE tenant = p_tenant AND jurisdiction = p_jurisdiction
          AND login_id = CASE WHEN p_writing THEN collector ELSE reader END
          AND review = coalesce(p_digest,
              decode(nullif(current_setting('tatarus.watch_review', true), ''), 'hex'))
          AND clock_timestamp() >= reviewed_at AND clock_timestamp() < expires_at
        FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    checked_at := clock_timestamp();
    RETURN checked_at >= grant_row.reviewed_at AND checked_at < grant_row.expires_at;
END $$;

REVOKE ALL ON tatarus_watch.current_review, tatarus_watch.review_history FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_watch.publish_review(text,text,bigint,bytea,text,text,bigint,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_watch.review_allows(text,text,boolean,bytea) FROM PUBLIC;

ALTER TABLE tatarus_watch.event ENABLE ROW LEVEL SECURITY;
ALTER TABLE tatarus_watch.access_ledger ENABLE ROW LEVEL SECURITY;
CREATE POLICY collect ON tatarus_watch.event FOR INSERT
    WITH CHECK (tatarus_watch.review_allows(tenant, jurisdiction, true, NULL));
CREATE POLICY lookup ON tatarus_watch.event FOR SELECT
    USING (tatarus_watch.review_allows(tenant, jurisdiction, false, NULL));
CREATE POLICY log_read ON tatarus_watch.access_ledger FOR INSERT
    WITH CHECK (tatarus_watch.review_allows(tenant, jurisdiction, false, NULL));
COMMIT;

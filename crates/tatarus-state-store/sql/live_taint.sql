-- Apply as a dedicated, non-login schema owner. Runtime roles receive only
-- schema USAGE and individual function grants. The identity mapping is admin-only.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
CREATE SCHEMA IF NOT EXISTS tatarus_taint;
-- IF NOT EXISTS alone would adopt another role's authority on a retry.
-- Check the effective migration owner even when run by an administrator.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner
                   WHERE n.nspname = 'tatarus_taint' AND r.rolname = current_user)
    THEN RAISE EXCEPTION 'taint schema ownership mismatch'; END IF;
END $$;
REVOKE ALL ON SCHEMA tatarus_taint FROM PUBLIC;

CREATE TABLE IF NOT EXISTS tatarus_taint.binding (
    principal regrole PRIMARY KEY,
    tenant text NOT NULL CHECK (octet_length(tenant) BETWEEN 1 AND 63)
);

CREATE TABLE IF NOT EXISTS tatarus_taint.tree (
    tenant text NOT NULL,
    txn text NOT NULL CHECK (txn ~ '^del-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'),
    valid_to timestamptz NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    untrusted boolean NOT NULL DEFAULT false,
    sensitive boolean NOT NULL DEFAULT false,
    labels text[] NOT NULL DEFAULT '{}' CHECK (cardinality(labels) <= 256),
    PRIMARY KEY (tenant, txn)
);

CREATE TABLE IF NOT EXISTS tatarus_taint.lease (
    tenant text NOT NULL,
    txn text NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
    issuer regrole NOT NULL,
    started timestamptz NOT NULL,
    deadline timestamptz NOT NULL CHECK (started < deadline),
    PRIMARY KEY (tenant, txn, nonce),
    FOREIGN KEY (tenant, txn) REFERENCES tatarus_taint.tree
);

-- Pin the three relations through the backfill and function replacement.
LOCK TABLE tatarus_taint.binding, tatarus_taint.tree, tatarus_taint.lease
    IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF (SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner
        WHERE c.relnamespace = 'tatarus_taint'::regnamespace
          AND c.relname IN ('binding', 'tree', 'lease')
          AND c.relkind = 'r' AND c.relpersistence = 'p'
          AND r.rolname = current_user) <> 3
    THEN RAISE EXCEPTION 'taint table ownership or type mismatch'; END IF;
END $$;

-- Historical labels are a union. They cannot prove that every sensitive
-- write was classified. Backfill once without changing revision floors.
ALTER TABLE tatarus_taint.tree
    ADD COLUMN IF NOT EXISTS classification_incomplete boolean;
UPDATE tatarus_taint.tree
    SET classification_incomplete = sensitive
    WHERE classification_incomplete IS NULL;
ALTER TABLE tatarus_taint.tree
    ALTER COLUMN classification_incomplete SET DEFAULT false,
    ALTER COLUMN classification_incomplete SET NOT NULL;

-- Invoked only by the root issuer. Duplicate opens never reset an existing tree.
CREATE OR REPLACE FUNCTION tatarus_taint.open_tree(p_tenant text, p_txn text, p_expiry_ms bigint)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    expiry timestamptz := to_timestamp(p_expiry_ms / 1000.0);
BEGIN
    IF NOT EXISTS (SELECT 1 FROM tatarus_taint.binding
        WHERE principal = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user) AND tenant = p_tenant)
        OR expiry IS NULL OR expiry <= clock_timestamp() THEN
        RAISE EXCEPTION 'tree refused';
    END IF;
    INSERT INTO tatarus_taint.tree(tenant, txn, valid_to) VALUES(p_tenant, p_txn, expiry);
END $$;

-- Lock the parent row first on every path. At READ COMMITTED each subsequent
-- command observes the lease changes committed by the previous lock holder.
CREATE OR REPLACE FUNCTION tatarus_taint.step(
    p_tenant text, p_txn text, p_min bigint, p_event text, p_nonce bytea,
    p_timeout_ms bigint, p_untrusted boolean, p_sensitive boolean, p_labels text[]
) RETURNS TABLE(version bigint, has_untrusted boolean, has_sensitive boolean,
                classifications text[], pending boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    t tatarus_taint.tree%ROWTYPE;
    at_time timestamptz;
    abandoned boolean;
    waiting bigint;
    raw_label text;
    parsed_label jsonb;
    inner_class jsonb;
    merged_labels text[];
BEGIN
    IF NOT EXISTS (SELECT 1 FROM tatarus_taint.binding
        WHERE principal = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user) AND tenant = p_tenant)
        OR current_setting('transaction_isolation') <> 'read committed'
        OR current_setting('synchronous_commit') <> 'on'
        OR p_min IS NULL OR p_min < 1 OR p_event IS NULL
        OR p_untrusted IS NULL OR p_sensitive IS NULL OR p_labels IS NULL
        OR coalesce(array_ndims(p_labels), 1) <> 1
        OR cardinality(p_labels) > 256
    THEN RAISE EXCEPTION 'taint request refused'; END IF;

    FOREACH raw_label IN ARRAY p_labels LOOP
        IF raw_label IS NULL OR octet_length(raw_label) NOT BETWEEN 2 AND 512 THEN
            RAISE EXCEPTION 'taint request refused';
        END IF;
        BEGIN
            parsed_label := raw_label::jsonb;
        EXCEPTION WHEN data_exception THEN
            RAISE EXCEPTION 'taint request refused';
        END;
        IF jsonb_typeof(parsed_label) <> 'object'
           OR (SELECT count(*) FROM jsonb_object_keys(parsed_label)) <> 1 THEN
            RAISE EXCEPTION 'taint request refused';
        END IF;
        IF parsed_label ? 'compartment' THEN
            IF jsonb_typeof(parsed_label -> 'compartment') <> 'string'
               OR (parsed_label ->> 'compartment') COLLATE "C" !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
               OR raw_label <> ('{"compartment":"' || (parsed_label ->> 'compartment') || '"}') THEN
                RAISE EXCEPTION 'taint request refused';
            END IF;
        ELSIF parsed_label ? 'class' THEN
            inner_class := parsed_label -> 'class';
            IF jsonb_typeof(inner_class) = 'string' THEN
                IF (inner_class #>> '{}') NOT IN ('public', 'internal', 'personal_data', 'secret', 'mnpi')
                   OR raw_label <> ('{"class":"' || (inner_class #>> '{}') || '"}') THEN
                    RAISE EXCEPTION 'taint request refused';
                END IF;
            ELSIF jsonb_typeof(inner_class) = 'object'
                  AND (SELECT count(*) FROM jsonb_object_keys(inner_class)) = 1
                  AND inner_class ? 'custom'
                  AND jsonb_typeof(inner_class -> 'custom') = 'string' THEN
                -- Match Rust str::trim (Unicode White_Space), independent of
                -- the database locale. Match whole UTF-8 sequences, including
                -- tabs, nonbreaking spaces and U+2000 through U+200A.
                IF encode(convert_to(inner_class ->> 'custom', 'UTF8'), 'hex') COLLATE "C"
                       ~ '^(09|0[a-d]|20|c285|c2a0|e19a80|e2808[0-9a]|e280a[89f]|e2819f|e38080)*$'
                   OR raw_label <> ('{"class":{"custom":' || to_json(inner_class ->> 'custom')::text || '}}') THEN
                    RAISE EXCEPTION 'taint request refused';
                END IF;
            ELSE
                RAISE EXCEPTION 'taint request refused';
            END IF;
        ELSE
            RAISE EXCEPTION 'taint request refused';
        END IF;
    END LOOP;

    SELECT * INTO STRICT t FROM tatarus_taint.tree
        WHERE tenant = p_tenant AND txn = p_txn FOR UPDATE;
    at_time := clock_timestamp();
    IF t.valid_to <= at_time OR t.revision < p_min THEN
        RAISE EXCEPTION 'taint unavailable';
    END IF;
    DELETE FROM tatarus_taint.lease
        WHERE tenant = p_tenant AND txn = p_txn AND deadline <= at_time;
    abandoned := FOUND;

    CASE p_event
    WHEN 'begin' THEN
        IF p_timeout_ms IS NULL OR p_timeout_ms NOT BETWEEN 1 AND 86400000
            OR (SELECT count(*) FROM tatarus_taint.lease
                WHERE tenant = p_tenant AND txn = p_txn) >= 256
        THEN RAISE EXCEPTION 'read refused'; END IF;
        INSERT INTO tatarus_taint.lease VALUES
            (p_tenant, p_txn, p_nonce, (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user), at_time,
             at_time + (p_timeout_ms + 5000) * interval '1 millisecond');
    WHEN 'finish' THEN
        DELETE FROM tatarus_taint.lease
            WHERE tenant = p_tenant AND txn = p_txn AND nonce = p_nonce
                AND issuer = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user) AND deadline > at_time;
        IF NOT FOUND THEN RAISE EXCEPTION 'read refused'; END IF;
    WHEN 'raise' THEN NULL;
    WHEN 'observe', 'observe_recording' THEN
        IF p_untrusted OR p_sensitive OR cardinality(p_labels) <> 0 THEN
            RAISE EXCEPTION 'invalid observation';
        END IF;
    ELSE RAISE EXCEPTION 'unsupported event';
    END CASE;

    IF abandoned OR p_event NOT IN ('observe', 'observe_recording') THEN
        merged_labels := ARRAY(
            SELECT DISTINCT ON (x::jsonb) x
            FROM unnest(t.labels || p_labels) x
            ORDER BY x::jsonb, x
        );
        IF cardinality(merged_labels) > 256 THEN
            RAISE EXCEPTION 'taint label limit exceeded';
        END IF;
        UPDATE tatarus_taint.tree SET
            revision = t.revision + 1,
            untrusted = t.untrusted OR p_untrusted OR abandoned,
            sensitive = t.sensitive OR p_sensitive OR abandoned,
            -- Match Label::Class on this write alone. A compartment, Public,
            -- Internal or a class from another write cannot fill a gap.
            classification_incomplete = t.classification_incomplete OR abandoned
                OR (p_sensitive AND NOT EXISTS (
                    SELECT FROM unnest(p_labels::jsonb[]) AS label
                    WHERE label IN ('{"class":"personal_data"}', '{"class":"secret"}',
                                    '{"class":"mnpi"}')
                       OR (jsonb_typeof(label #> '{class,custom}') = 'string'
                           AND label #>> '{class,custom}' ~ '[^[:space:]]')
                )),
            labels = merged_labels
            WHERE tenant = p_tenant AND txn = p_txn RETURNING * INTO t;
    END IF;
    SELECT count(*) INTO waiting FROM tatarus_taint.lease
        WHERE tenant = p_tenant AND txn = p_txn;
    -- A recording needs complete classifications as well as settled leases.
    -- Keep the existing result shape and lease semantics for other callers.
    RETURN QUERY SELECT t.revision, t.untrusted, t.sensitive, t.labels,
        waiting > 0 OR (p_event = 'observe_recording' AND t.classification_incomplete);
END $$;

REVOKE ALL ON ALL TABLES IN SCHEMA tatarus_taint FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA tatarus_taint FROM PUBLIC;
COMMIT;

-- Apply as a dedicated, non-login schema owner. Runtime roles receive only
-- schema USAGE and individual function grants. The identity mapping is admin-only.
BEGIN;
CREATE SCHEMA tatarus_taint;
REVOKE ALL ON SCHEMA tatarus_taint FROM PUBLIC;

CREATE TABLE tatarus_taint.binding (
    principal regrole PRIMARY KEY,
    tenant text NOT NULL CHECK (octet_length(tenant) BETWEEN 1 AND 63)
);

CREATE TABLE tatarus_taint.tree (
    tenant text NOT NULL,
    txn text NOT NULL CHECK (txn ~ '^del-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'),
    valid_to timestamptz NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    untrusted boolean NOT NULL DEFAULT false,
    sensitive boolean NOT NULL DEFAULT false,
    labels text[] NOT NULL DEFAULT '{}' CHECK (cardinality(labels) <= 256),
    PRIMARY KEY (tenant, txn)
);

CREATE TABLE tatarus_taint.lease (
    tenant text NOT NULL,
    txn text NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
    issuer regrole NOT NULL,
    started timestamptz NOT NULL,
    deadline timestamptz NOT NULL CHECK (started < deadline),
    PRIMARY KEY (tenant, txn, nonce),
    FOREIGN KEY (tenant, txn) REFERENCES tatarus_taint.tree
);

-- Invoked only by the root issuer. Duplicate opens never reset an existing tree.
CREATE FUNCTION tatarus_taint.open_tree(p_tenant text, p_txn text, p_expiry_ms bigint)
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
CREATE FUNCTION tatarus_taint.step(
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
BEGIN
    IF NOT EXISTS (SELECT 1 FROM tatarus_taint.binding
        WHERE principal = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user) AND tenant = p_tenant)
        OR current_setting('transaction_isolation') <> 'read committed'
        OR current_setting('synchronous_commit') <> 'on'
        OR p_min IS NULL OR p_min < 1 OR p_event IS NULL
        OR p_untrusted IS NULL OR p_sensitive IS NULL OR p_labels IS NULL
        OR cardinality(p_labels) > 256
        OR EXISTS (SELECT FROM unnest(p_labels) x WHERE x IS NULL OR octet_length(x) NOT BETWEEN 1 AND 512)
    THEN RAISE EXCEPTION 'taint request refused'; END IF;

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
    WHEN 'observe' THEN
        IF p_untrusted OR p_sensitive OR cardinality(p_labels) <> 0 THEN
            RAISE EXCEPTION 'invalid observation';
        END IF;
    ELSE RAISE EXCEPTION 'unsupported event';
    END CASE;

    IF abandoned OR p_event <> 'observe' THEN
        UPDATE tatarus_taint.tree SET
            revision = t.revision + 1,
            untrusted = t.untrusted OR p_untrusted OR abandoned,
            sensitive = t.sensitive OR p_sensitive OR abandoned,
            labels = ARRAY(SELECT DISTINCT x FROM unnest(t.labels || p_labels) x ORDER BY x)
            WHERE tenant = p_tenant AND txn = p_txn RETURNING * INTO t;
    END IF;
    SELECT count(*) INTO waiting FROM tatarus_taint.lease
        WHERE tenant = p_tenant AND txn = p_txn;
    RETURN QUERY SELECT t.revision, t.untrusted, t.sensitive, t.labels, waiting > 0;
END $$;

REVOKE ALL ON ALL TABLES IN SCHEMA tatarus_taint FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA tatarus_taint FROM PUBLIC;
COMMIT;

CREATE TABLE tatarus_memory.legal_hold (
    tenant text NOT NULL,
    subject text NOT NULL,
    active boolean NOT NULL,
    PRIMARY KEY (tenant, subject)
);

CREATE TABLE tatarus_memory.erasure (
    tenant text NOT NULL,
    operation text NOT NULL,
    subject text NOT NULL,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    retain_until bigint NOT NULL,
    completed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant, operation)
);

CREATE TABLE tatarus_memory.tombstone (
    tenant text NOT NULL,
    operation text NOT NULL,
    partition_address bytea NOT NULL CHECK (octet_length(partition_address) = 32),
    entry_address bytea NOT NULL CHECK (octet_length(entry_address) IN (0, 32)),
    PRIMARY KEY (tenant, operation, partition_address, entry_address),
    FOREIGN KEY (tenant, operation) REFERENCES tatarus_memory.erasure (tenant, operation)
);

CREATE INDEX memory_tombstone_lookup ON tatarus_memory.tombstone (partition_address, entry_address);

CREATE FUNCTION tatarus_memory.lock_subject(p_tenant text, p_subject text) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    SELECT pg_advisory_xact_lock(hashtextextended('tatarus-memory/subject:' || p_tenant || ':' || p_subject, 0))
$$;

CREATE FUNCTION tatarus_memory.lock_partition(p_partition bytea) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    SELECT pg_advisory_xact_lock(hashtextextended('tatarus-memory/partition:' || encode(p_partition, 'hex'), 0))
$$;

CREATE FUNCTION tatarus_memory.set_legal_hold(p_tenant text, p_subject text, p_active boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM tatarus_memory.lock_subject(p_tenant, p_subject);
    INSERT INTO tatarus_memory.legal_hold (tenant, subject, active) VALUES (p_tenant, p_subject, p_active)
        ON CONFLICT (tenant, subject) DO UPDATE SET active = EXCLUDED.active;
END;
$$;

CREATE FUNCTION tatarus_memory.put(p_address bytea, p_partition bytea, p_key_id text, p_ciphertext bytea) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    inserted integer;
BEGIN
    IF p_ciphertext IS NULL THEN
        RAISE EXCEPTION 'a memory write requires ciphertext';
    END IF;
    PERFORM tatarus_memory.lock_partition(p_partition);
    IF EXISTS (SELECT FROM tatarus_memory.tombstone AS t
        WHERE t.partition_address = p_partition AND t.entry_address IN (p_address, '\x'::bytea)) THEN
        RETURN -1;
    END IF;
    INSERT INTO tatarus_memory.entry (address, partition_address, key_id, ciphertext)
        VALUES (p_address, p_partition, p_key_id, p_ciphertext) ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    RETURN inserted;
END;
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA tatarus_memory FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA tatarus_memory FROM PUBLIC;

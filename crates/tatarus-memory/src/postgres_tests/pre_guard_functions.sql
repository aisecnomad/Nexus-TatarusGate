-- Bodies of the earlier-migration functions as erasure.sql and promotion.sql
-- created them before their input guards landed: an unframed subject lock,
-- an unguarded partition lock, a writer and a legal hold without NULL or
-- 32-byte checks, and a promotion that accepts any destination key. The
-- upgrade test installs these to stand in for a database migrated then.
CREATE OR REPLACE FUNCTION tatarus_memory.lock_subject(p_tenant text, p_subject text) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    SELECT pg_advisory_xact_lock(hashtextextended('tatarus-memory/subject:' || p_tenant || ':' || p_subject, 0))
$$;

CREATE OR REPLACE FUNCTION tatarus_memory.lock_partition(p_partition bytea) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    SELECT pg_advisory_xact_lock(hashtextextended('tatarus-memory/partition:' || encode(p_partition, 'hex'), 0))
$$;

CREATE OR REPLACE FUNCTION tatarus_memory.set_legal_hold(p_tenant text, p_subject text, p_active boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM tatarus_memory.lock_subject(p_tenant, p_subject);
    INSERT INTO tatarus_memory.legal_hold (tenant, subject, active) VALUES (p_tenant, p_subject, p_active)
        ON CONFLICT (tenant, subject) DO UPDATE SET active = EXCLUDED.active;
END;
$$;

CREATE OR REPLACE FUNCTION tatarus_memory.put(p_address bytea, p_partition bytea, p_key_id text, p_ciphertext bytea) RETURNS integer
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

CREATE OR REPLACE FUNCTION tatarus_memory.promote(
    p_tenant text, p_owner text,
    p_source_partition bytea, p_source bytea, p_source_key text, p_source_ciphertext bytea,
    p_destination_partition bytea, p_destination bytea, p_destination_key text,
    p_destination_ciphertext bytea, p_valid_until bigint
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    inserted integer;
BEGIN
    IF p_source_partition IS NULL OR p_destination_partition IS NULL OR
       p_source_partition = p_destination_partition OR p_source = p_destination OR
       p_source_ciphertext IS NULL OR p_destination_ciphertext IS NULL OR
       p_tenant IS NULL OR p_owner IS NULL OR p_valid_until IS NULL THEN
        RETURN -1;
    END IF;

    PERFORM tatarus_memory.lock_subject(p_tenant, p_owner);
    PERFORM tatarus_memory.lock_partition(LEAST(p_source_partition, p_destination_partition));
    PERFORM tatarus_memory.lock_partition(GREATEST(p_source_partition, p_destination_partition));

    IF p_valid_until <= floor(extract(epoch FROM clock_timestamp()) * 1000) OR
       NOT EXISTS (SELECT FROM tatarus_memory.entry
           WHERE address = p_source AND partition_address = p_source_partition
             AND key_id = p_source_key AND ciphertext = p_source_ciphertext
             AND promoted_from_entry IS NULL) OR
       EXISTS (SELECT FROM tatarus_memory.tombstone AS t
           WHERE ((t.partition_address = p_source_partition
                   AND t.entry_address IN (p_source, '\x'::bytea))
               OR (t.partition_address = p_destination_partition
                   AND t.entry_address IN (p_destination, '\x'::bytea)))) THEN
        RETURN -1;
    END IF;

    INSERT INTO tatarus_memory.entry
        (address, partition_address, key_id, ciphertext, promoted_from_partition, promoted_from_entry)
    VALUES (p_destination, p_destination_partition, p_destination_key, p_destination_ciphertext,
            p_source_partition, p_source)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    RETURN inserted;
END;
$$;

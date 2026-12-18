ALTER TABLE tatarus_memory.entry
    ADD COLUMN promoted_from_partition bytea,
    ADD COLUMN promoted_from_entry bytea,
    ADD CONSTRAINT memory_promotion_lineage CHECK (
        (promoted_from_partition IS NULL AND promoted_from_entry IS NULL)
        OR (promoted_from_partition IS NOT NULL AND promoted_from_entry IS NOT NULL
            AND octet_length(promoted_from_partition) = 32
            AND octet_length(promoted_from_entry) = 32)
    );

CREATE INDEX memory_by_promotion_source
    ON tatarus_memory.entry (promoted_from_partition, promoted_from_entry)
    WHERE promoted_from_partition IS NOT NULL;

CREATE FUNCTION tatarus_memory.promote(
    p_tenant text, p_owner text,
    p_source_partition bytea, p_source bytea, p_source_key text, p_source_ciphertext bytea,
    p_destination_partition bytea, p_destination bytea, p_destination_key text,
    p_destination_ciphertext bytea, p_valid_until bigint
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    inserted integer;
BEGIN
    IF octet_length(p_source_partition) IS DISTINCT FROM 32 OR
       octet_length(p_destination_partition) IS DISTINCT FROM 32 OR
       octet_length(p_source) IS DISTINCT FROM 32 OR
       octet_length(p_destination) IS DISTINCT FROM 32 OR
       p_source_partition = p_destination_partition OR p_source = p_destination OR
       p_source_key IS NULL OR p_destination_key IS NULL OR
       char_length(p_destination_key) NOT BETWEEN 1 AND 128 OR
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

REVOKE ALL ON FUNCTION tatarus_memory.promote(text, text, bytea, bytea, text, bytea, bytea, bytea, text, bytea, bigint) FROM PUBLIC;

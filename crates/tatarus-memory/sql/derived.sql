-- Derived-record lineage: the addresses a record was derived from, recorded
-- atomically with the entry so erasure can hide and delete derived copies
-- in any partition of the store, not only promotion copies. The sealed
-- provenance carries the same lineage; the guard refuses a record whose
-- two copies disagree. Apply after promotion.sql.
CREATE TABLE tatarus_memory.derived (
    address bytea NOT NULL CHECK (octet_length(address) = 32),
    partition_address bytea NOT NULL CHECK (octet_length(partition_address) = 32),
    origin_partition bytea NOT NULL CHECK (octet_length(origin_partition) = 32),
    origin_address bytea NOT NULL CHECK (octet_length(origin_address) = 32),
    PRIMARY KEY (address, origin_partition, origin_address)
);

CREATE INDEX memory_by_derived_origin
    ON tatarus_memory.derived (origin_partition, origin_address);

-- For an existing derived table, apply from here through the final REVOKE
-- in one migration-owner transaction. Check the shape before unnesting:
-- multidimensional arrays expand across every dimension and NULL addresses
-- cannot acquire the partition lock or match a tombstone.
CREATE OR REPLACE FUNCTION tatarus_memory.valid_lineage_addresses(
    partitions bytea[], entries bytea[]
) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE WHEN array_ndims(partitions) = 1 AND array_ndims(entries) = 1
                AND cardinality(partitions) BETWEEN 1 AND 32
                AND cardinality(entries) = cardinality(partitions)
        THEN NOT EXISTS (
            SELECT FROM unnest(partitions, entries) AS origin(partition_address, entry_address)
            WHERE octet_length(origin.partition_address) IS DISTINCT FROM 32
               OR octet_length(origin.entry_address) IS DISTINCT FROM 32
        )
        ELSE false END
$$;
REVOKE ALL ON FUNCTION tatarus_memory.valid_lineage_addresses(bytea[], bytea[]) FROM PUBLIC;

-- Unless the path lists pg_temp, PostgreSQL searches it first for type
-- names. A session could then define pg_temp.bytea as a domain whose CHECK
-- runs its own code inside a definer function, as the function's owner.
-- List pg_temp last on the functions of the earlier migrations too.
--
-- The functions of the earlier migrations are re-created here with the
-- hardened bodies of erasure.sql and promotion.sql (with promote additionally
-- refusing derived sources now that tatarus_memory.derived exists), not only
-- re-pathed. A database that applied those files before their input guards
-- landed keeps the old bodies otherwise: an unframed subject lock on which
-- ('a:b', 'c') and ('a', 'b:c') collide, a partition lock and a writer without
-- the 32-byte guards, and a promotion that accepts an empty destination key or
-- strips a derived source's lineage. Replacing a function keeps its owner and
-- grants. Subject lock keys change, so apply this section with memory writers,
-- erasers and the hold service drained.
CREATE OR REPLACE FUNCTION tatarus_memory.lock_subject(p_tenant text, p_subject text) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_tenant IS NULL OR p_subject IS NULL THEN
        RAISE EXCEPTION 'a subject lock requires tenant and subject' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(
        hashtextextended(
            'tatarus-memory/subject:' || octet_length(p_tenant)::text || ':' || p_tenant || ':' || p_subject,
            0
        )
    );
END;
$$;

CREATE OR REPLACE FUNCTION tatarus_memory.lock_partition(p_partition bytea) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF octet_length(p_partition) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'a partition lock requires a 32-byte partition address' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(
        hashtextextended('tatarus-memory/partition:' || encode(p_partition, 'hex'), 0)
    );
END;
$$;

CREATE OR REPLACE FUNCTION tatarus_memory.put(p_address bytea, p_partition bytea, p_key_id text, p_ciphertext bytea) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    inserted integer;
BEGIN
    IF p_ciphertext IS NULL
       OR octet_length(p_address) IS DISTINCT FROM 32
       OR octet_length(p_partition) IS DISTINCT FROM 32
       OR p_key_id IS NULL
       OR char_length(p_key_id) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'a memory write requires 32-byte addresses, key_id and ciphertext'
            USING ERRCODE = '22023';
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
       EXISTS (SELECT FROM tatarus_memory.derived AS d
           WHERE d.partition_address = p_source_partition
             AND d.address = p_source) OR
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

REVOKE ALL ON FUNCTION tatarus_memory.lock_subject(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_memory.lock_partition(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_memory.put(bytea, bytea, text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_memory.promote(text, text, bytea, bytea, text, bytea, bytea, bytea, text, bytea, bigint) FROM PUBLIC;

-- holds.sql drops the three-argument legal hold so that no pre-existing grant
-- can lift a hold alone; never re-create it. Harden it only where holds.sql
-- has not been applied yet.
DO $upgrade$
BEGIN
    IF to_regprocedure('tatarus_memory.set_legal_hold(text,text,boolean)') IS NOT NULL THEN
        EXECUTE $ddl$
CREATE OR REPLACE FUNCTION tatarus_memory.set_legal_hold(p_tenant text, p_subject text, p_active boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_tenant IS NULL OR p_subject IS NULL OR p_active IS NULL THEN
        RAISE EXCEPTION 'a legal hold requires tenant, subject and active flag' USING ERRCODE = '22023';
    END IF;
    PERFORM tatarus_memory.lock_subject(p_tenant, p_subject);
    INSERT INTO tatarus_memory.legal_hold (tenant, subject, active) VALUES (p_tenant, p_subject, p_active)
        ON CONFLICT (tenant, subject) DO UPDATE SET active = EXCLUDED.active;
END;
$$;
$ddl$;
        REVOKE ALL ON FUNCTION tatarus_memory.set_legal_hold(text, text, boolean) FROM PUBLIC;
    END IF;
    IF to_regprocedure('tatarus_memory.set_legal_hold(text,text,uuid,boolean)') IS NOT NULL THEN
        ALTER FUNCTION tatarus_memory.set_legal_hold(text, text, uuid, boolean)
            SET search_path = pg_catalog, pg_temp;
    END IF;
END $upgrade$;

-- Like put, plus lineage: locks every involved partition in sorted order
-- (the same locks erasure preparation takes per target partition), refuses
-- when the entry or any origin is tombstoned or when an origin's transitive
-- derived/promoted lineage is omitted, and commits the entry and its lineage
-- rows in one transaction. Returns 1 written, 0 already present, -1 refused.
CREATE OR REPLACE FUNCTION tatarus_memory.put_with_lineage(
    p_address bytea, p_partition bytea, p_key_id text, p_ciphertext bytea,
    p_origin_partitions bytea[], p_origin_entries bytea[]
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    inserted integer;
    part bytea;
BEGIN
    IF p_ciphertext IS NULL OR octet_length(p_address) IS DISTINCT FROM 32
       OR octet_length(p_partition) IS DISTINCT FROM 32
       OR p_key_id IS NULL OR char_length(p_key_id) NOT BETWEEN 1 AND 128
       OR NOT tatarus_memory.valid_lineage_addresses(p_origin_partitions, p_origin_entries) THEN
        RAISE EXCEPTION 'a derived write requires bounded lineage' USING ERRCODE = '22023';
    END IF;
    FOR part IN
        SELECT DISTINCT locked FROM (
            SELECT p_partition AS locked
            UNION ALL SELECT unnest(p_origin_partitions)
        ) AS partitions ORDER BY locked
    LOOP
        PERFORM tatarus_memory.lock_partition(part);
    END LOOP;
    -- One EXISTS for the entry and one for its origins. A single EXISTS over
    -- tombstone with the origin test OR-ed in has no index condition and
    -- reads every tombstone of the store on each write.
    -- Also refuse transitive lineage stripping: every existing derived or
    -- promoted origin of any referenced origin must be included explicitly so
    -- single-hop erasure and read-time checks remain complete.
    IF EXISTS (SELECT FROM tatarus_memory.tombstone AS t
        WHERE t.partition_address = p_partition AND t.entry_address IN (p_address, '\x'::bytea))
       OR EXISTS (SELECT FROM unnest(p_origin_partitions, p_origin_entries) AS origin(partition_address, entry_address)
           JOIN tatarus_memory.tombstone AS t
             ON t.partition_address = origin.partition_address
            AND t.entry_address IN (origin.entry_address, '\x'::bytea))
       OR EXISTS (SELECT FROM unnest(p_origin_partitions, p_origin_entries) AS origin(partition_address, entry_address)
           JOIN tatarus_memory.derived AS d
             ON d.partition_address = origin.partition_address
            AND d.address = origin.entry_address
           WHERE NOT EXISTS (SELECT FROM unnest(p_origin_partitions, p_origin_entries) AS present(partition_address, entry_address)
               WHERE present.partition_address = d.origin_partition
                 AND present.entry_address = d.origin_address))
       OR EXISTS (SELECT FROM unnest(p_origin_partitions, p_origin_entries) AS origin(partition_address, entry_address)
           JOIN tatarus_memory.entry AS e
             ON e.partition_address = origin.partition_address
            AND e.address = origin.entry_address
           WHERE e.promoted_from_partition IS NOT NULL
             AND NOT EXISTS (SELECT FROM unnest(p_origin_partitions, p_origin_entries) AS present(partition_address, entry_address)
                 WHERE present.partition_address = e.promoted_from_partition
                   AND present.entry_address = e.promoted_from_entry)) THEN
        RETURN -1;
    END IF;
    INSERT INTO tatarus_memory.entry (address, partition_address, key_id, ciphertext)
        VALUES (p_address, p_partition, p_key_id, p_ciphertext) ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    IF inserted = 1 THEN
        INSERT INTO tatarus_memory.derived (address, partition_address, origin_partition, origin_address)
            SELECT p_address, p_partition, origin.partition_address, origin.entry_address
            FROM unnest(p_origin_partitions, p_origin_entries) AS origin(partition_address, entry_address)
            ON CONFLICT DO NOTHING;
    END IF;
    RETURN inserted;
END;
$$;

-- Like promote, plus the destination's full lineage (the source and its
-- own origins), checked against tombstones and committed atomically.
CREATE OR REPLACE FUNCTION tatarus_memory.promote_with_lineage(
    p_tenant text, p_owner text,
    p_source_partition bytea, p_source bytea, p_source_key text, p_source_ciphertext bytea,
    p_destination_partition bytea, p_destination bytea, p_destination_key text,
    p_destination_ciphertext bytea, p_valid_until bigint,
    p_origin_partitions bytea[], p_origin_entries bytea[]
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    inserted integer;
    part bytea;
BEGIN
    IF octet_length(p_source_partition) IS DISTINCT FROM 32 OR
       octet_length(p_destination_partition) IS DISTINCT FROM 32 OR
       octet_length(p_source) IS DISTINCT FROM 32 OR octet_length(p_destination) IS DISTINCT FROM 32 OR
       p_source_partition = p_destination_partition OR p_source = p_destination OR
       p_source_key IS NULL OR p_destination_key IS NULL OR
       char_length(p_source_key) NOT BETWEEN 1 AND 128 OR
       char_length(p_destination_key) NOT BETWEEN 1 AND 128 OR
       p_source_ciphertext IS NULL OR p_destination_ciphertext IS NULL OR
       p_tenant IS NULL OR p_owner IS NULL OR p_valid_until IS NULL OR
       NOT tatarus_memory.valid_lineage_addresses(p_origin_partitions, p_origin_entries) THEN
        RETURN -1;
    END IF;

    PERFORM tatarus_memory.lock_subject(p_tenant, p_owner);
    FOR part IN
        SELECT DISTINCT locked FROM (
            SELECT p_source_partition AS locked
            UNION ALL SELECT p_destination_partition
            UNION ALL SELECT unnest(p_origin_partitions)
        ) AS partitions ORDER BY locked
    LOOP
        PERFORM tatarus_memory.lock_partition(part);
    END LOOP;

    IF p_valid_until <= floor(extract(epoch FROM clock_timestamp()) * 1000) OR
       NOT EXISTS (SELECT FROM tatarus_memory.entry
           WHERE address = p_source AND partition_address = p_source_partition
             AND key_id = p_source_key AND ciphertext = p_source_ciphertext
             AND promoted_from_entry IS NULL) OR
       NOT EXISTS (SELECT FROM unnest(p_origin_partitions, p_origin_entries) AS origin(partition_address, entry_address)
           WHERE origin.partition_address = p_source_partition
             AND origin.entry_address = p_source) OR
       EXISTS (SELECT FROM tatarus_memory.derived AS d
           WHERE d.partition_address = p_source_partition
             AND d.address = p_source
             AND NOT EXISTS (SELECT FROM unnest(p_origin_partitions, p_origin_entries) AS origin(partition_address, entry_address)
                 WHERE origin.partition_address = d.origin_partition
                   AND origin.entry_address = d.origin_address)) OR
       EXISTS (SELECT FROM tatarus_memory.tombstone AS t
           WHERE ((t.partition_address = p_source_partition
                   AND t.entry_address IN (p_source, '\x'::bytea))
               OR (t.partition_address = p_destination_partition
                   AND t.entry_address IN (p_destination, '\x'::bytea)))) OR
       -- Kept apart from the test above so that both can use the index.
       EXISTS (SELECT FROM unnest(p_origin_partitions, p_origin_entries) AS origin(partition_address, entry_address)
           JOIN tatarus_memory.tombstone AS t
             ON t.partition_address = origin.partition_address
            AND t.entry_address IN (origin.entry_address, '\x'::bytea)) THEN
        RETURN -1;
    END IF;

    INSERT INTO tatarus_memory.entry
        (address, partition_address, key_id, ciphertext, promoted_from_partition, promoted_from_entry)
    VALUES (p_destination, p_destination_partition, p_destination_key, p_destination_ciphertext,
            p_source_partition, p_source)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    IF inserted = 1 THEN
        INSERT INTO tatarus_memory.derived (address, partition_address, origin_partition, origin_address)
            SELECT p_destination, p_destination_partition, origin.partition_address, origin.entry_address
            FROM unnest(p_origin_partitions, p_origin_entries) AS origin(partition_address, entry_address)
            ON CONFLICT DO NOTHING;
    END IF;
    RETURN inserted;
END;
$$;

REVOKE ALL ON TABLE tatarus_memory.derived FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_memory.put_with_lineage(bytea, bytea, text, bytea, bytea[], bytea[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_memory.promote_with_lineage(text, text, bytea, bytea, text, bytea, bytea, bytea, text, bytea, bigint, bytea[], bytea[]) FROM PUBLIC;

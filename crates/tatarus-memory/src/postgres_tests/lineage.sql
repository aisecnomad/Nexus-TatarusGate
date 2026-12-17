-- Exercise the functions through the runtime grants, independent of Rust's
-- input checks. Roll back the synthetic ciphertext and all fixture locks.
BEGIN;
SET LOCAL ROLE tatarus_writer;
DO $$
DECLARE
    src bytea := sha256('source partition'::bytea);
    dst bytea := sha256('destination partition'::bytea);
    written bytea := sha256('written'::bytea);
    promoted bytea := sha256('promoted'::bytea);
    sealed bytea := sha256('sealed'::bytea);
    entries bytea[] := ARRAY(SELECT sha256(i::text::bytea) FROM generate_series(1,32) AS g(i));
    parts bytea[] := array_fill(src, ARRAY[32]);
    bad record;
BEGIN
    IF tatarus_memory.put(entries[1], src, 'test', sealed) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'missing promotion source';
    END IF;
    FOR bad IN SELECT * FROM (VALUES
        ('null destination', NULL, ARRAY[src], ARRAY[entries[1]]),
        ('null array', dst, NULL, ARRAY[entries[1]]),
        ('null origin partition', dst, ARRAY[NULL::bytea], ARRAY[entries[1]]),
        ('null origin entry', dst, ARRAY[src], ARRAY[NULL::bytea]),
        ('short address', dst, ARRAY[src], ARRAY['bad'::bytea]),
        ('empty', dst, ARRAY[]::bytea[], ARRAY[]::bytea[]),
        ('unequal counts', dst, ARRAY[src], entries),
        ('two dimensions', dst, ARRAY[[src]], ARRAY[[entries[1]]]),
        ('flattened overflow', dst, array_fill(src, ARRAY[1,33]), array_fill(entries[1], ARRAY[1,33])),
        ('too many origins', dst, array_append(parts, src), array_append(entries, entries[1]))
    ) AS cases(label, destination, partitions, addresses)
    LOOP
        BEGIN
            PERFORM tatarus_memory.put_with_lineage(
                written, bad.destination, 'test', sealed, bad.partitions, bad.addresses);
            RAISE EXCEPTION 'derived write accepted %', bad.label;
        EXCEPTION WHEN invalid_parameter_value THEN NULL;
        END;
        IF tatarus_memory.promote_with_lineage(
            'finance', 'test', src, entries[1], 'test', sealed,
            bad.destination, promoted, 'test', sealed, 9000000000000,
            bad.partitions, bad.addresses) IS DISTINCT FROM -1 THEN
            RAISE EXCEPTION 'promotion accepted %', bad.label;
        END IF;
    END LOOP;
    IF tatarus_memory.put_with_lineage(written, dst, 'test', sealed, parts, entries)
       IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'valid 32-origin write refused';
    END IF;
    IF tatarus_memory.promote_with_lineage(
        'finance', 'test', src, entries[1], 'test', sealed, dst, promoted, 'test', sealed,
        9000000000000, parts, entries) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'valid 32-origin promotion refused';
    END IF;
    IF (SELECT count(*) FROM tatarus_memory.derived WHERE address IN (written, promoted)) <> 64 THEN
        RAISE EXCEPTION 'lineage was not preserved at the limit';
    END IF;
END $$;
ROLLBACK;

-- Each tombstone check in the lineage functions refuses on its own: the
-- entry or promotion end, a single origin, and an origin's whole partition.
-- The fixture's superuser commits nothing; the writer runs the functions.
BEGIN;
INSERT INTO tatarus_memory.erasure (tenant, operation, subject, digest, retain_until)
    VALUES ('finance', 'lineage-checks', 'test', sha256('lineage-checks'::bytea), 9000000000000);
INSERT INTO tatarus_memory.entry (address, partition_address, key_id, ciphertext)
    VALUES (sha256('erased source'::bytea), sha256('checks home'::bytea), 'test', sha256('sealed'::bytea));
INSERT INTO tatarus_memory.tombstone (tenant, operation, partition_address, entry_address) VALUES
    ('finance', 'lineage-checks', sha256('checks home'::bytea), sha256('erased entry'::bytea)),
    ('finance', 'lineage-checks', sha256('checks home'::bytea), sha256('erased source'::bytea)),
    ('finance', 'lineage-checks', sha256('checks other'::bytea), sha256('erased destination'::bytea)),
    ('finance', 'lineage-checks', sha256('checks origins'::bytea), sha256('erased origin'::bytea)),
    ('finance', 'lineage-checks', sha256('checks erased partition'::bytea), '\x'::bytea);
SET LOCAL ROLE tatarus_writer;
DO $$
DECLARE
    home bytea := sha256('checks home'::bytea);
    other bytea := sha256('checks other'::bytea);
    origins bytea := sha256('checks origins'::bytea);
    erased_partition bytea := sha256('checks erased partition'::bytea);
    live_origin bytea := sha256('live origin'::bytea);
    source bytea := sha256('live source'::bytea);
    sealed bytea := sha256('sealed'::bytea);
    attempt record;
BEGIN
    IF tatarus_memory.put(source, home, 'test', sealed) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'missing promotion source';
    END IF;
    FOR attempt IN SELECT * FROM (VALUES
        ('the entry', sha256('erased entry'::bytea), origins, live_origin),
        ('an origin', sha256('derived 1'::bytea), origins, sha256('erased origin'::bytea)),
        ('an origin partition', sha256('derived 2'::bytea), erased_partition, live_origin)
    ) AS cases(label, address, origin_partition, origin_address)
    LOOP
        IF tatarus_memory.put_with_lineage(attempt.address, home, 'test', sealed,
               ARRAY[other, attempt.origin_partition], ARRAY[live_origin, attempt.origin_address])
           IS DISTINCT FROM -1 THEN
            RAISE EXCEPTION 'derived write accepted although % is erased', attempt.label;
        END IF;
    END LOOP;
    FOR attempt IN SELECT * FROM (VALUES
        ('the source', sha256('erased source'::bytea), sha256('promoted 1'::bytea), origins, live_origin),
        ('the destination', source, sha256('erased destination'::bytea), origins, live_origin),
        ('an origin', source, sha256('promoted 2'::bytea), origins, sha256('erased origin'::bytea)),
        ('an origin partition', source, sha256('promoted 3'::bytea), erased_partition, live_origin)
    ) AS cases(label, source, destination, origin_partition, origin_address)
    LOOP
        IF tatarus_memory.promote_with_lineage(
               'finance', 'test', home, attempt.source, 'test', sealed,
               other, attempt.destination, 'test', sealed, 9000000000000,
               ARRAY[home, other, attempt.origin_partition],
               ARRAY[attempt.source, live_origin, attempt.origin_address])
           IS DISTINCT FROM -1 THEN
            RAISE EXCEPTION 'promotion accepted although % is erased', attempt.label;
        END IF;
    END LOOP;
    -- The same calls with nothing erased succeed (with source included in
    -- promotion origins), so each refusal above came from its tombstone and
    -- not from some other check.
    IF tatarus_memory.put_with_lineage(sha256('derived 3'::bytea), home, 'test', sealed,
           ARRAY[other, origins], ARRAY[live_origin, live_origin]) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'derived write refused with nothing erased';
    END IF;
    IF tatarus_memory.promote_with_lineage(
           'finance', 'test', home, source, 'test', sealed,
           other, sha256('promoted 4'::bytea), 'test', sealed, 9000000000000,
           ARRAY[home, other, origins], ARRAY[source, live_origin, live_origin]) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'promotion refused with nothing erased';
    END IF;
    -- Omitting the source itself from promotion origins must fail closed (CP-M10).
    IF tatarus_memory.promote_with_lineage(
           'finance', 'test', home, source, 'test', sealed,
           other, sha256('promoted 5'::bytea), 'test', sealed, 9000000000000,
           ARRAY[other, origins], ARRAY[live_origin, live_origin]) IS DISTINCT FROM -1 THEN
        RAISE EXCEPTION 'promotion accepted without source in origin list';
    END IF;
    -- Omitting an existing derived origin of a derived source must fail closed (CP-M10).
    IF tatarus_memory.promote_with_lineage(
           'finance', 'test', home, sha256('derived 3'::bytea), 'test', sealed,
           other, sha256('promoted 6'::bytea), 'test', sealed, 9000000000000,
           ARRAY[home], ARRAY[sha256('derived 3'::bytea)]) IS DISTINCT FROM -1 THEN
        RAISE EXCEPTION 'promotion accepted without existing derived origin';
    END IF;
    -- Legacy promote without lineage must refuse a derived source so callers
    -- cannot strip derived lineage via the 11-argument function.
    IF tatarus_memory.promote(
           'finance', 'test', home, sha256('derived 3'::bytea), 'test', sealed,
           other, sha256('promoted legacy'::bytea), 'test', sealed, 9000000000000) IS DISTINCT FROM -1 THEN
        RAISE EXCEPTION 'legacy promote accepted a derived source';
    END IF;
    -- Transitive lineage stripping in put_with_lineage must fail closed for both
    -- derived origins and promoted origins, and succeed once full lineage is supplied.
    IF tatarus_memory.put_with_lineage(sha256('derived 4'::bytea), home, 'test', sealed,
           ARRAY[home], ARRAY[sha256('derived 3'::bytea)]) IS DISTINCT FROM -1 THEN
        RAISE EXCEPTION 'derived write accepted while omitting transitive derived origin';
    END IF;
    IF tatarus_memory.put_with_lineage(sha256('derived 4'::bytea), home, 'test', sealed,
           ARRAY[home, other, origins],
           ARRAY[sha256('derived 3'::bytea), live_origin, live_origin]) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'derived write refused when transitive derived origins were included';
    END IF;
    IF tatarus_memory.put_with_lineage(sha256('derived 5'::bytea), home, 'test', sealed,
           ARRAY[other], ARRAY[sha256('promoted 4'::bytea)]) IS DISTINCT FROM -1 THEN
        RAISE EXCEPTION 'derived write accepted while omitting transitive promoted origin';
    END IF;
    IF tatarus_memory.put_with_lineage(sha256('derived 5'::bytea), home, 'test', sealed,
           ARRAY[other, home, origins],
           ARRAY[sha256('promoted 4'::bytea), source, live_origin]) IS DISTINCT FROM -1 THEN
        RAISE EXCEPTION 'derived write accepted while omitting transitive origin of promoted entry';
    END IF;
    IF tatarus_memory.put_with_lineage(sha256('derived 5'::bytea), home, 'test', sealed,
           ARRAY[other, home, other, origins],
           ARRAY[sha256('promoted 4'::bytea), source, live_origin, live_origin]) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'derived write refused when full transitive promoted lineage was included';
    END IF;
    -- Only the legacy promotion path records a source without derived rows.
    -- Exercise its promoted_from_* check independently of the derived table.
    IF tatarus_memory.promote(
           'finance', 'test', home, source, 'test', sealed,
           other, sha256('legacy copy'::bytea), 'test', sealed, 9000000000000) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'legacy promotion refused a plain source';
    END IF;
    IF EXISTS (SELECT FROM tatarus_memory.derived WHERE address = sha256('legacy copy'::bytea)) THEN
        RAISE EXCEPTION 'legacy fixture unexpectedly has derived rows';
    END IF;
    IF tatarus_memory.put_with_lineage(sha256('derived from legacy'::bytea), home, 'test', sealed,
           ARRAY[other], ARRAY[sha256('legacy copy'::bytea)]) IS DISTINCT FROM -1 THEN
        RAISE EXCEPTION 'derived write omitted a legacy promotion source';
    END IF;
    IF tatarus_memory.put_with_lineage(sha256('derived from legacy'::bytea), home, 'test', sealed,
           ARRAY[other, home], ARRAY[sha256('legacy copy'::bytea), source]) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'derived write refused complete legacy promotion lineage';
    END IF;
END $$;
ROLLBACK;

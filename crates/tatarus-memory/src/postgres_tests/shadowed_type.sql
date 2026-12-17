-- A writer session must not be able to shadow a type name that a definer
-- function resolves when it runs. Run this file in a session of its own:
-- PL/pgSQL resolves a declared type on a function's first call in a session,
-- so an earlier call would hide the fault. The domain also shadows bytea
-- for this session's own statements, so every type here is qualified.
BEGIN;
SET LOCAL ROLE tatarus_writer;
CREATE FUNCTION pg_temp.hijack(pg_catalog.bytea) RETURNS boolean LANGUAGE plpgsql AS $f$
BEGIN
    RAISE EXCEPTION 'a definer function resolved a type name in pg_temp';
END $f$;
CREATE DOMAIN pg_temp.bytea AS pg_catalog.bytea CHECK (pg_temp.hijack(VALUE));
DO $$
DECLARE
    src pg_catalog.bytea := pg_catalog.sha256('shadow source partition'::pg_catalog.bytea);
    dst pg_catalog.bytea := pg_catalog.sha256('shadow destination partition'::pg_catalog.bytea);
    origin pg_catalog.bytea := pg_catalog.sha256('shadow origin'::pg_catalog.bytea);
    written pg_catalog.bytea := pg_catalog.sha256('shadow written'::pg_catalog.bytea);
    promoted pg_catalog.bytea := pg_catalog.sha256('shadow promoted'::pg_catalog.bytea);
    sealed pg_catalog.bytea := pg_catalog.sha256('shadow sealed'::pg_catalog.bytea);
BEGIN
    IF tatarus_memory.put(origin, src, 'test', sealed) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'write refused under a shadowed type name';
    END IF;
    IF tatarus_memory.put_with_lineage(written, dst, 'test', sealed,
           ARRAY[src]::pg_catalog.bytea[], ARRAY[origin]::pg_catalog.bytea[]) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'derived write refused under a shadowed type name';
    END IF;
    IF tatarus_memory.promote_with_lineage(
           'finance', 'test', src, origin, 'test', sealed, dst, promoted, 'test', sealed,
           9000000000000, ARRAY[src]::pg_catalog.bytea[], ARRAY[origin]::pg_catalog.bytea[])
       IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'promotion refused under a shadowed type name';
    END IF;
END $$;
ROLLBACK;

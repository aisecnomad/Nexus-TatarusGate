-- Run as the disposable fixture administrator after the review migration.
-- Exercise the installed policies using separate logins with identical grants.
BEGIN;
CREATE ROLE "Watch.Registrar" LOGIN;
CREATE ROLE "WatchWriter" LOGIN;
CREATE ROLE watchwriter LOGIN;
CREATE ROLE "WatchReader" LOGIN;
GRANT USAGE ON SCHEMA tatarus_watch TO "Watch.Registrar", "WatchWriter", watchwriter, "WatchReader";
GRANT EXECUTE ON FUNCTION tatarus_watch.publish_review(text,text,bigint,bytea,text,text,bigint,bigint)
    TO "Watch.Registrar";
GRANT EXECUTE ON FUNCTION tatarus_watch.review_allows(text,text,boolean,bytea)
    TO "WatchWriter", watchwriter, "WatchReader";
GRANT INSERT ON tatarus_watch.event TO "WatchWriter", watchwriter;
GRANT SELECT ON tatarus_watch.event TO "WatchReader";

SET LOCAL SESSION AUTHORIZATION "Watch.Registrar";
DO $$
DECLARE
    started bigint := floor(extract(epoch FROM clock_timestamp()) * 1000);
BEGIN
    BEGIN
        PERFORM tatarus_watch.publish_review('check','gb',1,decode(repeat('ab',32),'hex'),
            'Watch.Registrar','WatchReader',started,started+60000);
        RAISE EXCEPTION 'registrar approved its own access';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM <> 'watch review refused' THEN RAISE; END IF;
    END;
    PERFORM tatarus_watch.publish_review('check','gb',1,decode(repeat('ab',32),'hex'),
        'WatchWriter','WatchReader',started,started+60000);
END $$;
SET LOCAL SESSION AUTHORIZATION postgres;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM tatarus_watch.review_history h
                   JOIN pg_roles r ON r.oid = h.registrar
                   WHERE h.tenant = 'check' AND r.rolname = 'Watch.Registrar')
    THEN RAISE EXCEPTION 'incorrect registrar'; END IF;
END $$;

SELECT set_config('tatarus.watch_review',repeat('ab',32),true);
SET LOCAL SESSION AUTHORIZATION watchwriter;
DO $$
BEGIN
    BEGIN
        INSERT INTO tatarus_watch.event VALUES ('check','gb',decode(repeat('01',32),'hex'),
            'one',decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'));
        RAISE EXCEPTION 'unreviewed login inserted an event';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END $$;
SET LOCAL SESSION AUTHORIZATION postgres;
SET LOCAL SESSION AUTHORIZATION "WatchWriter";
INSERT INTO tatarus_watch.event VALUES ('check','gb',decode(repeat('04',32),'hex'),
    'one',decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'));
SET LOCAL SESSION AUTHORIZATION postgres;
SET LOCAL SESSION AUTHORIZATION "WatchReader";
DO $$
BEGIN
    IF (SELECT count(*) FROM tatarus_watch.event WHERE tenant='check') <> 1
    THEN RAISE EXCEPTION 'expected only the reviewed write'; END IF;
END $$;
SET LOCAL SESSION AUTHORIZATION postgres;
ROLLBACK;

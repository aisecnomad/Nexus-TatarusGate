-- Apply once in a single transaction as the migration owner, with the old
-- hold service drained. A pre-existing grant must never permit a lone lift.
DROP FUNCTION tatarus_memory.set_legal_hold(text, text, boolean);
ALTER TABLE tatarus_memory.legal_hold
    ADD COLUMN case_id uuid NOT NULL DEFAULT gen_random_uuid(),
    DROP CONSTRAINT legal_hold_pkey;
ALTER TABLE tatarus_memory.legal_hold
    ADD PRIMARY KEY (tenant, case_id),
    ALTER COLUMN case_id DROP DEFAULT;
CREATE INDEX legal_hold_active ON tatarus_memory.legal_hold (tenant, subject) WHERE active;

-- A roster entry is a single, immutable enrolment. Remove it to revoke.
-- A re-enrolment receives a new grant ID even if the login OID is unchanged.
CREATE TABLE tatarus_memory.hold_reviewer (
    tenant text NOT NULL,
    login oid NOT NULL,
    person text COLLATE "C" NOT NULL CHECK (person ~ '^[a-zA-Z0-9:._-]{1,128}$'),
    grant_id uuid NOT NULL UNIQUE,
    valid_from timestamptz NOT NULL,
    valid_until timestamptz NOT NULL CHECK (valid_until > valid_from),
    PRIMARY KEY (tenant, login)
);

-- Defaults can be overridden on INSERT. Only the database may issue a grant.
-- Moving a login or changing its person requires revocation and re-enrolment.
CREATE FUNCTION tatarus_memory.issue_reviewer_grant() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP <> 'INSERT' OR NEW.grant_id IS NOT NULL OR NEW.valid_from IS NOT NULL THEN
        RAISE EXCEPTION 'reviewer grant is database managed' USING ERRCODE = '22023';
    END IF;
    NEW.grant_id := gen_random_uuid();
    NEW.valid_from := clock_timestamp();
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION tatarus_memory.issue_reviewer_grant() FROM PUBLIC;
CREATE TRIGGER issue_reviewer_grant
    BEFORE INSERT OR UPDATE OF tenant, login, person, grant_id
    ON tatarus_memory.hold_reviewer
    FOR EACH ROW EXECUTE FUNCTION tatarus_memory.issue_reviewer_grant();

CREATE TABLE tatarus_memory.hold_receipt (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant text NOT NULL,
    case_id uuid NOT NULL,
    event text NOT NULL CHECK (event IN ('migrated_active', 'migrated_closed', 'placed', 'pending', 'lifted')),
    person text COLLATE "C",
    grant_id uuid,
    login oid,
    recorded_at timestamptz NOT NULL,
    FOREIGN KEY (tenant, case_id) REFERENCES tatarus_memory.legal_hold (tenant, case_id),
    CHECK ((event IN ('migrated_active', 'migrated_closed')
            AND person IS NULL AND grant_id IS NULL AND login IS NULL)
        OR (event IN ('placed', 'pending', 'lifted')
            AND person IS NOT NULL AND grant_id IS NOT NULL AND login IS NOT NULL))
);
CREATE INDEX hold_pending ON tatarus_memory.hold_receipt (tenant, case_id, recorded_at)
    WHERE event = 'pending';
INSERT INTO tatarus_memory.hold_receipt (tenant, case_id, event, recorded_at)
    SELECT tenant, case_id, CASE WHEN active THEN 'migrated_active' ELSE 'migrated_closed' END,
        clock_timestamp() FROM tatarus_memory.legal_hold;

-- Resolve the authenticated login, even when called through SET ROLE or a
-- definer function. The directory, never a function argument, binds a person.
CREATE FUNCTION tatarus_memory.set_legal_hold(
    p_tenant text, p_subject text, p_case uuid, p_active boolean
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    actor tatarus_memory.hold_reviewer%ROWTYPE;
    existing tatarus_memory.legal_hold%ROWTYPE;
    decision text;
    checked_at timestamptz;
    prior_same_person boolean;
    prior_until timestamptz;
    locked_at timestamptz;
BEGIN
    IF p_tenant IS NULL OR p_tenant COLLATE "C" !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
        OR p_subject IS NULL OR p_subject COLLATE "C" !~ '^usr_[0-9a-f]{16}$'
        OR p_case IS NULL OR p_active IS NULL
        OR current_setting('transaction_isolation') <> 'read committed'
        OR current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'hold request refused' USING ERRCODE = '22023';
    END IF;

    SELECT r.* INTO actor FROM tatarus_memory.hold_reviewer AS r
        JOIN pg_roles AS a ON a.oid = r.login
        WHERE r.tenant = p_tenant AND a.rolname = session_user AND a.rolcanlogin
        AND has_function_privilege(a.oid, 'tatarus_memory.set_legal_hold(text,text,uuid,boolean)', 'EXECUTE')
        FOR SHARE OF r;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'hold reviewer unavailable' USING ERRCODE = '42501';
    END IF;

    PERFORM tatarus_memory.lock_subject(p_tenant, p_subject);
    SELECT * INTO existing FROM tatarus_memory.legal_hold
        WHERE tenant = p_tenant AND case_id = p_case FOR UPDATE;
    checked_at := clock_timestamp();
    IF checked_at < actor.valid_from OR checked_at >= actor.valid_until THEN
        RAISE EXCEPTION 'hold reviewer unavailable' USING ERRCODE = '42501';
    END IF;
    IF existing.subject IS DISTINCT FROM p_subject AND existing.case_id IS NOT NULL THEN
        RAISE EXCEPTION 'hold scope mismatch' USING ERRCODE = '22023';
    END IF;

    IF p_active THEN
        IF existing.active THEN RETURN 'placed'; END IF;
        IF existing.case_id IS NOT NULL THEN
            RAISE EXCEPTION 'hold case already closed' USING ERRCODE = '22023';
        END IF;
        INSERT INTO tatarus_memory.legal_hold (tenant, subject, case_id, active)
            VALUES (p_tenant, p_subject, p_case, true);
        decision := 'placed';
    ELSE
        IF existing.case_id IS NULL THEN
            RAISE EXCEPTION 'hold case unavailable' USING ERRCODE = '22023';
        END IF;
        IF NOT existing.active THEN RETURN 'lifted'; END IF;

        -- Only an unexpired vote by a still-authorized person can count.
        -- The subject lock serializes concurrent votes with erasure.
        -- Fold ASCII case only for quorum (TG-AUD-098). A receipt must still
        -- match the exact directory entry. Prefer a different person first.
        SELECT lower(v.person COLLATE "C") = lower(actor.person COLLATE "C") AS same_person,
               LEAST(r.valid_until, v.recorded_at + interval '5 minutes')
            INTO prior_same_person, prior_until
            FROM tatarus_memory.hold_receipt AS v
            JOIN tatarus_memory.hold_reviewer AS r
                ON r.tenant = v.tenant AND r.login = v.login
                AND r.grant_id = v.grant_id AND r.person = v.person
            JOIN pg_roles AS a ON a.oid = r.login
            WHERE v.tenant = p_tenant AND v.case_id = p_case AND v.event = 'pending'
                AND a.rolcanlogin AND has_schema_privilege(a.oid, 'tatarus_memory', 'USAGE')
                AND has_function_privilege(a.oid, 'tatarus_memory.set_legal_hold(text,text,uuid,boolean)', 'EXECUTE')
                AND r.valid_from <= v.recorded_at AND checked_at < r.valid_until
                AND v.recorded_at <= checked_at AND v.recorded_at > checked_at - interval '5 minutes'
            ORDER BY same_person ASC, v.sequence DESC LIMIT 1 FOR SHARE OF r;
        -- A directory transaction may have held the prior enrolment lock.
        -- Neither person nor the vote may expire while we wait for it.
        locked_at := clock_timestamp();
        IF locked_at < checked_at OR locked_at >= actor.valid_until THEN
            RAISE EXCEPTION 'hold reviewer unavailable' USING ERRCODE = '42501';
        END IF;
        checked_at := locked_at;
        IF prior_same_person IS NULL OR checked_at >= prior_until THEN
            decision := 'pending';
        ELSIF prior_same_person THEN
            RETURN 'pending';
        ELSE
            UPDATE tatarus_memory.legal_hold SET active = false
                WHERE tenant = p_tenant AND case_id = p_case;
            decision := 'lifted';
        END IF;
    END IF;
    INSERT INTO tatarus_memory.hold_receipt (tenant, case_id, event, person, grant_id, login, recorded_at)
        VALUES (p_tenant, p_case, decision, actor.person, actor.grant_id, actor.login, checked_at);
    RETURN decision;
END;
$$;

REVOKE ALL ON tatarus_memory.hold_reviewer, tatarus_memory.hold_receipt FROM PUBLIC;
REVOKE ALL ON FUNCTION tatarus_memory.set_legal_hold(text, text, uuid, boolean) FROM PUBLIC;

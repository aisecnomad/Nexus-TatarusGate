-- Install once after replay.sql, under the migration owner. The processing
-- server writer role gets EXECUTE only. This history has no automatic expiry.
BEGIN;
CREATE TABLE tatarus_proof.grant_debit (
    grant_key bytea NOT NULL CHECK (octet_length(grant_key) = 32),
    operation_key bytea NOT NULL CHECK (octet_length(operation_key) = 32),
    clause_idx integer NOT NULL CHECK (clause_idx >= 0),
    debited_ms bigint NOT NULL CHECK (debited_ms > 0),
    amount numeric(20,0) NOT NULL CHECK (amount BETWEEN 0 AND 18446744073709551615),
    PRIMARY KEY (grant_key, operation_key, clause_idx)
);
REVOKE ALL ON tatarus_proof.grant_debit FROM PUBLIC;
CREATE INDEX grant_debit_window
    ON tatarus_proof.grant_debit (grant_key, clause_idx, debited_ms);

CREATE FUNCTION tatarus_proof.assert_grant_debit_durability()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_setting('fsync') <> 'on'
       OR current_setting('synchronous_commit') <> 'remote_apply'
       OR btrim(current_setting('synchronous_standby_names'), E' \t\r\n') = '' THEN
        RAISE EXCEPTION 'durable grant debit unavailable' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION tatarus_proof.assert_grant_debit_durability() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER enforce_grant_debit_durability
    AFTER INSERT OR UPDATE ON tatarus_proof.grant_debit
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION tatarus_proof.assert_grant_debit_durability();

CREATE FUNCTION tatarus_proof.debit_grant(
    grant_digest bytea,
    op_digest bytea,
    clause_ids integer[],
    amounts numeric[],
    caps numeric[],
    windows_ms bigint[]
) RETURNS text LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    now_ms bigint;
    n integer;
    i integer;
    prior_sum numeric;
    cutoff bigint;
BEGIN
    -- The SELECTs following the lock wait must see commits by earlier writers.
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('synchronous_commit') <> 'remote_apply'
       OR btrim(current_setting('synchronous_standby_names'), E' \t\r\n') = ''
       OR current_setting('fsync') <> 'on' THEN
        RAISE EXCEPTION 'unsupported grant debit session' USING ERRCODE = '55000';
    END IF;

    n := array_length(clause_ids, 1);
    IF octet_length(grant_digest) <> 32
       OR octet_length(op_digest) <> 32
       OR n IS NULL OR n < 1 OR n > 64
       OR array_length(amounts, 1) <> n
       OR array_length(caps, 1) <> n
       OR array_length(windows_ms, 1) <> n THEN
        RAISE EXCEPTION 'invalid grant debit request' USING ERRCODE = '22023';
    END IF;

    -- Reject duplicate clause indices and out-of-range values before locking.
    IF (SELECT count(DISTINCT c) FROM unnest(clause_ids) AS c) <> n THEN
        RAISE EXCEPTION 'duplicate grant clause' USING ERRCODE = '22023';
    END IF;
    FOR i IN 1..n LOOP
        IF clause_ids[i] IS NULL OR clause_ids[i] < 0
           OR amounts[i] IS NULL OR caps[i] IS NULL OR windows_ms[i] IS NULL
           OR amounts[i] NOT BETWEEN 0 AND 18446744073709551615
           OR caps[i] NOT BETWEEN 0 AND 18446744073709551615
           OR scale(amounts[i]) <> 0 OR scale(caps[i]) <> 0
           OR windows_ms[i] <= 0 THEN
            RAISE EXCEPTION 'invalid grant clause charge' USING ERRCODE = '22023';
        END IF;
    END LOOP;

    -- Serialize debits per grant digest (distinct namespace from cumulative.sql).
    PERFORM pg_advisory_xact_lock(3703, hashtext(encode(grant_digest, 'hex')));
    now_ms := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;

    -- One operation can debit a grant at most once.
    IF EXISTS (
        SELECT 1 FROM tatarus_proof.grant_debit
        WHERE grant_key = grant_digest AND operation_key = op_digest
    ) THEN
        RETURN 'duplicate';
    END IF;

    -- Check ALL clauses atomically before writing ANY debit row.
    FOR i IN 1..n LOOP
        cutoff := now_ms - windows_ms[i];
        SELECT COALESCE(sum(amount), 0) INTO prior_sum
        FROM tatarus_proof.grant_debit
        WHERE grant_key = grant_digest
          AND clause_idx = clause_ids[i]
          AND debited_ms > cutoff;
        IF prior_sum + amounts[i] > caps[i] THEN
            RETURN 'over_limit';
        END IF;
    END LOOP;

    -- Persist every clause debit in the same transaction.
    FOR i IN 1..n LOOP
        INSERT INTO tatarus_proof.grant_debit
            (grant_key, operation_key, clause_idx, debited_ms, amount)
        VALUES
            (grant_digest, op_digest, clause_ids[i], now_ms, amounts[i]);
    END LOOP;
    RETURN 'debited';
END
$$;
REVOKE ALL ON FUNCTION tatarus_proof.debit_grant(bytea,bytea,integer[],numeric[],numeric[],bigint[]) FROM PUBLIC;
COMMIT;

CREATE SCHEMA tatarus_watch;
REVOKE ALL ON SCHEMA tatarus_watch FROM PUBLIC;

CREATE TABLE tatarus_watch.event (
    tenant text NOT NULL,
    jurisdiction text NOT NULL,
    address bytea NOT NULL CHECK (octet_length(address) = 32),
    period text NOT NULL,
    subject_index bytea NOT NULL CHECK (octet_length(subject_index) = 32),
    sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 28 AND 2048),
    PRIMARY KEY (tenant, jurisdiction, address)
);
CREATE INDEX watch_event_lookup
    ON tatarus_watch.event (tenant, jurisdiction, period, subject_index, address);

CREATE TABLE tatarus_watch.access_ledger (
    tenant text NOT NULL,
    jurisdiction text NOT NULL,
    request_id text NOT NULL,
    key_id text NOT NULL,
    sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 28 AND 3072),
    PRIMARY KEY (tenant, jurisdiction, request_id)
);

REVOKE ALL ON ALL TABLES IN SCHEMA tatarus_watch FROM PUBLIC;

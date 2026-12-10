CREATE SCHEMA tatarus_discovery;
REVOKE ALL ON SCHEMA tatarus_discovery FROM PUBLIC;

CREATE TABLE tatarus_discovery.scope (
    tenant text NOT NULL CHECK (char_length(tenant) BETWEEN 1 AND 63),
    scope text NOT NULL CHECK (char_length(scope) BETWEEN 1 AND 64),
    scanner text NOT NULL CHECK (char_length(scanner) BETWEEN 1 AND 2048),
    generation bigint NOT NULL CHECK (generation > 0),
    backend_count bigint NOT NULL CHECK (backend_count >= 0),
    mode text NOT NULL DEFAULT 'audit' CHECK (mode IN ('audit', 'enforce')),
    last_sequence bigint NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    last_seen bigint,
    frozen boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant, scope),
    CHECK ((last_sequence = 0) = (last_seen IS NULL))
);

CREATE TABLE tatarus_discovery.hold (
    tenant text NOT NULL,
    scope text NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    identity text NOT NULL CHECK (char_length(identity) BETWEEN 1 AND 2048),
    issued_at bigint NOT NULL,
    expires_at bigint NOT NULL CHECK (expires_at > issued_at),
    PRIMARY KEY (tenant, scope, sequence, identity),
    FOREIGN KEY (tenant, scope) REFERENCES tatarus_discovery.scope (tenant, scope)
);

CREATE INDEX discovery_hold_by_expiry ON tatarus_discovery.hold (tenant, scope, expires_at);

REVOKE ALL ON ALL TABLES IN SCHEMA tatarus_discovery FROM PUBLIC;

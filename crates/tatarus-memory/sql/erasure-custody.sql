-- Additive migration after promotion.sql. Retain with the erasure journal.
CREATE TABLE tatarus_memory.retirement (
    tenant text NOT NULL,
    operation text NOT NULL,
    partition_address bytea NOT NULL CHECK (octet_length(partition_address) = 32),
    statement bytea NOT NULL CHECK (octet_length(statement) BETWEEN 1 AND 512),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    PRIMARY KEY (tenant, operation, partition_address),
    FOREIGN KEY (tenant, operation) REFERENCES tatarus_memory.erasure (tenant, operation)
);

REVOKE ALL ON TABLE tatarus_memory.retirement FROM PUBLIC;

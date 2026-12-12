CREATE SCHEMA tatarus_memory;
REVOKE ALL ON SCHEMA tatarus_memory FROM PUBLIC;

CREATE TABLE tatarus_memory.entry (
    address bytea PRIMARY KEY CHECK (octet_length(address) = 32),
    partition_address bytea NOT NULL CHECK (octet_length(partition_address) = 32),
    key_id text NOT NULL CHECK (char_length(key_id) BETWEEN 1 AND 128),
    ciphertext bytea CHECK (octet_length(ciphertext) BETWEEN 28 AND 212992)
);

CREATE INDEX memory_by_partition ON tatarus_memory.entry (partition_address);

REVOKE ALL ON TABLE tatarus_memory.entry FROM PUBLIC;

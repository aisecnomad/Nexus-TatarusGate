ALTER TABLE tatarus_discovery.scope
    ADD COLUMN IF NOT EXISTS complete_generation bigint
    CHECK (complete_generation > 0 AND complete_generation <= generation);

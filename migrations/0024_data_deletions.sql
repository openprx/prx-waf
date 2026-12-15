-- C04: a ledger of every deletion of event data, by the retention sweep or
-- by request (erasure by client address or time range). See
-- docs/audit-export.md.
--
-- The ledger proves what was deleted without keeping what was deleted: a
-- client address selector is stored only as its SHA-256, so the record of
-- an erasure does not itself retain the address that was erased.
-- `remaining_rows` is the count of rows that still matched the selector
-- after the delete; 0 is a verified deletion.
CREATE TABLE IF NOT EXISTS data_deletions (
    id                BIGSERIAL    PRIMARY KEY,
    reason            VARCHAR(16)  NOT NULL,
    table_name        VARCHAR(64)  NOT NULL,
    host_codes        TEXT[],
    client_ip_sha256  CHAR(64),
    time_from         TIMESTAMPTZ,
    time_to           TIMESTAMPTZ,
    deleted_rows      BIGINT       NOT NULL,
    remaining_rows    BIGINT       NOT NULL,
    requested_by      VARCHAR(255),
    approval_id       UUID,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT data_deletions_reason_domain CHECK (reason IN ('retention', 'request')),
    CONSTRAINT data_deletions_counts_non_negative CHECK (deleted_rows >= 0 AND remaining_rows >= 0)
);

CREATE INDEX IF NOT EXISTS idx_data_deletions_created_at ON data_deletions (created_at DESC);

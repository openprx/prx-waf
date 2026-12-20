-- Canonical route uniqueness, migration conflict ledger, deterministic
-- custom-rule sort order, and custom-rule revision history.

ALTER TABLE hosts
    ADD COLUMN IF NOT EXISTS normalized_host VARCHAR(253),
    ADD COLUMN IF NOT EXISTS conflict_group_id UUID;

UPDATE hosts
SET normalized_host = LOWER(RTRIM(TRIM(host), '.'))
WHERE normalized_host IS NULL OR normalized_host = '';

ALTER TABLE hosts
    ALTER COLUMN normalized_host SET DEFAULT '',
    ALTER COLUMN normalized_host SET NOT NULL;

CREATE OR REPLACE FUNCTION prx_waf_fill_hosts_normalized_host()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.normalized_host IS NULL OR NEW.normalized_host = '' THEN
        NEW.normalized_host := LOWER(RTRIM(TRIM(NEW.host), '.'));
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_hosts_fill_normalized_host ON hosts;
CREATE TRIGGER trg_hosts_fill_normalized_host
    BEFORE INSERT OR UPDATE OF host, normalized_host ON hosts
    FOR EACH ROW
    EXECUTE FUNCTION prx_waf_fill_hosts_normalized_host();

CREATE TABLE IF NOT EXISTS route_migration_conflicts (
    id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    conflict_key      VARCHAR(300) NOT NULL,
    normalized_host   VARCHAR(253) NOT NULL,
    port              INTEGER      NOT NULL,
    host_ids          UUID[]       NOT NULL,
    host_codes        TEXT[]       NOT NULL,
    resolution_status VARCHAR(24)  NOT NULL DEFAULT 'unresolved',
    chosen_host_id    UUID,
    resolved_by       VARCHAR(128),
    resolved_at       TIMESTAMPTZ,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT route_migration_conflicts_status_domain CHECK (
        resolution_status IN ('unresolved', 'resolved')
    )
);

CREATE INDEX IF NOT EXISTS idx_route_migration_conflicts_status
    ON route_migration_conflicts (resolution_status, created_at DESC);

-- Detect any pre-existing duplicate (normalized_host, port) rows without
-- silently dropping any row. All rows in a duplicate group are linked to
-- their conflict record so the unique index enforces uniqueness for all
-- non-conflicting and newly inserted rows while preserving legacy data for
-- explicit operator resolution.
DO $$
DECLARE
    dup RECORD;
    cid UUID;
BEGIN
    FOR dup IN
        SELECT normalized_host, port,
               ARRAY_AGG(id ORDER BY created_at ASC, id ASC) AS ids,
               ARRAY_AGG(code ORDER BY created_at ASC, id ASC) AS codes
        FROM hosts
        WHERE conflict_group_id IS NULL
        GROUP BY normalized_host, port
        HAVING COUNT(*) > 1
    LOOP
        INSERT INTO route_migration_conflicts (
            conflict_key, normalized_host, port, host_ids, host_codes, resolution_status
        )
        VALUES (
            dup.normalized_host || ':' || dup.port::TEXT,
            dup.normalized_host,
            dup.port,
            dup.ids,
            dup.codes,
            'unresolved'
        )
        RETURNING id INTO cid;

        UPDATE hosts
        SET conflict_group_id = cid
        WHERE id = ANY(dup.ids);
    END LOOP;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_hosts_normalized_host_port_unique
    ON hosts (normalized_host, port)
    WHERE conflict_group_id IS NULL;

-- Persistent deterministic sort order for equal-priority custom rules.
ALTER TABLE custom_rules
    ADD COLUMN IF NOT EXISTS sort_order BIGINT;

WITH ranked AS (
    SELECT id,
           ROW_NUMBER() OVER (
               PARTITION BY host_code, priority
               ORDER BY created_at ASC, id ASC
           ) * 1000 AS ord
    FROM custom_rules
    WHERE sort_order IS NULL
)
UPDATE custom_rules cr
SET sort_order = ranked.ord
FROM ranked
WHERE cr.id = ranked.id;

ALTER TABLE custom_rules
    ALTER COLUMN sort_order SET DEFAULT 0,
    ALTER COLUMN sort_order SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_custom_rules_eval_order
    ON custom_rules (host_code, priority ASC, sort_order ASC, id ASC);

-- Per-rule revision history for one-click rollback and diffing.
CREATE TABLE IF NOT EXISTS custom_rule_revisions (
    id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id       UUID         NOT NULL,
    host_code     VARCHAR(32)  NOT NULL,
    version       BIGINT       NOT NULL,
    snapshot      JSONB        NOT NULL,
    changed_by    VARCHAR(128),
    change_reason TEXT,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (rule_id, version)
);

CREATE INDEX IF NOT EXISTS idx_custom_rule_revisions_rule
    ON custom_rule_revisions (rule_id, version DESC);

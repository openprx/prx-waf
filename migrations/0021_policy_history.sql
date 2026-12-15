-- B03: the earlier generations of cluster policy a rollback restores
-- (POST /api/cluster/policy/{kind}/rollback), kept in the database so they
-- survive a restart of the Main and a failover to another Main that shares
-- this database. Only the kinds a rollback restores are kept (custom_rules,
-- rule_overrides), at most eight per kind; the oldest row of a kind is
-- deleted when a ninth is written.
CREATE TABLE IF NOT EXISTS policy_history (
    id          BIGSERIAL PRIMARY KEY,
    kind        TEXT        NOT NULL,
    generation  BIGINT      NOT NULL,
    rules       JSONB       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_policy_history_kind ON policy_history (kind, id);

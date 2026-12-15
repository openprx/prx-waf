-- B08: the highest cluster policy generation issued per kind by any Main that
-- uses this database. A Main that restarts, or a node sharing this database
-- that is elected Main, continues past it at once, so what it publishes is
-- newer than every generation a worker may still hold even before any worker
-- has reported to it. Values only ever rise.
CREATE TABLE IF NOT EXISTS policy_generations (
    kind        TEXT        PRIMARY KEY,
    generation  BIGINT      NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

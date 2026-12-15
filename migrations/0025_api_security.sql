-- C02: OpenAPI import, schema policy per site and endpoint inventory.
--
-- 1. Every imported OpenAPI document, numbered per site. The document is
--    kept as imported; the engine compiles it again on load. unsupported
--    lists what the validator does not enforce, with JSON pointers.
CREATE TABLE IF NOT EXISTS api_specs (
    id            BIGSERIAL PRIMARY KEY,
    host_code     TEXT NOT NULL,
    version       INTEGER NOT NULL,
    title         TEXT NOT NULL DEFAULT '',
    api_version   TEXT NOT NULL DEFAULT '',
    openapi       TEXT NOT NULL,
    source_format TEXT NOT NULL,
    base_path     TEXT,
    raw           TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    operations    INTEGER NOT NULL,
    unsupported   JSONB NOT NULL DEFAULT '[]'::jsonb,
    note          TEXT NOT NULL DEFAULT '',
    created_by    TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT api_specs_site_version_unique UNIQUE (host_code, version),
    CONSTRAINT api_specs_format_domain CHECK (source_format IN ('json', 'yaml')),
    CONSTRAINT api_specs_note_length CHECK (char_length(note) <= 1000)
);

CREATE INDEX IF NOT EXISTS idx_api_specs_host ON api_specs (host_code, id DESC);

-- 2. A site's API policy, one row per version. The newest row of a site is
--    in force. parent_id is the version a change was made from (0 for the
--    first); the UNIQUE constraint turns two concurrent changes made from
--    the same version into one success and one conflict.
CREATE TABLE IF NOT EXISTS api_policy_versions (
    id             BIGSERIAL PRIMARY KEY,
    host_code      TEXT NOT NULL,
    parent_id      BIGINT NOT NULL,
    spec_id        BIGINT REFERENCES api_specs (id) ON DELETE RESTRICT,
    policy         JSONB NOT NULL,
    action         TEXT NOT NULL,
    reason         TEXT NOT NULL DEFAULT '',
    created_by     TEXT NOT NULL,
    rolled_back_to BIGINT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT api_policy_versions_parent_unique UNIQUE (host_code, parent_id),
    CONSTRAINT api_policy_versions_action_domain
        CHECK (action IN ('create', 'import', 'activate', 'modes', 'enforce', 'rollback', 'suggestion')),
    CONSTRAINT api_policy_versions_policy_is_object CHECK (jsonb_typeof(policy) = 'object'),
    CONSTRAINT api_policy_versions_reason_length CHECK (char_length(reason) <= 1000),
    CONSTRAINT api_policy_versions_rollback_has_reason
        CHECK (action <> 'rollback' OR char_length(btrim(reason)) > 0)
);

CREATE INDEX IF NOT EXISTS idx_api_policy_versions_host ON api_policy_versions (host_code, id DESC);

-- 3. Routes seen in traffic, per site and method: a documented template or
--    a path with identifier-like segments folded. Counters are added to by
--    every node's periodic flush.
CREATE TABLE IF NOT EXISTS api_endpoint_inventory (
    host_code  TEXT NOT NULL,
    method     TEXT NOT NULL,
    route      TEXT NOT NULL,
    documented BOOLEAN NOT NULL DEFAULT FALSE,
    hits       BIGINT NOT NULL DEFAULT 0,
    violations BIGINT NOT NULL DEFAULT 0,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (host_code, method, route)
);

CREATE INDEX IF NOT EXISTS idx_api_endpoint_inventory_last_seen ON api_endpoint_inventory (last_seen);

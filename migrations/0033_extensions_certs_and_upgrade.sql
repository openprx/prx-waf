-- Certificate lifecycle fields, WASM plugin sandbox/binding fields, managed
-- tunnel controls, semantic policy previews, upgrade runs, policy history
-- provenance, and assisted-tuning advisor metadata.

ALTER TABLE certificates
    ADD COLUMN IF NOT EXISTS fingerprint_sha256 CHAR(64),
    ADD COLUMN IF NOT EXISTS origin             VARCHAR(24) NOT NULL DEFAULT 'manual',
    ADD COLUMN IF NOT EXISTS revoked_at         TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS revoked_reason     TEXT,
    ADD COLUMN IF NOT EXISTS pinned_active      BOOLEAN     NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS replaced_by_id     UUID;

ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_origin_domain;
ALTER TABLE certificates ADD CONSTRAINT certificates_origin_domain
    CHECK (origin IN ('manual', 'acme', 'file', 'cluster_sync'));

CREATE INDEX IF NOT EXISTS idx_certificates_domain_active
    ON certificates (domain, pinned_active DESC, updated_at DESC)
    WHERE revoked_at IS NULL;

ALTER TABLE wasm_plugins
    ADD COLUMN IF NOT EXISTS host_codes       TEXT[]      NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS failure_policy   VARCHAR(16) NOT NULL DEFAULT 'fail_open',
    ADD COLUMN IF NOT EXISTS max_memory_bytes BIGINT      NOT NULL DEFAULT 16777216,
    ADD COLUMN IF NOT EXISTS max_exec_ms      INTEGER     NOT NULL DEFAULT 50,
    ADD COLUMN IF NOT EXISTS sha256           CHAR(64),
    ADD COLUMN IF NOT EXISTS revision         BIGINT      NOT NULL DEFAULT 1;

ALTER TABLE wasm_plugins DROP CONSTRAINT IF EXISTS wasm_plugins_failure_policy_domain;
ALTER TABLE wasm_plugins ADD CONSTRAINT wasm_plugins_failure_policy_domain
    CHECK (failure_policy IN ('fail_open', 'fail_closed'));

ALTER TABLE tunnels
    ADD COLUMN IF NOT EXISTS host_code              VARCHAR(64),
    ADD COLUMN IF NOT EXISTS revoked_at             TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS revoked_reason         TEXT,
    ADD COLUMN IF NOT EXISTS max_concurrent_streams INTEGER NOT NULL DEFAULT 128,
    ADD COLUMN IF NOT EXISTS request_timeout_ms     INTEGER NOT NULL DEFAULT 30000,
    ADD COLUMN IF NOT EXISTS active_streams         INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_error             TEXT,
    ADD COLUMN IF NOT EXISTS version                BIGINT  NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS semantic_policy_previews (
    id                 UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          UUID        NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    host_code          VARCHAR(64),
    base_version       BIGINT      NOT NULL,
    candidate_digest   CHAR(64)    NOT NULL,
    replay_mode        VARCHAR(24) NOT NULL DEFAULT 'historical_recompute',
    sample_window_secs BIGINT      NOT NULL,
    result_json        JSONB       NOT NULL,
    created_by         VARCHAR(128),
    expires_at         TIMESTAMPTZ NOT NULL,
    consumed_at        TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT semantic_policy_previews_mode_domain CHECK (
        replay_mode IN ('historical_recompute', 'live_request_replay')
    )
);

CREATE INDEX IF NOT EXISTS idx_semantic_policy_previews_expires
    ON semantic_policy_previews (expires_at DESC);

ALTER TABLE semantic_policy_versions DROP CONSTRAINT IF EXISTS semantic_policy_versions_action_domain;
ALTER TABLE semantic_policy_versions ADD CONSTRAINT semantic_policy_versions_action_domain
    CHECK (action IN ('stage', 'rollback', 'pause'));

CREATE TABLE IF NOT EXISTS upgrade_runs (
    id                   UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    from_version         VARCHAR(64),
    to_version           VARCHAR(64) NOT NULL,
    phase                VARCHAR(32) NOT NULL,
    status               VARCHAR(24) NOT NULL,
    backup_manifest_path TEXT,
    report_json          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    error_msg            TEXT,
    started_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at         TIMESTAMPTZ,
    CONSTRAINT upgrade_runs_phase_domain CHECK (
        phase IN ('preflight', 'backup', 'migrate', 'verify', 'completed', 'failed', 'rolled_back')
    )
);

CREATE INDEX IF NOT EXISTS idx_upgrade_runs_started ON upgrade_runs (started_at DESC);

ALTER TABLE policy_history
    ADD COLUMN IF NOT EXISTS operation_id UUID,
    ADD COLUMN IF NOT EXISTS digest       CHAR(64),
    ADD COLUMN IF NOT EXISTS actor        VARCHAR(128),
    ADD COLUMN IF NOT EXISTS reason       TEXT;

ALTER TABLE tuning_suggestions
    ADD COLUMN IF NOT EXISTS advisor_provider    VARCHAR(32),
    ADD COLUMN IF NOT EXISTS advisor_model       VARCHAR(128),
    ADD COLUMN IF NOT EXISTS advisor_version     VARCHAR(64),
    ADD COLUMN IF NOT EXISTS advisor_archived_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS base_version        BIGINT,
    ADD COLUMN IF NOT EXISTS preview_json        JSONB,
    ADD COLUMN IF NOT EXISTS effectiveness_json  JSONB,
    ADD COLUMN IF NOT EXISTS approval_id         UUID,
    ADD COLUMN IF NOT EXISTS version             BIGINT NOT NULL DEFAULT 1;

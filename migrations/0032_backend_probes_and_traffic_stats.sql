-- Per-backend health probe settings, decoupled traffic completion buckets,
-- notification retry metadata, and monotonic recovery watermarks.

ALTER TABLE lb_backends
    ADD COLUMN IF NOT EXISTS probe_type          VARCHAR(16) NOT NULL DEFAULT 'tcp',
    ADD COLUMN IF NOT EXISTS probe_timeout_ms    INTEGER     NOT NULL DEFAULT 5000,
    ADD COLUMN IF NOT EXISTS healthy_threshold   INTEGER     NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS unhealthy_threshold INTEGER     NOT NULL DEFAULT 2,
    ADD COLUMN IF NOT EXISTS expected_status_min INTEGER     NOT NULL DEFAULT 200,
    ADD COLUMN IF NOT EXISTS expected_status_max INTEGER     NOT NULL DEFAULT 399,
    ADD COLUMN IF NOT EXISTS health_state        VARCHAR(16) NOT NULL DEFAULT 'unknown',
    ADD COLUMN IF NOT EXISTS last_health_reason  TEXT;

ALTER TABLE lb_backends DROP CONSTRAINT IF EXISTS lb_backends_probe_type_domain;
ALTER TABLE lb_backends ADD CONSTRAINT lb_backends_probe_type_domain
    CHECK (probe_type IN ('tcp', 'http', 'https'));

ALTER TABLE lb_backends DROP CONSTRAINT IF EXISTS lb_backends_health_state_domain;
ALTER TABLE lb_backends ADD CONSTRAINT lb_backends_health_state_domain
    CHECK (health_state IN ('unknown', 'healthy', 'unhealthy'));

CREATE TABLE IF NOT EXISTS traffic_stats_buckets (
    id                        BIGSERIAL    PRIMARY KEY,
    tenant_id                 UUID         NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    node_id                   VARCHAR(128) NOT NULL DEFAULT 'local',
    host_code                 VARCHAR(64)  NOT NULL,
    bucket_start              TIMESTAMPTZ  NOT NULL,
    bucket_secs               INTEGER      NOT NULL DEFAULT 60,
    total_requests            BIGINT       NOT NULL DEFAULT 0,
    allowed_requests          BIGINT       NOT NULL DEFAULT 0,
    blocked_requests          BIGINT       NOT NULL DEFAULT 0,
    challenged_requests       BIGINT       NOT NULL DEFAULT 0,
    cached_requests           BIGINT       NOT NULL DEFAULT 0,
    error_requests            BIGINT       NOT NULL DEFAULT 0,
    early_terminated_requests BIGINT       NOT NULL DEFAULT 0,
    protocol_h1               BIGINT       NOT NULL DEFAULT 0,
    protocol_h2               BIGINT       NOT NULL DEFAULT 0,
    protocol_h3               BIGINT       NOT NULL DEFAULT 0,
    updated_at                TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (node_id, host_code, bucket_start, bucket_secs)
);

CREATE INDEX IF NOT EXISTS idx_traffic_stats_buckets_time
    ON traffic_stats_buckets (tenant_id, bucket_start DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_stats_buckets_host_time
    ON traffic_stats_buckets (host_code, bucket_start DESC);

CREATE TABLE IF NOT EXISTS traffic_stats_heartbeats (
    node_id          VARCHAR(128) PRIMARY KEY,
    started_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_flush_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_flush_error TEXT,
    dropped_flushes  BIGINT       NOT NULL DEFAULT 0
);

ALTER TABLE notification_log
    ADD COLUMN IF NOT EXISTS attempts       INTEGER      NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS max_attempts   INTEGER      NOT NULL DEFAULT 5,
    ADD COLUMN IF NOT EXISTS next_retry_at  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS correlation_id VARCHAR(128),
    ADD COLUMN IF NOT EXISTS resolved_at    TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS payload_json   JSONB;

CREATE INDEX IF NOT EXISTS idx_notification_log_retry
    ON notification_log (status, next_retry_at ASC)
    WHERE status = 'failed' AND next_retry_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS recovery_watermarks (
    id            BIGSERIAL   PRIMARY KEY,
    seq           BIGINT      NOT NULL UNIQUE,
    tenant_id     UUID        NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    marker        TEXT        NOT NULL,
    resource_kind VARCHAR(64) NOT NULL DEFAULT 'watermark',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_recovery_watermarks_seq
    ON recovery_watermarks (seq DESC);

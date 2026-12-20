-- Change operation receipts, per-node delivery proof, transactional publish
-- outbox, cluster leader lease, and optimistic version columns.

CREATE TABLE IF NOT EXISTS change_operations (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    operation_id      UUID        NOT NULL UNIQUE,
    idempotency_key   VARCHAR(128),
    tenant_id         UUID        NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    host_code         VARCHAR(64),
    resource_kind     VARCHAR(64) NOT NULL,
    resource_id       VARCHAR(128) NOT NULL,
    action            VARCHAR(32) NOT NULL,
    actor             VARCHAR(128),
    source            VARCHAR(32) NOT NULL DEFAULT 'api',
    parent_version    BIGINT,
    expected_version  BIGINT,
    target_version    BIGINT,
    payload_digest    CHAR(64),
    status            VARCHAR(32) NOT NULL DEFAULT 'pending',
    saved             BOOLEAN     NOT NULL DEFAULT FALSE,
    persisted         BOOLEAN     NOT NULL DEFAULT FALSE,
    delivered         BOOLEAN     NOT NULL DEFAULT FALSE,
    applied           BOOLEAN     NOT NULL DEFAULT FALSE,
    served            BOOLEAN     NOT NULL DEFAULT FALSE,
    shadowed          BOOLEAN     NOT NULL DEFAULT FALSE,
    reason            TEXT,
    recoverable_action TEXT,
    response_status   INTEGER,
    response_body     JSONB,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT change_operations_status_domain CHECK (
        status IN (
            'saved', 'pending', 'delivered', 'applied', 'served',
            'shadowed', 'degraded', 'failed', 'rolled_back'
        )
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_change_operations_idempotency
    ON change_operations (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_change_operations_resource
    ON change_operations (resource_kind, resource_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_change_operations_tenant_time
    ON change_operations (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_change_operations_host_time
    ON change_operations (host_code, created_at DESC)
    WHERE host_code IS NOT NULL;

CREATE TABLE IF NOT EXISTS change_operation_nodes (
    id                 BIGSERIAL    PRIMARY KEY,
    operation_id       UUID         NOT NULL REFERENCES change_operations (operation_id) ON DELETE CASCADE,
    node_id            VARCHAR(128) NOT NULL,
    term               BIGINT       NOT NULL DEFAULT 0,
    generation         BIGINT       NOT NULL DEFAULT 0,
    target_digest      CHAR(64),
    effective_digest   CHAR(64),
    source             VARCHAR(32)  NOT NULL DEFAULT 'db',
    stage              VARCHAR(32)  NOT NULL DEFAULT 'pending',
    reason             TEXT,
    recoverable_action TEXT,
    acked_at           TIMESTAMPTZ,
    expires_at         TIMESTAMPTZ,
    updated_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (operation_id, node_id),
    CONSTRAINT change_operation_nodes_stage_domain CHECK (
        stage IN (
            'pending', 'delivered', 'applied', 'served', 'shadowed',
            'rejected', 'stale', 'unreachable', 'untested', 'not_applicable'
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_change_operation_nodes_op
    ON change_operation_nodes (operation_id);

-- Transactional cluster policy publish outbox.
CREATE TABLE IF NOT EXISTS cluster_publish_outbox (
    id              BIGSERIAL    PRIMARY KEY,
    operation_id    UUID,
    policy_kind     VARCHAR(64)  NOT NULL,
    tenant_id       UUID         NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    resource_id     VARCHAR(128),
    version         BIGINT       NOT NULL DEFAULT 1,
    payload_digest  CHAR(64),
    status          VARCHAR(24)  NOT NULL DEFAULT 'pending',
    attempts        INTEGER      NOT NULL DEFAULT 0,
    max_attempts    INTEGER      NOT NULL DEFAULT 20,
    next_attempt_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_error      TEXT,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    published_at    TIMESTAMPTZ,
    CONSTRAINT cluster_publish_outbox_status_domain CHECK (
        status IN ('pending', 'publishing', 'published', 'failed', 'superseded')
    )
);

CREATE INDEX IF NOT EXISTS idx_cluster_publish_outbox_pending
    ON cluster_publish_outbox (status, next_attempt_at ASC)
    WHERE status IN ('pending', 'failed');
CREATE INDEX IF NOT EXISTS idx_cluster_publish_outbox_kind
    ON cluster_publish_outbox (policy_kind, id DESC);

-- Term-fenced cluster leader lease for stable write-entry discovery.
CREATE TABLE IF NOT EXISTS cluster_leader_lease (
    cluster_key      VARCHAR(64)  PRIMARY KEY DEFAULT 'default',
    leader_node_id   VARCHAR(128) NOT NULL,
    leader_admin_addr TEXT        NOT NULL,
    term             BIGINT       NOT NULL DEFAULT 1,
    lease_expires_at TIMESTAMPTZ  NOT NULL,
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- Optimistic concurrency version columns on mutable configuration tables.
ALTER TABLE hosts                ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE lb_backends          ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE hotlink_configs      ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE rule_overrides       ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE certificates         ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE bot_patterns         ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE sensitive_patterns   ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE notification_configs ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;

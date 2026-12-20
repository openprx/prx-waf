-- Multi-tenant isolation, default tenant seed, tenant-scoped unique indexes,
-- account session/password/TOTP hardening, and approval version binding.

CREATE TABLE IF NOT EXISTS tenants (
    id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    slug              VARCHAR(64)  NOT NULL UNIQUE,
    name              VARCHAR(128) NOT NULL,
    status            VARCHAR(24)  NOT NULL DEFAULT 'active',
    max_sites         INTEGER      NOT NULL DEFAULT 100,
    max_cache_bytes   BIGINT       NOT NULL DEFAULT 67108864,
    max_plugins       INTEGER      NOT NULL DEFAULT 16,
    max_tunnels       INTEGER      NOT NULL DEFAULT 16,
    storage_namespace VARCHAR(64)  NOT NULL UNIQUE,
    key_ref           VARCHAR(128),
    settings_json     JSONB        NOT NULL DEFAULT '{}'::jsonb,
    version           BIGINT       NOT NULL DEFAULT 1,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT tenants_status_domain CHECK (status IN ('active', 'suspended', 'deleting'))
);

INSERT INTO tenants (id, slug, name, status, storage_namespace)
VALUES (
    '00000000-0000-0000-0000-000000000001',
    'default',
    'Default Tenant',
    'active',
    'default'
)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS tenant_members (
    tenant_id  UUID        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id    UUID        NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
    role       VARCHAR(24) NOT NULL,
    source     VARCHAR(16) NOT NULL DEFAULT 'local',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, user_id),
    CONSTRAINT tenant_members_role_domain CHECK (
        role IN ('tenant_admin', 'site_admin', 'operator', 'viewer')
    ),
    CONSTRAINT tenant_members_source_domain CHECK (source IN ('local', 'oidc'))
);

CREATE INDEX IF NOT EXISTS idx_tenant_members_user ON tenant_members (user_id);

-- Add tenant ownership to domain tables, defaulting existing rows to the
-- default tenant for zero-downtime single-org upgrade.
ALTER TABLE admin_users           ADD COLUMN IF NOT EXISTS default_tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE hosts                 ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE allow_ips             ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE block_ips             ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE allow_urls            ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE block_urls            ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE attack_logs           ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE security_events       ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE certificates          ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE custom_rules          ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE sensitive_patterns    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE hotlink_configs       ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE lb_backends           ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE wasm_plugins          ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE tunnels               ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE audit_log             ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE notification_configs  ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE notification_log      ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE teams                 ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE approvals             ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE data_deletions        ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE semantic_observations ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE rule_overrides        ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE bot_patterns          ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE config_revisions      ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE tuning_suggestions    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE request_stats         ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE api_specs             ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE api_policy_versions   ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE api_endpoint_inventory ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);
ALTER TABLE policy_history        ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001' REFERENCES tenants (id);

CREATE INDEX IF NOT EXISTS idx_hosts_tenant ON hosts (tenant_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_tenant_time ON audit_log (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_tenant_time ON security_events (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_attack_logs_tenant_time ON attack_logs (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approvals (tenant_id, status, created_at DESC);

-- Allow separate tenants to reuse internal names for teams, plugins, and tunnels.
ALTER TABLE teams        DROP CONSTRAINT IF EXISTS teams_name_key;
ALTER TABLE wasm_plugins DROP CONSTRAINT IF EXISTS wasm_plugins_name_key;
ALTER TABLE tunnels      DROP CONSTRAINT IF EXISTS tunnels_name_key;

CREATE UNIQUE INDEX IF NOT EXISTS idx_teams_tenant_name        ON teams (tenant_id, name);
CREATE UNIQUE INDEX IF NOT EXISTS idx_wasm_plugins_tenant_name ON wasm_plugins (tenant_id, name);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tunnels_tenant_name      ON tunnels (tenant_id, name);

-- Account security hardening: JWT token_version invalidation, first-login
-- password change flag, encrypted TOTP secret indicator, and recovery codes.
ALTER TABLE admin_users
    ADD COLUMN IF NOT EXISTS token_version             BIGINT  NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS must_change_password      BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS totp_recovery_codes_hash  JSONB   NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS totp_secret_encrypted     BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE admin_users DROP CONSTRAINT IF EXISTS admin_users_role_domain;
ALTER TABLE admin_users ADD CONSTRAINT admin_users_role_domain
    CHECK (role IN ('admin', 'tenant_admin', 'site_admin', 'operator', 'viewer', 'member'));

-- Version and operation binding on two-person approvals.
ALTER TABLE approvals
    ADD COLUMN IF NOT EXISTS expected_version BIGINT,
    ADD COLUMN IF NOT EXISTS resource_kind    VARCHAR(64),
    ADD COLUMN IF NOT EXISTS resource_id      VARCHAR(128),
    ADD COLUMN IF NOT EXISTS operation_id     UUID;

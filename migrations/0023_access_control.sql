-- C01: roles, teams with site grants, OIDC identities and two-person
-- approvals. See docs/access-control.md.

-- ── Roles ────────────────────────────────────────────────────────────────────
-- The global role of an account is one of `admin`, `site_admin`, `operator`,
-- `viewer` (each over every site) or `member` (no global grant: rights come
-- only from team memberships). The old read-only role `user` is `viewer`; any
-- other value an older build may have stored grants nothing.
UPDATE admin_users SET role = 'viewer' WHERE role = 'user';
UPDATE admin_users SET role = 'member'
 WHERE role NOT IN ('admin', 'site_admin', 'operator', 'viewer', 'member');

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'admin_users_role_domain') THEN
        ALTER TABLE admin_users ADD CONSTRAINT admin_users_role_domain
            CHECK (role IN ('admin', 'site_admin', 'operator', 'viewer', 'member'));
    END IF;
END $$;

-- ── OIDC identities ──────────────────────────────────────────────────────────
-- An account signs in either with a local password (`local`) or through the
-- configured OpenID Connect provider (`oidc`), which is keyed on the token's
-- issuer and subject, never on the username.
ALTER TABLE admin_users
    ADD COLUMN IF NOT EXISTS auth_source  VARCHAR(16) NOT NULL DEFAULT 'local',
    ADD COLUMN IF NOT EXISTS oidc_issuer  TEXT,
    ADD COLUMN IF NOT EXISTS oidc_subject TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'admin_users_auth_source_domain') THEN
        ALTER TABLE admin_users ADD CONSTRAINT admin_users_auth_source_domain
            CHECK (auth_source IN ('local', 'oidc'));
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_users_oidc_identity
    ON admin_users (oidc_issuer, oidc_subject)
    WHERE oidc_subject IS NOT NULL;

-- ── Teams and site grants ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS teams (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        VARCHAR(64) NOT NULL UNIQUE,
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- A member's role inside a team applies to every site of that team. `admin`
-- is a global role only. `source = 'oidc'` rows are replaced at each OIDC
-- sign-in from the provider's claims; `local` rows are kept.
CREATE TABLE IF NOT EXISTS team_members (
    team_id    UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    role       VARCHAR(16) NOT NULL,
    source     VARCHAR(16) NOT NULL DEFAULT 'local',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (team_id, user_id),
    CONSTRAINT team_members_role_domain CHECK (role IN ('site_admin', 'operator', 'viewer')),
    CONSTRAINT team_members_source_domain CHECK (source IN ('local', 'oidc'))
);
CREATE INDEX IF NOT EXISTS idx_team_members_user ON team_members (user_id);

-- Sites are named by host code. No foreign key: a site may come from the
-- configuration file rather than the `hosts` table.
CREATE TABLE IF NOT EXISTS team_sites (
    team_id    UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    host_code  VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (team_id, host_code)
);
CREATE INDEX IF NOT EXISTS idx_team_sites_host ON team_sites (host_code);

-- ── Two-person approvals ─────────────────────────────────────────────────────
-- A high-risk request is stored instead of executed; a different account
-- with the same right approves it, and the stored request then runs as its
-- requester. Routes that need approval carry no secrets in their body.
CREATE TABLE IF NOT EXISTS approvals (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action            VARCHAR(64)  NOT NULL,
    method            VARCHAR(8)   NOT NULL,
    path              TEXT         NOT NULL,
    route             VARCHAR(255) NOT NULL,
    host_code         VARCHAR(64),
    body              TEXT,
    body_sha256       CHAR(64)     NOT NULL,
    requested_by      UUID         NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    requested_by_name VARCHAR(64)  NOT NULL,
    requested_ip      VARCHAR(64),
    status            VARCHAR(16)  NOT NULL DEFAULT 'pending',
    decided_by        UUID REFERENCES admin_users(id) ON DELETE SET NULL,
    decided_by_name   VARCHAR(64),
    decided_at        TIMESTAMPTZ,
    decision_note     TEXT,
    result_status     INTEGER,
    executed_at       TIMESTAMPTZ,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    expires_at        TIMESTAMPTZ  NOT NULL,
    CONSTRAINT approvals_status_domain CHECK (
        status IN ('pending', 'approved', 'rejected', 'cancelled', 'expired', 'executed', 'failed'))
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approvals_created_at ON approvals (created_at DESC);

-- ── Audit rows name their site ───────────────────────────────────────────────
-- NULL for a call that is not about one site. Lets a site-scoped account read
-- and export the trail of its own sites only.
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS host_code VARCHAR(64);
CREATE INDEX IF NOT EXISTS idx_audit_log_host_code ON audit_log (host_code, created_at DESC);

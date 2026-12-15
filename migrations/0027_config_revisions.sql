-- C03: every declarative configuration document `prx-waf apply` put in
-- force, numbered. The newest row is the desired state the admin API's drift
-- report compares the live configuration with (GET /api/config/drift).
--
-- The document is stored redacted: rate-limit API keys as their SHA-256
-- digests and HMAC secrets as the admin API's mask, the same form the live
-- side is compared in, so a revision never holds a secret.
CREATE TABLE IF NOT EXISTS config_revisions (
    id          BIGSERIAL    PRIMARY KEY,
    document    JSONB        NOT NULL,
    sha256      CHAR(64)     NOT NULL,
    name        TEXT         NOT NULL DEFAULT '',
    revision    TEXT         NOT NULL DEFAULT '',
    prune       BOOLEAN      NOT NULL DEFAULT FALSE,
    summary     JSONB        NOT NULL DEFAULT '{}'::jsonb,
    applied_by  TEXT         NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT config_revisions_document_is_object CHECK (jsonb_typeof(document) = 'object'),
    CONSTRAINT config_revisions_name_length CHECK (char_length(name) <= 200),
    CONSTRAINT config_revisions_revision_length CHECK (char_length(revision) <= 200)
);

CREATE INDEX IF NOT EXISTS idx_config_revisions_created_at ON config_revisions (created_at DESC);

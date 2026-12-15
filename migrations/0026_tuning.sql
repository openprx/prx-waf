-- C06: assisted tuning.
--
-- 1. Operator labels on security events (true or false positive), the
--    evidence suggestions are made from. One label per event; it goes with
--    the event when retention or an erasure deletes it.
CREATE TABLE IF NOT EXISTS security_event_labels (
    event_id    UUID PRIMARY KEY
        REFERENCES security_events (id) ON DELETE CASCADE,
    host_code   TEXT NOT NULL,
    label       TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    labelled_by TEXT NOT NULL,
    labelled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT security_event_labels_label_domain
        CHECK (label IN ('true_positive', 'false_positive')),
    CONSTRAINT security_event_labels_note_length
        CHECK (char_length(note) <= 1000)
);

CREATE INDEX IF NOT EXISTS idx_security_event_labels_host ON security_event_labels (host_code);

-- The aggregates read one rule of one site over a time window.
CREATE INDEX IF NOT EXISTS idx_security_events_host_rule_time
    ON security_events (host_code, rule_id, created_at);

-- 2. Suggestions. A suggestion is open until a person applies or dismisses
--    it; an applied one can be reverted. At most one open suggestion per
--    site, kind and fingerprint (what it is about), so a later run refreshes
--    its evidence instead of stacking copies. `change` is what applying
--    does; `applied` records what was changed and what it replaced, so the
--    revert restores exactly that.
CREATE TABLE IF NOT EXISTS tuning_suggestions (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    host_code    TEXT NOT NULL,
    kind         TEXT NOT NULL,
    fingerprint  TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'open',
    title        TEXT NOT NULL,
    evidence     JSONB NOT NULL,
    impact       JSONB NOT NULL,
    change       JSONB NOT NULL,
    advisor_note TEXT,
    applied      JSONB,
    decided_by   TEXT,
    decided_at   TIMESTAMPTZ,
    reason       TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT tuning_suggestions_kind_domain
        CHECK (kind IN ('crs_rule_override', 'custom_rule_narrow', 'api_add_route')),
    CONSTRAINT tuning_suggestions_status_domain
        CHECK (status IN ('open', 'applied', 'dismissed', 'reverted')),
    CONSTRAINT tuning_suggestions_reason_length
        CHECK (char_length(reason) <= 1000),
    CONSTRAINT tuning_suggestions_advisor_note_length
        CHECK (advisor_note IS NULL OR char_length(advisor_note) <= 2000)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tuning_suggestions_open
    ON tuning_suggestions (host_code, kind, fingerprint)
    WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_tuning_suggestions_host_status
    ON tuning_suggestions (host_code, status, updated_at DESC);

-- B05: semantic policy operations and explainable tuning.
--
-- 1. Every semantic observation now records what the request path did with
--    it and why, so a shadow hit can be told from an enforced block and a
--    candidate policy can be replayed against it:
--      primary_family   the family that decided the verdict (NULL: none)
--      enforce_safe     whether a block could enforce (FALSE when only blind
--                       or synthetic views carried it)
--      effective_action what the request path did: block | log | none
--    Rows written before this migration keep NULL in all three.
ALTER TABLE semantic_observations
    ADD COLUMN IF NOT EXISTS primary_family   TEXT,
    ADD COLUMN IF NOT EXISTS enforce_safe     BOOLEAN,
    ADD COLUMN IF NOT EXISTS effective_action TEXT;

ALTER TABLE semantic_observations
    DROP CONSTRAINT IF EXISTS semantic_observations_effective_action_domain;
ALTER TABLE semantic_observations
    ADD CONSTRAINT semantic_observations_effective_action_domain
        CHECK (effective_action IS NULL OR effective_action IN ('block', 'log', 'none'));

-- The tuning page lists one site's hits over a recent window.
CREATE INDEX IF NOT EXISTS idx_semantic_observations_host_created
    ON semantic_observations (host_code, created_at DESC);

-- 2. Operator labels: one per observation, removed with it by retention.
CREATE TABLE IF NOT EXISTS semantic_observation_labels (
    observation_id UUID PRIMARY KEY
        REFERENCES semantic_observations (id) ON DELETE CASCADE,
    label          TEXT NOT NULL,
    note           TEXT NOT NULL DEFAULT '',
    labelled_by    TEXT NOT NULL,
    labelled_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT semantic_observation_labels_label_domain
        CHECK (label IN ('true_positive', 'false_positive')),
    CONSTRAINT semantic_observation_labels_note_length
        CHECK (char_length(note) <= 1000)
);

-- 3. Staged enforcement per site and family, one row per version. The newest
--    row is in force. parent_id is the version a change was made from (0 for
--    the first); the UNIQUE constraint turns two concurrent changes made from
--    the same version into one success and one conflict instead of a lost
--    update.
CREATE TABLE IF NOT EXISTS semantic_policy_versions (
    id                BIGSERIAL PRIMARY KEY,
    parent_id         BIGINT NOT NULL,
    entries           JSONB NOT NULL,
    action            TEXT NOT NULL,
    reason            TEXT NOT NULL DEFAULT '',
    created_by        TEXT NOT NULL,
    rolled_back_to    BIGINT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT semantic_policy_versions_parent_unique UNIQUE (parent_id),
    CONSTRAINT semantic_policy_versions_action_domain
        CHECK (action IN ('stage', 'rollback')),
    CONSTRAINT semantic_policy_versions_entries_is_array
        CHECK (jsonb_typeof(entries) = 'array'),
    CONSTRAINT semantic_policy_versions_reason_length
        CHECK (char_length(reason) <= 1000),
    CONSTRAINT semantic_policy_versions_rollback_has_reason
        CHECK (action <> 'rollback' OR char_length(btrim(reason)) > 0)
);

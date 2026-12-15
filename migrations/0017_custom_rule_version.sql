-- A02: every stored custom rule carries a version.
--
-- The admin API now answers a create or an update with the stored row, its
-- version and whether the running engine took it, and an update can name the
-- version it was based on so a concurrent edit is refused instead of being
-- overwritten. Each write that changes a rule (update, enable or disable)
-- increments the version; a new rule starts at 1, and so does every row that
-- exists before this migration.
--
-- The version travels with the row: cluster sync serialises the whole row, so
-- a worker reports the same version the main node stored.
ALTER TABLE custom_rules ADD COLUMN IF NOT EXISTS version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE custom_rules DROP CONSTRAINT IF EXISTS custom_rules_version_positive;
ALTER TABLE custom_rules ADD CONSTRAINT custom_rules_version_positive CHECK (version >= 1);

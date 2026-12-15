-- B07: per-site interactive challenge settings.
--
-- One JSON document per site (`waf_common::challenge::ChallengeConfig`): the
-- proof-of-work difficulty, the clearance lifetime and binding, the
-- non-interactive policy and the API path prefixes. NULL means the built-in
-- defaults. Written only by `PUT /api/challenge/{host_code}`, which validates
-- the document. The signing secret is not stored here (see
-- docs/challenge.md).

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS challenge_json JSONB;

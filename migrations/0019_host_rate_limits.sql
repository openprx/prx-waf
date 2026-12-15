-- B06: per-site rate-limit policies per route template and verified identity.
--
-- One JSON document per site (`waf_common::rate_limit::RateLimitConfig`):
-- the policies and the identity sources they may key on. NULL means the site
-- declares none. Written only by `PUT /api/hosts/{code}/rate-limits`, which
-- validates the document, stores API keys as SHA-256 digests, and never
-- returns the HMAC or JWT secrets it holds. The admin API's host listing does
-- not return this column.

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS rate_limit_json JSONB;

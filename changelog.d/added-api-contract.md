- **Sites can enforce an OpenAPI contract route by route, with an endpoint
  inventory from real traffic.** An OpenAPI 3.0/3.1 document (JSON or YAML)
  is imported per site as a versioned document; the import report lists every
  construct that is not enforced, with its JSON pointer, instead of dropping
  it silently. Each documented route runs `off`, `observe` or `enforce`
  against unknown endpoints, unknown query parameters and body fields, type
  mismatches, missing required values and constraints, with bounded body size
  and depth, the same on HTTP/1.1, h2 and HTTP/3. Switching a route to enforce
  has its own route and approval action `api_schema.enforce`; every change is
  a policy version with an `audit_log` row, published to cluster workers as
  policy kind `api_policy`, and a rollback with a reason restores an earlier
  version and its document. The inventory counts methods and normalised
  routes per site and shows them against the document (undocumented, and
  documented but unseen). New `[api_security]` bounds, migration 0025, admin
  page "API Security"; see `docs/api-security.md`.

- **Rate-limit policies per route template and verified identity.** A site
  can declare limits for route templates (`/api/users/{id}`, `/api/*`), each
  with its own token bucket, burst, window and action (`block` answers 429,
  `log` records and lets through), counted per client address or per verified
  identity: an API key listed by SHA-256 digest or signed with an HMAC secret,
  or the `sub` of a JWT whose signature verifies with the configured HMAC
  secret or JWK public key. A request whose identity does not verify is
  counted per client address. Paths are normalised before matching, and when
  several policies match only the most specific counts the request. Each
  policy tracks at most `max_keys` keys (default 10,000) and evicts past that,
  counted as `prxwaf_budget_events_total{subsystem="rate_limit",
  limit="key_evicted"}`. Policies are set in the config file
  (`[hosts.rate_limit]`, checked at start), through
  `GET`/`PUT /api/rate-limits/{host_code}` (admin only; secrets answered
  masked, API keys stored as digests; migration `0019` adds
  `hosts.rate_limit_json`) and on the admin UI's CC Protection page, and sync
  with the site in a cluster. Counters are per node, with no cluster-wide
  quota (`cluster_rate_limit_quota` in the feature status). See
  `docs/rate-limits.md`.

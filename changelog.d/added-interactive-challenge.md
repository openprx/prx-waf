- **Custom rules with action `challenge` now challenge instead of blocking.**
  A browser navigation (GET or HEAD accepting `text/html`) that matches is
  answered with a self-hosted proof-of-work page; once solved, the WAF sets a
  signed `HttpOnly`, `SameSite=Lax` clearance cookie (`Secure` over TLS)
  bound to the site, the client address or network and the user agent, and
  redirects back to the original same-origin path. Other requests (API
  clients, other methods, configured API path prefixes, body-phase matches)
  get the site's non-interactive policy: blocked with the rule's status
  (default), refused with 429, or logged and let through. Per-site settings
  (difficulty, clearance lifetime, IP binding, policy, API prefixes) live in
  `[hosts.challenge]`, `GET`/`PUT /api/challenge/{host_code}` (migration
  `0020` adds `hosts.challenge_json`) and the admin UI's Bot Detection page.
  The signing secret comes from `PRXWAF_CHALLENGE_SECRET` (same value on every
  cluster node; `PRXWAF_CHALLENGE_SECRET_PREVIOUS` during a rotation); without
  it a random per-process secret is used and a warning logged. New metrics
  `prxwaf_challenge_events_total`, `prxwaf_challenge_clearance_checks_total`,
  `prxwaf_challenge_solve_seconds` and the `challenge` value of the request
  and detection `action` labels move the documented series count to
  `29 × max_host_labels + 365`. The challenge action leaves the feature
  status list. See `docs/challenge.md`.

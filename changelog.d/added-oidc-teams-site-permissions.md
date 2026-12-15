- **The admin API checks every route against one permission matrix, scoped per
  site, with teams, OIDC single sign-on and optional two-person approval.**
  Until now an account was either `admin` or not, and every other account could
  read everything. Roles are now `viewer`, `operator`, `site_admin` and `admin`,
  held globally or through a team on the team's sites only; every mounted route
  declares its permission in `waf_api::authz` (a route without one is refused,
  and a test walks the whole table for every role), lists, the audit trail and
  event exports are narrowed to the caller's sites, and grants are re-read on
  every request so a demotion applies at once. `[oidc]` adds sign-in through an
  OpenID Connect provider (authorization code with PKCE, discovery, JWKS
  signature, issuer, audience, nonce and state checks, claim-to-role and
  claim-to-team mapping). `[approvals]` (off by default) holds the listed
  high-risk changes until a different account with the same right approves
  them, then runs them once as the requester; every step is audit-logged. The
  admin UI gains the single sign-on button and Users, Teams and Approvals
  pages. Migration 0023 turns the retired role `user` into `viewer` and adds
  `audit_log.host_code`. This is site isolation within one organisation, not
  multi-tenant hosting. See `docs/access-control.md`.

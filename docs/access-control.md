# Access control: roles, teams, single sign-on and approvals

The admin API decides every request in one place, `waf_api::authz`. Each route
the server mounts is declared there with the permission it needs and where the
request names its site; a route without a declaration is refused with `403`,
and a unit test fails when a mounted route is missing from the table or a
declared one is not mounted. `GET /api/access/matrix` returns the whole model
(roles, permissions, every route) for review.

## Scope: site isolation, not multi-tenancy

This is site isolation for one organisation running one WAF: a team is
confined to the sites it is given, for reads, writes, the audit trail and
exports. It is **not** full multi-tenant isolation. Every account still shares
one process, one database, one rule engine, the global WAF policy (CRS rule
overrides, bot patterns, semantic policy, rule packs), the cluster, and the
global statistics. Hosting several unrelated customers in one deployment needs
more than this (per-tenant policy, quotas, data separation at rest, tenant
administration) and is out of scope.

## Roles

| Role         | Rights                                                                 |
| ------------ | ---------------------------------------------------------------------- |
| `viewer`     | Read sites, their lists and their events.                              |
| `operator`   | Also change site policy (IP and URL lists, custom rules, rate limits, challenge, hotlink, sensitive patterns), export events, read global WAF policy. |
| `site_admin` | Also change site configuration (host settings, backends, certificates), delete a site, read the audit trail, change global WAF policy, create sites. |
| `admin`      | Everything, including accounts, teams, settings, plugins, cluster, notifications, CrowdSec and the capacity estimate. |

An account has one **global role** (`admin_users.role`): `admin`, `site_admin`,
`operator`, `viewer`, or `member`. A global role applies to every site.
`member` holds no global right: the account can do only what its teams allow.
Accounts that had the retired role `user` become `viewer` (migration 0023).

A **team** holds sites (host codes) and members. A member's team role
(`site_admin`, `operator` or `viewer`, never `admin`) applies to the team's
sites only. Where an account has both, the stronger role counts on each site.

## The permission matrix

| Permission         | Scope  | Weakest role |
| ------------------ | ------ | ------------ |
| `site_read`        | site   | viewer       |
| `site_events`      | site   | viewer       |
| `site_policy_read` | site   | operator     |
| `site_policy_write`| site   | operator     |
| `site_export`      | site   | operator     |
| `site_config_write`| site   | site_admin   |
| `site_delete`      | site   | site_admin   |
| `site_audit`       | site   | site_admin   |
| `site_erase`       | site   | site_admin   |
| `system_read`      | global | viewer       |
| `policy_read`      | global | operator     |
| `policy_write`     | global | site_admin   |
| `site_create`      | global | site_admin   |
| `system_admin`     | global | admin        |

A **site** permission is checked against the site the request names: a path
parameter (`/api/rate-limits/{host_code}`), the `host_code` query parameter,
the `host_code` field of the JSON body, or, for a route by id, the site of the
stored row (looked up before the handler runs; an unknown id is refused like a
foreign one). A write that moves a row names both sites, and both are checked.
The host code `*` (or none) is the global bucket and needs a global role.

A list that names no site is narrowed to the caller's sites: hosts, IP and URL
lists, custom rules, backends, certificates, attack logs, security events,
observations, the audit trail and event exports. The time series needs a
`host_code` from a team member. A **global** permission needs a global role.

The live streams (`/ws/events`, `/ws/logs`) carry the events of every site and
need a global role.

Every check reads the account's grants from the database, so a demotion,
deactivation or team change takes effect on the next request, not at token
expiry.

## Teams

Only an administrator manages teams and accounts:

```
POST   /api/teams                            {"name": "shop", "description": "..."}
PUT    /api/teams/{id}/members/{user_id}     {"role": "operator"}
DELETE /api/teams/{id}/members/{user_id}
PUT    /api/teams/{id}/sites/{host_code}
DELETE /api/teams/{id}/sites/{host_code}
POST   /api/users                            {"username": "alice"}
PUT    /api/users/{id}                       {"role": "member", "is_active": true}
POST   /api/users/{id}/password              (local accounts; a one-time password)
```

A new account is a `member` with a generated one-time password, returned once;
the user changes it with `POST /api/account/password`. `GET /api/auth/me`
returns the caller's role, sites, teams and, per permission, where it holds.
The last active administrator cannot be demoted, deactivated or deleted.

## Single sign-on (OIDC)

```toml
[oidc]
enabled = true
issuer = "https://login.example.com/realms/ops"
client_id = "prx-waf"
client_secret_env = "PRX_WAF_OIDC_CLIENT_SECRET"   # the secret itself stays out of the file
redirect_uri = "https://waf-admin.example.com/ui/oidc/callback"
scopes = ["openid", "profile", "email"]
username_claim = "preferred_username"
groups_claim = "groups"
display_name = "Company SSO"
default_role = "member"
require_mapping = true
role_mappings = [{ value = "waf-admins", role = "admin" }]
team_mappings = [{ value = "shop-ops", team = "shop", role = "operator" }]
```

The flow is the authorization code flow with PKCE (`S256`). The server reads
the provider's discovery document (its `issuer` must equal the configured one
exactly), keeps a random `state` and `nonce` per sign-in for ten minutes and
uses each once, redeems the code with the verifier, and checks the ID token:
signature against the provider's JWKS (RSA, RSA-PSS, ECDSA or EdDSA; HMAC and
`none` are refused), `iss`, `aud`, `azp` when present (or when there are
several audiences), `exp`, `nbf`, and the `nonce`. A token whose key id is
unknown triggers one key set refresh, at most every 30 seconds. Issuer and
redirect URI must be `https` (plain `http` only to a loopback address).

An account signed in through OIDC is keyed on (issuer, subject); its username
is the `username_claim`, and a clash with an existing account is refused. Its
global role is the strongest `role_mappings` match (else `default_role`), and
its provider-given team memberships are replaced at every sign-in with the
`team_mappings` matches; memberships an administrator gave locally stay. With
`require_mapping = true`, a sign-in that maps to no role and no team is
refused. Such an account has no local password. Every sign-in and failure is
in the audit trail (`oidc.login`, `oidc.login_failed`).

The admin UI shows the provider's button on the login page and finishes the
sign-in on `/ui/oidc/callback`; register that URL with the provider.

## Two-person approval

```toml
[approvals]
enabled = true
actions = ["site.delete", "user.update", "user.delete", "team.members"]
ttl_hours = 24
```

Actions: `site.delete`, `rule_pack.approve`, `user.update`, `user.delete`,
`team.delete`, `team.members`, `team.sites`, `storage.erase`,
`cluster.node_remove`, `api_schema.enforce` (switching API routes to
enforce, [api-security.md](api-security.md)), `tuning.apply` (applying a
tuning suggestion, [tuning.md](tuning.md)). Off by default, so a single-administrator install
cannot lock itself out.

A request for a listed action is checked as usual, then stored instead of run
(an erasure dry run, which deletes nothing, is not held);
the answer is `202` with `approval_required: true` and the approval. A
**different** account that holds the same permission on the same site
approves it (`POST /api/approvals/{id}/approve`) or rejects it; the requester
can cancel it. On approval the server runs the stored request once, as the
requester, through the same checks (the requester's rights are re-read, so a
requester demoted in between fails), and records the result status. A request
not decided within `ttl_hours` expires. Request bodies are stored verbatim so
the approver sees exactly what will run; this is why no gated route carries a
secret (account creation takes no password, for example).

The audit trail has every step: `approval.request`, `approval.approve`,
`approval.reject`, `approval.cancel`, `approval.execute`, and the executed
request itself under the requester's name.

## Audit trail by site

`audit_log` rows carry the site the request named (`host_code`), refused
attempts included, so a site administrator reads the trail of its own sites
(`GET /api/audit-log`), and an attempt on another team's site appears in that
site's trail.

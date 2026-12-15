# Rate-limit policies per route and identity

Every site has a site-wide CC bucket (`defense_config.cc_*`: one token bucket
per client address, with an auto-ban). On top of it a site can declare
**rate-limit policies**: limits for one route template, counted per client
address or per verified identity, each with its own bucket, burst, window and
action.

Policies are configured:

- in the config file, on a `[[hosts]]` entry (`[hosts.rate_limit]`), checked at
  start: an invalid policy stops the start;
- through the admin API: `GET` / `PUT /api/rate-limits/{host_code}` (admin
  only), stored in `hosts.rate_limit_json` and applied to the live site at
  once;
- in the admin UI: **CC Protection**, card **Rate-limit policies**.

In a cluster they travel with the site (see `docs/cluster-guide.md`, "Policy
sync coverage"), so every node enforces the same policies.

## A policy

```toml
[[hosts]]
host = "shop.example"
port = 80
remote_host = "127.0.0.1"
remote_port = 8080

[[hosts.rate_limit.policies]]
name = "login"                # unique within the site
path = "/account/login"       # route template
methods = ["POST"]            # empty or absent = every method
requests = 5                  # per window, refilled continuously
window_secs = 60              # default 60
# burst = 5                   # bucket capacity, default = requests
key = "ip"                    # "ip" (default) or "identity"
action = "block"              # "block" (429, default) or "log"
# max_keys = 10000            # keys tracked at once, default 10000, at most 1000000
# enabled = true

[[hosts.rate_limit.policies]]
name = "api"
path = "/api/{version}/*"
key = "identity"
requests = 600
window_secs = 60

[hosts.rate_limit.identity]
api_key_header = "x-api-key"
api_keys = [ { id = "partner-a", sha256 = "<lowercase hex SHA-256 of the key>" } ]
# api_key_hmac_secret = "<at least 16 bytes>"
# [hosts.rate_limit.identity.jwt]
# algorithm = "RS256"
# key = '{"kty":"RSA","n":"...","e":"AQAB"}'
# issuer = "https://idp.example"
# audience = "shop-api"
```

Unknown keys are refused, so a misspelt setting fails loudly.

### Route templates

- Segments separated by `/`. A `{name}` segment matches any one segment.
- A final `*` segment makes the template a prefix: `/api/*` matches `/api`,
  `/api/x` and `/api/x/y`.
- The request path is normalised before matching: percent-decoded (an encoded
  `%2F` splits segments), `;` parameters dropped, empty and `.` segments
  dropped, `..` resolved, and literal segments compared ASCII
  case-insensitively. A different spelling of a route therefore counts against
  the same policy. The query string is not part of the path.

### Precedence

When several policies match a request, **only the most specific one counts
it**, compared in this order:

1. an exact template before a prefix template (`/api/users/me` before
   `/api/*`);
2. more literal segments before fewer (`/api/users/me` before
   `/api/users/{id}`);
3. more segments before fewer (`/api/users/{id}` before `/api/*`);
4. a policy naming methods before one for every method;
5. the policy declared first.

A disabled policy is validated but never matches. The site-wide CC bucket
counts every request independently of the policies.

### Keys and verified identity

`key = "ip"` counts per client address (an IPv4 address, or the IPv6 `/64`).

`key = "identity"` counts per verified identity. A header is never trusted as
such; an identity is one of:

- an **API key** in `api_key_header` whose SHA-256 is listed in `api_keys`
  (counted under the entry's `id`). The admin API also accepts `key` (the key
  itself) and stores only its digest. A config file may give either.
- a **signed API key** `<id>.<hex HMAC-SHA256(api_key_hmac_secret, id)>`,
  compared in constant time (counted under `<id>`).
- a **JWT** in `jwt.header` (default `authorization`, as a `Bearer` token)
  whose signature verifies with `jwt.key` under exactly `jwt.algorithm`, with
  an unexpired `exp`, and `iss` / `aud` when configured (counted under its
  `sub`). For `HS*` the key is the shared secret (at least 16 bytes); for the
  other algorithms it is the public key as a JWK, the form identity providers
  publish in their JWKS. Unsigned tokens and tokens for another algorithm are
  refused.

A request without a verified identity (no header, an unknown or wrongly signed
key, an invalid or expired token) is counted **per client address** in the same
policy, so inventing identities never earns a fresh bucket.

### What happens over the limit

`action = "block"` answers `429` with the block page and logs a security event
with rule id `RL-001` and the policy name; `action = "log"` logs the same event
as `LogOnly` and lets the request continue. A site in `log_only_mode` logs
instead of blocking either way.

## Bounds

- At most 64 policies per site; templates of at most 32 segments; paths are
  matched on their first 64 segments.
- One identity verification per request at most, and only for an
  identity-keyed policy; keys and tokens longer than 8 KiB are not verified.
- Each policy tracks at most `max_keys` keys. Past that a key is evicted to make
  room: keys whose bucket has refilled (and so carry no state) first, else the
  oldest. Each eviction counts in
  `prxwaf_budget_events_total{subsystem="rate_limit", limit="key_evicted"}`;
  an evicted key starts again with a full bucket.
- Changing a site's policies starts its counters afresh.

## Clusters

Counters are kept **per node**: there is no cluster-wide quota. A client whose
requests reach `n` nodes can make up to `n` times a policy's limit. Size limits
per node, or keep a client on one node (sticky load balancing) where a limit
must hold exactly. `GET /api/system/features` lists this as
`cluster_rate_limit_quota`.

## Admin API

```bash
curl -s http://127.0.0.1:16827/api/rate-limits/<host_code> -H "Authorization: Bearer $TOKEN"
curl -s -X PUT http://127.0.0.1:16827/api/rate-limits/<host_code> \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"policies":[{"name":"login","path":"/login","methods":["POST"],"requests":5}]}'
```

Answers carry `api_key_hmac_secret` and an `HS*` JWT key as `********`; send
`********` back to keep the stored secret. `PUT` with `{}` removes every
policy. A config that does not compile answers `422` with the reason; an
unknown field answers `400`.

`GET /api/rate-limits` lists the sites whose policies can be read, each with
`host_code`, `host`, `port`, `source` and `read_only`. Every answer about one
site carries `source` and `read_only` too:

- `"source": "database"`: a site of the admin API; `PUT` replaces its policies.
- `"source": "config_file"`, `"read_only": true`: a `[[hosts]]` entry of the
  config file. `GET` answers the policies the running site enforces (secrets
  masked as above); `PUT` answers `409` and changes nothing, because the config
  file defines them: edit `[hosts.rate_limit]` there and restart. The admin UI
  shows such a site marked "Defined in config file", read-only. Its
  `host_code` is `cfg-` and 12 hex digits derived from the site's `host:port`
  (host lower-cased), so it stays the same across restarts and is the same on
  every node with the same config file.

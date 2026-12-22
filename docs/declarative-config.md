# Declarative configuration

`prx-waf apply`, `prx-waf diff` and `prx-waf export` keep the configuration of
a running Sylvode WAF in files, so it can live in Git, be reviewed as a pull
request and be put back after a change made by hand. They cover:

| List | What it holds |
|------|---------------|
| `sites` | sites (hosts) with their upstream, defence switches, load balancing, and per site: `backends`, `rate_limits`, `api_policy` |
| `custom_rules` | custom rules (conditions or a script) |
| `rule_overrides` | rule overrides (disable, log-only, action) |
| `semantic_policy` | the staged semantic policy entries |

Everything else (IP and URL lists, certificates, notifications, users, cluster
settings) is not covered yet; the admin API and UI stay the way to change it.

All three commands talk to the admin API of a running node, the same way the
`rules` commands do. Nothing is written to the database directly, so every
validation, approval, audit row, cluster publication and runtime reload of the
admin API applies to a change made from a file as well.

## Credentials and address

| Variable | Use |
|----------|-----|
| `PRX_WAF_ADMIN_TOKEN` | an admin JWT (`POST /api/auth/login`); valid for 24 hours |
| `PRX_WAF_ADMIN_USER`, `PRX_WAF_ADMIN_PASSWORD` | used when no token is set: the command signs in once and uses that session; for scheduled jobs, whose token would expire. The account cannot have a second factor |
| `PRX_WAF_ADMIN_URL` | `http://host:port` of the admin API; default: the `[api] listen_addr` of `--config` |

Credentials are only read from the environment, never from an argument, and
never printed. The account needs the admin role (`PolicyWrite` for `apply`,
`PolicyRead` for `diff` and `export`).

## The document

```yaml
apiVersion: prx-waf/v1
metadata:
  name: production        # free text, stored with the revision
  revision: "4f2a9c1"     # e.g. the Git commit; stored with the revision
sites:
  - host: shop.example.com
    port: 80
    upstream: { host: 10.0.1.20, port: 8080 }
    load_balance: round_robin
    backends:
      - { host: 10.0.1.20, port: 8080, weight: 2 }
      - { host: 10.0.1.21, port: 8080 }
    rate_limits:
      policies:
        - { name: login, path: /login, methods: [POST], requests: 10, window_secs: 60 }
        - { name: partner, path: /api/, key: identity, requests: 600 }
      identity:
        api_key_header: x-api-key
        api_keys:
          - { id: partner, key: "${env:PARTNER_API_KEY}" }
    api_policy:
      spec_file: openapi/shop.yaml   # relative to this file
      default_mode: observe
      routes:
        - { method: POST, path: /orders, mode: enforce }
custom_rules:
  - site: shop.example.com
    name: block-admin-from-outside
    conditions:
      - { field: path, operator: starts_with, value: /admin }
    action: block
rule_overrides:
  - { rule_id: "942100", site: "*", action: log, note: "FP on search" }
  - { rule_id: "941100", site: shop.example.com, enabled: false }
semantic_policy:
  - { site: "*", family: sqli, mode: log_only }
```

`prx-waf export` prints the live configuration in this format, which is the
easiest way to start: export, commit, then edit. The fields of every object
are the ones of the admin API (`docs/rate-limits.md`, `docs/api-security.md`,
`docs/semantic-tuning.md`, the custom rule and rule override routes in the
README; an override's `action` is the API's `action_override`); an unknown field is refused, so a typo is not
silently ignored.

`-f` takes a file or a directory. A directory is read without recursion: every
`*.yaml`, `*.yml` and `*.json` in name order, merged into one document (the
lists are concatenated). OpenAPI documents named by `spec_file` therefore live
in a subdirectory (`openapi/` above), where they are not read as configuration.

`${env:NAME}` anywhere in a string value is replaced by that environment
variable when the document is read (the `partner` API key above), so secrets
stay out of Git. A variable that is not set is an error.

## Keys: what counts as the same object

| Kind | Key |
|------|-----|
| site | `host:port` (host lower-cased) |
| backend | `<site>/<host>:<port>` |
| rate_limits, api_policy | the site key |
| custom_rule | `<site ref>/<name>` |
| rule_override | `<site ref>/<rule id>` |
| semantic_policy | `<site ref>/<family>` |

A site ref is `*` (every site), `host:port` (`:80` may be left out) or
`code:<host code>`. Sites get random codes when they are created, so a
document refers to them by `host:port`; `apply` resolves the code. Two live
objects with the same key (two sites with the same host and port, two custom
rules with the same name on one site) are reported as conflicts, and `apply`
refuses to run until one of them is renamed or deleted.

## What is compared

- A list that is absent is not managed: `apply` never touches it, and `diff`
  does not report it. A list that is present, even empty, claims every live
  object of its kind.
- For sites, backends and API policies, an optional field the document
  leaves out (`remarks`, `defense`, `load_balance`, `backends`, `rate_limits`,
  `api_policy`, `upstream.ip`, ...) keeps its live value and is not compared.
  Fields with a default (`port: 80`, `ssl: false`, `guard: true`,
  `enabled: true`, `log_only: false`, a backend's `weight: 1`) are compared at
  that default. `defense` is the whole block of switches (`bot`, `sqli`,
  `xss`, `scan`, `rce`, `sensitive`, `dir_traversal`, `owasp_set`, plus the
  optional CC settings); `export` prints it. Custom rules, rule overrides,
  rate limits and semantic entries are compared whole: the document is the
  complete object.
- A site's backends are managed when its `backends` list is present.
- Secrets are never stored or printed in clear. A rate-limit API key is
  compared by its SHA-256 (the same digest the admin API shows), so a document
  may carry either the key (best through `${env:...}`) or the `sha256` digest
  that `export` prints. HMAC and JWT keys are shown masked; `apply
  --rewrite-secrets` writes the rate limits of every site whose document
  carries a secret in clear, which is how a secret is rotated.
- An API policy is compared by the SHA-256 of its OpenAPI document and its
  route modes.

## Commands

```bash
prx-waf diff -f config/                 # what apply would change
prx-waf diff -f config/ --exit-code     # exit 2 when not in sync (CI, alerting)
prx-waf diff -f config/ --format json
prx-waf apply -f config/ --dry-run      # the plan, nothing changed
prx-waf apply -f config/                # create and update; never deletes
prx-waf apply -f config/ --prune        # also delete what is live but not declared
prx-waf export > live.yaml              # the live state as a document
```

The plan lists one line per object: `+` create, `~` update with the fields
that differ, `-` delete (with `--prune`), `?` live but not declared (without
`--prune`, nothing happens to it). Deletion is opt-in: without `--prune` a
change made by hand is reported but stays.

`apply` is idempotent. It writes in dependency order (sites, backends, rate
limits, API policies, custom rules, overrides, semantic policy; deletions in
the reverse order), then reads the live state again and compares. A second run
right after the first changes nothing. Custom rules are updated with their
`expected_version`, so a rule edited in between is refused rather than
overwritten.

A change that needs approval (`docs/access-control.md`, for example switching
an API route to enforce) is counted as held; it is applied when approved, and
the next `apply` finds nothing left to do.

## Revisions and drift

Every `apply` that leaves nothing pending records a configuration revision:
the document (secrets removed), its SHA-256, `metadata.name` and
`metadata.revision`, whether `--prune` was used, the counts, who applied it,
when, and an audit row `config.apply`. A run that changed nothing and applied
the same document again does not add a revision; it reports the one still in
force.

`GET /api/config/drift` compares the latest revision with the live state, so
a change made through the UI after the last `apply` shows up there and on the
admin page **Config Drift** (object, key, created/changed/deleted, fields).
Running `apply` again puts it back; `apply --prune` also removes objects added
by hand.

| Route | Permission | Body / answer |
|-------|------------|---------------|
| `GET /api/config/export` | read | `{document, objects, conflicts}` |
| `POST /api/config/diff` | read | `{document, prune}` → `{plan, summary}` |
| `GET /api/config/drift` | read | the latest revision against live: `{revision, in_sync, plan}` |
| `GET /api/config/revisions?limit=` | read | newest first, without the documents |
| `POST /api/config/revisions` | write | `{document, prune, summary}`; used by `apply` |

## GitOps

The Helm chart runs `prx-waf apply` as a Job after every install and upgrade,
and on a schedule when `gitops.schedule` is set (see `docs/kubernetes.md`).
Outside Kubernetes the same is a CI step or a cron entry:

```bash
PRX_WAF_ADMIN_URL=http://waf-main:9527 \
PRX_WAF_ADMIN_USER=gitops PRX_WAF_ADMIN_PASSWORD="$GITOPS_PASSWORD" \
  prx-waf apply -f config/
```

A pull request check can run `prx-waf diff -f config/` against production to
show what merging would change.

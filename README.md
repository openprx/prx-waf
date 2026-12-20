# PRX-WAF

> High-performance WAF built on Pingora

<!-- Badges placeholder -->
[![CI](https://github.com/openprx/prx-waf/actions/workflows/ci.yml/badge.svg?branch=next)](https://github.com/openprx/prx-waf/actions/workflows/ci.yml)
[![Sec Audit](https://github.com/openprx/prx-waf/actions/workflows/sec-audit.yml/badge.svg?branch=next)](https://github.com/openprx/prx-waf/actions/workflows/sec-audit.yml)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)
![Rust](https://img.shields.io/badge/rust-2024--edition-orange)
![PostgreSQL](https://img.shields.io/badge/postgresql-16%2B-blue)

PRX-WAF is a production-ready Web Application Firewall proxy built on [Pingora](https://github.com/cloudflare/pingora) (Cloudflare's Rust HTTP proxy library). It combines multi-phase attack detection, a Rhai scripting engine, ModSecurity rule support, CrowdSec integration, and a Vue 3 admin UI into a single deployable binary. A few features exist in the code but do not act on traffic yet; [Feature status](#feature-status) lists them.

---

## Features

- **Pingora reverse proxy** — HTTP/1.1, HTTP/2, HTTP/3 via QUIC (Quinn); weighted round-robin load balancing; one site runtime (pools, cache, response checks, timeouts) on every protocol ([docs/protocol-matrix.md](docs/protocol-matrix.md))
- **10+ attack detection checkers** — SQL injection, XSS, RFI/LFI, SSRF, path traversal, command injection, scanner detection, protocol violations
- **libinjection-based SQLi/XSS detection** — battle-tested libinjection fingerprint engine for accurate SQL injection and XSS detection with low false-positive rates
- **SSRF protection** — URL validation with public-IP enforcement and scheme-allowlist modes; blocks requests to RFC-1918 / loopback / link-local addresses
- **DNS rebinding guard** — IP pinning after initial DNS resolution prevents mid-request DNS rebinding attacks
- **Iterative URL decoding** — up to 5 rounds of percent-decoding before analysis, preventing double/triple-encoding bypass techniques
- **CC/DDoS protection** — sliding-window rate limiting per IP with configurable thresholds
- **Rate-limit policies per route and identity** — per-site limits for route templates (`/api/users/{id}`, `/api/*`), counted per client address or per verified API key / JWT subject, with their own burst, window and block or log action; most specific policy wins; per-node counters ([docs/rate-limits.md](docs/rate-limits.md))
- **Signed rule packs** — CRS packs installed while the proxy runs: Ed25519-signed manifest with per-file SHA-256, trusted keys from config, staging compile with a rule diff, approval before anything changes, canary by share of requests or by site with per-pack counters, atomic swap without restart, one-step rollback, audit log, cluster workers verify the signature themselves ([docs/rule-packs.md](docs/rule-packs.md))
- **Interactive challenge** — custom rules with action `challenge` answer browser navigations with a self-hosted proof-of-work page (no third-party service) and a signed, HttpOnly clearance cookie bound to the site, the client network and the user agent; API clients get an explicit non-interactive policy (403, 429 or log); per-site settings in the config file, the admin API and the admin UI ([docs/challenge.md](docs/challenge.md))
- **Rhai scripting engine** — write custom detection rules in a sandboxed scripting language
- **OWASP CRS rule support** — load and manage OWASP Core Rule Set in YAML format
- **ModSecurity rule parser** — import SecRule directives (basic subset: ARGS, REQUEST_HEADERS, REQUEST_URI, REQUEST_BODY)
- **Override reload without downtime** — `POST /api/rules/reload` rebuilds the per-rule override layer in the running process; the CRS rule files themselves are compiled once at startup and need a restart
- **Sensitive word detection** — Aho-Corasick multi-pattern matching for PII / credential leakage
- **Anti-hotlinking protection** — Referer-based validation per host
- **CrowdSec integration** — Bouncer (decision cache from LAPI) + AppSec (remote HTTP inspection) + Log Pusher
- **SSL/TLS automation** — Let's Encrypt via instant-acme (ACME v2); auto-renewal; per-name certificates by SNI (exact, wildcard, default) on HTTPS and HTTP/3, swapped live on renewal, upload or file change ([docs/tls-certificates.md](docs/tls-certificates.md))
- **Response caching** — moka LRU in-memory cache with TTL and size limits
- **PostgreSQL 16+ storage** — all configuration, rules, logs, and stats persisted
- **Vue 3 Admin UI** — JWT + TOTP authentication; real-time WebSocket monitoring; embedded in the binary
- **Real-time WebSocket monitoring** — live traffic stats and security event stream
- **Notification system** — Email (SMTP), Webhook, Telegram alerts
- **AES-256-GCM encryption at rest** — sensitive config values (API keys, passwords) encrypted in PostgreSQL
- **Docker & systemd deployment** — signed multi-arch images on `ghcr.io/openprx/prx-waf`, Docker Compose files and systemd unit examples included

### What this build enforces

<!-- capabilities:begin -->
<!-- Generated from docs/capabilities.json by scripts/capabilities.py render; do not edit. -->

What version 0.4.1 enforces with the shipped `configs/default.toml` (`prx-waf info` prints the same for any configuration, `GET /api/system/manifest` for a running node, with the commit):

| | |
|---|---|
| OWASP CRS pack | OWASP CRS v4.25.0 (full, complete): 297 rules declared, 294 compiled (235 request, 59 response), 3 not enforced (listed by `GET /api/rules/registry`) |
| Lane 2 semantic rules | 115 rule keys in 10 attack families; 81 ship on, 34 off |
| Lane 2 as shipped | enabled, `log_only`, `rollout_bps = 0`, 81 rule keys on |
| Lane 2 without `[content_security]` | disabled, `log_only`, `rollout_bps = 0`, 81 rule keys on |

| Protocol | Compiled | Enabled in default config | Notes |
|---|---|---|---|
| `http/1.1` | yes | yes | Plaintext and TLS reverse proxy, WebSocket Upgrade, SSE. |
| `http/2` | yes | no | TLS ALPN h2 when TLS listener is active; h2c on plaintext when enabled. |
| `http/3` | yes | no | QUIC listener over UDP when TLS certificates are available and enable_http3 = true. |
| `websocket` | yes | yes | HTTP/1.1 Upgrade passthrough with connection limits and drain. |
| `sse` | yes | yes | Incremental streaming across HTTP/1.1, HTTP/2, and HTTP/3. |

Not finished (see [Feature status](#feature-status)):

- **WASM plugins** (experimental): Stored plugins are compiled and listed at startup, but the gateway request path never calls them, so no plugin inspects, blocks or changes a request.
- **Reverse tunnels** (experimental): A tunnel client can register over /ws/tunnel and is kept alive, but no proxied request is forwarded through a tunnel.
- **Cluster-wide rate-limit quotas** (not implemented): Rate-limit policies and the site-wide CC limit count requests on each node separately; nodes share no counters. A client whose requests reach n nodes can make up to n times a policy's limit.

These are the CRS rules this build compiles, not a count of every detection: the native detectors, bot signatures, GeoIP, CrowdSec, IP intelligence and custom rules are separate mechanisms with their own sources and conditions, and adding them up would mislead.
<!-- capabilities:end -->

---

## Quick Start

### Docker Compose

Every tagged release publishes a multi-arch (`linux/amd64` + `linux/arm64`)
image to `ghcr.io/openprx/prx-waf`, so nothing is compiled here.

```bash
git clone https://github.com/openprx/prx-waf
cd prx-waf

# Configure secrets in one place: copy the template and fill it in.
cp .env.example .env
# At minimum set JWT_SECRET and MASTER_KEY (each >= 32 chars). Generate with:
#   openssl rand -hex 32
# Also set POSTGRES_PASSWORD (database superuser) and PRXWAF_DB_PASSWORD
# (unprivileged role the WAF connects as); generate each with:
#   openssl rand -hex 24
# docker-compose refuses to start if these required secrets are missing.
# Upgrading an existing database volume? The new passwords do not change it by
# themselves: follow the upgrade steps in .env.example first.

docker compose up -d          # pulls ghcr.io/openprx/prx-waf:latest

# Admin UI: http://localhost:16827  (docker-compose.yml maps host 16827 -> container 9527)
# Default credentials: admin / <ADMIN_PASSWORD, or the random one printed to the
# logs on first start>  (change immediately)
```

The clone is for the compose file, `configs/` and `rules/`, which the compose
file bind-mounts; the WAF itself comes from the registry.

The compose file defines the container's health check itself. The image does not
carry one — a registry stores it as an OCI image, and the OCI image
configuration has no field a `HEALTHCHECK` could go in. If you run the image
with a bare `docker run`, pass
`--health-cmd 'curl -fsS http://localhost:9527/health'` to get the same
behaviour.
`/health` is liveness. For a readiness probe (a load balancer, a Kubernetes
`readinessProbe`) use `GET /ready`, which also fails while the CRS rule pack
is missing or degraded.

`latest` tracks the newest stable release and never a pre-release. Pin an exact
version in production:

```bash
PRX_WAF_VERSION=v0.4.1 docker compose up -d
```

The image is signed with [cosign](https://docs.sigstore.dev/) in keyless mode —
there is no long-lived signing key — and carries SLSA build provenance. Verify
before you run it:

```bash
cosign verify ghcr.io/openprx/prx-waf:v0.4.1 \
  --certificate-identity-regexp '^https://github\.com/openprx/prx-waf/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'

gh attestation verify oci://ghcr.io/openprx/prx-waf:v0.4.1 --repo openprx/prx-waf
```

To run your own build instead of the published image:

```bash
cargo build --release
mkdir -p data      # Dockerfile.prebuilt copies data/; `prx-waf geoip download` fills it
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

All security-critical settings can be configured via `.env` / environment
variables — see [`.env.example`](.env.example) for the full, documented list
(required secrets, reverse-proxy trust, cluster, database). Environment values
override the matching TOML fields.

### Manual Build

**Prerequisites:** Rust 1.95+, PostgreSQL 16+

The Rust floor is `rust-version` in the workspace manifest, so `cargo` names it
before it compiles anything rather than failing somewhere in the dependency
graph. Building the admin UI as well needs Node 20+ and `npm ci && npm run
build` in `web/admin-ui`; `crates/waf-api` embeds `web/admin-ui/dist` into the
binary at compile time, and a checkout ships that directory empty.

```bash
# Clone
git clone https://github.com/openprx/prx-waf
cd prx-waf

# Build release binary
cargo build --release

# Create database
createdb prx_waf
createuser prx_waf

# Run migrations and seed admin user
./target/release/prx-waf -c configs/default.toml migrate
./target/release/prx-waf -c configs/default.toml seed-admin

# Start the proxy + API server
./target/release/prx-waf -c configs/default.toml run
```

---

## CLI Reference

```
prx-waf [OPTIONS] <COMMAND>

Options:
  -c, --config <FILE>   Config file path [default: configs/default.toml]

Commands:
  run          Start proxy + management API (blocks forever)
  run --upgrade  Take the listening sockets over from a prx-waf already running
                 on this host, so a config or binary change costs no dropped
                 connections. See docs/graceful-upgrade.md for the procedure —
                 the order of the two commands matters.
  migrate      Run database migrations only
  seed-admin   Create default admin user (username: admin, password: $ADMIN_PASSWORD if set, else a random 24-char password printed once to stdout)
  crowdsec     CrowdSec integration management
  rules        Rule management (list, info, enable, disable, validate, export) and signed
               CRS rule packs (import, packs, approve, canary, promote, abort, rollback, reload)
  sources      Approved rule pack sources (list, add, remove, update, sync)
  bot          Bot detection management (list, add, remove, test)
  cluster      Cluster configuration and the API calls for live cluster actions
  info         Version, commit, CRS rule counts, Lane 2 rule keys and mode, feature status
               (--format json); `prx-waf --version` prints the version and commit
  apply        Apply declarative configuration files through the admin API
               (-f <dir|file>, --dry-run, --prune); see docs/declarative-config.md
  diff         What apply would change, and what is live but not declared (--exit-code)
  export       The live configuration as a declarative document (secrets masked)
  backup       Consistent backup of the database, rule pack store and cluster certificates
               (-o <dir>, --include-events); manifest with SHA-256 digests
  restore      Verify and restore a backup (-i <dir>, --dry-run, --replace, --allow-migrate);
               see docs/disaster-recovery.md
```

Kubernetes: the Helm chart in `deploy/helm/prx-waf` installs a standalone node
or a Main with workers, with GitOps apply jobs; see
[docs/kubernetes.md](docs/kubernetes.md). Backup, restore, Compose upgrade and
the RTO/RPO model: [docs/disaster-recovery.md](docs/disaster-recovery.md);
capacity and service limits: [docs/capacity.md](docs/capacity.md).

### Cluster Commands

`status` and `nodes` print what the configuration file says; the live state is
`GET /api/cluster/status` and `GET /api/cluster/nodes` (any signed-in user).
The other commands change nothing themselves and exit non-zero with the exact
request to send instead:

```bash
prx-waf cluster status | nodes          # Configuration only; points at the live routes
prx-waf cluster token generate --ttl 24h  # Prints POST /api/cluster/token {"ttl_ms": ...} (admin, main node)
prx-waf cluster remove <node-id>        # Prints POST /api/cluster/nodes/remove {"node_id": ...} (admin, main node)
prx-waf cluster promote | demote <id>   # Not implemented: no route; the main is configured or elected
prx-waf cluster cert-init ...           # Generates the cluster CA and node certificates
```

### CrowdSec Commands

```bash
prx-waf crowdsec status             # Show integration status
prx-waf crowdsec decisions          # List active decisions from LAPI
prx-waf crowdsec test               # Test LAPI connectivity
prx-waf crowdsec setup              # Interactive setup wizard
```

### Rule Management Commands

Reads report the rule set this build actually enforces (the `[owasp] rules_dir` pack, with the
operator overrides from the database layered on), so they answer "what is this WAF doing" rather
than "what is in some file". The pack is found relative to the configuration file, so they work
from any directory.

```bash
# What is enforced, and in what state
prx-waf rules list                        # Every enforced rule + its effective state
prx-waf rules list --category sqli        # Filter by category
prx-waf rules list --source sqli          # Filter by source file
prx-waf rules list --state disabled       # active | disabled | log_only | overridden
prx-waf rules list --host <code>          # States in force for one host
prx-waf rules info <rule-id>              # One rule in detail (CRS-942100 or 942100)
prx-waf rules search <query>              # Same listing, filtered by id/name/category/source
prx-waf rules stats                       # Enforced/declared/rejected + override totals

# Changing a rule (writes an override row; see "Reloading" below)
prx-waf rules enable <rule-id>            # Cancel an override
prx-waf rules disable <rule-id>           # Stop evaluating the rule
prx-waf rules disable <rule-id> --log-only  # Keep evaluating + auditing, stop scoring

# Rule files
prx-waf rules validate <path>             # Parse-check a rule file (reads `[rules]`, not the enforced set)
prx-waf rules export [--format yaml] [--host CODE]
                                          # Dump the enforced set — same source as `list`/`stats`.
                                          # Inventory on stdout, everything else on stderr.

# Signed CRS rule packs (docs/rule-packs.md). These call the admin API of the
# running process with the admin JWT in PRX_WAF_ADMIN_TOKEN (never an argument).
prx-waf rules import <dir|pack.tar[.zst]|url>  # Verify, install and compile; prints the diff. Not in force yet
prx-waf rules packs                       # Pack in force, canary, installed packs, history
prx-waf rules approve <digest>            # Put an installed pack in force (no restart)
prx-waf rules canary <digest> --percent 10 [--site CODE]  # Run it on a share of requests first
prx-waf rules promote | abort             # Approve or drop the canary
prx-waf rules rollback                    # Back to the pack in force before the last approval
prx-waf rules reload                      # Recompile the pack in force from disk and swap it in
prx-waf rules update [source]             # Fetch and install from approved sources

# Approved sources: the only URLs a pack is fetched from
prx-waf sources list                      # Configured and API-added sources
prx-waf sources add <name> <https-url>    # Approve a URL (https; http only to loopback)
prx-waf sources remove <name>
prx-waf sources update [name] | sync      # Fetch and install (still needs approve)

# Bot detection
prx-waf bot list                          # List known bot signatures
prx-waf bot add <pattern> [--action block|allow]
prx-waf bot remove <pattern>
prx-waf bot test <user-agent>             # Test a user-agent against bot rules
```

---

## Configuration

Configuration is loaded from a TOML file (default: `configs/default.toml`).

```toml
[proxy]
listen_addr     = "0.0.0.0:80"
# Serves a certificate per name (SNI: exact, then wildcard, then the default)
# from tls_cert_pem/tls_key_pem, [http3] cert_pem/key_pem, each site's
# cert_file/key_file and the `certificates` table (ACME, API uploads). Bound
# when a certificate loads at startup or ACME is enabled. Changes are served
# without a restart; a broken replacement keeps the previous certificate.
# See docs/tls-certificates.md.
listen_addr_tls = "0.0.0.0:443"
# tls_cert_pem  = "/etc/prx-waf/tls/cert.pem"   # the default certificate; both, or neither
# tls_key_pem   = "/etc/prx-waf/tls/key.pem"
# tls_reload_interval_secs = 60                 # file poll; 0 = off
worker_threads  = 4          # optional; unset or 0 = the CPUs this process may use
# X-Forwarded-For, X-Real-IP and X-Forwarded-Proto sent to the origin are always
# the WAF's own (with trust_proxy_headers = true, a trusted proxy's
# X-Forwarded-For chain is kept, with the proxy appended); True-Client-IP,
# Client-IP, X-Client-IP and X-Cluster-Client-IP are never forwarded. Names
# match in any case, any byte but a letter or digit read as `-`.
forward_client_host_headers = false  # true forwards the client's X-Original-URL,
                                     # X-Rewrite-URL, X-Forwarded-Host, Forwarded,
                                     # X-Forwarded-Port/-Prefix/-Ssl/-Scheme/-Server,
                                     # X-Host, X-Original-Host,
                                     # X-HTTP-Host-Override, Front-End-Https,
                                     # X-Url-Scheme (those requests skip the cache)
request_content_encoding = "refuse"  # 415 for an encoded request body; "passthrough"
                                     # forwards it, inspected only as encoded bytes

[api]
listen_addr = "127.0.0.1:9527"

[storage]
database_url    = "postgresql://prx_waf_app:<PRXWAF_DB_PASSWORD>@127.0.0.1:5432/prx_waf"
max_connections = 20

[cache]
enabled          = true
max_size_mb      = 256
default_ttl_secs = 60
max_ttl_secs     = 3600

[http3]
enabled     = false
listen_addr = "0.0.0.0:443"
cert_pem    = "/etc/ssl/certs/server.pem"
key_pem     = "/etc/ssl/private/server.key"
# On a non-443 listen port, every [[hosts]] entry served over HTTP/3 must
# declare that same port — see "HTTP/3 on a non-default port" below.

[security]
admin_ip_allowlist      = []        # empty = allow all
max_request_body_bytes  = 10485760  # 10 MB
api_rate_limit_rps      = 100
cors_origins            = []

# --- Rule Management ---
[rules]
dir                    = "../rules" # relative to this config file; PRXWAF_RULES_DIR (absolute) overrides
hot_reload             = true       # enable file watching
reload_debounce_ms     = 500
enable_builtin_owasp   = true       # built-in OWASP CRS subset
enable_builtin_bot     = true       # built-in bot detection
enable_builtin_scanner = true       # built-in scanner detection

# Signed CRS rule packs installed at runtime (docs/rule-packs.md). Off unless
# store_dir is set. `[[rules.sources]]` is not read by the proxy; pack sources
# are `[[rule_packs.sources]]`.
# [rule_packs]
# store_dir    = "../data/rule-packs"   # relative to this config file
# trusted_keys = ["<64 hex characters of an Ed25519 public key>"]
# keep         = 5                      # installed packs kept on disk
# [[rule_packs.sources]]
# name = "crs"
# url  = "https://rules.example.com/prx-waf-crs.tar.zst"

# --- Cluster ---
[cluster]
enabled     = false
node_id     = ""                  # auto-generated if empty
role        = "auto"              # auto | main | worker
listen_addr = "0.0.0.0:16851"    # QUIC inter-node communication
seeds       = []                  # seed node addresses

[cluster.crypto]
auto_generate = true

# --- CrowdSec Integration ---
[crowdsec]
enabled               = false
mode                  = "bouncer"   # bouncer | appsec | both
lapi_url              = "http://127.0.0.1:8080"
api_key               = ""
update_frequency_secs = 10
fallback_action       = "allow"     # allow | block | log — what the bouncer does
                                    # when LAPI is unreachable AND the decision
                                    # cache is empty (a stale-but-populated cache
                                    # keeps enforcing and does not trigger this).
                                    # "block" refuses every request during a LAPI
                                    # outage; keep "allow" unless you mean it.

# Optional: AppSec endpoint
# appsec_endpoint = "http://127.0.0.1:7422"
# appsec_key      = "<appsec-key>"

# --- Static hosts (also managed via Admin UI / DB) ---
# [[hosts]]
# host        = "example.com"
# port        = 80
# remote_host = "127.0.0.1"
# remote_port = 8080
# ssl         = false
# guard_status = true
# upstream_ssl = false   # see "Site TLS vs upstream TLS" below
```

### Backend pools: config file and admin API

A site can spread its traffic over a pool of backends instead of its single
`remote_host:remote_port`. The pool is defined either in the config file

```toml
[[hosts]]
host        = "shop.example"
port        = 80
remote_host = "127.0.0.1"     # used only while the pool is empty
remote_port = 8080
load_balance_strategy = "weighted_round_robin"   # round_robin (default) | weighted_round_robin | ip_hash | least_connections
backends = [
  { host = "10.0.0.11", port = 8080, weight = 3 },
  { host = "10.0.0.12", port = 8080 },             # weight defaults to 1
]
```

or, for a site created through the admin API, as `lb_backends` rows
(`POST /api/lb-backends` with `host_code`, `backend_host`, `backend_port`,
`weight`, `enabled`; `PUT` and `DELETE /api/lb-backends/:id`), with the
strategy set by `load_balance_strategy` on `POST /api/hosts` or
`PUT /api/hosts/:id`. Both mean the same thing: the enabled backends form the
pool, a non-empty pool is balanced with the site's strategy, and every backend
is health checked by TCP connect every 10 seconds; a backend that fails is
taken out of rotation until it answers again (if every backend fails, the whole
pool is used rather than none). The per-row `health_check_url` and
`health_check_interval_secs` columns are stored but not used.

An admin API change takes effect at once, without a restart: the pool is
rebuilt and swapped in one step, backends that stay keep their observed health,
and the old pool's health check stops. Every site and backend write answers
with a `runtime` object stating whether the change is live:

```json
{ "success": true, "data": { ... },
  "runtime": { "applied": true, "host_code": "…", "backends": 2, "strategy": "round_robin" } }
```

`"applied": false` comes with a `reason`; the change is stored but the proxy
does not serve it.

**Hosts that do not resolve.** The admin API refuses a site or backend write
whose `remote_host` or `backend_host` does not resolve from the node serving
the API, with `400` and the message `… does not resolve from this node;
nothing was stored`; nothing is stored. An IP address is never looked up. A
name that stops resolving later, or one in the config file or written before
this check, never stops the proxy: a pool member that does not resolve is
skipped and marked down until it resolves again (the health check re-resolves
every name every 10 seconds), a site whose only upstream does not resolve
answers `502`, every other site is served, and startup logs a warning naming
each such host. On the request path the warning is rate-limited to one line
every 10 seconds.

**Precedence.** A config-file site owns its route. When the config file and the
database both define a site on the same `host:port`, the config-file site is
served, the database site is not (and gets no pool), startup logs a warning
naming it, and its writes answer `"applied": false`. A database site on the same
hostname but another port is served on its own `host:port`; the bare hostname
(ports 80 and 443) stays with the config-file site.

**Cluster.** Site, backend pool, and policy changes on the main node are pushed
to cluster workers over mTLS via the transactional publish outbox and verified
against per-node effective runtime digests (`GET /api/cluster/policy` and
`GET /api/operations`). Local config-file overrides remain explicit and are
reported as shadowed rather than silently marked consistent.

### Site TLS vs upstream TLS

`ssl` describes the **site**: it is the flag ACME issues and renews a
certificate against. It is *not* a statement about the origin, but until
`upstream_ssl` existed it decided that too — on HTTP/1.1 and HTTP/3 alike — so
the commonest reverse-proxy arrangement there is,

```toml
[[hosts]]
host        = "site.example"
port        = 443
ssl         = true          # public HTTPS
remote_host = "127.0.0.1"
remote_port = 8080          # plaintext origin
```

dialled `https://127.0.0.1:8080` and answered `502 Bad Gateway`. Add
`upstream_ssl = false` and the origin is dialled in cleartext while the site
keeps its certificate; `upstream_ssl = true` on a plaintext site does the
reverse.

Leaving `upstream_ssl` unset keeps the old behaviour exactly — it falls back to
`ssl` — so nothing changes on upgrade, and in particular an origin connection
that really was encrypted is not silently downgraded. Every host still relying
on that fallback is named in a warning at startup; setting `upstream_ssl` either
way silences it.

### HTTP/3 and the other protocols

HTTP/3 serves a site with the same runtime as HTTP/1.1 and HTTP/2: the same
backend pool pick, response cache, response-phase detectors, upstream timeouts
and logs. Where it differs (it buffers bodies, never reads `X-Forwarded-For`,
and drops its connections on a graceful upgrade), and the one combination
refused at config load (`[proxy.upstream_timeouts] write_ms` with HTTP/3
enabled), are listed in [docs/protocol-matrix.md](docs/protocol-matrix.md).

### HTTP/3 on a non-default port

A `[[hosts]]` entry is routable under `host:port`. It is *additionally* routable
under the bare `host` only when its `port` is 80 or 443 — a request for
`example.com:31337` does not inherit the `example.com:80` policy, deliberately.

HTTP/3 carries no `Host` header. It is routed on RFC 9114's `:authority`, and
clients include the port there whenever it is not the scheme default:
`curl --http3 https://site.example:18443/` sends `:authority:
site.example:18443`. So an off-port HTTP/3 listener must be matched by hosts
declared on that same port:

```toml
[http3]
enabled     = true
listen_addr = "0.0.0.0:18443"

[[hosts]]
host        = "site.example"
port        = 18443          # the [http3] listen port — not 443
remote_host = "127.0.0.1"
remote_port = 8080
```

Declare `port = 443` instead and every HTTP/3 request 404s: the lookup key is
`site.example:18443`, the registered key is `site.example:443`, and the
bare-hostname fallback is withheld because 18443 is not a default port. The
upstream is never contacted, and nothing in the log mentions the port.

The rule is the router's, not HTTP/3's — HTTP/1.1 on a non-default port has
always behaved this way. HTTP/3 is just the first protocol here that is commonly
run off-port, e.g. unprivileged or behind a NAT. Serving one site on both a
default and a non-default port takes one `[[hosts]]` entry per port.

---

## Rule Management

The enforced rules are the OWASP CRS pack (YAML) and the operator-managed rules in the database (custom rules, IP/URL lists, bot patterns, overrides), which apply without a restart. A new CRS pack is installed at runtime as a signed rule pack: verified against configured Ed25519 keys and per-file SHA-256, compiled in a staging engine, shown as a diff, and put in force only on approval, optionally after a canary, with one-step rollback ([docs/rule-packs.md](docs/rule-packs.md)). `[[rules.sources]]` is not read by the proxy. The formats below are what `prx-waf rules validate` parses.

### Rule Formats

| Format | Extension | Description |
|--------|-----------|-------------|
| YAML | `.yaml`, `.yml` | Native PRX-WAF format |
| ModSecurity | `.conf` | SecRule directives (basic subset) |
| JSON | `.json` | JSON array of rule objects |

### YAML Rule Format

```yaml
- id: "CUSTOM-001"
  name: "Block admin path"
  description: "Block access to /admin from untrusted IPs"
  category: "access-control"
  source: "custom"
  enabled: true
  action: "block"
  severity: "high"
  pattern: "^/admin"
  tags:
    - "admin"
    - "access-control"
```

### ModSecurity Rule Format (basic subset)

```apache
SecRule REQUEST_URI "@rx /admin" \
    "id:1001,phase:1,deny,status:403,msg:'Admin path blocked'"

SecRule ARGS "@contains <script>" \
    "id:1002,phase:2,deny,status:403,msg:'XSS attempt'"
```

### Reloading

Two different things can change, and they reload differently.

**Operator overrides** (`rules enable` / `rules disable`, the Admin UI, or a direct edit of the `rule_overrides` table) live in the database. A running process rebuilds that layer in place, with no dropped connections:

```bash
curl -X POST http://127.0.0.1:9527/api/rules/reload \
     -H "Authorization: Bearer <admin JWT>"
```

The Admin UI and `POST /api/rules/overrides` already trigger this on every write, so the endpoint is only needed for changes made out of band — the CLI against a shared database, a migration, a `psql` session.

**The CRS rule pack** is the directory `[owasp] rules_dir` names, resolved against the directory of the configuration file and never against the working directory; unset, it is `../rules/owasp-crs` from there, which is where the release tarball, both container images and every compose file put it (`--config /app/configs/default.toml` reads `/app/rules/owasp-crs`). `PRXWAF_OWASP_RULES_DIR` (an absolute path) overrides it; the systemd unit sets it to `/opt/prx-waf/rules/owasp-crs` because its configuration lives in `/etc/prx-waf`. `rule_pack = "minimal"` selects the three-rule pack compiled into the binary instead (no CRS coverage); nothing else ever selects it. A pack directory that is missing, unreadable or yields no rule is **not** replaced by that pack: the CRS enforces nothing, the startup log has an ERROR naming the path tried, and `GET /ready` answers 503. A pack that loads but is degraded — a source failed to parse, a rule failed for a defect of the pack (an invalid value, a missing wordlist), or fewer rules than the pack's own `pack.toml` states — is logged at ERROR and is not ready either, unless `[owasp] ready_when_degraded = true`. Rules the engine cannot evaluate by design (listed in the load summary) do not degrade the pack. The startup log, `GET /api/rules/registry` (`data.pack`) and `GET /api/system/readiness` report the pack's path, `sha256` digest, compiled request/response and rejected counts, and status.

**The CRS rule files** are compiled into matchers at startup and again only when asked: `prx-waf rules reload` (`POST /api/rule-packs/reload`) recompiles the pack in force from disk and swaps it in atomically, without a restart; a pack that does not compile ready is refused and the running one stays. Approving, promoting or rolling back a signed rule pack swaps the same way. There is no file watcher and no SIGHUP handler.

### Feature status

These features exist in the code but do not do what their name suggests yet. `GET /api/system/features` (any signed-in user) returns the same list, and the API refuses writes that would store something that does nothing.

| Feature | Status | What happens | What the API does |
|---|---|---|---|
| WASM plugins | experimental | Stored plugins are compiled and listed at startup, but the request path never calls them | `POST /api/plugins` and `POST /api/plugins/:id/enable` answer `422`; list, disable and delete work |
| Reverse tunnels | experimental | A client can register over `/ws/tunnel`, but no request is forwarded through a tunnel | `POST /api/tunnels` answers `422`; list, delete and existing tunnels' connections work |

### Built-in Rules

Built-in rules are compiled into the binary and loaded automatically (configurable):

- **OWASP CRS** — Common attack signatures (SQLi, XSS, RCE, scanner detection)
- **Bot Detection** — Known malicious bots, AI crawlers, headless browsers
- **Scanner Detection** — Vulnerability scanner fingerprints (Nmap, Nikto, etc.)

---

## Architecture

PRX-WAF is organized as a 7-crate Cargo workspace:

```
prx-waf/
├── crates/
│   ├── prx-waf/        Binary: CLI entry point, server bootstrap
│   ├── gateway/        Pingora proxy, HTTP/3, SSL automation, caching, tunnels
│   ├── waf-engine/     Detection pipeline, rules engine, checks, plugins, CrowdSec
│   ├── waf-storage/    PostgreSQL layer (sqlx), migrations, models
│   ├── waf-api/        Axum REST API, JWT/TOTP auth, WebSocket, static UI
│   ├── waf-common/     Shared types: RequestCtx, WafDecision, HostConfig, config
│   └── waf-cluster/    Cluster consensus, QUIC transport, rule sync, certificates
├── migrations/         SQL migration files (0001–0014)
├── configs/            Example TOML config files
├── rules/              Rule files directory (YAML, ModSec, JSON)
└── web/admin-ui/       Vue 3 admin SPA (served embedded in waf-api)
```

### Request Flow

```
Client Request
    │
    ▼
Pingora Listener (TCP/TLS/QUIC)
    │
    ▼
WafEngine Pipeline (18 phases)
    ├── Phase 1-4:  IP/URL whitelist + blacklist (CIDR)
    ├── Phase 5:    CC/DDoS rate limiting
    ├── Phase 6:    Scanner detection
    ├── Phase 7:    Bot detection
    ├── Phase 8:    SQL injection
    ├── Phase 9:    XSS
    ├── Phase 10:   RCE / command injection
    ├── Phase 11:   Directory traversal
    ├── Phase 12:   Custom rules (Rhai scripts + JSON DSL)
    ├── Phase 13:   OWASP CRS
    ├── Phase 14:   Sensitive data detection
    ├── Phase 15:   Anti-hotlinking
    ├── Phase 16:   CrowdSec bouncer + AppSec
    ├── Phase 17:   GeoIP access control
    └── Phase 18:   Community threat-intelligence blocklist
    │
    ▼
HostRouter → Upstream (with load balancing)
```

---

## Performance

Measured with [`tests/perf/run.sh`](tests/perf/run.sh); full numbers, conditions
and caveats in [`tests/perf/RESULTS.md`](tests/perf/RESULTS.md).

On an AMD Ryzen 9 5900HX (8 physical cores, 16 logical), shipping default
configuration, plaintext HTTP/1.1, `oha` at 50 connections against a
near-zero-work origin, with the WAF pinned to four hardware threads on two
physical cores:

| workload | origin | prx-waf, no detection | prx-waf, shipping default | added latency (p50, unsaturated) |
|---|--:|--:|--:|--:|
| small GET | 169,700 rps | 58,078 rps | **9,517 rps** | **+0.42 ms** |
| 1 KiB JSON POST | 160,776 rps | 45,832 rps | **1,789 rps** | **+2.18 ms** |
| 64 KiB multipart upload | 89,098 rps | 21,764 rps | **4,237 rps** | **+0.90 ms** |
| 1 MiB body POST | 26,889 rps | 2,130 rps | **306 rps** | not measured |

Three things an operator should know before deploying:

* **These are four-worker-thread numbers on two physical cores.** `[proxy]
  worker_threads` sizes the data plane and, unset, follows the CPUs the process
  may actually use — the cgroup quota and affinity mask, not `nproc`. Releases
  before it ran the whole data plane on one thread whatever the machine, and
  every figure recorded then was roughly 2–3× lower.
* **Cost is driven by request-body size, not request rate — and the shipped
  defaults now bound it.** `[content_security.lane1] max_body_bytes` defaults to
  64 KiB, the same boundary CRS already draws, which is worth **20–75×** on
  large-body workloads: a 64 KiB upload costs 565 µs of CPU under Lane 1 against
  42.7 ms unbounded. The price is that `sqli` / `xss` / `rce` / `dir_traversal`
  see none of a body over 64 KiB — not a truncated prefix, none of it. Raise the
  key if your application legitimately posts larger bodies.
* **Sustained attack traffic grows memory to gigabytes** (106 MiB → 4.1 GiB in
  ten seconds), because every blocked request writes to the database through a
  20-connection pool. This got worse, not better, when the data plane went wide.
  Give the process a memory limit.

Resource limits, queue capacities, timeouts and what happens when each is
exceeded are documented separately in [`docs/dos-budget.md`](docs/dos-budget.md),
and every one of them now has a counter on `/metrics` — see
[`docs/metrics.md`](docs/metrics.md).

This is deliberately **not** a CI gate — see
[`tests/perf/README.md`](tests/perf/README.md#why-this-is-not-a-ci-gate).

---

## Metrics

Prometheus exposition on **`127.0.0.1:9127/metrics`**, on by default. (Not 9090:
that is Prometheus's own port, and a node-local Prometheus is the intended
scraper.)

```
curl -s http://127.0.0.1:9127/metrics
```

```
[metrics]
enabled = true
listen_addr = "127.0.0.1:9127"
max_host_labels = 128
```

Seven metrics: RED by host and decision, the detection mix by phase, per-lane
detection cost (Lane 1 / CRS / Lane 2 are timed separately, because they share
no work and their cost ordering inverts with body size), and a counter for every
bounded resource in [`docs/dos-budget.md`](docs/dos-budget.md) — so "how much
inspection am I losing" is a query rather than a log grep.

**Cardinality is a property of the config, not of the traffic.** Every label
except `host` is a compile-time enumeration; `host` is the configured host a
request routed to, bounded by `max_host_labels` and folded into `__other__` past
it, with the fixed values `__unrouted__` (no route matched) and `__invalid__`
beside it. Client IP, rule id, path and user agent are never labels. Total
series is `29 × max_host_labels + 482` — 4 194 at the default, whatever the
traffic does.

The endpoint is **unauthenticated by design** and its own listener, not a route
on the management API: Prometheus cannot carry a JWT well, and reusing the admin
token would put a credential that can rewrite rules and replace certificates
into the monitoring system's config file. The bind address is the access
control, which is why it defaults to loopback and warns at startup when it does
not. Full reference: [`docs/metrics.md`](docs/metrics.md).

---

## API Reference

The management API listens on `0.0.0.0:9527` by default (as shipped in `configs/default.toml`; the code-level struct default is `127.0.0.1:9527`, but every documented run path here loads `configs/default.toml`, which overrides it — see `[security] admin_ip_allowlist` to restrict access). All endpoints (except `/api/auth/login`) require a JWT Bearer token.

### Authentication

```http
POST /api/auth/login
Content-Type: application/json

{"username": "admin", "password": "<admin-password>", "totp_code": "123456"}

→ {"success": true, "data": {"access_token": "eyJ...", "refresh_token": "...", "token_type": "Bearer", "expires_in": 86400}}
```

`totp_code` is needed only when the account has two-factor authentication
enabled. With the right password and a missing or wrong code the answer is
`401 {"error": "...", "totp_required": true}`; a wrong password or an unknown
user is a plain `401 {"error": "Invalid credentials"}`. Five wrong codes in a
row lock the account's second factor for 15 minutes (`429`), and each wrong
code is written to the audit log (`totp_failed`).

What an account may do is decided per route and per site: global roles
(`admin`, `site_admin`, `operator`, `viewer`), teams confined to their sites,
OIDC single sign-on (`/api/auth/oidc`) and optional two-person approval of
high-risk changes. See [docs/access-control.md](docs/access-control.md);
`GET /api/access/matrix` lists every route with the permission it needs.

Two-factor authentication is managed per account under **Account** in the
admin UI, or through the API: `POST /api/account/totp/setup` returns the
secret and an `otpauth://` link once, `POST /api/account/totp/verify
{"code": "..."}` turns it on, and `POST /api/account/totp/disable` with
`{"code": "..."}` or `{"password": "..."}` turns it off. A wrong code or
password on `verify` or `disable` is `400 {"error": "..."}` (not `401`, so a
client keeps its session), five in a row are `429` until the lock expires, and
`verify` before `setup` is `400` as well; scripts that call these endpoints
should treat any `4xx` as "not changed". Turning it on or off
revokes every refresh token of the account and returns a fresh token pair for
the caller; access tokens already issued to other sessions stay valid until
they expire (at most 24 hours), because they are not checked against the
database. An administrator can clear another account's second factor (for a
lost authenticator) with `POST /api/admin/users/totp-reset {"username": "..."}`,
which also revokes that account's refresh tokens and is audited as
`totp_reset`.

### Cluster: the main node is the write entry

In a cluster, management changes are made on the main node only. On a node
that is not the main every write route of the admin API (every `POST`, `PUT`
and `DELETE` below, account two-factor changes included) answers
`409 {"code": "cluster_not_main", "main": {"node_id": "...", "cluster_addr": "..."}}`
after the administrator check and before anything is stored; `main` is `null`
while no main is known. Requests are not forwarded. Reads, sign-in, the
custom-rule dry run, the response-cache flushes and the CrowdSec connectivity
test still work on a worker. Custom rules, IP and URL lists, sensitive
patterns and the semantic configuration reach the workers through cluster
sync; other settings (sites, overrides, bot patterns, certificates) are read
by a worker from its own database when it starts.

### Key Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Liveness (public): 200 while the database answers |
| GET | `/ready` | Readiness (public): 200 `{"status":"ready"}` when the database answers and the CRS rule pack is complete, 503 `{"status":"not_ready"}` otherwise; no details |
| GET | `/api/system/readiness` | Readiness with its reasons: database, rule pack path, digest, counts, status, problems (admin) |
| GET | `/api/system/features` | Features that do not act on traffic yet (WASM plugins, tunnels, cluster-wide rate-limit quotas), with what they really do |
| GET | `/api/system/manifest` | Version, commit, CRS declared/compiled counts, Lane 2 rule keys and running mode, feature status (admin); `prx-waf info` prints the same for a configuration |
| POST | `/api/auth/login` | Obtain JWT token |
| POST | `/api/auth/logout` | Invalidate session |
| POST | `/api/auth/refresh` | Refresh JWT token |
| GET | `/api/account/totp` | Two-factor status of the current account (`enabled`, `pending`; never the secret) |
| POST | `/api/account/totp/setup` / `verify` / `disable` | Enrol, confirm, disable two-factor authentication (current account) |
| POST | `/api/admin/users/totp-reset` | Clear another account's two-factor authentication (admin, audited) |
| GET/POST | `/api/hosts` | List / add proxy hosts |
| GET/PUT/DELETE | `/api/hosts/:id` | Get / update / delete host |
| GET/PUT | `/api/rate-limits/:host_code` | Rate-limit policies of a site, secrets masked (admin) |
| GET/PUT | `/api/challenge/:host_code` | Interactive challenge settings of a site (admin); see [docs/challenge.md](docs/challenge.md) |
| GET/POST | `/api/rule-packs` | Signed CRS rule packs: the pack in force, canary, installed packs and history; `POST` installs an uploaded pack (admin); see [docs/rule-packs.md](docs/rule-packs.md) |
| POST | `/api/rule-packs/fetch` | Install a pack from an approved source (admin) |
| GET | `/api/rule-packs/:digest` | An installed pack and its diff against the pack in force |
| POST | `/api/rule-packs/:digest/approve` · `/:digest/canary` | Put a pack in force, or run it as a canary (admin) |
| POST | `/api/rule-packs/canary/promote` · `/canary/abort` · `/rollback` · `/reload` | Promote or drop the canary, roll back, recompile (admin) |
| POST/DELETE | `/api/rule-packs/sources` · `/sources/:name` | Approve or withdraw a pack source URL (admin) |
| GET/POST | `/api/allow-ips` | List / add IP allowlist entries |
| DELETE | `/api/allow-ips/:id` | Remove IP allowlist entry |
| GET/POST | `/api/block-ips` | List / add IP blocklist entries |
| DELETE | `/api/block-ips/:id` | Remove IP blocklist entry |
| GET/POST | `/api/allow-urls` | List / add URL allowlist entries |
| DELETE | `/api/allow-urls/:id` | Remove URL allowlist entry |
| GET/POST | `/api/block-urls` | List / add URL blocklist entries |
| DELETE | `/api/block-urls/:id` | Remove URL blocklist entry |
| GET | `/api/attack-logs` | Attack log entries |
| GET | `/api/security-events` | Security event stream history |
| GET | `/api/status` | System status |
| POST | `/api/reload` | Hot-reload rules |
| GET/POST | `/api/custom-rules` | List / create custom rules (validated before storing; answers carry `version` and `runtime.applied`) |
| PUT | `/api/custom-rules/:id` | Replace a custom rule (optional `expected_version`; `400` invalid, `409` stale, previous version stays active on failure; the stored definition sent back unchanged is a no-op, `"changed": false`) |
| POST | `/api/custom-rules/dry-run` | Validate a rule definition and evaluate it against a sample request (`{"rule": {...}, "request": {"method", "path", "query", "headers", "body", "client_ip"}}`); stores nothing |
| DELETE | `/api/custom-rules/:id` | Delete custom rule |
| GET/POST | `/api/sensitive-patterns` | List / add sensitive word patterns |
| DELETE | `/api/sensitive-patterns/:id` | Delete sensitive pattern |
| GET/POST | `/api/bot-patterns` | Built-in bot catalogue + operator patterns / add one (admin-only, reads included) |
| PUT/DELETE | `/api/bot-patterns/:id` | Update / delete an operator bot pattern |
| GET | `/api/bot-patterns/test` | Evaluate a `user_agent` against the live rule set |
| GET/POST | `/api/hotlink-config` | Get / set anti-hotlink config |
| GET/POST | `/api/lb-backends` | List / add load-balancer backends (applied live; see "Backend pools") |
| PUT/DELETE | `/api/lb-backends/:id` | Update (weight, enabled, address) / delete an LB backend |
| GET/POST | `/api/certificates` | List / upload TLS certificates (served at once; the answer's `activation` says for which names) |
| DELETE | `/api/certificates/:id` | Delete certificate (stops serving it at once) |
| GET | `/api/stats/overview` | Aggregated traffic statistics |
| GET | `/api/stats/timeseries` | Time-series traffic data |
| GET | `/api/stats/geo` | Geo-distribution statistics |
| GET/POST | `/api/notifications` | List / create notification channels |
| DELETE | `/api/notifications/:id` | Delete notification channel |
| GET | `/api/notifications/log` | Notification delivery log |
| POST | `/api/notifications/:id/test` | Send test notification |
| GET/POST | `/api/plugins` | List WASM plugins / upload (refused, `422`: plugins do not run on traffic, see Feature status) |
| DELETE | `/api/plugins/:id` | Delete plugin |
| POST | `/api/plugins/:id/enable` | Refused (`422`), see Feature status |
| POST | `/api/plugins/:id/disable` | Disable plugin |
| GET/POST | `/api/tunnels` | List tunnels / create (refused, `422`: tunnels forward no traffic, see Feature status) |
| DELETE | `/api/tunnels/:id` | Delete tunnel |
| GET | `/api/cache/stats` | Cache statistics |
| DELETE | `/api/cache` | Flush entire cache |
| DELETE | `/api/cache/host/:host` | Flush cache for a host |
| DELETE | `/api/cache/key` | Flush a specific cache key |
| GET | `/api/audit-log` | Admin action audit log |
| GET | `/api/config/export` | The live configuration as a declarative document (secrets masked) |
| POST | `/api/config/diff` | Plan of a declarative document against the live state |
| GET | `/api/config/drift` | The last applied configuration revision against the live state |
| GET/POST | `/api/config/revisions` | Applied configuration revisions (documents without secrets); see [docs/declarative-config.md](docs/declarative-config.md) |
| GET | `/api/cluster/status` | Cluster health overview |
| GET | `/api/cluster/nodes` | List cluster nodes |
| GET | `/api/cluster/nodes/:id` | Get cluster node details |
| POST | `/api/cluster/token` | Generate node join token |
| POST | `/api/cluster/nodes/remove` | Remove a node from cluster |
| GET | `/api/crowdsec/status` | CrowdSec integration status |
| GET | `/api/crowdsec/decisions` | Active CrowdSec decisions |
| DELETE | `/api/crowdsec/decisions/:id` | Delete a CrowdSec decision |
| POST | `/api/crowdsec/test` | Test LAPI connectivity |
| GET/PUT | `/api/crowdsec/config` | Get / update CrowdSec config |
| GET | `/api/crowdsec/stats` | CrowdSec statistics |
| GET | `/api/crowdsec/events` | CrowdSec event log |
| WS | `/ws/events` | Real-time security event stream |
| WS | `/ws/logs` | Real-time access/attack log stream |
| WS | `/ws/tunnel` | Reverse tunnel WebSocket endpoint |

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feat/my-feature`)
3. Make your changes with tests
4. Run `cargo test` and `cargo clippy`
5. Submit a pull request

### Development Setup

```bash
# Install Rust (https://rustup.rs)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Install Node.js 18+ for the admin UI
# Install PostgreSQL 16+

# Start a local DB
createdb prx_waf && createuser -s prx_waf

# Build everything
cargo build

# Build admin UI
cd web/admin-ui && npm install && npm run build
```

### Fuzzing

Every parser reachable from a request is fuzzed with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz); the harnesses, seed corpora and target rationale live in [`fuzz/`](fuzz/README.md), and `.github/workflows/fuzz.yml` runs a short regression on each PR plus a weekly soak. If you touch a parser or a detector, run `cd fuzz && cargo +nightly fuzz run <target> -- -max_total_time=60` before opening the PR.

### Code Structure

- All detection logic lives in `crates/waf-engine/src/checks/`
- New checks implement the `Check` trait from `checks/mod.rs`
- Database schema changes require a new migration in `migrations/`
- Admin UI components live in `web/admin-ui/src/views/`

---

## Links

- [Documentation](https://docs.openprx.dev/en/prx-waf/) — Full PRX-WAF documentation (10 languages)
- [Community](https://community.openprx.dev) — OpenPRX community forum
- [OpenPRX](https://openprx.dev) — Project homepage

## Security

Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/openprx/prx-waf/security/advisories/new) (preferred) or to soc@sylvode.org. Do not open a public issue. See [SECURITY.md](SECURITY.md) for the disclosure process and response times.

## License

Copyright (c) 2026 [Sylvode LLC](https://sylvode.org).

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <http://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

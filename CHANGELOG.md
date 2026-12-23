# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Version numbers follow [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

Entries for the next release are not written here. Each one is a separate
file in [`changelog.d/`](changelog.d/), and `scripts/changelog.py release
<version>` assembles them into a version section below. This section is a
shared write target — every branch in flight appends to it — and it produced
a merge conflict that was committed to `main` with its markers intact. See
[CONTRIBUTING.md](CONTRIBUTING.md).

---

## [0.4.2] — 2026-12-23

### Security

- **Updated `vue-i18n` in the admin UI from `9.14.5` to `11.5.2`.** Resolves
  five upstream advisories (`CVE-2026-144409`, `CVE-2026-144408`,
  `CVE-2026-118257`, `CVE-2026-144406`, and `CVE-2026-118256`) and clears the
  corresponding Dependabot alerts; `skipLibCheck` is enabled in
  `web/admin-ui/tsconfig.app.json` for `vue-i18n`'s declaration compatibility
  with Vue 3.5 while keeping strict type-checking and locale parity checks on
  all admin UI sources.

- **Password changes and resets immediately invalidate active access tokens.**
  JWT claims now carry a SHA-256 fingerprint of the user's password hash and
  the authorization layer rejects mismatched tokens with `401 Unauthorized`.
  Idempotent write endpoints also hash request targets and payloads so reusing
  an `Idempotency-Key` with altered content returns `409 Conflict`.

### Added

- **Added sandboxed WASM plugins, reverse-tunnel forwarding, tenant isolation,
  and operational lifecycle tooling.** Includes tenant-scoped response cache
  keys and purge (`DELETE /api/cache/tenant/{tenant_id}`),
  `GET /api/rule-packs/sources`, change operation receipts with outbox
  reconciliation, effective cluster policy acknowledgements, failover rule-pack
  preservation, three-way declarative diff, split liveness/readiness probes,
  notification and erasure watermark replay, v2 backup/restore and upgrade
  preflight commands, tuning effectiveness inference, and fail-closed
  verification gates covering all 17 `waf-api` PostgreSQL integration suites.

### Changed

- **Unified repository, container registry, documentation, and user-facing
  branding to Sylvode WAF (`sylvode/waf`).** Repository and container image
  references now point to `github.com/sylvode/waf`, `ghcr.io/sylvode/waf`,
  `https://sylvode.org`, and `https://docs.sylvode.org/waf/`. The `prx-waf`
  binary name, crate name, systemd unit, Helm chart name, environment variable
  prefixes (`PRXWAF_*`, `PRX_WAF_*`), `apiVersion: prx-waf/v1`, Kubernetes
  label prefix, default database name, and existing SQL migrations remain
  unchanged for drop-in upgrade compatibility. Workspace dependencies
  (`sqlparser` 0.63.0, `tokio` 1.55.0, `chrono` 0.4.46, `tracing` 0.1.45,
  `tracing-subscriber` 0.3.24, `hyper-util` 0.1.22) and Admin UI dependencies
  (`vue` 3.5.48, `@vitejs/plugin-vue` 6.1.2, `vue-router` 5.7.6,
  `lucide-vue-next` 1.0.0) were updated alongside the release.

### Fixed

- **Fixed cluster hotlink propagation, dynamic HTTP/3 QUIC startup, Admin UI
  permission alignment, and runtime wiring.** Hotlink rules now propagate via
  cluster `Sites` policy sync, leader lease fencing demotes displaced mains,
  trailing-dot hostnames are canonicalized across declarative diff/apply and
  site APIs, uploading the first certificate on an empty database starts both
  TLS and HTTP/3 QUIC listeners (with fail-closed readiness on bind failure),
  `pinned_active` takes precedence during TLS certificate selection, graceful
  connection draining, per-request CRS policy pinning, persist-before-swap rule
  pack updates, OpenAPI observe mode, and single-window stats reconciliation
  are wired into live request paths, and all 34 Admin UI routes align with
  backend `Permission::ALL`.

---

## [0.4.1] — 2026-12-19

This patch release fixes the proxy relay stall for WebSocket, HTTP/1.1, and HTTP/2 connections when an endpoint writes before it reads, fixes cluster seed resolution and redial backoff so the Main reconnects to peers started later or moved to a new address, adds a live rule-sync check to `tests/e2e-cluster.sh`, and updates `wasmtime` to `48.0.12` to resolve three upstream advisories. There are no database migrations or breaking configuration changes; 0.4.0 and 0.4.1 nodes interoperate during rolling upgrades.

### Security

- **Updated `wasmtime` from `48.0.11` to `48.0.12`.** Addresses upstream advisories `RUSTSEC-2026-0691`, `RUSTSEC-2026-0692`, and `RUSTSEC-2026-0693` in the WebAssembly plugin runtime.

### Fixed

- **WebSocket, HTTP/1.1, and HTTP/2 connections no longer stall in the proxy
  relay when an endpoint writes before it reads.** The proxy stopped reading a
  side while a write to that side was blocked. An origin or a client that does
  not read while its own write is blocked then waited for the proxy and the
  proxy for it, and with more in flight than the buffers hold the connection
  stayed open and silent for good. While 0.4.0's Known Limitations entry named
  WebSocket only, ordinary HTTP/1.1 and HTTP/2 uploads whose origin streams its
  response during the upload (or where the client finishes uploading before
  reading the response) hit the same stall. The two directions are now relayed
  independently, with the same bounded buffers as before, for WebSocket,
  HTTP/1.1 and HTTP/2 clients (subject to the OS TCP receive-buffer limit on an
  endpoint that stops reading, such as Linux `net.ipv4.tcp_rmem`). Two
  behaviours change with it: an expired `[proxy.upstream_timeouts] write_ms`
  now closes a WebSocket connection, where it used to drop the client's bytes
  and leave the connection open; and a request body refused after the origin's
  response has started cuts the connection, so that the refusal page cannot end
  up inside that response.

- **A cluster node connects to seeds whose names resolve only after it
  started.** Seed names were looked up once, at startup, and a name that did
  not resolve then was skipped for good. With `docker-compose.cluster.yml` the
  Main starts first, so it never dialled its workers: its pushes did not reach
  them, and rule and policy changes waited for the workers' periodic pull (5
  seconds). A node now looks a seed up before every connection attempt. It
  keeps trying a name that does not resolve, without filling the log, and it
  follows a peer that comes back under another address, which used to take a
  restart of every other node.

- **A cluster node redials a lost peer after half a second again.** The delay
  before a redial doubled with every lost link, up to 30 seconds, and nothing
  took it back: a node whose peers had been restarted a few times waited 30
  seconds after every later loss, however long the link had been healthy.
  Until it reconnected, changes reached that peer through its periodic pull
  only. A link that was up for 10 seconds now starts the delay at half a second
  again. A peer whose links keep failing sooner is still dialled less and less
  often.

- **`tests/e2e-cluster.sh` tests rule sync.** Its header listed the check, but
  the step only printed that it was not exercised, and the script still ended
  with "ALL TESTS PASSED". It now creates a custom rule on the Main, requires
  that the rule blocks the matching request on both workers and that
  `GET /api/cluster/policy` reports both in sync, deletes the rule and requires
  that the request passes again. The nodes share one database, so the step is
  ordered such that a rule a worker read from the database cannot pass it.

---

## [0.4.0] — 2026-12-16

This release fixes two command-injection detection vulnerabilities, each published as a GitHub Security Advisory and listed under Security below, and adds the management features that running the WAF for several teams needs: roles scoped per site with teams, OpenID Connect sign-in and optional two-person approval; an OpenAPI contract per site; rate-limit policies per route and verified identity; an interactive challenge; signed CRS rule packs installed without a restart; a certificate per name (SNI) with reload; declarative configuration with drift reports and a Helm chart; backup and restore; cluster policy generations with acknowledgement and rollback; and tuning tools for the OWASP CRS and the semantic lane. Every deployment of 0.3.2 or earlier should upgrade.

The first start of 0.4.0 applies twelve database migrations and rewrites some account roles, and 0.3.2 cannot start on the migrated database. Some configurations that 0.3.2 accepted are refused, some admin API answers change, and custom rules behave differently where they fail. Read "Breaking Changes" and its upgrade steps before you upgrade, and take a backup first.

### Breaking Changes

Each item says what to do. The entries under Security, Added, Changed and Fixed give the details.

- **HTTP/3 now serves a site with the same runtime as HTTP/1.1 and HTTP/2,
  and `[proxy.upstream_timeouts] write_ms` with HTTP/3 enabled is refused at
  config load.** The HTTP/3 forwarder dialled each site's `remote_host`
  directly: a site's backend pool, the response cache and the response-phase
  detectors were all skipped on HTTP/3. It now picks the upstream through the
  same pool selection (strategies, health state, resolved addresses), reads
  and stores the shared response cache (one key space, so a page cached over
  HTTPS/1.1 is a hit over HTTP/3 and the other way round), runs the same
  response checks (in enforce mode a flagged response is a 403), answers
  `GET /health`, and writes the same `Request completed` line. `write_ms` has
  no equivalent in the HTTP/3 forwarder and used to be warned about and not
  enforced; a configuration that sets it while HTTP/3 is enabled now fails to
  load. Remove `write_ms` (`read_ms` and `connect_ms` bound a stalled upstream
  on every protocol) or turn HTTP/3 off. The full protocol matrix is in
  `docs/protocol-matrix.md`.

- **Installs whose configuration file is not in the install tree must say
  where the CRS pack and the rule directory are.** `[owasp] rules_dir` and
  `[rules] dir` are now resolved against the directory that holds the
  configuration file, no longer against the working directory, and a missing
  CRS pack is no longer replaced by the small embedded set: the CRS then runs
  empty, startup logs an ERROR, and the new `GET /ready` answers `503`. The
  shipped systemd unit (configuration in `/etc/prx-waf`, install in
  `/opt/prx-waf`) now sets `PRXWAF_OWASP_RULES_DIR` and `PRXWAF_RULES_DIR`;
  if you run your own unit or a copy of the 0.3.2 one, set both, or set
  `[owasp] rules_dir` and `[rules] dir` to absolute paths. The release
  tarball, both container images and every compose file need no change.
  `[[rules.sources]]` is not read and logs a warning; external CRS packs now
  come as signed rule packs (`[rule_packs]`).

- **In a cluster, write through the Main.** Every write route of the admin API
  answers `409 {"code": "cluster_not_main"}` on a node that is not the Main.
  Point scripts and the admin UI that wrote through a worker at the Main.

- **Custom rules: check failing scripts before you upgrade.** A Block,
  Challenge or Log rule whose script fails on a request now matches (0.3.2 let
  the request through), so a rule that fails on ordinary requests blocks them
  after the upgrade. Search the logs of the running 0.3.2 for `Rhai script
  error` and fix or disable each rule it names. Allow rules stored with an
  empty script stay inactive until they are saved again; Block, Challenge and
  Log rules stored with an empty script now take effect through their
  conditions. Conditions now also read the percent-decoded value, and an
  Allow rule matches less: check Allow rules that relied on a raw spelling or
  on a `starts_with` path condition that crosses a segment boundary. A new or
  changed rule needs a name and a value in every condition other than `eq`
  and `ne` (`400` otherwise), and its script may be at most 4 KiB and may not
  use `eval` or `try`.

- **Custom rules with action `challenge` now challenge.** A matching browser
  navigation gets a proof-of-work page and passes once it is solved; every
  other matching request gets the site's non-interactive policy, which
  blocks as before unless the site's challenge settings say otherwise. Set
  `PRXWAF_CHALLENGE_SECRET` to the same value on every node; without it each
  process signs clearance cookies with a random secret of its own, so a
  clearance does not survive a restart or move to another node.

- **Admin accounts: roles are checked on every route.** Migration 0023 turns
  the role `user` into `viewer` and every role other than `admin`,
  `site_admin`, `operator`, `viewer` and `member` into `member`, which holds
  no right outside its teams. A `viewer` reads sites, their lists and their
  events, but not site policy, settings or the audit trail, which every
  account could read in 0.3.2. Before upgrading, list the accounts and their
  roles (`SELECT username, role FROM admin_users;`), and afterwards give each
  account the role it needs (`docs/access-control.md`). Wrong two-factor
  codes on `POST /api/account/totp/verify` and `/disable` are answered `400`
  (was `401`), and five wrong codes in a row lock the second factor for 15
  minutes (`429`).

- **Admin API refusals.** Uploading or enabling a WASM plugin and creating a
  reverse tunnel answer `422`: neither acts on traffic. A site or backend
  whose upstream host does not resolve from the node is refused with `400`.
  A custom-rule update can name the version it was based on
  (`expected_version`) and gets `409` when the rule has changed since.

- **URL allow and deny rules read paths the way origins do.** Deny rules now
  ignore letter case and also match the path with `;` parameters removed,
  `\` read as `/`, `%uXXXX` escapes decoded and a trailing `/` dropped. An
  allow `Prefix` pattern now ends at a path-segment boundary, and an allow rule
  no longer exempts a path that holds `;`, a `%uXXXX` escape or percent-encoded
  bytes that are not UTF-8. Check allow rules that relied on matching across
  a segment boundary or a `;jsessionid=` suffix: such requests are now
  inspected.

- **Possible new matches on benign traffic.** The built-in command-injection
  detector now reads commands behind long runs of shell prefixes, behind a
  separator with blanks in front of it, behind words that run the command
  behind them, and in brace-built command names; the two Security entries
  below list the benign text known to match. A request body sent without a
  `Content-Type` is now also scored by the CRS rules that read parameters, as
  a form field is. Where a CRS rule matches legitimate traffic, use the
  per-rule overrides (`prx-waf rules disable <rule id>`, with `--log-only` to
  keep auditing it); the built-in detectors can be turned off for one host
  only as a whole, with the `sqli`, `xss`, `rce` and `dir_traversal` defense
  settings. Two CRS translation differences that over-blocked are fixed, and
  the CRS rules that read the raw request URI now also read its query (see
  Fixed).

Upgrade steps:

1. **Back up the database with 0.3.2.** 0.3.2 has no `prx-waf backup`; take a
   `pg_dump` (with the shipped compose file:
   `docker compose exec -T postgres pg_dump -U prx_waf -Fc prx_waf > pre-0.4.0.dump`).
   Migrations are forward only: 0.3.2 refuses to start on a database that
   0.4.0 has migrated, so the way back is to drop the schema, restore this
   dump with `pg_restore` and start 0.3.2 again (the commands are in
   `docs/disaster-recovery.md`, "Roll back an upgrade"). Changes made between
   the upgrade and such a restore are lost. From 0.4.0 on, `prx-waf backup` and
   `prx-waf restore` take this role (`docs/disaster-recovery.md`).
2. **Plan for the migrations.** The first start of 0.4.0 (or
   `prx-waf migrate`, or the Helm chart's migration hook) applies migrations
   0017 to 0028 before the node serves traffic:
   - 0017 adds `custom_rules.version` (existing rules start at 1);
   - 0018 adds the two-factor lock columns to `admin_users`;
   - 0019 and 0020 add `hosts.rate_limit_json` and `hosts.challenge_json`;
   - 0021 and 0028 add `policy_history` and `policy_generations` for cluster
     rollback;
   - 0022 adds three columns and an index to `semantic_observations`, and the
     tables `semantic_observation_labels` and `semantic_policy_versions`;
   - 0023 adds the OIDC columns to `admin_users`, `audit_log.host_code` with
     an index, and the tables `teams`, `team_members`, `team_sites` and
     `approvals`, and rewrites roles as described above;
   - 0024 adds the deletion ledger `data_deletions`;
   - 0025 adds `api_specs`, `api_policy_versions` and
     `api_endpoint_inventory`;
   - 0026 adds `security_event_labels`, `tuning_suggestions` and an index on
     `security_events`;
   - 0027 adds `config_revisions`.

   Three indexes are built on existing tables (`semantic_observations`,
   `audit_log`, `security_events`) and hold writes to them while they are
   built, for a time that grows with those tables; on a large event store, run
   `prx-waf migrate` in a maintenance window before starting the new version.
   A node with a database of its own (a worker that does not share the
   Main's) migrates its database when it starts.
3. **Upgrade the whole cluster.** Stop every node, start the Main on 0.4.0,
   then the workers. Do not run the cluster on both versions.
4. **Review the configuration** for the items above (`write_ms` with HTTP/3,
   the rule directories, `PRXWAF_CHALLENGE_SECRET`), and restart each node
   after you change its configuration file. Use a restart, not
   `systemctl reload`, which this release does not support. The Linux
   release tarballs need glibc 2.38 or later (Ubuntu 24.04, Debian 13); on an
   older system, run the container image instead.
5. **After the start,** check `GET /ready` (`200` once the database answers
   and the CRS pack is complete), `GET /api/custom-rules` for rules with
   `runtime.applied = false`, the WARN lines naming custom rules that are
   skipped, inactive or missing a name or value, and the accounts' roles.

### Security

In short:

- **High: command injection behind long runs of shell prefixes, and behind
  some forms of them, passed the built-in command-injection detector
  ([GHSA-j95r-j2pp-h2rr](https://github.com/sylvode/waf/security/advisories/GHSA-j95r-j2pp-h2rr)).**
  0.3.2 read the prefixes a shell reads in front of a command (subshells,
  assignments, redirections and command-modifier words) only up to a limit on
  their number and length, and not in some of their forms. The detector now
  reads them at any count and length, and a run of them it cannot read within
  its linear bound counts as a command.
- **High: command injection behind a blank-padded separator, a
  command-running word or a brace-built command name passed the built-in
  command-injection detector
  ([GHSA-4cx4-4c89-mmf7](https://github.com/sylvode/waf/security/advisories/GHSA-4cx4-4c89-mmf7)).**
  The detector now recognises a command with a command-like argument behind
  a separator with blanks in front of it, reads past shell builtins, some
  shell keywords, and programs that execute their operands, and reads a
  command name built by brace expansion as a shell does.

Both were found by the project's own security audit. The following are also
fixed in this release, without an advisory of their own because they need a
custom rule or URL list written by an operator, an option that is off by
default, or an admin account, or because the WAF behaved as upstream CRS does:
custom rules that compared only the raw request and Allow rules that reached
past their scope, custom-rule scripts without resource bounds and `parse_json`
evaluating request text passed to it, URL allow and deny lists that read paths
differently from origins, request bodies without a `Content-Type` that the CRS
parameter rules did not read, response checks skipped on HTTP/3 (see Breaking
Changes), and the admin UI's missing two-factor sign-in with no lock on wrong
codes.

**Update to GHSA-m23v-3hrx-wjfr and GHSA-38f4-gh2w-97gp.** GHSA-m23v-3hrx-wjfr
says that 0.3.1 added detection of commands disguised by shell quoting and
empty expansions, and behind runs of blanks around a separator. In 0.3.1 and
0.3.2 a disguised command name was recognised only right behind the
separator, not behind shell prefixes, and a command behind a separator with
blanks or tabs in front of it only in a few forms. GHSA-38f4-gh2w-97gp says
that 0.3.2 recognises a command behind a value of several words; with blanks in
front of the separator it did so only in a few forms. Both advisories now
carry this note and point to the two advisories above. Their affected and
patched versions are unchanged.

In detail:

- **The built-in command-injection detector now reads the prefixes a shell
  reads in front of a command at any count and length.** The subshells and
  brace groups, pipeline negations, variable assignments, redirections and
  command-modifier words (with their options) that stand between a separator
  and a command were read only within bounds on their number, their length
  and the separators they hold, so a command written behind a long enough
  run of them was not recognised, in a query string as well as in a body, a
  form field, a JSON member or a header. The detector now reads them at any
  count and length, and a run of them that it cannot read within its linear
  bound, because it overlaps an earlier long run, counts as a command. It
  also reads a redirection whose descriptor is a name in braces, recognises
  a command with a brace expansion glued to its name and an argument behind
  it inside a subshell, and reads past prefixes that hold a quoted part of
  punctuation glued into a word or a backslash in front of an `n` or `r`,
  behind which it recognises a command with an option, path or URL argument.
  This supersedes the previous release's statement that the prefixes are
  read within the same bounds as for a disguised command name; its statement
  that the detector asks the same of the command behind the prefixes as
  right behind the separator holds behind prefixes that hold no such quoted
  punctuation or backslash. Some benign text is known to match: a long list
  of assignments joined by escaped separators, followed by a word. The
  detector stays linear in the input.

- **The built-in command-injection detector now recognises three more ways of
  writing a command behind a separator.** A command written with blanks in
  front of the separator (`;`, `&`, `&&`, `||`, or a pipe behind a value-like
  head), behind a head of several words or behind an earlier command, was
  recognised only in some carriers and for some arguments; the detector now
  recognises it in every carrier when the command carries an argument that
  looks like a command's (a flag, a path, a dot or home path, a dotted file
  or host name, or an address behind a network command). A command written
  behind a word that runs the command behind it (shell builtins, some shell
  keywords, and programs that execute their operands) was not read past that
  word; the detector now reads a list of such words, each with its options,
  operands and quoted command strings, and an option that only describes a
  command ends the reading. A command name built by brace expansion, or with
  an unset braced parameter inside it, was not
  recognised; the detector now reads such a word as the shell's first
  expansion word, and a whole command written as one brace list counts when
  one alternative is empty, the name is one that only a command has, or the
  other alternatives form a command-like argument. Some benign text is known
  to match: a shell command line written with blanks around its separators
  in which a command carries such an argument, and a brace list in text
  whose first alternative is a name only a command has. The detector stays
  linear in the input.

- **Custom rules now compare decoded request fields, and an Allow rule no
  longer reaches past its scope.** Conditions read the raw request, so a rule
  written against the plain spelling of a value missed its percent-encoded or
  path-normalised forms, and an Allow rule, which skips CRS, could match a path
  the origin resolved outside the rule's prefix. Block, Challenge and Log rules
  now test `query`, `body` and `cookie` conditions on the raw and on the
  percent-decoded value, and `path` conditions on every form the URL deny list
  tests; negated operators (`ne`, `not_contains`, `not_in_list`) read the field
  as before, so they block no more ordinary traffic than they did. An Allow rule
  now matches only when every condition holds for every one of those readings,
  its `starts_with` and `starts_with_ci` path conditions end at a path-segment
  boundary unless the value ends in `/`, and it never matches a path the URL
  allow list treats as ambiguous, whatever its conditions or script say; a
  request it no longer matches is inspected as usual. The new operators
  `contains_ci`, `not_contains_ci`, `starts_with_ci`, `ends_with_ci`,
  `in_list_ci` and `not_in_list_ci` ignore ASCII letter case; the existing
  operators are unchanged (`eq` and `ne` already ignored it).

- **Custom-rule scripts no longer evaluate request data passed to
  `parse_json`.** Custom-rule scripts that passed a request field to
  `parse_json` evaluated script expressions contained in that field, a
  behaviour of the scripting library's JSON reader that has since been fixed
  upstream, so a client could make such a rule hold a worker thread.
  `parse_json` in scripts now reads only standard JSON and never evaluates its
  input. Only rules whose script calls `parse_json` on request data were
  affected.

- **Custom-rule scripts are compiled once and run in a bounded sandbox, and a
  Block, Challenge or Log rule whose script fails now matches.** A script was
  parsed again on every request, could allocate memory without a limit, could
  hold a worker thread with `sleep`, and logged a warning for every request on
  which it failed. Scripts are now compiled when the rule is loaded and run
  under a limit of 10,000 interpreter operations per evaluation (was 100,000),
  not counting the calls a closure makes for each element of an array (`filter`,
  `some`, `map` and similar), so such a script's time grows with the arrays it
  builds. Scripts cannot build a string over 1 MiB or an array or map over
  65,536 entries, `eval` and `try`/`catch` are unavailable, `sleep` does
  nothing, `pad` with an empty padding string leaves the string unchanged (it
  never returned before), and `print` and `debug` output is discarded. When a
  script fails on a request, a Block, Challenge or Log rule now matches instead
  of letting the request
  through. The causes include a sandbox limit, a number that does not parse, an
  index past the end, a method or property of a missing value, a function given
  arguments of the wrong type, and `parse_json` on text that is not standard
  JSON. As before, a script that calls a function or reads a variable that does
  not exist, or reads a property that no type has, and a script whose result is
  not a boolean, do not match on the requests that reach them; a misspelt
  property still fails closed when the script can build a map (`#{`,
  `parse_json`, `Fn`) or reads it from a missing value, because there the
  request may decide whether it exists; a `()` result (an `if` without `else`)
  counts as no match. An Allow rule never matches when its script fails. A
  script on which the scripting library stops with an internal error is now a
  failing script like any other: it is counted and logged, a Block, Challenge or
  Log rule matches, and an Allow rule does not. `parse_json` in scripts now
  reads only standard JSON and never evaluates its input: Rhai-only forms now
  fail to parse (single-quoted characters, `1_000`, hexadecimal numbers,
  expressions, comments, trailing commas, numbers beyond `f64`), and a detecting
  rule fails closed on them; top-level arrays, scalars and `null`, `\/`, and
  duplicate keys (the last one wins) now parse; and `to_json` output uses
  standard JSON formatting. A new rule's script may be at most 4 KiB and read
  only the request fields (`ip`, `path`, `method`, `query`, `host`,
  `user_agent`, `referer`, `content_type`, `content_length`); it is also run
  once on a plain `GET /` request and refused if there it misspells a function,
  variable or property, returns something other than a boolean or `()`, fails as
  a Block, Challenge or Log rule, exceeds the validation budget of 100,000 steps
  or 50 ms, or stops the scripting library with an internal error. Stored rules
  load unless they are malformed, over 64 KiB, use `eval` or `try`, or do not
  compile; a stored script that reads a misspelt variable still loads. Every
  failing evaluation is counted in
  `prxwaf_budget_events_total{subsystem="custom_rule",limit="script_failure"}`
  and logged at most once a minute per rule, with its class, the number of
  failures since the last warning and an escaped excerpt of the error. An empty
  script field now means that the rule has no script (Allow rules excepted; see
  the upgrade notes), and a stored `action_status` outside 100-599 now blocks
  with 403.

- **The custom-rule script engine is moved to a version without a memory-safety
  regression in method calls.** The release it replaces has the regression in
  method calls on variables, the form custom-rule scripts use on request
  fields. The engine stays on the earlier version until a release with the
  upstream fix is out.

- **Two-factor sign-in and account settings in the admin UI, with a lock on
  wrong codes.** The API enforced TOTP at login, but the admin UI had no field
  for the code, so an account with TOTP enabled could not sign in through it,
  and nothing in the UI could enrol or disable TOTP. The login page now asks
  for the code after a correct password, and the new **Account** page enrols
  (secret and `otpauth://` link, shown once), confirms with a code, and
  disables with a current code or the password, in every shipped language.
  Server side: login answers `401` with `"totp_required": true` only after a
  correct password (a wrong password or unknown user is unchanged); five wrong
  codes in a row lock the account's second factor for 15 minutes (`429`); one
  code admits one request also under concurrent use; `setup` is refused
  (`409`) while TOTP is enabled, so an enabled secret is never replaced or
  returned again; wrong codes on `verify` and `disable` are `400` instead of
  `401`; enrolment, confirmation, disable, reset and every wrong code are
  written to the audit log (`totp_enrol_started`, `totp_enabled`,
  `totp_disabled`, `totp_enrol_cancelled`, `totp_reset`, `totp_failed`).
  Enabling or disabling revokes every refresh token of the account and returns
  a fresh pair to the caller; access tokens already issued elsewhere stay valid
  until they expire (at most 24 hours). New: `GET /api/account/totp` (status,
  never the secret) and the admin-only `POST /api/admin/users/totp-reset`
  (recovery for a lost authenticator; an admin's own account is refused).
  **Upgrade notes:** migration `0018_totp_lockout.sql` adds two columns to
  `admin_users`. `POST /api/account/totp/disable` now also accepts
  `{"password": "..."}`; clients that relied on a `401` for a wrong code on
  `verify` or `disable` now get `400`.

- **A request body without a `Content-Type` is read by the CRS parameter
  rules.** No body processor claims such a body, so it reached only
  `REQUEST_BODY`, and the CRS rules that read parameters, headers and cookies
  never saw it: `${jndi:ldap://…}` in the body of a `GET` (or `POST`, `PUT`,
  `DELETE`) without a `Content-Type` was allowed under the full CRS, while the
  same bytes as a form field were refused by CRS-944150. Upstream CRS leaves
  this gap open unless `tx.enforce_bodyproc_urlencoded` is set. An untyped body
  that the request-body admission classes as text is now also one anonymous
  `ARGS_POST` member, decoded as `REQUEST_BODY` is; it has no name, so its line
  breaks never reach `ARGS_NAMES` (CRS-921150). A request without a body is
  unchanged; a sniffed JSON document keeps its own members; a declared type,
  `text/plain` included, keeps its own processor; an untyped body of a method
  other than `POST` with a NUL byte in its first window is opaque, as Lane 1
  classes it, and stays out. The member is evaluated under the same CRS body
  budget as every other window. **Upgrade note:** clients that send text bodies
  without a `Content-Type` now have those bodies scored by the parameter rules,
  as a form field would be.

- **URL allow and deny rules now read the request path the way origins do.**
  A deny rule was tested only on the raw, the decoded and the dot-segment-free
  path, letter for letter, so origins that route case-insensitively, strip `;`
  path parameters or take `\` as a separator (IIS, Express, Tomcat, Spring)
  could be reached past it under another spelling. A deny rule now ignores ASCII
  letter case and is also tested on the path with `;` parameters removed, `\`
  read as `/`, IIS `%uXXXX` escapes decoded and a trailing `/` dropped; a deny
  `Prefix` pattern still covers every path that starts with it. An allow rule
  no longer applies to a path that contains `;` (a `;jsessionid=` suffix
  included), a `%uXXXX` escape or percent-encoded bytes that are not UTF-8,
  just as it already did not apply to one that contains `\`; such requests are
  inspected like any other. Allow rules stay case-sensitive, and an allow
  `Prefix` pattern now ends at a path-segment boundary: `/static` exempts
  `/static` and everything below `/static/`, but no longer `/static-admin`; a
  pattern that ends in `/` is a plain prefix as before. No configuration change
  is needed.

### Added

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

- **Event exports use a standard schema and are redacted, and event data can
  be erased on request with a verifiable deletion ledger.**
  `GET /api/storage/export` now answers with Elastic Common Schema 8.11
  events by default (`schema=raw` keeps the table columns; the ECS subset is
  listed in `docs/audit-export.md`), and every exported row is redacted by the
  new `[privacy]` section first: the values of listed headers (`Cookie`,
  `Authorization`, `Set-Cookie`, ...) and query, body and JSON parameters
  (`password`, `token`, `api_key`, ...) become `[REDACTED]` in headers, query
  strings and detection text, and client addresses can be truncated to a
  prefix. `at_storage = true` applies the same before events are written.
  Detections are exported from `security_events`, which stores the path
  without the query string; `attack_logs` holds the requests refused by IP
  and URL lists, with their query.
  Exports are confined to the caller's sites, the audit trail is exported only
  under the right to read it, and each export's audit row records the sites
  and the redaction. `POST /api/storage/erase` deletes the events of a client
  address or a time range (optionally on one site, with a dry run, and behind
  two-person approval as `storage.erase`; a dry run is never held for
  approval), counts what still matches
  afterwards, and records it in a new deletion ledger
  (`GET /api/storage/deletions`, migration 0024) that keeps the address only
  as its SHA-256; every retention sweep that deletes rows is recorded there
  too. The audit trail itself stays erasable only by its retention window.

- **Backup and restore, disaster-recovery drills, a long-run soak harness.**
  `prx-waf backup -o <dir>` writes a consistent online snapshot of the
  database (every configuration table read in one `REPEATABLE READ`
  transaction; events with `--include-events`; sessions never), the signed
  rule pack store and the node's cluster certificates, with a manifest and
  `SHA256SUMS`. `prx-waf restore -i <dir>` verifies every digest first,
  refuses a schema that is not the binary's (an older one only with
  `--allow-migrate`, migrated after the load), a different `MASTER_KEY` or a
  key on one side only (the manifest records whether one was set) and
  a non-empty target without `--replace` (all findings listed together;
  `--dry-run` prints the plan and the same findings and exits non-zero when
  the restore would be refused), then loads every table in one
  transaction. `tests/dr/drill.sh restore|failover` measures RTO and RPO;
  `tests/soak/run.sh` drives mixed benign and attack traffic for 72 hours (5
  minutes with `SHORT=1`) and checks memory, descriptors, latency, storage
  queues and database growth. New `docs/disaster-recovery.md` (Compose
  upgrade, rollback and restore; the RTO/RPO model) and `docs/capacity.md`.

- **A version and capability manifest generated from the build.** One
  document says what a build is and enforces: version, commit, the CRS
  pack's upstream release with its declared, compiled, request, response and
  not-enforced rule counts (against the lower bounds in `pack.toml`), the
  Lane 2 semantic rule keys (total, families, shipped on/off) with the lane's
  mode both as compiled and as configured, and the status of the unfinished
  features. It is served by `GET /api/system/manifest` (admin, live
  posture), printed by `prx-waf info [--format json]` for any
  configuration, and committed as `docs/capabilities.json` for the shipped
  configuration; a test fails when the committed file no longer matches the
  build. `prx-waf --version` now names the commit. The README's numbers, its
  pinned-version examples (they still said `v0.2.60`) and the CRS regression
  tables in `tests/ftw/README.md` (cloud PL2 said 80.36%; the baseline is
  80.96%, and seven other cells had drifted) are generated from those files
  by `scripts/capabilities.py render`, and CI's preflight runs
  `scripts/capabilities.py check`, which fails when they drift.

- **Cluster policy generations, acknowledgement, catch-up, failover and
  rollback.** Sites with their backend pools, rule overrides, bot patterns
  and TLS certificates now sync from the cluster Main to every worker, next to
  custom rules, IP/URL lists, sensitive patterns and the Lane 2 config, and are
  applied the way an admin write applies them (sites through the site runtime,
  certificates through the TLS certificate index; private keys only inside the
  mutual-TLS cluster channel, never logged). The Main keeps a generation per
  policy kind; workers acknowledge the generation and a digest of the policy
  they hold, and `GET /api/cluster/policy`, `GET /api/cluster/status` and
  `prx-waf cluster status --token` show every node's expected against
  acknowledged generation and digest. A reconnecting or new worker gets a full
  snapshot, and a newly elected Main continues the generations and publishes
  on election win. Two gaps are closed: with `role = "auto"` an elected Main
  never published the Lane 2 config, and a Main whose config had no
  `[content_security]` section pushed the built-in default (lane off) to its
  workers; it now publishes nothing for it. `POST
  /api/cluster/policy/{kind}/rollback` restores the previous generation of
  custom rules or rule overrides on the Main and distributes it, as a
  generation higher than any a node holds even right after the Main restarts:
  the highest generation issued per kind is kept in the database (migration
  `0028`). Once a worker has synced from the Main it enforces the synced
  custom rules, IP/URL lists and sensitive patterns only, not the copy of its
  own database it loaded at start, so a rule the Main deletes or rolls back
  stops matching on workers that share its database (and a worker with a
  database of its own enforces what the Main publishes). New key
  `[cluster.sync] policy_pull_interval_ms` (default 5000). See
  `docs/cluster-guide.md`, "Policy sync coverage".

- **The Custom Rules page edits conditions and scripts, saves in place and can
  test a rule before saving it.** The page used to submit a fixed empty
  condition list and offered only create and delete. It now has a condition
  editor (field, header name, operator and value rows for every field and
  operator the engine's validator accepts, match all or any), a script mode,
  editing of existing rules through `PUT /api/custom-rules/{id}` with
  `expected_version`, the validator's message shown with the condition it
  names, a reload prompt when another change got there first (`409`), and the
  stored version and runtime status (`applied`, or the reason it is not) of
  every rule. Conditions the rows cannot show without loss are edited as JSON
  and saved as written; a field left untouched is sent back exactly as it was
  loaded. New `POST /api/custom-rules/dry-run` (admin) takes a rule definition
  and a sample request (method, path, query, headers, body, client address),
  runs the same validator as create (`400`) and evaluates the rule alone, as
  the request path does, without storing, loading or broadcasting anything,
  and answers `matched`, the outcome (match, no match, an Allow rule on an
  ambiguous path, or the script's failure) and the action. `PUT` with the
  definition exactly as stored is now a no-op: nothing is written, the version
  stays, and the answer carries `"changed": false` (`"changed": true` after a
  write). Strings are in all ten shipped languages.

- **Declarative configuration, drift and a Helm chart.** `prx-waf apply -f
  <dir|file>`, `prx-waf diff` and `prx-waf export` keep sites, backends, rate
  limits, API policies, custom rules, rule overrides and the semantic policy in
  YAML or JSON files: versioned documents (`apiVersion: prx-waf/v1`), stable
  keys, a dry-run plan, idempotent apply through the admin API (validation,
  approvals and audit rows included), deletion only with `--prune`, secrets
  only as digests or masks, `${env:NAME}` for values kept out of Git. Every
  apply records a configuration revision (migration 0027); `GET
  /api/config/drift` and the new admin page "Config Drift" list what differs
  from it. The commands that call the admin API also take
  `PRX_WAF_ADMIN_URL` and, without a token, `PRX_WAF_ADMIN_USER` /
  `PRX_WAF_ADMIN_PASSWORD` for scheduled jobs. The Helm chart
  `deploy/helm/prx-waf` deploys a standalone node or a Main with workers
  (non-root, read-only root filesystem, `/ready` probes, migration hook,
  PodDisruptionBudget, Secrets by reference only, optional GitOps apply
  Job/CronJob); it is not an Ingress Controller. See
  `docs/declarative-config.md` and `docs/kubernetes.md`.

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

- **Lane 2 semantic detection can be tuned per site from the admin UI and
  API.** A new Semantic Tuning page (and `/api/semantic-policy`) lists each
  site's hits per attack family over a window: shadow hits (the request went
  through) and enforced blocks, with the rule keys, score and recommendation.
  An administrator labels a hit true or false positive with a note, and the
  summary shows label counts and precision per site and family. A change (one
  family set to `log_only`, `enforce` with a share of clients, `off`, or
  `inherit` to remove the entries, on listed sites or on every site) can be
  previewed first: recent hits are replayed with the request path's own
  decision function under the policy in force and the candidate, and the
  answer counts what moves from log to block and back, per site and family,
  including hits labelled false positive that would be blocked. Applying a
  change stores a new version of the staged policy with the administrator and
  the reason and takes effect on the request path at once; a rollback restores
  the previous or a named version and requires a reason. Two changes made from
  the same version conflict (`409`) instead of one silently overwriting the
  other. A staged entry for a site wins over one for every site, which wins
  over `[content_security]` in the config file; warmup, the circuit breaker,
  the site's `log_only_mode` and the blind-view guard still apply, and
  `enforce` blocks only the hits the lane recommends blocking (score at the
  family's `block_threshold`); a hit recommended for logging stays a log.
  Startup warns when the lane is enabled but no attack family is configured,
  which scores nothing. Every
  semantic observation now also records its primary family, whether a block
  could enforce, and what the request path did (migration `0022`, which also
  adds `semantic_observation_labels` and `semantic_policy_versions`). Labels,
  stages and rollbacks are audit-logged. In a cluster the Main publishes the
  version in force as the policy kind `semantic_policy`. See
  `docs/semantic-tuning.md`.

- **Signed CRS rule packs, installed while the proxy runs.** With
  `[rule_packs] store_dir` and `trusted_keys` set, a pack (a directory or a
  `.tar` / `.tar.zst` archive: `pack.toml` listing every file with its
  SHA-256, an Ed25519 signature over it in `pack.toml.sig`, the rule files and
  wordlists) is verified, stored and compiled in a staging engine, and the
  answer shows the rules added, removed and changed and the compiled counts.
  Nothing changes on the request path until it is approved; approving swaps
  the CRS atomically with no restart, keeping the operator overrides. A
  canary runs an installed pack on a share of requests (by request id) or on
  listed sites, with evaluation and detection counters per pack, and is
  promoted or aborted. One rollback puts back the previous pack; the last
  `keep` packs stay on disk and the pinned pack is restored at start. Unsigned
  or untrusted packs are refused unless the development switch
  `allow_unsigned` is on. Install, approve, canary, promote, rollback and
  source changes are audit-logged with the administrator and the digest.
  New routes under `/api/rule-packs`; the CLI's `rules import`, `rules
  update`, `rules reload` and `sources add/remove/update/sync` now work
  (through the admin API, with the admin JWT in `PRX_WAF_ADMIN_TOKEN`), plus
  `rules packs/approve/canary/promote/abort/rollback`. Packs are fetched only
  from approved sources (`[[rule_packs.sources]]` or added through the API;
  `https`, or `http` to loopback). External rule sources leave the feature
  status list; `[[rules.sources]]` is not read by the proxy and logs a
  warning when set. In a cluster the Main publishes the pack in force and the
  canary as the policy kind `rule_pack`, and every worker verifies the
  signature with its own trusted keys before running it. The rollback history
  of `custom_rules` and `rule_overrides` is now kept in the database
  (migration `0021`, table `policy_history`), so a cluster rollback survives a
  restart of the Main and a failover. See `docs/rule-packs.md`.

- **The TLS listeners now pick a certificate per name (SNI) and pick up
  certificate changes without a restart.** One certificate used to serve the
  whole HTTPS port, read once at startup, so a second site's certificate was
  never shown and an ACME renewal or an uploaded certificate waited for the
  next restart. HTTPS (HTTP/1.1 and h2) and HTTP/3 now serve one shared index
  built from `[proxy] tls_cert_pem`, `[http3] cert_pem`, every site's
  `cert_file` / `key_file` and the `certificates` table: an exact name wins,
  then a one-label wildcard, then the default certificate (also used without
  SNI). The index is swapped atomically after ACME issuance or renewal, after
  certificate and site writes through the admin API, and when files change
  (`[proxy] tls_reload_interval_secs`, default 60). A replacement that does
  not load keeps the previous certificate serving and logs an ERROR. New
  gauge `prxwaf_tls_certificate_not_after_seconds`, a WARN and an expiry
  notification for file-served certificates too. The upload answer's
  `activation` now reports whether the row is served. The TLS port is bound
  when a certificate loads or ACME is enabled. See `docs/tls-certificates.md`.

- **Storage capacity is measured, alerted on and exportable.** Every
  background writer (attack logs, security events, the two Lane 2 queues, the
  audit-log file) now reports its write latency
  (`prxwaf_storage_write_duration_seconds`), the rows it wrote and lost
  (`prxwaf_storage_write_rows_total{result}`) and its capacity
  (`prxwaf_queue_capacity`) next to the existing depth and drop counters, and
  the retention pruner counts what it deletes per table
  (`prxwaf_retention_deleted_rows_total`). A storage monitor raises
  `prxwaf_storage_alert` for a queue backlog (`[storage]
  alert_queue_backlog_percent`, 80 by default), drops or write errors since
  the previous check, and a database size threshold (`alert_database_size_mb`,
  off by default); the raised alerts are the new `warnings` of
  `GET /api/system/readiness` and never change the readiness verdict. The
  series bound is now `29 × max_host_labels + 482` (4 194 at the default), and
  the capability manifest carries it. `GET /api/system/storage/capacity`
  estimates per table the rows, bytes, average row size, events per second and
  the projected disk per day and at the retention window's steady state.
  `GET /api/storage/export` streams attack logs, security events, semantic
  observations or the audit log over a time range as NDJSON or CSV (with
  spreadsheet formulas neutralised), in pages with a keyset cursor; it is
  admin-only, audit-logged before the first byte, and limited to two at once.
  See `docs/storage.md`.

- **Tuning suggestions with evidence, applied only on approval and
  revertible (pilot).** Operators label security events as true or false
  positive (Security Events page, `PUT /api/security-events/{id}/label`).
  Fixed, documented rules over the stored (redacted) events, the labels and
  the API endpoint inventory suggest: a CRS rule override to `log` for a site
  where the rule's hits are labelled false positive or come from clients
  that set off nothing else; excluding the false-positive paths from a custom
  rule; documenting an undocumented API route with steady traffic. Each
  suggestion carries its evidence (window, counts, labels, busiest paths,
  sample event ids, no client addresses) and an impact estimate. Applying
  one goes through the existing change path of its kind (rule override,
  custom rule version, API policy version) and can be put under two-person
  approval as `tuning.apply`; a revert with a reason restores the previous
  state; dismissed suggestions are not made again for `dismiss_days`. Every
  decision is in the audit log. Nothing is learned or trained; an optional
  advisor endpoint, off by default, can add notes from the redacted
  evidence. New `[tuning]` section, migration 0026, admin page "Tuning
  Suggestions"; see `docs/tuning.md`.

### Changed

- **In a cluster, the main node is the only management write entry.** A
  management write on a worker used to change that worker alone: it was
  stored in the worker's database and applied there, never sent to the other
  nodes, and replaced by the next sync from the main. Every write route of the
  admin API (`POST`, `PUT`, `DELETE`, the account two-factor routes included)
  now answers `409 {"code": "cluster_not_main"}` on a node that is not the
  main, naming the main node and its cluster address when known, after the
  administrator check and before anything is stored. Requests are not
  forwarded (no forwarding path exists). Reads, sign-in, the custom-rule dry
  run, response-cache flushes and the CrowdSec connectivity test still work
  on a worker. Standalone nodes and the main are unchanged. The `cluster`
  CLI hints now name the real routes (`POST /api/cluster/token` with
  `ttl_ms`, `POST /api/cluster/nodes/remove`) and their permissions instead
  of `/api/v1/...` paths that never existed, `cluster promote` / `demote` say
  that no route exists, and every command that changes nothing exits
  non-zero. **Upgrade note:** a script that wrote through a worker's API gets
  `409`; send it to the main node.

- **A site defined in the config file keeps its `host_code` across
  restarts.** A `[[hosts]]` entry got a random `cfg-` code at every start, so
  `GET /api/rate-limits/{host_code}`, security events and attack logs named
  the same site differently after each restart. The code is now `cfg-` and
  the first 12 hex digits of the SHA-256 of the site's `host:port` (host
  lower-cased): the same at every start and on every node with the same
  config file. Two entries on the same `host:port` still get distinct codes:
  the later one gets a code of its own and startup logs a WARN naming both.
  Events recorded before the upgrade keep the old random code.

- **The admin API refuses a custom rule without a name, or with a condition
  that has no value.** A rule whose name was empty or whitespace was stored,
  and so was a condition such as `path starts_with ""`, which matches every
  request on every site the rule covers (the same for `contains`,
  `ends_with`, `regex`, their `_ci` variants and an empty `in_list` /
  `not_in_list`). `POST` and `PUT /api/custom-rules` now answer `400` with
  `the rule needs a name` or `condition N: the value is empty ...`, and store
  nothing; `eq` and `ne` still take an empty value, as in the editor.
  `prx-waf apply` checks every custom rule of the document with the same
  validator and stops before its first write, naming each refused rule.
  **Upgrade note:** a rule stored before this change keeps loading and is
  enforced as stored; the log carries a WARN naming it, and the next save of
  that rule must give it a name and a value.

- **Upgrade notes for stored custom rules.** Allow rules stored with an empty
  script stay inactive; save them again to activate. Such a script never parsed,
  so the rule never matched, and taking effect now would exempt requests from
  inspection that were inspected until now; the load logs one warning naming
  each such rule. Save such a rule again with `PUT /api/custom-rules/{id}`;
  the API stores an empty script as no script. Block, Challenge and Log rules stored
  with an empty script now take effect through their conditions. A stored script
  longer than the 4 KiB allowed for new rules still loads, with a warning, up to
  64 KiB; a longer one is skipped with a warning naming the rule. A stored
  script that names `eval` or uses `try` is skipped the same way. Stored
  scripts are compiled at load but not run. A script with a misspelt variable
  such as `paht` still
  loads and, like a misspelt function, does not match on the requests that reach
  it, as before. **Behaviour change:** on every request where a Block, Challenge
  or Log script fails for a reason other than a misspelt function or variable,
  the rule now matches. If that failure happens on ordinary requests, those
  requests are blocked after the upgrade. Examples are `query.parse_int() > 5`
  on an empty query, `content_length.len`, `path.chars().filter(..)`, and
  `parse_json(query)` on a query that is not JSON. A misspelt property counts as
  such a failure when the script builds a map (`#{`, `parse_json`, `Fn`) or
  reads the property from a missing value, as in
  `path.split("/").get(2).lenght`. A map built through a function whose name the
  script puts together at run time, such as `map("parse_" + "json")`, is not
  recognised as one, so a misspelt property read from it does not match; only an
  operator can write such a script, but the request then decides whether that
  read fails, and a read that fails does not match instead of failing closed.
  Before upgrading, search the logs of the running version for `Rhai script
  error`: it logs every failing evaluation, so each such line marks a script
  that failed; fix or disable those rules. After upgrading, watch for the
  warnings `Custom rule script failed` with `class=failure` and `Custom rule
  skipped at load`, and for the `custom_rule/script_failure` counter.

- **Custom rules are checked before they are stored, can be edited, and every
  write says whether the engine took it.** `POST /api/custom-rules` stored a
  rule first and added it to the engine only if it converted, answering
  success either way: a rule with a regex that does not compile was stored,
  reported created and never enforced. Create and the new
  `PUT /api/custom-rules/{id}` now run the engine's validator (conditions,
  regexes, script compilation and dry run) before writing; an invalid rule is
  a `400` with the validator's message and nothing is stored. The written row
  is converted to the engine's form inside the write's transaction, so a row
  the engine refuses is rolled back (`422`). Rules carry a `version` (new
  migration `0017_custom_rule_version.sql`, existing rows start at 1, every
  update and enable toggle increments it); `PUT` takes the complete definition
  plus an optional `expected_version` and answers `409` when the stored rule
  has moved on. A failed update leaves the previous version stored and
  enforced. Create, update and list answers carry `runtime`: `applied`,
  `version` and, when not applied, the `reason`; delete answers with the
  deleted rule's id, name and version and `runtime.removed`. **Upgrade note:**
  a stored rule that no longer compiles is still left out of the engine at
  startup and reload, but it is now listed with `runtime.applied = false` and
  the reason, and the reload logs how many stored rules are not enforced; check
  `GET /api/custom-rules` after upgrading and fix or delete those rules. Cluster
  workers receive the version with each synced rule and apply it through the
  same conversion, recording the same status. `applied` describes the node that
  answered; on a main node it reflects the rules that node loaded.

- **Rate-limit policies of a site defined in the config file are shown,
  read-only.** `GET /api/rate-limits/{host_code}` answered `404` for a
  `[[hosts]]` site of the config file, so the CC Protection page could not
  show its policies (nor list the site). It now answers the policies the
  running site enforces, secrets masked, with `"source": "config_file"` and
  `"read_only": true`; a database site answers `"source": "database"`. `PUT`
  to a config-file site answers `409` and changes nothing: the config file
  defines those policies. The new `GET /api/rate-limits` lists every site
  whose policies the caller may read, with its source; the CC Protection page
  uses it and shows a config-file site marked "Defined in config file",
  read-only.

- **The CRS and Lane 2 regression gates no longer let one bucket pay for
  another.** The CRS gate compared only the total of failed tests with the
  baseline plus 5, so three new over-blocks passed when three missed
  detections were fixed. It now gates each failure bucket (over-block,
  missed-detection, not-implemented, paranoia-scope, harness) against its
  own baseline count plus `bucket_tolerance` (2 / 2 / 0 / 0 / 1 in
  `tests/ftw/baseline.json`), keeps the total gate, and prints the per-test
  diff (new failures, new passes, bucket moves) once the baseline records the
  failing test ids; `tests/ftw/baseline_gate.py record` writes them from the
  CI report artifacts. The Lane 2 corpus gate (`tests/lane2/gate.py`) now
  gates every attack family's detections and each false-positive bucket
  (`fp-log`, `fp-block`) besides the totals, and lists the benign cases that
  entered or left a false-positive bucket (and, once recorded, the attacks
  newly detected or missed). The Lane 2 README's totals and per-family
  detection columns are generated from its baseline like the CRS tables, and
  both gates have unit tests in CI. Detection behaviour is unchanged.

- **The CRS rule pack is found from the configuration file, not the working
  directory, and a missing pack is reported instead of being replaced.** The
  same binary and configuration compiled 294 CRS rules when started from the
  repository root and 3 (the embedded minimal set) from any other directory,
  because the pack was looked up at the relative path `rules/owasp-crs` and a
  missing directory silently fell back to the minimal set. New `[owasp]` keys:
  `rules_dir` (relative values are resolved against the directory holding the
  configuration file; unset means `../rules/owasp-crs` from there, the layout
  of the release tarball, both container images and every compose file),
  `rule_pack` (`"crs"`, the default, or `"minimal"`, now the only way to load
  the minimal set) and `ready_when_degraded` (default `false`); environment
  overrides `PRXWAF_OWASP_RULES_DIR` (absolute path) and
  `PRXWAF_OWASP_RULE_PACK`. A pack directory that is missing, unreadable or
  yields no rule leaves the CRS empty and is logged at ERROR with the path
  tried. The pack now carries a manifest (`rules/owasp-crs/pack.toml`) with the
  rule counts a complete copy has; a pack that falls short of it, has a source
  that fails to parse, or has a rule that fails for a defect of the pack is
  "degraded". The startup log, `GET /api/rules/registry` (new `data.pack`) and
  the new admin-only `GET /api/system/readiness` report the pack's path,
  `sha256` digest, compiled request/response and rejected counts, status and
  problems. New public `GET /ready` answers 200 `{"status":"ready"}` when the
  database answers and the pack is complete (or `"minimal"` was selected, or a
  degraded pack is accepted with `ready_when_degraded = true`) and 503
  `{"status":"not_ready"}` otherwise, with no further detail; `/health` is
  unchanged. `prx-waf rules stats` prints the pack line. **Upgrade note:** if
  you relied on the working directory to find the pack — a configuration file
  outside the install root with the process started in it, as the shipped
  systemd unit does (`/etc/prx-waf/config.toml`, working directory
  `/opt/prx-waf`) — set `[owasp] rules_dir` or `PRXWAF_OWASP_RULES_DIR`; the
  shipped unit now sets `PRXWAF_OWASP_RULES_DIR=/opt/prx-waf/rules/owasp-crs`.
  Without it the CRS runs empty and `GET /ready` answers 503. A process
  started without any configuration file has no pack location and is not
  ready. If you edit the shipped pack and remove rules, lower the counts in
  `pack.toml`.

- **`[rules] dir` is found from the configuration file, not the working
  directory.** The directory of the rule files outside the CRS pack (read by
  `rules validate` and the rule manager) was the relative path `rules/` taken
  from wherever the process was started, while `[owasp] rules_dir` had already
  moved to the configuration file's directory. `dir`, and every relative
  `[[rules.sources]]` `path`, are now resolved against the directory holding
  the configuration file; unset, `dir` is `../rules` from there, which is the
  layout of the release tarball, both container images and every compose file.
  New environment override `PRXWAF_RULES_DIR` (absolute path). A rule
  directory that does not exist is logged at ERROR with the resolved path when
  `run` starts and shown on the `Rules dir:` line of `rules stats`, and the
  rule manager reports it as a load error instead of skipping it in silence. **Upgrade note:** a
  configuration that set `dir = "rules/"` with the configuration file outside
  the install root must set an absolute `dir` or `PRXWAF_RULES_DIR`; the
  shipped systemd unit now sets `PRXWAF_RULES_DIR=/opt/prx-waf/rules`.

- **Unfinished features say what they really do.** Features that exist in the
  code but do not act on traffic as their names suggest are listed with their
  real status by the new `GET /api/system/features` (and a Feature status card
  under Settings, in every shipped locale). In 0.4.0 the list names:
  - WASM plugins: compiled at startup, never called on the request path.
    `POST /api/plugins` and `POST /api/plugins/:id/enable` now answer `422`
    before anything is stored. Stored plugins stay listed (with
    `"applied_to_traffic": false`) and can be disabled and deleted.
  - reverse tunnels: a client can register, no request is forwarded.
    `POST /api/tunnels` now answers `422`; stored tunnels stay listed (with
    `"forwards_traffic": false`), their clients can still connect, and they
    can be deleted.
  - cluster-wide rate-limit quotas: rate-limit counters are kept per node.

  The custom rule action `challenge` and external rule sources were on the
  list while this release was developed; both now work (see Added), and
  `[[rules.sources]]` is replaced by signed rule packs.

  The README no longer advertises remote rule source loading, a WASM plugin
  system or tunnel access as features, its `[[rules.sources]]` example is
  gone, `bot add` lists the actions that exist (`block`, `allow`), and the
  stale "hardcoded path" notes for the CRS pack (CLI messages,
  `configs/default.toml`, `rules/*/README.md`) name `[owasp] rules_dir`.
  **Upgrade note:** a script that uploads or enables a plugin or creates a
  tunnel now gets `422`.

### Fixed

- **A cluster worker no longer loses a policy change published while it joins.**
  The Main's pushes and its answers to a worker's pulls travel on two links and
  can arrive out of order. A snapshot taken before a change could overwrite the
  change after it had been applied, and the next answer then marked the worker
  as up to date without it: the worker ran without that rule, site or rule pack
  until it rejoined or received a new snapshot. `GET /api/cluster/policy` showed
  the node as not in sync. A worker now ignores a message older than the policy
  it holds, and pulls again when a change builds on a state it does not have.
  Nothing changes in the cluster protocol.
- **The admin UI no longer shows English help text in the other nine
  languages.** A walk of every page in Arabic, Georgian and Chinese still found
  English: the Settings page's configuration lines, rule counts and production
  hint, the CrowdSec page's status line, key placeholder, save message and
  command-line hint, the add button, placeholder and empty-list text of the IP
  and URL rule lists, the cluster sync footer and join-token lifetime, the
  upstream port field of a new site, the schema version of a semantic
  observation, and the Lane 2 mode names on the Semantic Tuning page (shown as
  `log_only`, `enforce`, `off`). They are translated in every locale, as are
  values that had been left equal to the English (Russian "Email"; Spanish,
  French and German "Version", "Guard", "Overrides", "Detail", "Categories",
  "General", "Role", "Scenario", "Drift").

- **The admin UI is fully translated in every locale, lays Arabic out right to
  left, and its rate-limit and custom-rule forms are reachable by name.** Eight
  locales lacked the Semantic Observations page strings and showed them in
  English; a missing key now fails `npm run typecheck`. The single sign-on
  button no longer reads "Single sign-on" in English when no `display_name` is
  set. `<html lang>` and `dir` follow the chosen language, and the layout uses
  logical spacing, so the sidebar and table alignment mirror for Arabic. The
  CC Protection cards are named regions; the custom rule editor's Host and
  Priority fields are named by their labels alone, and the editor refuses a
  rule without a name or a condition without a value (a new rule saved
  untouched used to match every request on every host and block it).

- **Three CRS translation differences that blocked benign requests or missed
  attacks are fixed, each with benign and attack regression samples.** An XML
  element or attribute *name* is no longer read as a value: for a body the XML
  processor parsed cleanly, the rules that read `REQUEST_BODY` together with
  `XML:/*` read the XML surfaces only, as upstream does, so
  `<java.lang.Runtime>…</java.lang.Runtime>` as `application/xml` no longer
  trips CRS-944100/944110/944120/944210, while the same class name as element
  text or attribute value still does; a sniffed or not cleanly parsed body
  keeps the whole-body read. A path made only of letters, digits and `-./_` is
  no longer a target of the 32 XSS keyword rules upstream rule 941010 exempts
  (`xss-perf-disable`), so `/manual/document.cookie` passes CRS-941180; the
  converter spells that conditional target `path_xss`. `REQUEST_URI_RAW` now
  includes the raw query, so CVE-2021-40438's `/?unix:…|http://…` is refused by
  CRS-921240. The CRS regression baseline moves by these tests only: log mode
  over-blocks 25 → 0 at PL1 and 31 → 0 at PL2, cloud mode 1414 → 1387 failed
  at PL1 and 890 → 857 at PL2, no test from pass to fail
  (`docs/crs-fp-batch-1.md`). The FTW, Lane 2 corpus and performance
  harnesses now point the WAF at the tree's CRS pack
  (`PRXWAF_OWASP_RULES_DIR`); with their generated configuration in the work
  directory they had started it with an empty CRS.

- **Backend pools stored through the admin API now carry live traffic, the
  same way pools from the config file do.** A site's `lb_backends` rows were
  written and listed but never reached the proxy: the database projection left
  the pool empty, and startup built pools only for config-file sites, so every
  request of an API-defined site kept going to its single `remote_host`, also
  after a restart. The rows now map onto the same runtime site config as a
  config-file `[[hosts]]` entry (enabled rows, in creation order; a non-empty
  pool turns load balancing on), at startup and on every write. Creating,
  updating (`PUT /api/lb-backends/{id}`, new: weight, enabled, address) and
  deleting a backend, and creating, updating and deleting a site, take effect
  at once: the pool is rebuilt and swapped in one step, backends kept across
  the swap keep their observed health, and the replaced pool's health check
  stops. Health checks take a failed backend out of a database pool as they do
  for a config-file one, and the `backend_down` notifier watches pools added
  after startup. Site writes accept `load_balance_strategy` (`round_robin`,
  `weighted_round_robin`, `ip_hash`, `least_connections`; stored in
  `load_balance_stage` as 0, 1, 2, 3). Site and backend write responses carry a
  `runtime` object: `applied`, `backends`, `strategy`, and a `reason` when the
  stored change is not live. **Precedence:** a config-file site owns its route;
  a database site on the same `host:port` is stored but not served, is named in
  a startup WARN, and its writes answer `runtime.applied: false`. Before, the
  database site took the route over at runtime and lost it again at the next
  start. Backend writes are now checked before they are stored: the site must
  exist, the port must be 1 to 65535, the weight 1 to 10000, the host a
  hostname, an IPv4 address or a bracketed IPv6 address, and one site cannot
  list the same `host:port` twice. A site or backend write whose
  `remote_host` or `backend_host` does not resolve from the node is refused with
  `400` and nothing is stored. A host that does not resolve can no longer take
  down requests: the proxy handed Pingora a `host:port` string, which Pingora
  resolves with the blocking resolver and panics on when the name does not
  resolve, so every request that picked such an upstream or pool member was
  dropped. Every peer is now built from an address resolved without panicking
  (an IP address without a lookup); a pool member that does not resolve is
  skipped and marked down until the health check, which re-resolves names
  every 10 seconds, finds it again, a site whose only upstream does not
  resolve answers `502`, and startup names each such host in a warning while
  serving every other site. In a cluster, site and backend changes reach the
  workers through the policy sync (see "Cluster policy generations" under
  Added).

- **A WebSocket connection stays open after the `101` however fast the origin
  answers the handshake.** Pingora 0.9.1 could take the end of the handshake
  request for the end of the upgraded stream when the origin's `101` was read
  first, and then closed both connections right after the client had received
  the `101`. It happened when the origin answered faster than the proxy thread
  got from sending the request to relaying, most likely with a nearby origin on
  a busy or CPU-throttled host. pingora-proxy carries the fix upstream merged
  on its main branch (from cloudflare/pingora#1051) until a release does.

### Known limitations

- **A WebSocket connection can stall when several megabytes are in flight and
  one endpoint does not read while its own write is blocked.** The connection
  then stays open but silent for good: no more bytes pass, and by default no
  timeout ends it. An origin or client that reads a message, writes the answer
  and only then reads again can run into this once enough unanswered data has
  piled up. Endpoints that read and write independently are not affected.
  While the gateway waits for a write to one side to finish, it does not read
  from that side, so each can end up waiting for the other. In our
  measurements over loopback, connections with at most 4 MiB in flight did not
  stall and some with up to 8 MiB did; other networks and socket buffer sizes
  will give other figures. 0.3.2 behaves the same. The
  `[proxy.upstream_timeouts]` settings help only in part. `write_ms` alone
  does not help: the connection stays open and the rest of the client's bytes
  are lost. `write_ms` together with `read_ms`, with `stream_exempt` off,
  closes a connection that stalled towards the origin, but also closes
  WebSocket connections that are idle for longer than `read_ms`. Neither ends
  a stall towards the client. A fix is planned for a later release.

---

## [0.3.2] — 2026-12-11

This is a security release. It fixes five vulnerabilities, each published as a GitHub Security Advisory and listed under Security below. It also hands origins the WAF's own forwarding headers instead of the client's, refuses request bodies it cannot read (bodies in a content coding, serialization formats the OWASP CRS cannot parse, and character sets it cannot read safely), and turns off HTTP/3 early data. Every deployment of 0.3.1 or earlier should upgrade.

Some requests that 0.3.1 forwarded are now refused, and origins receive different request headers. Read "Behaviour changes" before you upgrade. This is a patch release: every new setting ships with its safe value, and each change below names the setting that restores the old behaviour where one exists.

### Behaviour changes

Check these before upgrading. Hosts in `log_only` mode log the new refusals of the inspection engine (`BODY-LIMIT-001`, `CRS-LIMIT-001`, `BODY-CHARSET-001`, `BODY-200003`, `BODY-200002` and the CRS rules) instead of refusing. The gateway's `400`, `415` and `502` below apply in every mode.

- **Request bodies with more than 1 MiB of data are refused with `413`.**
  The built-in SQL injection, XSS, command-injection and path-traversal
  detectors now read every window of a request body; 0.3.1 skipped any body
  over 64 KiB. To bound that work, a request whose body data exceeds
  `[content_security.body] max_data_bytes` (default `1048576`) is refused with
  `413`, rule `BODY-LIMIT-001`: before any of the body is forwarded when the
  declared `Content-Length` is already over the limit and the `Content-Type`
  (or, without one, the `POST` method) marks the body as data, otherwise at the
  inspection window that crosses the limit. File content does not count: the
  file parts of a multipart upload, bodies whose `Content-Type` is in
  `[content_security.body] opaque_types` (images, audio, video, fonts, PDF,
  archives, `application/octet-stream`, WebAssembly, gRPC and
  `application/x-protobuf`), and bodies without a `Content-Type` sent by a
  method other than `POST` whose first 64 KiB hold a NUL byte. A body without a
  `Content-Type` sent with `POST` always counts, so clients should send a
  `Content-Type` with binary uploads. A `+json` or `+xml` type, SVG
  (`image/svg+xml`) included, always counts, whatever `opaque_types` says. To
  accept larger data bodies, raise `max_data_bytes`, globally or for one host
  with `max_data_body_bytes` in the host's defense settings; `0` removes the
  limit below the 10 MiB inspection ceiling. `[content_security.body]
  over_data_limit = "allow"` (also per host) forwards larger bodies instead:
  the built-in detectors stop at the limit, the OWASP CRS reads on, and the
  request is counted and marked degraded. Counted as
  `prxwaf_budget_events_total{subsystem="request_body",limit="data_limit_reject"}`
  (`limit="data_limit_forward"` under `"allow"`). The new counter
  `prxwaf_request_body_bytes_total{class}` shows the body sizes your traffic
  has, so you can size the limit before traffic is refused. The detectors' CPU
  deadline grows with the body: `[content_security.lane1] deadline_ms_per_mib`
  (default `240`) is added to `deadline_ms` for every MiB read; `0` restores
  the fixed deadline of 0.3.1. `[content_security.lane1] max_body_bytes` keeps
  its default and now applies only to opaque bodies and to the raw copy of a
  multipart body.

- **Serialization formats the WAF cannot read, and request charsets off a
  list, are refused on hosts with the OWASP CRS.**
  Three CRS rules missing from the converted set are added at paranoia level 1;
  each refuses a request with `403` at the default anomaly threshold.
  CRS-920420 refuses a request whose `Content-Type` names a type on
  `[owasp] refused_request_content_types`, on every host, whatever its
  allowlist says. The default list names the serialization formats the WAF
  cannot read into: YAML, Java serialization, Hessian, AMF, MessagePack, CBOR,
  BSON, property lists, Thrift, Avro, Python pickle, PHP serialization, Smile
  and WCF binary XML. A host that must accept one of them disables CRS-920420
  for that host with a rule override. The allowlist,
  `[owasp] allowed_request_content_types`, defaults to `["*/*"]`, so every
  other type passes; to refuse every type outside a list, as upstream CRS
  does, list the types your applications take, globally or for one host with
  `allowed_request_content_types` in the host's defense settings, which
  replaces the global list for that host. CRS-920480 refuses a `charset`
  outside `[owasp] allowed_request_content_type_charsets` (default `utf-8`,
  `iso-8859-1`, `iso-8859-15`, `windows-1252` and `us-ascii`), allows the
  UTF-16 and UTF-32 names for JSON bodies and the UTF-16 names for XML bodies,
  which the WAF decodes, refuses them for forms, multipart and text, and
  refuses an RFC 2231 `charset*` parameter. CRS-920530 refuses a
  `Content-Type` with more than one `charset`. A request without a
  `Content-Type` is not affected. `prx-waf rules disable CRS-920420` (or
  `CRS-920480`, `CRS-920530`) turns a rule off.

- **Request bodies in a character set the WAF cannot read safely are refused
  on every host that inspects bodies.**
  The WAF reads a `charset` in which every ASCII byte stands for its ASCII
  character (UTF-8, the ISO-8859 and Windows code pages, Shift_JIS, EUC-JP,
  EUC-KR, GBK, GB18030, Big5, KOI8 and similar) as bytes, as before, and now
  decodes UTF-16 and UTF-32, multipart form fields included. A request or multipart part in any other
  character set (UTF-7, EBCDIC code pages, ISO-2022, unknown names), with a
  `charset` given twice or written so that parsers could read it differently,
  or with UTF-16 or UTF-32 text that is not well-formed, is refused with
  `403`: rule `BODY-CHARSET-001`, counted as
  `prxwaf_budget_events_total{subsystem="request_body",limit="charset"}`, or
  for a multipart request rule `BODY-200003` with the reason `part_charset`,
  counted as `prxwaf_budget_events_total{subsystem="multipart",limit="part_charset"}`.
  A `_charset_` form field that names a character set outside the first group
  is refused the same way. A refusal decided by the request's own
  `Content-Type` comes before the body is sent. This applies on hosts without
  the OWASP CRS too, and those hosts now also refuse, as hosts with the CRS
  already did, every multipart body that fails strict validation
  (`BODY-200003`) and every XML body whose own encoding is off the XML
  allowlist or whose document type declaration declares an entity or an
  attribute list or names an external subset (`BODY-200002`, under the
  existing `uninspectable_body` setting). Unusual charset names that such hosts
  accepted before, such as `utf8mb4`, `ISO8859_1` or vendor labels, are now
  refused. On a host that runs the CRS without the built-in detectors, a UTF-16
  or UTF-32 body that the CRS cannot read in every byte order an origin may
  use, such as JSON under a bare `charset=utf-16`, is refused too, and on
  every host with the CRS a JSON or XML body whose byte-order mark contradicts
  the byte order its `charset` names is refused as uninspectable
  (`BODY-200002`). There is no setting; `log_only_mode` is the escape.

- **Origins receive the WAF's forwarding headers, and the client's routing
  headers are dropped.**
  `X-Forwarded-For` is now the connection's peer address (behind a trusted
  front proxy, `trust_proxy_headers = true` with the peer in
  `trusted_proxies`, that proxy's chain with the peer appended), `X-Real-IP` is
  the client address the WAF acted on, and `X-Forwarded-Proto` is this hop's
  scheme. An origin that takes the client address from `X-Forwarded-For` or
  `X-Real-IP` must trust them from the WAF's address (for example nginx
  `set_real_ip_from`, Express `trust proxy`). `True-Client-IP`, `Client-IP`,
  `X-Client-IP` and `X-Cluster-Client-IP` are never forwarded. The client's
  `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Host`, `Forwarded`,
  `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Ssl`,
  `X-Forwarded-Scheme`, `X-Forwarded-Server`, `X-Host`, `X-Original-Host`,
  `X-HTTP-Host-Override`, `Front-End-Https` and `X-Url-Scheme` are dropped.
  Every name is matched in any letter case and with every byte other than a
  letter or digit read as `-`. If an origin needs one of the routing headers
  from the client, set `[proxy] forward_client_host_headers = true`; a request
  that carries one of them then bypasses the response cache, whose key does
  not cover them
  (`prxwaf_budget_events_total{subsystem="response_cache",limit="routing_header_bypass"}`).
  The same rules apply on HTTP/1.1, HTTP/2 and HTTP/3.

- **A request with several `Cookie` lines reaches the origin with one.**
  The WAF inspected repeated `Cookie` lines joined with `; ` but forwarded them
  as they came, and some application servers join them with `,`, so the
  application could read other cookies than those inspected. The origin now
  receives the inspected join as its only `Cookie` line, on HTTP/1.1, HTTP/2
  and HTTP/3. A single `Cookie` line is forwarded byte for byte. There is no
  setting.

- **Request bodies with a content coding are refused with `415`.**
  A body sent with `Content-Encoding` other than `identity` (`gzip`,
  `deflate`, `br`, ...) is answered `415 Unsupported Media Type` with
  `Accept-Encoding: identity`, after the header checks and before any of the
  body reaches the origin. `[proxy] request_content_encoding = "passthrough"`
  restores forwarding for an origin that needs compressed uploads; their
  content is then not inspected, and startup logs a warning while it is set.

- **OWASP CRS inspection of a request body has a CPU budget: `403`
  `CRS-LIMIT-001`.**
  The CRS CPU time spent on one request's body is limited to
  `[owasp] body_deadline_ms` (default `100`) plus
  `[owasp] body_deadline_ms_per_mib` (default `2900`) for every MiB of body
  text the CRS reads (the body's bytes, and the text of each UTF-16 or UTF-32
  reading of them), multiplied by a factor for the host's paranoia level:
  1.0, 2.0, 2.5 and 2.5 at levels 1 to 4. A request over its budget is refused
  with `403`, rule `CRS-LIMIT-001`, counted as
  `prxwaf_budget_events_total{subsystem="crs",limit="body_deadline_ms"}`; no
  request is refused before the CRS has read 64 KiB of its body. In `log_only`
  hosts the request is logged and the CRS stops reading it. The default rate is
  1.5 times the costliest ordinary body measured on the slower cores of the
  reference machine, per MiB of text read. On slower hardware, or if legitimate traffic is refused,
  raise `body_deadline_ms_per_mib`; `0` turns either key off, and startup warns
  while it is off.

- **Only a verified WebSocket handshake opens a WebSocket connection, and an
  upgrade request that carries a body is refused with `400`.**
  An origin's `101 Switching Protocols` is relayed only when the request and
  the response are both HTTP/1.1 and the response carries `Upgrade: websocket`
  and the `Sec-WebSocket-Accept` answer to the client's key; otherwise the
  client gets `502` and nothing is relayed
  (`prxwaf_budget_events_total{subsystem="upstream_response",limit="unverified_upgrade"}`).
  A WebSocket upgrade request that declares a body gets `400`. After the
  switch, the connection's bytes are relayed as they arrive and are not
  inspected; 0.3.1 held small messages until 64 KiB had accumulated and cut a
  connection after 10 MiB. There is no setting for either refusal.

- **HTTP/3 no longer accepts 0-RTT early data.**
  A request sent in the first flight of a resumed QUIC connection could be
  replayed, and the replay reached the origin. A client now completes the
  handshake before its first HTTP/3 request, which costs one round trip on
  resumed connections. There is no setting.

- **The admin API refuses an unusable host defense setting with `400`.**
  Creating or updating a host whose `defense_config` sets a field to an
  unusable value now answers `400` naming the field, without its value; 0.3.1
  answered `422` with the value in the message, or stored the value. This
  covers the per-host overrides `allowed_request_content_types`,
  `max_data_body_bytes` (`0` or at least `65536`) and `over_data_limit`
  (`refuse` or `allow`). A stored `defense_config` with one unreadable field
  now keeps every other field and logs the field's name; 0.3.1 reset every
  setting of that host to its default, switching all of its detectors back on.
  Keys that `defense_config` does not know are still ignored, and are now
  logged at WARN by name.

- **Possible new matches on benign traffic.** The built-in detectors now read
  bodies over 64 KiB. Query, form, cookie and multipart values that hold JSON
  escapes are also inspected with the escapes decoded, so escaped regular
  expressions or escaped code can match where the same text sent unescaped
  already matched. The command-injection detector reads a command behind a
  value of several words and behind shell prefixes. Multipart fields in UTF-16
  and UTF-32 are also inspected decoded, and so are cookie values with
  backslash escapes. At paranoia level 2 and above,
  text in which a SQL function name follows a non-ASCII letter and is followed
  by a parenthesis, such as `Köln (`, `Haßelt (` or Turkish `için (`, now
  matches the CRS SQL function rules, exactly as it does upstream. The
  CHANGELOG entries below list the benign text known to match. Where a CRS rule matches
  legitimate traffic, use the per-rule overrides
  (`prx-waf rules disable <rule id>`, with `--log-only` to keep auditing it).
  The built-in detectors can be turned off for one host only as a whole, with
  the `sqli`, `xss`, `rce` and `dir_traversal` defense settings.

- **Logging.** The per-request "Proxying host → upstream" line is now at
  `debug`. Client values in refusal WARN lines (an unrouted or closed host, a
  blocked request, a refused body) are written as their first 256 bytes, with
  control characters, quotes and backslashes escaped.

Upgrade steps:

1. Restart each node after you change its configuration file: the sections
   below are read when the node starts. Use a restart, not
   `systemctl reload`, which this release does not support.
2. In a cluster, set `[content_security]` keys in every node's configuration
   file, the Main's included. A node started with `[cluster] role = "main"`
   sends its `[content_security]` section to the workers when it starts, and a
   worker then runs the Main's section instead of its own. `[owasp]` and
   `[proxy]` keys are read by each node from its own file. (The 0.3.0 notes
   said that every worker takes `[content_security]` from the Main; that holds
   only when a node is configured with `role = "main"`.)
3. Review the settings below. Each ships with the safe value; the last column
   restores the 0.3.1 behaviour. "The host's defense settings" are
   `defense_config` in a `[[hosts]]` entry of the configuration file, or
   `defense_json` through the admin API.

| Setting | Default | Effect | 0.3.1 behaviour |
|---|---|---|---|
| `[content_security.body] max_data_bytes` | `1048576` | Largest body, file content excluded, that is inspected; a larger one is refused with `413` | `over_data_limit = "allow"` |
| `[content_security.body] over_data_limit` | `"refuse"` | What happens above `max_data_bytes` | `"allow"` |
| `[content_security.body] opaque_types` | images, audio, video, fonts, PDF, archives, `application/octet-stream`, WebAssembly, gRPC, `application/x-protobuf` | Types read as file content, not counted against `max_data_bytes` | — |
| Host defense settings `max_data_body_bytes`, `over_data_limit` | unset (global value) | Per-host override of the two keys above | — |
| `[content_security.lane1] deadline_ms_per_mib` | `240` | Built-in detectors' CPU allowance per MiB of body | `0` |
| `[owasp] refused_request_content_types` | serialization formats (list above) | Types refused on every CRS host | `prx-waf rules disable CRS-920420` |
| `[owasp] allowed_request_content_types` | `["*/*"]` | Types accepted on CRS hosts | default |
| Host defense setting `allowed_request_content_types` | unset (global list) | Per-host allowlist, replaces the global one | — |
| `[owasp] allowed_request_content_type_charsets` | `utf-8`, `iso-8859-1`, `iso-8859-15`, `windows-1252`, `us-ascii` | Request charsets accepted on CRS hosts | `prx-waf rules disable CRS-920480` |
| `[owasp] body_deadline_ms` | `100` | CRS body CPU budget per request | `0` |
| `[owasp] body_deadline_ms_per_mib` | `2900` | CRS body CPU budget per MiB of body text read | `0` |
| `[proxy] forward_client_host_headers` | `false` | Client routing headers forwarded to the origin | `true` (such requests then bypass the cache) |
| `[proxy] request_content_encoding` | `"refuse"` | Request bodies with a content coding | `"passthrough"` |

### Security

In short:

- **High: incomplete fix for GHSA-m23v-3hrx-wjfr
  ([GHSA-38f4-gh2w-97gp](https://github.com/sylvode/waf/security/advisories/GHSA-38f4-gh2w-97gp)).**
  In 0.3.1 a command chained behind a value that holds an option, a quote or a
  second word passed the built-in command-injection detector, and the
  built-in detectors skipped request bodies over 64 KiB, so padding a body
  reopened the evasions that advisory lists. The detector now recognises
  commands behind such values, and the built-in detectors read the data of a
  request body in every window, up to the new data limit.
- **High: JSON-escaped payloads in query parameters, form fields, cookies and
  multipart fields bypassed the OWASP CRS and the built-in detectors
  ([GHSA-pxqx-wh45-v4gq](https://github.com/sylvode/waf/security/advisories/GHSA-pxqx-wh45-v4gq)).**
  An application that JSON-decodes such a value, as GraphQL does with
  `variables` in a query string, read a payload the rules never saw. Each such
  value is now also inspected with its JSON escapes decoded.
- **High: backslash escapes in cookie values, which Python web frameworks
  decode, bypassed the OWASP CRS and the built-in detectors
  ([GHSA-2wh9-2gw7-48fg](https://github.com/sylvode/waf/security/advisories/GHSA-2wh9-2gw7-48fg)).**
  Django, Flask and other Python frameworks decode such escapes before the
  application reads a cookie, and some Python application servers join
  repeated `Cookie` lines differently from the WAF. Cookie values are now also
  inspected the ways these parsers read them, and the origin receives one
  `Cookie` line.
- **High: multipart form fields in UTF-16 or UTF-32 bypassed the OWASP CRS
  command-injection rules
  ([GHSA-hhfc-36w5-54gp](https://github.com/sylvode/waf/security/advisories/GHSA-hhfc-36w5-54gp)).**
  The WAF read every field as its bytes, while common server frameworks decode
  a field by its declared character set. UTF-16 and UTF-32 fields are now
  decoded and inspected, and character sets the WAF cannot read safely are
  refused.
- **High: OWASP CRS inspection of a request body had no CPU limit
  ([GHSA-7r5f-8853-pfph](https://github.com/sylvode/waf/security/advisories/GHSA-7r5f-8853-pfph)).**
  One unauthenticated request could cost seconds of CPU time. The CRS now
  works within a per-request budget and refuses a request that exceeds it, the
  body data it parses is limited to 1 MiB by default, and its regular
  expressions read their character classes as ASCII, as upstream CRS does,
  which removes most of their extra cost on non-ASCII text.

These issues were found by the project's own security audit. So were the
following, fixed in this release without an advisory of their own: client
forwarding and routing headers passed to origins, request bodies in a content
coding, unverified WebSocket protocol switches, HTTP/3 early data that could be
replayed, serialization formats the WAF cannot read, and the fuzz workflow's
public crash output.

This release also updates lettre, the library behind email notifications, from
0.11.25 to 0.11.26, which fixes RUSTSEC-2026-0665 to RUSTSEC-2026-0669, among
them SMTP command injection through a CR or LF in a command argument. The WAF
now also refuses control characters in every value it hands to that library:
the SMTP host, the credentials, the sender and recipient addresses, the subject,
the HELO name and any extra header, when a channel is saved through the admin
API and again before a message is sent. In 0.3.1 these values come from the
administrator's channel settings, and alert subjects were already stripped of
control characters, so clients of the protected sites could not reach an SMTP
command. The admin UI's npm lockfile moves past the published advisories
outside vue-i18n. These are dependency fixes and have no advisory of
their own.

**Correction to GHSA-m23v-3hrx-wjfr and the 0.3.1 notes.** The 0.3.1 notes
and that advisory said that the built-in detectors now catch the listed
command-injection, SQL injection, XSS and path-traversal evasions, and that
they inspect a `text/plain` body the OWASP CRS does not parse. In 0.3.1 that
held only for request bodies of up to 64 KiB: the detectors skipped a body
declared larger than that, and everything after the first 64 KiB of a body
sent without a declared length. The comment in the shipped
`configs/default.toml` also said that the CRS body processors stop at 64 KiB;
they read up to the 10 MiB inspection ceiling. In 0.3.2 the detectors read
the data of a request body in every window, up to the new data limit
([GHSA-38f4-gh2w-97gp](https://github.com/sylvode/waf/security/advisories/GHSA-38f4-gh2w-97gp));
0.3.2 also corrects the comment, and the advisory now carries this correction.

In detail:

- **The admin UI's npm lockfile no longer carries known advisories outside vue-i18n.**
  `npm audit fix` (no `--force`) moved the transitive `follow-redirects` (1.16.3),
  `picomatch` (2.3.2), `source-map-js` (1.3.0) and `postcss-selector-parser`
  (6.1.6) packages to fixed releases, and moved `vite` from 8.3.0 to 8.4.2, a
  minor update within its existing range. `axios` is unchanged at 1.20.0. No
  direct dependency changed major version. Five `vue-i18n` advisories remain
  (GHSA-8rc2-428q-7ww3, GHSA-83rm-6c8r-g728, GHSA-786j-gfwp-vhm5,
  GHSA-9qc3-h48f-7h96, GHSA-mp7h-j8pr-w35w); the `vue-i18n` major upgrade will
  address them. None is reachable in the admin UI as built: it uses no
  `escapeParameter`, no `v-html` and no `merge*` calls.

- **The built-in command-injection detector now catches a command chained
  behind a value that holds spaces, options or quotes.** It recognised a
  command after a separator only when a single unbroken word stood in front
  of the separator, so a second word, an option or a quote in front of the
  separator let the same injection through, in a query string as well as in
  a body, a form field, a JSON member or a header. Where the separator
  directly follows the last word of such a value, the detector now
  recognises a command name that ends the value, a command with an option
  or path argument, and a command name quoted whole. Right behind any
  separator, whatever precedes it, it recognises a command name split by
  shell quoting or empty expansions, also when a pipe, an equals sign or a
  hyphen follows it directly. It also detects a separator that follows a
  number or address behind an invisible character (a control character, a
  zero-width character, a soft hyphen or a byte-order mark), as it already
  did behind a no-break space.
  Some benign text is known to match: a value that ends in a command name
  right behind a separator glued to a word (a semicolon-separated list of tool
  or language names, which already matched when the list opened the value); a
  semicolon-separated row with a cell named like a command after
  its first cell, such as a CSV header (the same row matched before when that
  cell came second); and a phrase followed by a
  lone pipe or a line break and a single word named like a command at its
  end; a shell command line with an option or path behind a semicolon glued
  to the previous word; and a number or address followed by an invisible
  formatting character, such as a bidirectional mark, and a separator with
  spaces around it, then a word named like a command.
  The command-injection detector costs about 0.3 ms more per 64 KiB on benign
  JSON and prose, and up to about 3 ms more per 64 KiB on input dense in
  separators followed by quoted or expanded words.

- **The built-in command-injection detector now recognises a disguised command
  name behind the prefixes a shell reads in front of a command.** A command
  name split by shell quoting or empty expansions was recognised only right
  behind a separator, so a subshell or brace group, a pipeline negation, a
  variable assignment, a redirection or a command-modifier word (with its
  options) put in front of it let the same injection through, in a query
  string as well as in a body, a form field, a JSON member or a header. Behind
  any separator the detector now reads past these prefixes, nested and
  combined, before it reads the command word, and it removes the quoting a
  shell removes, ANSI-C quoting and backslash escapes included. A command name
  disguised by quoting, ANSI-C escapes or empty expansions matches wherever it
  stands. A command name quoted whole, or written with a backslash in front of
  its letters, matches behind a separator glued to the previous word when the
  value or its JSON string ends there or a background operator, a command
  substitution, a redirection or an option or path argument follows, so
  quoted lists, regular expressions and JSON escapes keep passing. The
  prefixes read behind one separator are bounded, so the detector stays
  linear in the input.
  Some benign text is known to match: a value that ends in a command name
  quoted whole or backslash-escaped right behind a separator glued to a word
  (a semicolon-separated list whose last item is a quoted tool name; the same
  list matched before when the name was not quoted), and a quoted command
  name in parentheses right behind such a separator.
  The command-injection detector costs about 0.1 to 0.3 ms more per 64 KiB on
  benign JSON and prose, and up to about 2 ms more per 64 KiB on input dense
  in separators followed by quoted words.

- **The built-in command-injection detector now recognises a command written
  plainly behind the prefixes a shell reads in front of a command.** A command
  written plainly behind a separator was recognised only when nothing stood
  between the separator and the command: a subshell or brace group, a pipeline
  negation, a variable assignment, a redirection or a command-modifier word
  (with its options) in between took it out of detection, in a query string as
  well as in a body, a form field, a JSON member or a header. Its general
  command pattern now reads past these prefixes, nested and combined and within
  the same bounds as for a disguised command name, and asks the same of the
  command behind them as it asks of a command written plainly right behind the
  same separator and the same preceding text. A command-modifier word with the option that makes
  it only describe the command behind it now ends the prefixes, for a disguised
  command name as well, since nothing runs there and CI scripts write it before
  tool names. Header blocks, lists of strings in JSON and in code, and the
  parameter lists of closures and lambdas in code keep passing.
  Some benign text is known to match, all of it text whose form without the
  prefixes or the parentheses already matched: a parenthesised phrase or
  expression that starts with a command name, right behind a separator or a
  pipe that follows the first word of the value, an assignment, a number or a
  path; a command name closed by such a parenthesis there; a stream variable in
  code named after a command with a trailing dollar sign, in parentheses behind
  such a separator; and a shell command line in a Makefile, CI script or similar
  with such a prefix in front of its command.
  The command-injection detector costs about 0.15 to 0.6 ms more per 64 KiB on
  most input measured, and up to about 1.6 ms more per 64 KiB on input dense in
  separators followed by a subshell parenthesis or in escaped separators inside
  assignment words or behind pipes; the costliest input measured costs about 10
  percent more than before.

- **The OWASP CRS rules now enforce a request content-type policy, and the
  admin API refuses an invalid host `defense_config` field instead of
  resetting the host.** Three CRS rules that were missing from the converted
  set are added at paranoia level 1: CRS-920420 refuses a request by the media
  type its `Content-Type` names, CRS-920480 refuses a `charset` off the
  allowed charset list, and CRS-920530 refuses a `Content-Type` with more than
  one `charset`. CRS-920420 reads two new `[owasp]` lists. The refused list,
  `refused_request_content_types`, applies to every host and by default names
  the serialization formats the WAF cannot read into: YAML
  (`application/yaml`, `application/x-yaml`, `text/yaml`, `text/x-yaml`,
  `application/*+yaml`), Java serialization
  (`application/x-java-serialized-object`), Hessian, AMF
  (`application/x-amf`), MessagePack, CBOR, BSON, property lists, Thrift,
  Avro, Python pickle, PHP serialization, Smile and WCF binary XML
  (`application/soap+msbin1`, `application/soap+msbinsession1`). The
  allowlist, `allowed_request_content_types`, defaults to `["*/*"]`, so every
  other type passes. Upstream CRS refuses every type off its list of six; that
  parity is opt-in: list the types an application takes in
  `allowed_request_content_types`, or in a host's
  `defense_config.allowed_request_content_types`, which replaces the global
  list for that host. Entries are `type/subtype`, `type/*`, `type/prefix*` or
  `type/*suffix`. The charset list, `allowed_request_content_type_charsets`,
  defaults to `utf-8`, `iso-8859-1`, `iso-8859-15`, `windows-1252` and
  `us-ascii` for every media type. CRS-920480 also allows the UTF-16 and
  UTF-32 names for JSON bodies and the UTF-16 names for XML bodies, which
  prx-waf transcodes, and refuses them for every other type; the list may not
  name them or an alias of them (such as `utf16`, `ucs-2` or `unicode`).
  **Behaviour changes:** on a host with the CRS on, three kinds of request are
  now refused with 403 at the default anomaly threshold. The first is a
  request whose media type is on the refused list, on every host, whatever its
  allowlist says; a host that must take one of these types disables CRS-920420
  for that host with a rule override. The second is a form, multipart or text
  request that declares a UTF-16 or UTF-32 `charset`, or a `charset` off the
  list. The third is a request with an RFC 2231 `charset*` parameter.
  CRS-920480 reads the `charset` parameter name in any ASCII case, where CRS
  reads only lowercase, and skips blanks inside a quoted value. A request
  without a `Content-Type` is not affected. `prx-waf rules disable CRS-920420`
  (or 920480, 920530) switches a rule off. The admin API now answers a host
  create or update whose `defense_config` sets a field to an unusable value
  with 400 naming the field, without the value. It used to answer 422 with the
  value in the message. This includes the per-host overrides
  `allowed_request_content_types`, `max_data_body_bytes` (0 or at least 65536)
  and `over_data_limit` (`refuse` or `allow`), which used to be stored and
  then replaced by the global value at run time. A stored `defense_config`
  with one unreadable field now keeps every other field and logs the field's
  name. It used to reset every setting of the host to the default, switching
  all of its detectors back on. Keys `defense_config` does not know are still
  ignored, in API writes and stored rows alike, and are now logged at WARN by
  name.

- **A request with several `Cookie` lines reaches the origin with one.** The
  WAF inspected the lines joined with `"; "` but forwarded them as they came,
  and origin servers join repeated lines differently: gunicorn, wsgiref, the
  Werkzeug development server and Tornado join them with `,`, so the
  application could read cookie names and values other than those inspected.
  The origin now receives the inspected join as its only `Cookie` line, over
  HTTP/1.1, HTTP/2 (whose clients split cookies into separate fields, which
  RFC 9113 requires to be joined this way for HTTP/1.1) and HTTP/3 alike. A
  single `Cookie` line is forwarded byte for byte, and the existing bounds on
  repeated lines and on the folded size still refuse a request with `431`
  before anything is forwarded. No configuration change.

- **Request bodies of non-ASCII text no longer cost the OWASP CRS rules
  several times what ASCII text does, because the CRS regexes now read `\b`,
  `\w`, `\d` and `\s` as ASCII, as upstream's PCRE does.** The converted
  patterns gave those escapes Unicode meaning, which upstream never does, and
  a Unicode word boundary keeps the regex engine off its fast path for any
  value with a non-ASCII byte, so JSON, form, multipart or XML bodies of
  Unicode prose cost the CRS up to about eight times the same bodies in ASCII.
  The escapes and their negations are now given their ASCII meaning when the
  rules load; explicit Unicode classes and literal non-ASCII text are
  unchanged, the rule files are unchanged, and a pattern that cannot be read
  that way exactly is refused at startup with a WARN rather than compiled
  with Unicode classes. ASCII text matches exactly as before. **Behaviour
  change:** on non-ASCII text the CRS now matches as upstream does, a little
  more in some SQL injection rules and a little less in others. At paranoia
  level 2 and above, text in which a SQL function name follows a non-ASCII
  letter and is followed by a parenthesis, such as `Köln (`, `Haßelt (` or
  Turkish `için (`, can now match the SQL function rules exactly as it does
  upstream; a host that sees such matches treats them as any other CRS false
  positive at that level. Measurements and the rules that change:
  `docs/dos-budget.md` §2.3.

- **The CPU time the OWASP CRS rules spend on one request body is now bounded,
  and a request over the bound is refused with 403.** The CRS read every window
  of a request body with no time limit, so a large body cost CPU in proportion
  to its size with nothing to stop it. The new `[owasp]` keys
  `body_deadline_ms` (default 100) and `body_deadline_ms_per_mib` (default
  2900) give each request a CRS budget of the base plus the rate for every MiB
  of body text the CRS reads: the body's bytes, and the text of every further
  reading of them (a body or form field in a UTF-16 or UTF-32 charset, read
  once per form the WAF reads it in), measured as the CPU time of the thread
  doing the work and multiplied by a factor for the host's paranoia level,
  which runs more rules: 1.0, 2.0, 2.5 and 2.5 at levels 1 to 4. The budget grows with
  the text the CRS reads, which is at most a fixed small multiple of the body
  size, so the bound stays proportional to the body. **Behaviour change:** a
  request whose CRS body work passes its budget is refused with 403 (rule
  `CRS-LIMIT-001`) and counted under
  `prxwaf_budget_events_total{subsystem="crs",limit="body_deadline_ms"}`; in a
  `log_only` host it is logged and the CRS stops reading that request. A
  request whose CRS has read less than 64 KiB of body is never refused for
  time. The budget is a backstop, not a speed-up: the default rate is 1.5
  times the costliest ordinary body measured on the slower (efficiency) cores
  of the reference machine, measured once the CRS regexes read their class
  escapes as ASCII, and the factors keep at least that margin at every level.
  Some unusual bodies cost up to about four times as much per byte as the
  costliest ordinary one and can be refused on slow cores; on hardware slower
  than the reference machine the margin for ordinary traffic narrows too. If
  legitimate requests are refused, raise `body_deadline_ms_per_mib`, or set
  either key to `0` to switch the budget off; startup warns while it is off.
  Measurements and hardware: `docs/dos-budget.md` §2.3.

- **A request body in a content coding is refused with `415` instead of being
  forwarded uninspected.** A body sent with `Content-Encoding: gzip`, `deflate`,
  `br` or any coding other than `identity` was inspected as encoded bytes,
  which no detector can read, while an origin that decodes request bodies acted
  on the plain text. Such a request is now answered `415 Unsupported Media
  Type` with `Accept-Encoding: identity` after the header checks and before any
  of the body reaches the origin, on HTTP/1.1, HTTP/2 and HTTP/3, and counted
  as a block. `[proxy] request_content_encoding = "passthrough"` restores the
  old forwarding for an origin that needs compressed uploads; startup warns
  while it is set.

- **The forwarding headers an origin receives are now the WAF's own, and the
  client's path, host, port and scheme override headers are dropped.** The
  gateway used to forward a client's `X-Forwarded-For`, `X-Real-IP` and
  `X-Forwarded-Proto` unchanged and add none of its own, so an origin that
  learns the client address from them (allowlists, rate limits, audit logs)
  learned whatever the client wrote. It also forwarded headers that frameworks
  read as the request's real path, host, port or scheme, while the detectors
  inspected the request line and `Host`. Now `X-Forwarded-For` is the
  connection's peer address (with `trust_proxy_headers = true`, a peer inside
  `trusted_proxies` keeps its chain, with itself appended), `X-Real-IP` is the
  client address the WAF acted on, and `X-Forwarded-Proto` is this hop's
  scheme (or such a trusted proxy's). The client-IP aliases `True-Client-IP`,
  `Client-IP`, `X-Client-IP` and `X-Cluster-Client-IP` are never forwarded.
  `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Host`, `Forwarded`,
  `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Ssl`,
  `X-Forwarded-Scheme`, `X-Forwarded-Server`, `X-Host`, `X-Original-Host`,
  `X-HTTP-Host-Override`, `Front-End-Https` and `X-Url-Scheme` are removed
  unless `[proxy] forward_client_host_headers = true`; with that set, a
  request carrying one of them bypasses the response cache, whose key does not cover them
  (`prxwaf_budget_events_total{subsystem="response_cache",
  limit="routing_header_bypass"}`). Every name is matched in any case and with
  every byte other than a letter or digit read as `-`, since CGI-style origins
  read `X_Forwarded_For` as the same header as `X-Forwarded-For`, and PHP and
  Apache 2.2 read `X.Forwarded.For` so too. The same rules apply on HTTP/1.1,
  HTTP/2 and HTTP/3. See Behaviour changes for what to check on the origin.

- **The Fuzz workflow no longer publishes crash inputs.** Its logs and
  artifacts are readable by anyone, and a crash used to print the input (hex,
  ASCII and Base64) into the run log and upload the raw `crash-*` file, so a
  reproducer for an unfixed bug was public for as long as the run was kept.
  Fuzzer output now goes to a file on the runner, and the only thing uploaded is
  one tarball of that log and the crash inputs, encrypted with age to the
  maintainers' public keys in `.github/fuzz-recipients.txt`, as
  `fuzz-crash-<target>-<run id>.tar.age`.
  The public log shows one word for the failure class, and the soak-failure
  issue names only the target and run. If no recipient is configured or
  encryption fails, nothing is uploaded and the job fails. A self-test runs on
  every job.

- **HTTP/3 no longer accepts 0-RTT early data.** The HTTP/3 listener used to
  accept TLS 1.3 early data, so a request sent in the first flight of a resumed
  connection could be replayed, and a replayed copy reached the origin with
  nothing in the WAF to detect it. Early data is now off. Behaviour change:
  a client always completes the handshake before its first HTTP/3 request,
  which costs one round trip on resumed connections. There is no setting for
  this.

- **JSON escapes in query parameters, form fields, cookies and multipart parts
  are now decoded for inspection.** An origin that JSON-decodes such a value
  reads a backslash escape as the character it encodes, but escapes were only
  decoded for a JSON request body, so the CRS and the native detectors read
  these values in a form the application does not. Each value that holds an
  escape now also reaches the CRS (`ARGS`, `REQUEST_COOKIES`) and the native
  detectors (path, query, cookie and form body) unescaped. A value without a
  backslash costs one byte search; CRS argument work grows at most twofold,
  and only for values that hold one. No configuration change.

- **The sqli, xss, rce and traversal detectors now read every window of a
  request body up to 1 MiB of data, and a larger body is refused with 413.**
  They used to skip a body over `lane1.max_body_bytes` (64 KiB) and mark the
  request degraded. The new `[content_security.body]` table bounds the work
  instead: `max_data_bytes` (default 1048576) counts every byte of a JSON, XML,
  form or text body, but not the payload of multipart file parts, bodies of an
  `opaque_types` type such as images, archives, `application/octet-stream`,
  gRPC (`application/grpc`, `application/grpc+*`, `application/grpc-web*`) or
  `application/x-protobuf`, or bodies sent without a `Content-Type` by a
  request other than a `POST` whose first 64 KiB hold a NUL byte (binary
  content). An untyped `POST` body is always read as text, since Rack and WebOb
  parse it as a form; a binary upload sent as an untyped `POST` over 64 KiB is
  therefore read by these detectors in every window and counted, and clients
  should send a `Content-Type` with binary uploads. A body typed as text, a
  form, JSON, XML or multipart is never treated as binary, nor is a body that
  opens a JSON or XML document, nor one whose subtype ends in `+json` or `+xml`
  (`application/grpc+json` is read as text). **Behaviour change:** no
  `opaque_types` entry matches a `+json` or `+xml` subtype, neither the shipped
  `image/*` nor an operator's `image/svg+xml`, so SVG is no longer opaque: SVG
  bodies are counted against `max_data_bytes` and read by these detectors in
  every window. `opaque_types` entries are `type/subtype`,
  `type/*` or `type/prefix*`. A body with more data than `max_data_bytes` is
  refused with 413 (rule `BODY-LIMIT-001`): in the header
  phase when its declared length is already over and its `Content-Type` (or,
  untyped, its `POST` method) fixes it as data, otherwise at the window that
  crosses the limit. It is counted under
  `prxwaf_budget_events_total{subsystem="request_body",limit="data_limit_reject"}`;
  a `log_only` host logs it and still runs the CRS on that window.
  **Behaviour change:** an application that posts larger data bodies must raise
  `max_data_bytes`, globally or per host (`defense_config.max_data_body_bytes`),
  or set `over_data_limit = "allow"`, which forwards such bodies with these
  detectors stopped at the limit, the CRS reading on, and the request counted
  and marked degraded. `prxwaf_request_body_bytes_total{class}` shows the body
  traffic to size the limit from. The Lane 1 deadline now grows by
  `deadline_ms_per_mib` (default 240 ms) per MiB of body read, so a large benign
  body is not refused for its size; `lane1.max_body_bytes` now applies only to
  opaque bodies and the raw copies of multipart bodies, whose fields are read in
  every window, together with a copy of them with JSON escapes decoded. A
  UTF-16 or UTF-32 body, marked or declared by its `charset`, is decoded in
  every window in the encodings its first window decides, and each decoded
  form also URL-decoded and JSON-unescaped, as the raw body is. A request or
  part whose `charset` the WAF cannot read as every origin may is refused on
  every host; a UTF-16 or UTF-32 charset whose byte order origins disagree on
  is read in both orders. A body is decoded in one byte order only when its
  `charset` fixes it and a byte order mark, if any, agrees; otherwise, as for
  a bare `charset=utf-16`, an alias origins read in different orders, or a
  mark against the order named, it is decoded in every order an origin may
  read, routed as JSON or XML or not. The
  `configs/default.toml` comment that said the CRS body processors stop at
  64 KiB was wrong and is corrected.

- **The SMTP library is updated to a release that fixes five published advisories, and email alerts refuse control characters.**
  `lettre` moves from 0.11.25 to 0.11.26 (RUSTSEC-2026-0665 to RUSTSEC-2026-0669), with
  `email-encoding` 0.4.4 alongside it. The email channel now also rejects any
  control character in the SMTP host, credentials, sender, recipients, subject
  and optional `hello_name` or header members, both when a channel is saved
  through the admin API and again just before a message is handed to the library.

- **Multipart form fields in UTF-16 or UTF-32, declared on the part or on the
  request, are now inspected as the text they carry, and charsets that are not
  ASCII-compatible are refused.** A field part's `charset`, the request's
  `charset`, and a byte-order mark at the start of a value were ignored, so the
  rules read such a field as its raw bytes while origins that decode a field
  by one of them (ASP.NET Core, busboy, Jetty, Tomcat, Django, Spring,
  commons-fileupload) read the text. A field that declares UTF-16 or UTF-32
  (under any name on the WAF's UTF-16 and UTF-32 table), has
  no `charset` of its own in a request that declares one, or opens with their
  byte-order mark, is now also read transcoded, beside its bytes, in both byte
  orders where its `charset` fixes none or a mark contradicts it.
  Charsets in which every byte below 0x80 standing alone is its ASCII
  character, with no escape or shift sequences (UTF-8, ISO-8859, windows-125x,
  Shift_JIS and code page 932, EUC-JP, EUC-KR and code page 949, GBK, GB18030,
  Big5, KOI8, TIS-620, IBM866, Mac Roman, Mac Cyrillic, under their WHATWG
  labels), are read as their bytes as before, and so is a field under an
  empty `charset`. Refused with `403` (`BODY-200003`, reason `part_charset`)
  on every host that reads bodies, Lane-1-only hosts included, and counted as
  `prxwaf_budget_events_total{subsystem="multipart",limit="part_charset"}`:
  a part or request `charset` that is none of these nor UTF-16 or UTF-32
  (UTF-7, EBCDIC code pages, ISO-2022, HZ, Python text transforms, unknown
  names) or is given twice; a `Content-Type` whose `charset` parameter readers
  could disagree on, that has none before a `charset`, or that holds a byte
  above 0x7F, which a reader folding case beyond ASCII can read as a
  `charset`; a part `charset` other than a UTF-16 or UTF-32 request
  `charset`; UTF-16 or UTF-32 text that is not well-formed; and a
  `_charset_` field naming any charset that is not ASCII-compatible (UTF-16
  and UTF-32 included). A refused request `charset`
  is refused before the body is sent, and in `log_only_mode` logged once, with
  the first body window. File parts are unaffected.
  The CRS part-charset rules 922100 and 922110 were never converted; the
  multipart scanner now covers what they check. Reading a declared field
  twice or three times costs CRS time in proportion; the CRS request-body time
  budget bounds it. No configuration change.

- **Backslash escapes in cookie values are now decoded for inspection the
  ways Python frameworks decode them.** Django, Flask (Werkzeug), aiohttp,
  Bottle and CherryPy (`SimpleCookie`), Pyramid (WebOb) and other Python
  stacks decode octal and single-character backslash escapes in cookie
  values before the application reads them, each with its own grammar: a
  quoted value that holds `;` or ends at white space, an unquoted value, a
  chunk without a name, the escaped bytes read as UTF-8, or the result
  percent-decoded again. A value written that way reached the origin in a
  form neither detection lane inspected. When the `Cookie` header holds a
  backslash, the CRS (`REQUEST_COOKIES`) now also reads each value as those
  parsers read it, and that JSON-unescaped, and the native detectors read
  the header with its quoted values unquoted and with every escape decoded.
  Headers without a backslash are unchanged. The native detectors' copies
  count against `content_security.lane1.max_header_scan_bytes`. No
  configuration change.

- **A request whose `charset` the WAF cannot read as every origin may is now
  refused on every host that reads bodies.** A `Content-Type`'s `charset` is
  read by one rule for whole bodies, multipart requests and parts, by positive
  match: a name in the ASCII-compatible table is read as bytes, a UTF-16 or
  UTF-32 name as text, an empty `charset` as none. Anything else was read by
  guesswork that origins do not share: an unknown name (one with a suffix,
  or with a space or any byte but letters, digits, `-`, `_` and `.` inside
  it, included), two `charset` parameters, a `charset` the RFC 9110 parameter
  reader does not see, no media type, a backslash in the value, or a byte
  outside printable ASCII. These are now refused with `403` (rule
  `BODY-CHARSET-001`, or `BODY-200003` reason `part_charset` for a multipart
  request), in the header phase before the body is sent, and counted as
  `prxwaf_budget_events_total{subsystem="request_body",limit="charset"}`; a
  `log_only` host logs the request once, with its first body window. A
  request the CRS refuses first keeps the CRS rule. On a host that runs the
  CRS without any Lane 1 detector, a UTF-16 or UTF-32 body that the JSON or
  XML scanner cannot read in every byte order an origin may (a body not
  routed as JSON or XML, or one under a bare `utf-16`) is refused too
  (reason `uncovered`). A JSON or XML body whose byte-order mark contradicts
  the order its `charset` fixes is refused as uninspectable (`BODY-200002`)
  on hosts with the CRS. **Behaviour change:** hosts with Lane 1 but not the
  CRS now refuse unusual names they did not refuse before (`utf8mb4`,
  `ISO8859_1`, vendor labels), and, as hosts with the CRS already do, every
  multipart request that fails strict validation (`BODY-200003` with its
  reason) and every XML body whose own encoding is off the XML allowlist
  (UTF-32, EBCDIC, an `encoding` such as `windows-1252` or `Shift_JIS`) or
  whose DOCTYPE declares an entity or an attribute list or names an external
  subset (`BODY-200002`, reasons `xml_encoding` and `xml_entity`, under the
  existing `uninspectable_body` switch); CRS-only hosts refuse .NET
  `Encoding.Unicode` JSON (`charset=utf-16`); `log_only_mode` is the escape,
  and there is no new key. What the rule does not cover is listed in
  `docs/dos-budget.md` §2.2.

### Changed

- **On a host in `log_only_mode`, the CRS now also reads the body window that
  holds a strict multipart error, and the rule-hit audit log records the
  refusal as rule 200003.** The window that found the error was not given to
  the rules, so an attack in the same window, and rules such as 922120 that
  read the refused part's headers, left no line in the audit log that
  `DetectionOnly` tooling reads. The engine now does what ModSecurity does in
  `DetectionOnly` after 200003: it writes a 200003 line, then lets the rules
  read the same view (the parts up to the error, the raw bytes after it) and
  write theirs. The window's result is still the strict refusal, so security
  events and metrics are unchanged. Blocking hosts are unchanged: they refuse
  before the rules read the window.

- **Request logging costs less: the per-request "Proxying host → upstream"
  line is at `debug`, and client values in WARN lines are bounded.** At the
  shipped `RUST_LOG=info` the proxying line was one line per request, so a
  request flood was also a log flood; raise the gateway's log level to `debug`
  to see it again. Refusal WARNs (an unrouted or closed host, a blocked
  request, a refused body) are written before any rate limit, and used to copy
  the client's `Host`, `:authority`, path or header name whole, up to the size
  of a request head. Each such value is now written as its first 256 bytes,
  with control characters, quotes and backslashes escaped, followed by
  `...(N bytes)` when it was longer. Ordinary hosts and paths read as before.

### Fixed

- **WebSocket connections are relayed as the bytes arrive, and only a real
  WebSocket handshake opens one.** After a `101 Switching Protocols` the
  client's bytes went through the request body inspector, so a small message
  was held until 64 KiB had accumulated, which stalled chat, subscriptions and
  other interactive protocols, and a connection was cut once 10 MiB had passed.
  Bytes after the switch now pass untouched and uninspected, as a tunnel, and
  are counted in the debug log when the connection ends. Since nothing past
  the switch is inspected, the switch itself is checked: an origin's `101` is
  relayed only when the request and the response are both HTTP/1.1 and it
  carries `Upgrade: websocket` and the `Sec-WebSocket-Accept` answer to the
  client's key, otherwise the client gets `502` and nothing is relayed
  (`prxwaf_budget_events_total{subsystem="upstream_response",
  limit="unverified_upgrade"}`); a WebSocket upgrade request that declares a
  body is refused with `400`. The check cannot catch an origin endpoint that
  copies attacker-chosen request values into its response headers: the
  client picks the key, so such an endpoint can be made to send the right
  answer and open an uninspected channel, and should not be reachable through
  the WAF. Only WebSocket upgrades are forwarded; other
  upgrade tokens such as `h2c` are removed before the origin, as before.

---

## [0.3.1] — 2026-12-09

This is a security release. It fixes nine vulnerabilities, each published as a GitHub Security Advisory: in the inspection of JSON, XML and multipart request bodies, in the built-in detectors and the converted OWASP CRS rules, in the inspection engine's CPU cost, in the response cache, in the HTTP/3 front end, in the metrics exposition, in cluster mode, and in the shipped Docker Compose files. Every deployment of 0.3.0 or earlier should upgrade. Some requests that used to be forwarded are now refused, the response cache is now off unless it is enabled for listed sites, a cluster must be restarted as a whole, and compose deployments need new settings: read "Before you upgrade" in the Security section first.

### Security

In this section, in short:

- **Critical: the shipped Docker Compose files exposed the database and shared
  key material
  ([GHSA-pm33-pg4m-jx4j](https://github.com/sylvode/waf/security/advisories/GHSA-pm33-pg4m-jx4j)).**
  They published PostgreSQL to the network with a known superuser password,
  and the cluster file gave every node the cluster CA key and every other
  node's key. The files are fixed; existing deployments must also migrate and
  rotate their secrets (see "Before you upgrade").
- **High: a compromised cluster member could take over the cluster
  ([GHSA-5mcq-3hc3-p674](https://github.com/sylvode/waf/security/advisories/GHSA-5mcq-3hc3-p674)).**
  It could depose the Main and push its own rules to every node. A node now
  follows a Main only on a verifiable proof bound to the current run of the
  cluster.
- **High: JSON and XML request bodies could bypass CRS and built-in detector
  inspection
  ([GHSA-4rph-4m4c-76w9](https://github.com/sylvode/waf/security/advisories/GHSA-4rph-4m4c-76w9)).**
  Bodies larger than one inspection window, and bodies read differently by
  the origin's parser, escaped part of the inspection. A JSON or XML body that
  cannot be fully inspected is now refused (`403`, rule `BODY-200002`).
- **High: multipart bodies could bypass CRS upload and form inspection
  ([GHSA-q2j8-mjr7-m7fm](https://github.com/sylvode/waf/security/advisories/GHSA-q2j8-mjr7-m7fm)).**
  `filename*` and parameter-precedence differences, boundary handling and
  bodies larger than one inspection window let file names and fields escape
  the rules. Reported by [0xkalawy](https://github.com/0xkalawy). A multipart
  body that fails strict validation is now refused (`403`, rule
  `BODY-200003`).
- **High: common encodings and non-UTF-8 header bytes could evade the
  built-in detectors and the converted CRS rules
  ([GHSA-m23v-3hrx-wjfr](https://github.com/sylvode/waf/security/advisories/GHSA-m23v-3hrx-wjfr)).**
  Every header line is now inspected, and the command-injection, SQL
  injection, XSS, path-traversal and Node.js-injection signatures catch the
  evasions found.
- **High: crafted requests could exhaust the proxy's CPU, and with HTTP/3
  enabled its memory
  ([GHSA-m5x2-jcm9-8g9f](https://github.com/sylvode/waf/security/advisories/GHSA-m5x2-jcm9-8g9f)).**
  The pattern detectors, the HTML analyser, the CRS evaluation and the HTTP/3
  listener now bound their work. The pattern detectors refuse a request they
  cannot finish within their new limits rather than let it through
  uninspected; the HTML analyser stops at its budget while the pattern rules
  and CRS still decide the request.
- **High: the response cache could store and serve private, partial or
  poisoned responses
  ([GHSA-vcww-2xgg-wp4g](https://github.com/sylvode/waf/security/advisories/GHSA-vcww-2xgg-wp4g)).**
  It was on for every site. It is now off unless it is enabled for listed
  sites, and it stores only responses that opt in to shared caching.
- **Medium: with HTTP/3 enabled, the HTTP/3 front end followed upstream
  redirects and rewrote backslashes after inspection
  ([GHSA-295w-pvvp-hxwr](https://github.com/sylvode/waf/security/advisories/GHSA-295w-pvvp-hxwr)).**
  An origin with an open redirect let any client read internal services,
  cloud metadata endpoints included, and `\` in the path passed URL deny
  rules. Redirects are now relayed to the client, and a backslash in the path
  is refused with `400`.
- **Medium: a client-supplied `Host` could corrupt the `/metrics` exposition
  ([GHSA-hpcq-7m7v-mxr4](https://github.com/sylvode/waf/security/advisories/GHSA-hpcq-7m7v-mxr4)).**
  One request could make every later scrape unparseable. The `host` label is
  now the configured host a request routed to.

The multipart report was made privately by 0xkalawy through GitHub Security
Advisories. The other issues were found by the project's own security audit.

Before you upgrade:

- **Cluster mode.** Stop the whole cluster and start every node on 0.3.1, the
  configured Main first; a cluster with nodes on both versions keeps following
  its Main but cannot fail over. Cluster clocks must agree within 5 minutes
  (NTP). Configure exactly one node with `role = "main"`, holding the cluster
  CA key, as the shipped configs do. Nodes refuse to start when their key
  files are readable by group or others, and `MASTER_KEY` rejects placeholder
  values.
- **Docker Compose.** Before starting the new files, set `POSTGRES_PASSWORD`
  and `PRXWAF_DB_PASSWORD` in `.env`, rotate the superuser password and create
  the `prx_waf_app` role as `.env.example` describes: existing Postgres
  volumes are not changed by the new variables. If the old files ever ran on a
  network-reachable host, rotate the database passwords, `JWT_SECRET` and
  `MASTER_KEY`. Cluster deployments move to one certificate volume per node;
  the old shared volume is removed by name, never with `down -v`.
- **Response cache.** Nothing is cached after the upgrade unless
  `[cache] enabled = true` and the site is listed in `[cache] hosts`, and the
  origin sends `Cache-Control: public` or `s-maxage` for responses that may be
  shared.
- **New refusals.** `403` `BODY-200002` (a JSON or XML body that cannot be
  fully inspected; opt out with `[content_security] uninspectable_body =
  "allow"`), `403` `BODY-200003` (a multipart body that fails strict
  validation), `431` `LANE1-001` and `403` `LANE1-002` (the pattern
  detectors' scan size and CPU-time limits,
  `[content_security.lane1] max_header_scan_bytes` and `deadline_ms`). Hosts
  in log-only mode log these instead of refusing. Independently of log-only
  mode: `431` for a single header line over 32 KiB, and with HTTP/3 enabled,
  `431` for a request head over `[proxy.http2] max_header_list_size_bytes`
  and `400` for a backslash in the request path.
- **Possible new matches on benign traffic.** CRS now sees large JSON and XML
  bodies and JSON or XML sent as `text/plain`, and some CRS rules now match
  intermediate decoded forms as upstream does (for example rule 934100 on
  Node.js stack traces). Use the existing rule overrides or a path-scoped
  exclusion where needed.
- **Metrics.** Requests that match no configured host are counted under
  `host="__unrouted__"`; dashboards keyed on raw client `Host` values must be
  updated.

In detail:

- **Cluster election, join and rule sync are hardened against a misbehaving
  member.** A node now follows a Main only on a verifiable proof, and the
  election, join and heartbeat paths no longer take a member's word for which
  node leads the cluster. Votes and Main proofs are bound to a cluster epoch
  that the configured Main opens with the cluster CA key at every start, so
  election certificates from an earlier run of the cluster, or from an earlier
  version, are not accepted; no CA rotation is needed for that. Restarting the
  configured Main makes it the Main again, provided its clock was never more
  than 5 minutes ahead: cluster clocks must agree within 5 minutes (NTP), and a
  node refuses an epoch dated further ahead of its own clock. Configure exactly
  one node with `role = "main"`. This protection needs a configured Main that
  holds the cluster CA key, as in the shipped configs; clusters where every
  node is `auto` get it with persisted cluster state in a later release. Rotate
  the cluster CA only if a member may have been compromised before the upgrade
  and the CA key may have reached it (`cluster.replicate_ca_key`, or a CA key
  file readable by others). Synced allow rules broad enough on their own to
  exempt every client from inspection are dropped and counted (override:
  `cluster.accept_broad_synced_allow`). Cluster nodes refuse to start when
  their key files are readable by group or others, and `MASTER_KEY` rejects
  placeholder values. New settings: `cluster.main_eligible`, pinned seeds
  (`node_id@host:port`); the shipped three-node configs are now a pinned full
  mesh. The cluster protocol moves to `prx-cluster/2` (version 1 peers are
  still accepted). Upgrade by stopping the whole cluster and starting every
  node on the new version, the configured Main first: a cluster with nodes on
  both versions keeps following its Main but cannot fail over until every node
  runs the new version.

- **The shipped compose files no longer expose the database or ship known
  credentials, and cluster nodes no longer share key material.** The Postgres
  port is no longer published by `docker-compose.yml` or
  `docker-compose.firedrill.yml` (the WAF reaches the database over the compose
  network); `docker-compose.test.yml` is a new, standalone, loopback-only test
  database for the live-Postgres tests. Every compose file now requires
  `POSTGRES_PASSWORD` and `PRXWAF_DB_PASSWORD` from `.env`, and the WAF connects
  as a new unprivileged role, `prx_waf_app`, instead of the database superuser.
  The fire-drill profile reads `JWT_SECRET`, `MASTER_KEY` and `ADMIN_PASSWORD`
  from the environment, publishes its admin port on `127.0.0.1` only, and the
  old built-in fire-drill secret is rejected at startup along with any
  `JWT_SECRET` containing `not-for-prod` or `change-me`. In the cluster compose
  file each node now has its own certificate volume holding only the CA
  certificate and that node's own key pair (the CA key only on node-a), all
  mode 0600; admin ports are bound to `127.0.0.1`, each worker has its own join
  token (`PRXWAF_CLUSTER_JOIN_TOKEN_B`, `_C`), and the cluster nodes' admin API
  rate limit is back to the default of 100 requests per second. All services
  drop every Linux capability except `NET_BIND_SERVICE` (the WAF no longer
  holds `NET_ADMIN`) and set `no-new-privileges`. `prx-waf cluster cert-init`
  now writes its files with mode 0600 and refuses to overwrite an existing CA
  unless `--force` is given. **Upgrading:** existing Postgres volumes are not
  changed by the new variables, because Postgres applies the password and runs
  the init script only on an empty data directory. Before starting the new
  files, set `POSTGRES_PASSWORD` and `PRXWAF_DB_PASSWORD` in `.env`, rotate the
  superuser password, create `prx_waf_app` and hand it the database objects as
  described in `.env.example`. Clients that used the published port (`psql`,
  tests) must use `docker compose exec postgres psql` or
  `docker-compose.test.yml`. Operators who ever ran these files on a
  network-reachable host should rotate the database passwords, `JWT_SECRET` and
  `MASTER_KEY`, and rebuild any fire-drill instance. Cluster volumes created
  by the old layout hold the CA key and every node key in one shared volume:
  run `cluster-init` (it mints a new CA into the new private scratch volume),
  start the cluster, then remove the old `<project>_cluster_certs` volume by
  name. Do not use `down -v` for this: it also deletes the database volume.

- **The OWASP CRS now evaluates header and request-line variables once per
  request instead of once per body window.** The CRS runs in the header phase
  and again for every 64 KiB window of the request body, and every run
  re-tested the whole request head. A request with a large head and a long
  body therefore cost the head's CRS time once per window, so a single client
  could tie up a CPU core for seconds per request at a low request rate. Each
  rule's result over the head is now computed once per request and reused by
  every later window, which evaluates only the body. Verdicts, anomaly scores
  and audit records are unchanged: every window still scores the whole
  request. Measured with a head of about 300 KiB, a later `text/plain` window
  drops from about 100 ms of CRS time to under 1 ms, and a 10 MiB body from
  about 16 s to about 0.1 s; JSON windows now cost the same as with an
  ordinary head. No configuration change is needed.

- **The OWASP CRS rules that upstream marks `multiMatch` now test every form
  their transformation chain produces, as upstream does.** These rules ran
  their pattern only against the fully transformed value. Where a decoding or
  normalising step sits in the middle or at the end of a rule's chain, that
  final form can differ from every form the pattern was written for, so the
  rule could miss what it exists to catch: plaintext Node.js injection and
  denial-of-service payloads passed the default configuration at paranoia
  level 1, and a path traversal spelling that the chain's last step rewrites
  passed the traversal rule. The eight converted rules concerned (930110,
  934100, 934101, 934130, 934160, 942100, 942131 and 942500) now test the
  untransformed value and its form after every transformation step that
  changed it; a step that changes nothing adds no test. Among other things,
  930110 now detects path traversal written with Windows-style backslash
  separators. The converter carries the property as `multi_match`, and a test
  checks it against the upstream record. As in upstream CRS, the flagged
  rules now also match intermediate forms, so some benign text can match at
  the default settings: 934100 matches Node.js stack traces
  (`process.processTicksAndRejections`) and JavaScript-like text such as
  `require.main` or `console.log(`. Endpoints that receive such text, error
  reporting and logging for example, may need a per-endpoint or path-scoped
  rule exclusion. The paranoia level 2 rule 942131 drives its chain with
  every matching form, where upstream checks only the last match, so it can
  detect a few requests that upstream does not. A value is tested at most
  once more per transformation step; on benign JSON and form bodies and on
  large header sets this adds about 1-15% to the CRS evaluation time at
  paranoia level 1, and up to about 20% at level 2. A crafted, heavily
  encoded value can raise the CRS time of its request to about 1.5-2.3x,
  about 10-20 ms per 60 KiB body window, within the existing worst cases.

- **CRS multipart and upload inspection hardening.** CRS reads the multipart
  boundary as the `Content-Type` parameter named `boundary`, with the RFC 9110
  parameter grammar, and inspects upload names more robustly. **Behaviour
  change:** a multipart request body that fails strict validation is now
  answered with `403`, rule `BODY-200003`, as ModSecurity's rule 200003
  (`MULTIPART_STRICT_ERROR`) does: no `boundary` parameter, more than one, a
  boundary that is empty, longer than the 70 characters RFC 2046 allows,
  unterminated, ambiguous, or holding a `;` or `,` even when quoted, a body
  whose first inspection window holds no part (whatever length the request
  declares, chunked included), a delimiter line after the closing delimiter, a
  line that starts with the delimiter but is neither a delimiter nor the close
  (spaces or tabs after the boundary included, as ModSecurity refuses them), a
  delimiter line, closing delimiter line or part header line that follows or
  ends in a line break (CRLF or a bare LF) other than the first delimiter
  line's (part content, the preamble and the epilogue may hold either), the
  delimiter inside a part rather than at the start of a line, a part header
  block cut short by a delimiter line, a part header continued on the next
  line or holding a NUL or a bare CR, more than one `Content-Disposition` in a
  part, or a `Content-Disposition` that common origin parsers would read
  differently (a repeated `name` or `filename`, `name*`, a `filename*` other
  than one non-empty `filename*=UTF-8''<percent-encoded>` beside a `filename`,
  a `name=`, `filename=` or `filename*=` elsewhere in the header value, such
  as in another parameter's name or value, a quoted `filename` followed by
  another quoted value without the usual separator (`;` and a space), single
  quotes, backslash escapes, or anything outside the token and quoted-string
  grammar; other parameters, such as RFC 2183's `size`, stay accepted). The
  boundary parameter must follow `boundary=` directly, and an unquoted
  boundary must be a token. An unquoted `name` or `filename` token is now read
  as an upload name, and the `filename*` that .NET's `HttpClient` sends beside
  every `filename` is read too: CRS inspects both names. The content of a part
  with an empty file name, which some origin parsers read as a form field, is
  now inspected as one; a browser sends an untouched file input with no
  content. File names holding an escaped quote or backslash (`\"`, `\\`), as
  Go and some older curl and urllib3 versions write them, are now refused as
  `BODY-200003`; the shipped CRS-920120 already blocked them, so only a host
  that excludes that rule sees the change. A host in `log_only_mode` logs it
  instead; a host with CRS off is not affected. `BODY-200003` is not reported
  to the community feed.

- **Every request header line is inspected, the response cache is off by
  default and opt-in per site, and the WAF's own refusals can no longer be
  cached or sniffed.** A header value that was not valid UTF-8 was left out of
  the view the detectors read while the origin still received it; every line
  of every header, repeated or not, now enters that view, with its valid UTF-8
  runs decoded as UTF-8 and only the bytes that break the encoding decoded one
  for one as Latin-1, and each such line is counted as
  `prxwaf_budget_events_total{subsystem="request_headers",limit="non_utf8_value"}`
  (`response_headers` for inspected responses). The client address taken from
  `X-Forwarded-For` stops at a right-most hop that is not UTF-8 and falls back
  to the peer. The response cache was on for every site and could store
  responses that were partial, user-specific, varied on headers outside its
  key, or encoded in a coding other clients sharing the entry could not
  decode. It is now off unless `[cache] enabled = true` and `[cache] hosts`
  lists the site (the `host` of a configured site, case-insensitive);
  `enabled = true` alone caches nothing, and `configs/default.toml` ships with
  `enabled = false`. For a listed site only `GET`/`HEAD` requests without a
  body, `Authorization`, `Proxy-Authorization`, `Cookie`, `Upgrade`, `Range`,
  `If-Range` or conditional headers use the cache, and only when their `Host`
  is exactly the site's canonical spelling (any other spelling, another port
  or an explicit default port included, bypasses the cache), their path and
  query are valid UTF-8, and their `Accept-Encoding` still accepts an
  unencoded body.
  `Accept-Encoding` is read as whole tokens with their weights (`q=0` refuses
  a coding, `*` accepts every coding not listed, `x-gzip` is `gzip`) to pick
  the request's `br`, `gzip`, `deflate` or `identity` bucket, and a response
  is stored only if its `Content-Encoding` is absent, `identity` or that
  bucket's coding. Only `200` responses without `Set-Cookie`, with no `Vary`
  other than `Accept-Encoding`, whose `Cache-Control` explicitly opts in to
  shared caching (`public` or `s-maxage`, and none of `no-store`, `no-cache`,
  `private`) are stored; a bare `max-age` does not qualify. The lifetime is
  `s-maxage`, else `max-age`, capped at `max_ttl_secs`; a bare `public` is
  held for `default_ttl_secs`, also capped. A response without
  `Cache-Control` (an `Expires` header alone does not count), with a zero
  lifetime or one that is not plain digits, with
  `must-revalidate`/`proxy-revalidate` and no lifetime, or with an
  unterminated quoted string in `Cache-Control` is not stored, a comma inside
  a quoted string no longer splits directives, and each entry now expires
  after its own lifetime rather than after `max_ttl_secs`. A
  `default_ttl_secs` or `max_ttl_secs` above one year is now a configuration
  error instead of a startup abort. Over HTTP/1.1 and HTTP/2, block pages and
  the WAF's plain-text refusals carry `Content-Type`,
  `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, and the
  WAF's own `302` redirects carry the last two. **Operator action:** a
  deployment that relied on the old cache-every-site default caches nothing
  after upgrading; to keep caching, set `[cache] enabled = true`, list the
  sites in `[cache] hosts`, and make sure their origins send
  `Cache-Control: public` or `s-maxage` for the responses that may be shared.
  Startup logs a warning when `enabled = true` lists no site.

- **HTTP/3 frames are now bounded by the request head limit.** Only deployments
  that run the HTTP/3 listener were affected: it is off in the shipped
  configuration and starts when `[http3] enabled = true` is set or when both
  `[http3] cert_pem` and `key_pem` are configured. The HTTP/3
  listener received a request's header and trailer frames, control-stream
  frames, and frames of unknown type in full before any size check, so a client
  could make the WAF hold and process oversized frames. Frames the listener must
  hold whole to parse are now refused from their declared length when it
  exceeds `[proxy.http2] max_header_list_size_bytes` (default 64 KiB) plus
  2 bytes, the same setting that limits the request head; an over-limit request
  head is still answered 431, before inspection and before any upstream request.
  Frames of unknown type are discarded as they arrive, and whatever the size of
  its frames, a stream now holds at most one incomplete frame within that limit
  plus the data just received. The warning logged for a malformed HTTP/3
  request no longer quotes the client's header bytes, and HTTP/3 refusals are
  logged with the bare client address and with any peer-supplied text capped
  and escaped. No configuration change is needed. The listener uses a patched
  copy of the `h3` 0.0.8 crate until an upstream release carries an equivalent
  fix.

- **HTTP/3 request heads are now limited.** Only deployments that run the
  HTTP/3 listener were affected: it is off in the shipped configuration and
  starts when `[http3] enabled = true` is set or when both `[http3] cert_pem`
  and `key_pem` are configured. The HTTP/3 listener
  applied no limit to the decoded request head, which HTTP/1.1 and HTTP/2 do.
  HTTP/3 now applies the same setting as HTTP/2,
  `[proxy.http2] max_header_list_size_bytes` (default 64 KiB), to the decoded
  request head, and refuses an over-limit head with 431 before inspection and
  before any upstream request. No configuration change is needed; raise the
  setting if clients legitimately send larger heads.

- **The HTTP/3 front end no longer follows upstream redirects or honours proxy
  environment variables, and refuses a backslash in the request path.** Only
  deployments that run the HTTP/3 listener were affected: it is off in the
  shipped configuration and starts when `[http3] enabled = true` is set or
  when both `[http3] cert_pem` and `key_pem` are configured.
  When an origin answered with a redirect, the HTTP/3 forwarder followed it
  itself, sending the client's custom request headers to the new target and
  returning that target's response to the client, so an origin with an open
  redirect let any client read internal services reachable from the WAF host,
  including cloud metadata endpoints that require a header such as
  `Metadata-Flavor: Google`. It also sent origin traffic through `HTTP_PROXY`
  or `ALL_PROXY` when set, unlike HTTP/1.1 and HTTP/2. Redirects are now relayed
  to the client unchanged and proxy variables are ignored. Separately, the
  forwarder re-parsed the request target after inspection and turned `\` into
  `/`, so `/\admin` passed a `/admin` URL deny rule and reached the origin as
  `//admin`; a request whose `:path` contains a backslash in its path is now
  answered 400 before routing and counted as a blocked request under
  `host="__other__"`. A backslash in the query string is still forwarded. No
  configuration change is needed.

- **A crafted request can no longer hold a proxy worker for most of a second
  in the pattern detectors, or repeat that for every part of a large upload.**
  The SQL injection, XSS, command injection and path traversal pattern rules
  could fall back to a slow matching mode on some inputs, scanned every value
  up to three times, and scanned the request's headers again for every 64 KiB
  of the body. The rules now always run on the linear-time matcher, with
  detection results unchanged (verified against the previous rules), and a
  request's headers are not re-scanned for each body window once they were
  found clean. Two new limits bound the remaining work and refuse rather than
  skip, so that no request is let through uninspected:
  `[content_security.lane1] max_header_scan_bytes` (default 262144: the bytes
  these rules read from the path, query, cookie and the inspected headers,
  counting decoded forms; a larger request is refused with 431, rule
  `LANE1-001`, counted as
  `prxwaf_budget_events_total{subsystem="lane1_header",limit="max_header_scan_bytes"}`)
  and `[content_security.lane1] deadline_ms` (default 50: the rules' CPU time
  per request; when it passes the request is refused with 403, rule `LANE1-002`,
  counted as `{subsystem="lane1",limit="deadline_ms"}`). In `log_only` hosts
  both are logged instead of refused. Setting either key to 0 switches it off.
  The deadline is the CPU time of the thread running these rules; time it
  waits for a core or is throttled by a CPU quota does not count, and a
  request that has scanned less than 64 KiB is never refused by it. If
  `{subsystem="lane1",limit="deadline_ms"}` counts legitimate traffic, raise
  `deadline_ms` or set it to 0.

- **The built-in command-injection detector now accepts the blanks, line breaks
  and empty expansions a shell accepts around a command separator.** A command
  injected behind a value could reach the origin in a `text/plain` body, and in
  most cases in a query string, when the separator was padded with a long run of
  spaces or tabs, with a no-break or other Unicode space, a vertical tab, a form
  feed or a carriage return in front of it, or with a line break after it, or
  when the command name was prefixed or split by shell constructs that expand to
  nothing (unset positional or special parameters, plain or braced, and empty
  quote pairs) or by a backslash line continuation. These forms are now
  detected. French typography, space-padded CSV, CRLF text and the other benign
  samples in the test fixtures still pass. Some benign text is known to match: a
  `;`-separated row padded with a no-break, narrow no-break or ideographic space
  in which a cell named like a shell command follows directly; a value that
  starts with a number, version or path followed by such a space, a separator
  and a command name; a short value line ending in a separator followed by a
  line that holds only a command name; and text whose lines end in a bare
  carriage return, where a line opens with a separator and a command-like word.
  On input dense in no-break or other Unicode spaces the command-injection
  detector costs about the same as before or less; on other input it costs up
  to about 3 ms more per 64 KiB of body, most on input dense in shell parameter
  expansions, quotes or backslashes.
  Known limits. The signature layer does not tokenise input the way a shell
  does, so some padded or chained command-injection forms can still go
  undetected; work on them continues. Do not rely on signatures alone: keep
  request data away from shells in the protected application.

- **The built-in command-injection, SQL-injection, XSS and path-traversal
  detectors now catch several common evasions of their signatures, including
  in request bodies the OWASP CRS rules do not parse.** The command-injection
  detector missed some separators, and shell quoting and empty expansions a
  shell ignores. The SQL injection, XSS and traversal detectors missed a few
  standard variants of shapes they already covered. A `text/plain` body that
  does not start like JSON or XML is inspected only by these detectors, so a
  payload in such a body reached the origin even when CRS would have blocked
  the same payload in a query string.
  Each new shape is scoped to the structure of an injected value: field
  lists, multi-line prose, quoted CSV, JSON and markup without event handlers
  still pass.
  The converted OWASP CRS rules were checked against the signed upstream
  v4.25.0 release and keep every transformation upstream applies. The
  per-rule record is now committed as `rules/owasp-crs/upstream-transforms.tsv`
  and enforced by a test. The added checks cost up to 16% more CPU in the
  SQL-injection detector and about 5% more in the XSS detector on large
  bodies. The command-injection detector as a whole costs about 2.7 times as
  much on benign JSON bodies (still under 1 ms per 64 KiB) and 30–90% more on
  adversarial input; only its main pattern set is unchanged. The traversal
  detector is unchanged. No configuration change is needed.

- **The SQL injection, XSS, command injection and path traversal pattern rules
  now also read each member of a JSON or XML body as a delimited value.** They
  read an urlencoded form value by value, but read a JSON or XML body only as
  text, in which a decoded value still ends at a quote or a tag, so an escape
  or a character reference could carry a value past rules that match it in a
  form. Each JSON or XML body of up to 64 KiB is now also read as its decoded
  members, one delimited value each, reported as `body(json-members)` or
  `body(xml-members)`. There is no new setting and no new refusal. Hosts
  without the OWASP CRS get the same members, but
  `[content_security] uninspectable_body` does not apply there: a JSON or XML
  body a CRS host refuses as uninspectable is forwarded, and the rules read
  what the scanner could render of it.

- **A crafted request can no longer hold a proxy worker for hundreds of
  milliseconds in the HTML analyser.** The content-security lane parses every
  field that looks like markup into an HTML tree, and the tree builder's cost
  grows with how deeply the markup nests, not just with its length: a request
  with seven headers of nested `<div>` tags held a worker thread for about
  150 ms, and about 230 ms when the markup ended in `<template>`. The lane is on
  by default and parses in `log_only` mode too, so any client able to send a
  request could stall the proxy with a few of them in flight; one tag carrying
  thousands of attributes did the same in a single field, and markup that
  made the parser rebuild dozens of formatting tags of 64 attributes in front
  of every paragraph held it for about 50 ms, 100 ms with the document
  reparse, within any count of tags. The analyser now drives the HTML parser
  itself and charges the work the parser actually does (each element, each
  attribute twice, attribute-value bytes, tree change, parse error and
  formatting comparison, and each attribute added to an element already built
  by the number that element holds) against one budget per field, shared with the
  document reparse; a field that spends it is no longer parsed. A linear pre-scan still
  declines, before any parse, a field with more than 256 start tags or 256
  end tags, or a tag with more than 64 attributes; `</p>` and `</br>` no
  longer count as tags, which had declined ordinary articles. The costliest
  field found now takes about 3.3 ms, stated as about 4 ms, including the
  parser work the budget does not charge: its run to the next tag after the
  budget is spent. The engine now
  depends on the HTML parser directly, at the version `scraper` already uses;
  both are pinned exactly, and no crate is added to `Cargo.lock`.
  A declined field is counted as
  `prxwaf_budget_events_total{subsystem="lane2_detector",limit="input_cap"}`
  and the request is marked degraded; if only the document reparse runs out,
  what the first parse found still counts. The walk over the parsed tree is linear,
  and the lane's work per request is capped by a new
  `[content_security.budget] lane2_deadline_ms` (default 5), checked between
  views and detectors, of which the header phase may spend
  `lane2_header_deadline_ms` (default 2) so that header fields cannot leave a
  body with no inspection. When either passes, the rest of the lane's work for
  that phase or request is skipped, the request is marked degraded, and it is
  counted as `limit="header_deadline_ms"` or `limit="deadline_ms"` under
  `subsystem="lane2_budget"`; the pattern rules and the OWASP CRS still
  inspect and decide the request in `log_only` and in `enforce` mode. Header
  fields now have their own, lower
  caps: `max_header_field_input_bytes` (default 8192; a longer header field is
  left to the pattern rules and the CRS, counted as `field_input_bytes` and
  marked degraded), `max_header_ast_attempts` (default 3) and
  `max_header_html_parse_attempts` (default 3); one set above its
  request-wide cap has no effect and is named in a warning when the
  configuration is loaded. Separately, the gateway's
  32 KiB limit on one header's folded value now also applies to a header sent
  on a single line, measured after a non-UTF-8 value is widened for
  inspection, and such a request is refused with 431 like an oversized folded
  header.

- **Crafted markup can no longer slow the HTML analyser when many requests
  are inspected at the same time.** The content-security lane's HTML parser
  keeps the uncommon element and attribute names it reads in one table that
  every parse in the process shares, and markup could make concurrent
  inspections wait on that table far longer than the per-field parse budget
  allows for. The table is now hardened, and one inspected field may cause at
  most 2 560 updates to it, at most 1 024 on any one name, counted as they
  happen over the first parse and the document reparse together. A field past
  either limit is no longer parsed, is counted as
  `prxwaf_budget_events_total{subsystem="lane2_detector",limit="input_cap"}`,
  and marks the request degraded, as for the other parse limits; if only the
  document reparse passes it, what the first parse found still counts, and
  the pattern rules and the OWASP CRS still inspect and decide the request.
  Ordinary pages stay well inside the limits; the busiest benign page
  measured, a large product grid of uncommon attribute names sent as a whole
  document, uses a little over half of them. With many fields inspected at
  once, each may take slightly longer, about 0.17 ms per concurrent
  inspection. Attributes on tags the parser ignores are now charged to the
  per-field parse budget as well, which brings the costliest field found to
  about 3.3 ms, stated as about 4 ms. The engine now builds a patched copy of the affected third-party table, kept under `vendor/`.

- **A client can no longer choose the `host` label of the `/metrics`
  exposition.** The gateway labelled its request metrics with the `Host`
  header or HTTP/3 `:authority` exactly as the client sent it, before routing
  and for unrouted requests too, and the metrics library wrote label values
  unescaped. One unauthenticated request with a crafted `Host` could make
  every later scrape unparseable until a restart, leaving monitoring and
  alerting blind, and junk hostnames could use up the bounded host slots the
  configured sites need. The `host` label is now the configured host a
  request routed to, interned only after routing; requests that match no
  configured host are counted under the fixed `host="__unrouted__"` value; a
  configured name outside hostname, IP-literal and port syntax is counted
  under `host="__invalid__"`; and configured hosts hold their slots from
  startup. prometheus-client is updated to 0.25.2, which escapes label
  values, and the histogram catch-all bucket keeps its `le="+Inf"` spelling.
  The two fixed values add 56 series: the worst case is now
  `28 × max_host_labels + 303` (3 887 at the default). Per-hostname counts of
  unrouted requests are no longer in the metrics; the log still names the
  host. No configuration change is needed.

- **Multipart bodies larger than one inspection window.** CRS now reads a
  `multipart/form-data` body in one pass across all of its inspection windows,
  so every field, file name and part header is inspected wherever a window
  edge falls, and the text before the first and after the last delimiter is
  inspected as request-body text. **Behaviour change:** `BODY-200003` also
  refuses a multipart body with more than 1000 parts, a part header block over
  8 KiB or 32 lines, a part header line over 4 KiB, a NUL in a part header
  block, the boundary anywhere before the first or after the last delimiter
  other than at a line start, or a body whose windows arrive with a gap
  between them. A host in `log_only_mode` logs a strict refusal once per
  request and goes on inspecting the rest of the body.

- **CRS now inspects JSON and XML request bodies of any size, and refuses a
  structured body it cannot inspect.** Depending on its size, encoding,
  dialect and `Content-Type`, a structured request body could escape part of
  the CRS inspection of its parsed members. A streaming scanner now carries
  the JSON and XML parse from one inspection window to the next, so members
  reach CRS up to the body ceiling. It reads the lenient JSON that origins
  accept (BOM, comments, `NaN`, lone surrogates, trailing data, JSON5
  escapes) and inspects comment text too; it transcodes UTF-16 and UTF-32
  bodies, and also inspects the UTF-8 reading of a body whose encoding only
  its zero bytes suggest, when that reading starts like JSON; it routes
  `application/*+json` (except envelope streams of the streaming RPC types
  `application/connect+json`, `application/grpc+json` and
  `application/grpc-web+json`, which are read as text) and
  `text/json` as JSON; and it reads
  a body with no or an unclaimed `Content-Type` (`text/plain`,
  `application/octet-stream`) as JSON or XML when it starts like one, and a
  JSON body sent with an XML type as JSON. Where the JSON cannot be parsed, CRS
  reads the rest of the body as text, and XML markup that cannot be parsed is
  read as text too. XML attribute values, namespace declarations and DTD
  attribute defaults are now inspected by the same rules as element text,
  which upstream CRS does not do. The
  native detectors also read every body with its JSON escapes decoded, and a
  UTF-16 or UTF-32 body transcoded. **Behaviour changes:** a JSON or XML body
  routed by its `Content-Type` that cannot be fully inspected (a syntax error
  inside the document, nesting deeper than 512, a `charset` other than UTF-8,
  US-ASCII or UTF-16/32 (for XML, ISO-8859-1 instead of UTF-32), a UTF-16 or
  UTF-32 JSON body with neither a byte-order mark nor a matching `charset`, an
  XML encoding outside the same list, an XML construct over 64 KiB, a DOCTYPE
  that declares an entity or an attribute list) is now answered with `403`,
  rule `BODY-200002`, where it
  used to reach the origin; a host in `log_only_mode` logs it instead, and the
  new key `[content_security] uninspectable_body = "allow"` (default
  `"block"`) forwards such bodies, counted and logged. Large JSON and XML
  bodies, JSON or XML sent as `text/plain` or without a type, and XML
  attribute values are now seen by CRS, which can surface CRS false positives
  that only small bodies used to show; the existing rule overrides and the
  per-host CRS switch apply. At paranoia level 2 or higher, very large JSON
  arrays (more than 512 leaves per 64 KiB window) are inspected as one
  combined value and can trigger paranoia 2 rules on benign data; keep such
  endpoints at paranoia 1 or add a path-scoped exclusion. **Metrics:** the
  `crs_body_processor` series `json_body_bytes`, `xml_body_bytes`,
  `json_parse_input_depth`, `json_depth`, `xml_events` and `xml_text_bytes` are
  removed; `json_args` and `xml_attrs` now count windows whose members were
  folded; the new `structured_body` series are `json_syntax`, `json_depth`,
  `charset`, `xml_syntax`, `xml_markup_bytes`, `xml_encoding`, `xml_entity`,
  `window_desync`, `opt_out_allow`, `sniffed_fallback` and `json_tolerated`.

### Changed

- **The copyright holder is now Sylvode LLC (https://sylvode.org).** `LICENSE-MIT` and the README name Sylvode LLC as the copyright holder. The licence terms (MIT OR Apache-2.0) are unchanged.

- **Security reports can now be sent to soc@sylvode.org.** `SECURITY.md`, `CONTRIBUTING.md` and the README name it as the second private channel for vulnerability reports, after GitHub Security Advisories; the supported-versions table now lists 0.3.x as the current series.

### Fixed

- **The cluster end-to-end script now starts workers with join tokens minted on the main.** Workers cannot join from `docker compose up -d` alone since join tokens became mandatory for the handshake, so `tests/e2e-cluster.sh` started a cluster that never formed. It now starts node-a, mints one token per worker through `POST /api/cluster/token`, starts the workers with them, asserts the joins from node-a's log and fails with a clear message if they are not accepted within a bounded wait (`E2E_CORRUPT_TOKEN=1` is a negative self-check that must fail). The script and `docs/cluster-guide.md` send the admin password and token to curl on stdin, not on its command line; the guide documents the flow, warns that the script ends with `down -v`, and the `\password` lines in `.env.example` no longer carry trailing comments that psql warns about.

- **Dependencies: serde, serde_core and serde_derive moved from the yanked 1.0.229 to 1.0.230.** `cargo deny check` rejected the yanked release, which failed the scheduled security audit; only `Cargo.lock` changes.

---

## [0.3.0] — 2026-12-08

This release carries everything since 0.2.119: the Pingora 0.9 upgrade, dependency security updates, the wasmtime 48 upgrade, a fix for a parser resource-exhaustion denial of service, and the other changes listed below. Upgrading is recommended. Read the Breaking Changes section first: it lists what to do before or while upgrading.

### Security

In this section, in short:

- A crafted request could exhaust the process's memory through the shell-syntax analyser. Fixed; found by the project's scheduled fuzzing (issue #81).
- `serde_json` is updated past RUSTSEC-2026-0650, a process abort on a crafted JSON body of about 54 KiB.
- Pingora 0.9 clears RUSTSEC-2026-0388 and RUSTSEC-2026-0390.
- `wasmtime` 48.0.11 clears all 43 of its advisories.
- The other Rust dependency advisories are cleared or exempted with a dated reason; every cleared ID is listed at the end of this section.

In detail:

- **Every Rust dependency advisory is cleared or exempted with a dated
  reason.** A semver-compatible lockfile update moves
  `serde_json` (floor now 1.0.157, which fixes a process abort on a crafted
  JSON body of about 54 KiB), `lettre`, `rustls`, `rustls-webpki`,
  `webpki-root-certs`, `quinn-proto`, `quinn-udp`, `url`, `ctutils`,
  `libsqlite3-sys`, `zstd`, `tokio` and `rustix` past their published
  advisories, together with Pingora 0.9.1, which tokio 1.54 needs. The same
  update replaces the yanked `pin-project-lite` 0.2.17; that release was
  yanked, not named in an advisory.
  `cargo audit` and `cargo deny` now report no advisory beyond five dated
  exemptions: `curve25519-dalek` (RUSTSEC-2026-0620), which does not affect
  stable builds because its vulnerable AVX-512 backend is compiled only by a
  nightly compiler, and the unmaintained notices for `chrono`
  (RUSTSEC-2026-0543), `unsafe-libyaml` (RUSTSEC-2024-0449), `derivative`
  (RUSTSEC-2024-0388) and `rustls-pemfile` (RUSTSEC-2025-0134), the last two
  re-verified against Pingora 0.9.1. The withdrawn RUSTSEC-2026-0249
  exemption is removed.

  `sqlx` now enables its rustls TLS feature (ring provider, webpki roots), and
  this changes how database connections behave. With the default
  `sslmode=prefer`, a Postgres server that supports TLS is now used over TLS,
  without certificate verification, and a failed TLS handshake is a connection
  error instead of a fall back to cleartext. `sslmode=require` and the
  `verify-*` modes, which used to refuse to start, now work. Use
  `sslmode=verify-full` for a remote database: it is the only mode that
  authenticates the server. `lettre` enables its rustls feature, matching the
  `ring` provider the binary installs; nothing uses it yet. `rustls` is held
  at 0.23.47 because 0.23.48 deprecates the `ring` default provider that the
  process and its tests install. `ip2region` is pinned to a fixed commit
  instead of tracking `master`, and the unused `mime_guess` dependency is
  removed.

  `http` moves to 1.6, whose string-to-header conversions now reject non-ASCII
  characters. No shipped rule or setting produces a redirect verdict, so this
  release changes no response; a redirect target with raw non-ASCII characters
  could not be sent as a `Location` header and must be percent-encoded.

  Tests gain a `Database` that never connects (behind a `test-support`
  feature that release builds do not enable), a smoke test that builds the
  engine from `configs/default.toml` with the OWASP CRS loaded and blocks a
  plain SQL injection, and regression tests for the `serde_json` abort.

- **An HTTP/1.1 request target that carries an authority is routed by one
  rule set, and the forms this proxy cannot vouch for are refused.** Pingora
  0.8 failed to parse absolute-form (`GET http://a.example/x HTTP/1.1`) and
  authority-form targets, so HTTP/1.1 routing could only ever read `Host`;
  Pingora 0.9 parses them, keeps the authority out of `Uri` and writes the
  original target to the origin verbatim. The resolver now reads the raw
  target through Pingora's own classifier: `Host` alone routes; a target
  authority alone routes; a byte-unequal pair is refused with 400 exactly as
  the h2/h3 contradiction is; and a target that is neither origin-form nor
  absolute-form — authority-form outside CONNECT, an opaque `scheme:rest`, a
  non-HTTP scheme — is refused with 400, since the origin would be asked to
  interpret bytes the detectors never saw. That last refusal is counted as
  `prxwaf_budget_events_total{subsystem="request_headers",limit="unsupported_request_target"}`
  and logged with `action="block"`; a non-zero value is a probe. The unit
  tests that pin what Pingora hands the resolver were rewritten from the 0.8
  tripwire into assertions of the 0.9 boundary, so the next change there fails
  a test before it can change routing.

- **A crafted request can no longer exhaust the process's memory through the
  shell-syntax analyser.** A crafted input could exhaust memory in the
  shell-syntax analyser of the content-security lane: the third-party parser
  it uses never finished on certain inputs, and memory grew until the
  operating system killed the process. The lane is enabled in the shipped
  `configs/default.toml` and parses in `log_only` mode too, so on such a node
  any client able to send a request could take the whole proxy down. If you
  cannot upgrade at once, set `[content_security] enabled = false` in every
  node's configuration file until you do. Such inputs are now recognised by a
  linear pre-check and
  never reach the parser; the field is still inspected by the structural
  command-injection checks, and the skip is counted as
  `prxwaf_budget_events_total{subsystem="lane2_detector",limit="input_cap"}`.

- **`wasmtime` moves from 47.0.4 to 48.0.11, clearing all 43 of its
  advisories.** The WASM plugin runtime is kept and patched; behaviour is
  unchanged. Fuel metering and the 512 KiB `max_wasm_stack` are configured as
  before and the plugin manager needed no source change. New tests compile a
  minimal module under fuel, check that an infinite loop is stopped by the fuel
  budget, and check that a non-wasm upload is refused.
  The minimum supported Rust version is now 1.95, because wasmtime 48 needs it.

- **Advisory IDs cleared since 0.2.119.** `cargo audit` reports each of these
  against the 0.2.119 lockfile and none of them against this release's
  (RustSec advisory database of 2026-12-08):
  - Pingora: RUSTSEC-2026-0388 (CVE-2026-105298, `pingora-core`) and
    RUSTSEC-2026-0390 (CVE-2026-105299, `pingora-proxy`), cleared by the
    Pingora 0.9 upgrade.
  - `serde_json`: RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659.
  - `rustls`: RUSTSEC-2026-0285, RUSTSEC-2026-0346, RUSTSEC-2026-0348,
    RUSTSEC-2026-0349; `rustls-webpki`: RUSTSEC-2026-0382;
    `webpki-root-certs`: RUSTSEC-2026-0383.
  - `h2`: RUSTSEC-2026-0258. `quinn-proto`: RUSTSEC-2026-0338,
    RUSTSEC-2026-0339, RUSTSEC-2026-0340, RUSTSEC-2026-0341,
    RUSTSEC-2026-0342, RUSTSEC-2026-0523, RUSTSEC-2026-0524; `quinn-udp`:
    RUSTSEC-2026-0538.
  - `lettre`: RUSTSEC-2026-0560, RUSTSEC-2026-0561, RUSTSEC-2026-0562,
    RUSTSEC-2026-0563, RUSTSEC-2026-0564, RUSTSEC-2026-0565. `url`:
    RUSTSEC-2026-0592. `libsqlite3-sys`: RUSTSEC-2026-0459.
  - `zstd`: RUSTSEC-2026-0391; `zstd-safe`: RUSTSEC-2026-0398,
    RUSTSEC-2026-0403; `zstd-sys`: RUSTSEC-2026-0410. `ctutils`:
    RUSTSEC-2026-0385; `crypto-bigint`: RUSTSEC-2026-0387.
  - Crates no longer in the tree: `rsa`, RUSTSEC-2023-0071; `protobuf`,
    RUSTSEC-2024-0437.
  - `wasmtime` (47.0.2 in 0.2.119): RUSTSEC-2026-0222, RUSTSEC-2026-0223,
    RUSTSEC-2026-0268, RUSTSEC-2026-0269, RUSTSEC-2026-0315,
    RUSTSEC-2026-0316, RUSTSEC-2026-0325, RUSTSEC-2026-0326,
    RUSTSEC-2026-0327, RUSTSEC-2026-0353, RUSTSEC-2026-0354,
    RUSTSEC-2026-0355, RUSTSEC-2026-0356, RUSTSEC-2026-0357,
    RUSTSEC-2026-0358, RUSTSEC-2026-0359, RUSTSEC-2026-0361,
    RUSTSEC-2026-0362, RUSTSEC-2026-0363, RUSTSEC-2026-0364,
    RUSTSEC-2026-0378, RUSTSEC-2026-0379, RUSTSEC-2026-0422,
    RUSTSEC-2026-0423, RUSTSEC-2026-0424, RUSTSEC-2026-0566,
    RUSTSEC-2026-0567, RUSTSEC-2026-0568, RUSTSEC-2026-0569,
    RUSTSEC-2026-0570, RUSTSEC-2026-0571, RUSTSEC-2026-0572,
    RUSTSEC-2026-0573, RUSTSEC-2026-0633, RUSTSEC-2026-0634,
    RUSTSEC-2026-0635, RUSTSEC-2026-0636, RUSTSEC-2026-0637,
    RUSTSEC-2026-0638, RUSTSEC-2026-0639, RUSTSEC-2026-0640,
    RUSTSEC-2026-0641, RUSTSEC-2026-0642, RUSTSEC-2026-0643,
    RUSTSEC-2026-0646, RUSTSEC-2026-0647, RUSTSEC-2026-0648.
  - Unsound or unmaintained notices no longer reported: RUSTSEC-2026-0386
    (`tokio`), RUSTSEC-2026-0486 (`rustix`), RUSTSEC-2026-0221
    (`event-listener`), RUSTSEC-2026-0253 (`lru`), RUSTSEC-2025-0069
    (`daemonize`), and RUSTSEC-2026-0395, RUSTSEC-2026-0396,
    RUSTSEC-2026-0397, RUSTSEC-2026-0399, RUSTSEC-2026-0400,
    RUSTSEC-2026-0401, RUSTSEC-2026-0402, RUSTSEC-2026-0404,
    RUSTSEC-2026-0405, RUSTSEC-2026-0406 (`zstd-safe`).

### Breaking Changes

- **Source builds need Rust 1.95 or newer.** `wasmtime` 48 requires it. This affects builds from source only; released binaries and images are unaffected. Update the toolchain before building.
- **Database connections now use TLS when the server offers it.** With the default `sslmode=prefer`, a TLS-capable Postgres server is used over TLS without certificate verification, and a failed TLS handshake is a connection error instead of a fall back to cleartext. Set `sslmode=verify-full` for a remote database (the only mode that authenticates the server), or `sslmode=disable` to keep cleartext on a trusted local link. `sslmode=require` and the `verify-*` modes now work.
- **Pingora 0.9 refuses some malformed requests before the WAF sees them.** A request with two `Host` lines, or whose absolute-form target authority (HTTP/1.1) or `:authority` (h2) contradicts its `Host`, now receives a bodiless 400 with no `prxwaf_requests_total` row and no WAF log line. Pingora logs these refusals only at debug level, so at the default log level they leave no line in this proxy's log. Update any client, test or monitor that sent such requests; to observe the refusals, count 400 responses in front of the proxy, or raise the `pingora_proxy` and `pingora_core` log targets to `debug` through `RUST_LOG` while investigating (this is verbose). The WAF's own checks of the same requests remain as the second layer.
- **HTTP/1.1 request targets the proxy cannot vouch for are refused with 400.** This covers authority-form targets outside CONNECT, opaque `scheme:rest` targets and non-HTTP schemes. The refusals are counted as `prxwaf_budget_events_total{subsystem="request_headers",limit="unsupported_request_target"}`; a non-zero value is a probe. Clients that send these forms must send origin-form or absolute-form targets.
- **The root `Dockerfile` is removed.** Use the published image (built from `Dockerfile.release`). To build an image from a source checkout, first build the admin UI (`npm ci && npm run build` in `web/admin-ui`, Node 20+; otherwise the binary embeds an empty admin UI), then run `cargo build --release`, `mkdir -p data` (or `prx-waf geoip download`) and `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`, which uses `Dockerfile.prebuilt`.
- **`start_status = false` on a `[[hosts]]` entry now takes effect.** Earlier releases ignored the key in the configuration file, so such a host kept serving; after the upgrade it answers `503 Service Unavailable`. Before upgrading, search your configuration files for `start_status = false` and delete the line for every host that should stay open.
- **In a cluster, workers now take `[content_security]` from the Main.** The Lane 2 configuration travels with the synced rule registry. Set `[content_security]` on the Main so that every node applies it.
- **The TLS listener now negotiates HTTP/2.** ALPN advertises `h2` ahead of `http/1.1`; clients that only speak HTTP/1.1 are still served. The connection to the origin stays HTTP/1.1, and there is no switch to turn HTTP/2 off: if a client or a TLS-inspecting device in front of the listener mishandles HTTP/2, test it before upgrading.
- **Sensitive-data detection now scans request headers.** A word on a host's configured word list can now match a header value (except in credential headers such as `Authorization`, `Cookie` and `X-Api-Key`, which get only the built-in patterns). Review host word lists for words common in headers before upgrading.

### Added

- **`[acme] directory_url` and `ca_root_pem` let issuance target a CA other
  than Let's Encrypt.** The endpoint used to be picked from a single boolean,
  which admitted exactly the production and staging directories. Operators
  running step-ca, ZeroSSL or Buypass can now name the directory, and supply
  the root the client should trust when that CA is private. Both default to
  unset, and with them unset the URL resolution is byte-identical to before.

  The same seam is what makes the certificate path testable at all: it is how
  the new end-to-end test points issuance at a Pebble container.

- **Certificate issuance is exercised against a real ACME server on every CI
  run.** The path had no coverage at all: two unit tests around the challenge
  store and the self-signed fallback, and nothing that spoke ACME. The
  `instant-acme` 0.8 upgrade rewrote `request_certificate` end to end — account
  construction, a borrowing authorization stream, challenge handles,
  `finalize_csr`, the polling loop — with the compiler as the only witness.

  A Pebble container now issues a genuine certificate through our own
  `ChallengeStore`, and the test asserts what the compiler cannot: that the
  certificate's `SubjectPublicKeyInfo` equals the public key of the private key
  we stored. 0.8's `finalize()` generates a key of its own, and swapping it in
  keeps issuance green — the key check is what catches it. Two more cases cover
  a challenge the CA cannot fetch and a CA that accepts a connection and never
  answers, so the deadline is observed rather than assumed. Pebble's injected
  chaos is left on.

- **A request whose authority contradicts its `Host` is refused with 400**, and
  counted as
  `prxwaf_budget_events_total{subsystem="request_headers",limit="contradicted_authority"}`.
  Reachable on h2, where a client may send both and neither `h2` nor Pingora
  compares them; not reachable on HTTP/1.1 under Pingora 0.8, whose request
  targets carry no authority. Picking a side would be the desync itself — this proxy would apply
  one site's policy to a request the origin resolves as another's — so the
  request is refused instead. Any non-zero value on that counter is an
  attempted request desync, not a tuning signal.

- **Lane 2 semantic configuration now reaches every node in a cluster.** It
  never had a way to travel: there is no `content_security` table, no admin
  API, and the only source was each node's own TOML — so the three configs in
  `docker-compose.cluster.yml`, none of which mention `[content_security]`, all
  ran the compiled-in `enabled = false`. The gap was wider than the DB-less
  edge nodes it was filed against; no node could be configured remotely,
  database or not.

  The config now rides the rule registry — the one synced channel a worker
  actually applies — as a singleton `Rule` under `category =
  "cluster-semantic"`, the same shape `cluster-custom` already uses. Two
  properties made this safe to add to a live wire format: `SyncedKind` is never
  serialized, so a category an older peer does not know falls through its
  existing catch-all, and an absent entry decodes to "unconfigured" rather than
  "disabled", so an older Main cannot silently switch Lane 2 off across a
  cluster.

- **The rules that decide in code are switchable.** `[content_security]
  rules_enabled` / `rules_disabled` reached 97 rule keys and refused 18 more that
  the engine emits: the five SQL-AST structures, the nine XSS DOM constructs, the
  two XSS JS token classes and the two pickle opcode grades. The inventory
  `prx-waf rules semantic` prints is now **115 keys, 81 on and 34 off**.

  The reason those keys were out of reach was that their detectors judge parsed
  structure rather than match a pattern, so there was no regex row to leave out of
  a compile step — a fact about how a rule is evaluated that had quietly become a
  fact about what an operator could configure. `docs/lane2-latent-pressure.md`
  priced that: three of the ten benign-corpus false positives come from
  `xss.script_tag` and `xss.event_handler` alone, and the only ways to silence
  either were the whole `xss` family or the whole lane.

  Switching a code-decided rule off leaves its detector running — still parsing,
  still feeding the XSS corroboration channel — and stops it naming that one
  construct, so the next-strongest enabled construct on the same input is still
  reported. `rules semantic` prints a DECIDES column (`table` / `code`, also
  `decided_by` in `--format json`) saying which kind a rule is.

  Three XSS DOM constructs that shipped default-off behind a `#[cfg(test)]`
  constructor — `xss.object_embed`, `xss.base_href`, `xss.dangling_open_tag` —
  are reachable from `rules_enabled` for the first time, so `tests/lane2/` can
  price them. `deser.py_pickle_dangerous_global`, which has never been observed
  firing, is in the inventory for the same reason.

  `ast.comment_obfusc` is deliberately **not** switchable and naming it is refused
  with that explanation: it is the label the AST detector puts on whichever
  structure it already matched when the view carried a comment marker, so it has
  no confidence of its own and disabling it has two irreconcilable readings.
  Disabling the structure reaches it.

  Default behaviour is unchanged to the byte. With both lists empty every
  detector reproduces its shipped construct set: lane 2 shadow 139/10/2, enforce
  75/2/2, `tests/ftw/` 1824/860/373.

- **CI refuses a tree with unresolved merge conflict markers in it.** A
  `CHANGELOG.md` holding eighty lines of markers was pushed to `main` and every
  gate passed, because fmt, clippy, check, machete, test, audit and deny
  between them read Rust source and Cargo metadata and nothing reads prose.
  Prose is precisely where parallel branches collide, and the commit was caught
  days later by accident. `scripts/check-conflict-markers.sh` reads every
  tracked file; it is the first job in `ci.yml` and gates the rest, so a
  conflicted tree costs a runner-minute rather than a thirty-minute build, and
  it runs again in the release gate because `ci.yml` triggers on branches and a
  tag can point anywhere.

  The scan keys on the angle markers alone. Git emits all of them together for
  every conflict it leaves behind, so nothing is lost, whereas a bare
  seven-equals line is ordinary content — a setext underline, an ASCII rule in
  a docstring — and this repository has seven of those today. Requiring the
  angles is what keeps the check at zero false positives, and a check with
  false positives is a check people learn to scroll past.

- **The thirty-one default-off prices are reconciled with the post-`v0.2.188`
  baseline.** Those prices were taken before seven rules went default-on, so they
  carried a stale premise. The two baselines differ on **twelve attack rows and
  no benign row**, and the widened synthetic-view gate cannot reach further —
  only two corpus rows carry the pattern that widening added, in raw, percent-,
  base64- or hex-decoded form, and both are already among the twelve. Seven
  detector-disjoint group runs check the argument instead of trusting it: all
  thirty-one reproduce their recorded benign contact exactly, and only four touch
  any of the twelve rows, all cross-family and all far below the score the
  expected family already carries there.

  **One price moved.** `traversal.plain_dotdot` is `+1` detection for two false
  positives, not `+2`: `traversal.sensitive_abs_ops` now recovers `trav-005` in
  the baseline, so `trav-016` is the whole of what the rule buys. It is the only
  rule in the default-off set whose detections are outnumbered by its false
  positives. Nothing was switched.

- **The eighteen code-decided Lane 2 rules have prices.** `docs/lane2-rule-pricing.md`
  gains a section for them: fifteen priced by taking each away from the shipped
  posture, three by switching each on. Baseline shadow 139/10/2, enforce 75/2/2,
  reproduced in both directions.

  `xss.script_tag` is the most expensive rule in the inventory and the most
  valuable — **eight detections and two false positives**, at an identical score
  of 45 on both, so no threshold separates them. `xss.event_handler` carries four
  detections, a block and the third false positive. Taking both away is measured
  as its own run rather than summed: shadow 139 → **127**, false positives 10 →
  **7**, one block lost, blocking false positives unmoved. The five SQL-AST
  structures carry five of the corpus's seventy-five blocks and five detections
  on ten distinct rows, and two of the five carry blocks and no detection at
  all — the corroborating half of a two-detector family doing exactly what it is
  weighted to do.

  Of the three that shipped off behind a `#[cfg(test)]` constructor,
  `xss.object_embed` costs the eleventh false positive — a CMS page embedding a
  hosted PDF — for no detection. `xss.base_href` reads as free and is not: the
  corpus carries its shape, and `xss.script_tag` outranks it on the same field,
  so with the masking rule switched off it flags that row at 40.
  `xss.dangling_open_tag` scores one benign row under the line and nothing else.

  Two rules fire on nothing in either half: `xss.data_html_url`, because the one
  corpus row with a `data:text/html` payload delivers it in a query parameter
  rather than a URL attribute, and `deser.py_pickle_dangerous_global`, which has
  still never been observed firing. Both are recorded as no information rather
  than as clean.

- **Lane 2 rules can be switched on and off from config.** `[content_security]`
  takes `rules_enabled` and `rules_disabled`, two lists of rule keys that amend
  the state each detector rule ships in. Both are empty by default and the
  shipped detector sets are unchanged.

  Every Lane 2 rule carried a `default_on` flag that was a `bool` literal in a
  Rust table, read at construction, with the "compile everything" path reachable
  only from `#[cfg(test)]`. So a rule that shipped off could not be turned on
  without editing the engine and cutting a release — which meant
  `docs/lane2-blind-spots.md` could attribute fifteen of the forty blind corpus
  rows to rules that already exist and already clear their thresholds, and could
  not verify a single one of them. That number was arithmetic. The rules are
  default-off because nobody has priced their false positives, `tests/lane2/` is
  the instrument that would price them, and until now the experiment could not
  be set up.

  This ships the capability and none of the decisions: no rule changes state.

  A key that names no rule **stops startup**, quoting the key back and
  suggesting the near miss when there is exactly one. It is not warned about and
  not ignored, because a rule switch that silently does nothing is
  indistinguishable from one that works — the defect this repository already
  shipped as `start_status`, `max_list_items` and `listen_addr_tls`. The same
  key in both lists is refused too; there is no precedence rule because there is
  no obvious reading of that config.

  The switch is two-directional. Disabling a rule is a detection this WAF stops
  performing, so every disabled key is named in a startup `WARN` — but the
  alternative for an operator with one misfiring rule is turning off its family
  or the whole lane, which costs more detection than the rule was producing.
  `prx-waf rules disable` has offered the same thing for CRS rules for far
  longer.

- **`block_page_template` can now be set on a `[[hosts]]` entry.** The renderer
  has honoured a per-host block page since block pages existed, but only for
  hosts whose `hosts` row someone had edited by hand: the admin API does not
  surface the column and `HostEntry` had no field, so a config file that
  defined one served the built-in 403 page instead. It now reaches the runtime;
  the three placeholders (`{{req_id}}`, `{{rule_name}}`, `{{client_ip}}`) are
  substituted and HTML-escaped as before, and an entry without the key keeps
  the built-in template.

  The three other `HostConfig` fields a `[[hosts]]` block still cannot set —
  `remote_ip`, `remarks` and `exclude_url_log` — are left out on purpose and
  now say so in `configs/default.toml`. None has a reader in the request path:
  the upstream is dialled from `remote_host`/`remote_port`, `remarks` is a
  description for the admin UI's database-backed host list, and
  `exclude_url_log` is read by no code in any crate. Accepting them would
  reproduce the `start_status` failure — a key that parses and does nothing.

- **`tests/perf/scaling.sh` drives the two multi-invocation performance
  experiments that only mean anything as a set.** `scaling.sh curve` sweeps
  `[proxy] worker_threads` over 1/2/4 against one fixed core set, and
  `scaling.sh smt` runs the same four workers on two physical cores and then on
  four. Both hold two things a reader retyping the commands would lose: the
  harness process is itself pinned off the subject's cores, because run.sh's
  shell, its awk/jq children and the RSS sampler otherwise inherit an affinity
  that can overlap them, and the arms are named so that "4 workers on 4 CPUs"
  is never mistaken for "4 workers on 4 cores" on a host whose CPUs 0-3 are two
  SMT pairs. It writes summaries to a scratch directory and never into
  `results/`, so a published figure stays something a human chose to publish.

- **The deserialization detector reads pickle opcodes.** The shipped
  `deser.py_pickle_global_exec` rule matches the *text* `GLOBAL` opcode,
  `c<module>\n<callable>`. `save_global` stops emitting that at protocol 4, and
  protocol 4 has been `pickle.DEFAULT_PROTOCOL` since Python 3.8: from there the
  module and the callable are two length-prefixed strings joined by a one-byte
  `STACK_GLOBAL`, with non-UTF-8 framing around them that reaches any text view
  as `U+FFFD`. So the rule caught an attacker who asked for an obsolete protocol
  and missed everything a bare `pickle.dumps()` has produced for seven years.
  That is not a tuning gap and no further regex closes it — the two names are
  never adjacent tokens in a text view.

  `deser.py_pickle_reduce_exec` (92) and `deser.py_pickle_dangerous_global` (85)
  come from an opcode walker instead. It reads the byte stream and nothing else:
  it constructs no object, imports no module, instantiates no class, and does
  not recurse — a pickle stream is flat, and a pickle nested inside another's
  `BINBYTES` payload is skipped as opaque bytes rather than re-entered. A
  module/callable pair is compared byte-wise against a closed table of execution
  primitives, and a hit reports the *table's* strings, so the detector cannot be
  made to echo the payload. Protocols 0 through 5 are covered and measured
  against byte-for-byte CPython output, including the `_compat_pickle` rewrite
  that turns `subprocess` into `commands` below protocol 3.

  Every argument length is validated against the remaining buffer before the
  read, input is capped at 4 KiB, and the simulated stack bound is set *equal* to
  that input bound so it cannot be reached — a smaller stack would have been a
  free evasion (pad with `NONE` until the walker gives up, then reduce). The
  parse is metered on `budget.max_ast_input_bytes_total`, so exhaustion marks
  `degraded` like any other parse. Base64 and hex wrappers are decoded by the
  walker itself: the preprocessor's blind gate requires the decoded bytes to be
  ≥ 85 % printable ASCII, which a binary pickle is not, and `lower_trunc`
  destroys the case a base64 token depends on.

  Measured on `tests/lane2/`: shadow detection **127 → 128** of 170
  (`deser-009`, a protocol-4 pickle base64-wrapped in a JSON field, goes from
  `blind` to detected), enforce blocking **74 → 75**, and the benign half is
  unchanged — the same **10** false positives and the same **2** blocking false
  positives, by name.

- **`[proxy.http2]` tunes the HTTP/2 frame-layer DoS ceilings.**
  `max_concurrent_streams`, `max_header_list_size_bytes`, and
  `max_pending_accept_reset_streams` were fixed at whatever Pingora's
  `default_h2_options` and the `h2` crate chose. The three now default to those
  same values — so leaving the table out changes nothing — but can be lowered
  to harden the listener, and setting them explicitly pins the Rapid-Reset
  (CVE-2023-44487) reset ceiling that `default_h2_options` otherwise left
  floating at whatever `h2` version is compiled in. Startup announces the
  effective limits; a wedging value (zero streams, zero resets, a sub-1-KiB
  header ceiling) is a hard startup error. The guards themselves are the `h2`
  crate's, which already answers Rapid Reset, the CONTINUATION flood
  (CVE-2024-27316), and the control-frame floods before a request reaches any
  detector — the evidence, and why no guard is duplicated here, is in
  `docs/http2-attack-surface.md`, with an end-to-end regression in
  `tests/e2e-h2-flood.sh`.

- **`prx-waf rules semantic`** prints the Lane 2 rule inventory — key, family,
  detector, confidence, the state it ships in, and the state the loaded config
  gives it — with `--family`, `--state on|off|overridden` and `--format json`.
  It is the only way to read the vocabulary `rules_enabled` / `rules_disabled`
  accept, and it resolves the switches leniently so it still runs against the
  config whose typo just refused to start. (When this shipped it also stated what
  it did not cover — the AST SQLi detector and both XSS detectors decided in code
  and exposed no switchable rule. That gap is closed above; the command now prints
  a DECIDES column instead.)

- **Sensitive-data detection decodes what it scans.** It matched raw bytes only,
  so percent-encoding, an HTML character reference or a base64 wrapper was
  enough to walk a private key past it. It now scans the field as it arrived
  plus up to three decode layers below it — percent-decoding (iterated to its
  fixed point, counting as one layer), HTML entities, and base64 tokens gated on
  the decode looking like text — reusing the Lane 2 preprocessor's decoders
  rather than growing a second copy.

  A blind base64 decode is a **guess**, so its result is scanned with the
  built-in patterns only, never with the operator's word list: a short word
  matching in guessed bytes would block a request over a coincidence. This is
  the same distinction the Lane 2 preprocessor draws between
  `Provenance::BlindDecoded` and `Provenance::HtmlEntityDecoded`.

  Bounded at 3 layers, 48 decoded texts and 128 KiB of decoded bytes per
  request. All three decoders shrink their input, so depth cannot bomb; the
  branch count is what the budgets hold. A body preview over 8 KiB is scanned
  raw, exactly as before — decoding it would re-introduce the cost that tracks
  upload size. Recorded in `docs/dos-budget.md` §1.4.

  **Neither corpus baseline moved, and neither file was touched.** Both
  harnesses configure `sensitive = false` (`tests/lane2/run.sh:375`,
  `tests/ftw/run.sh:318`) so that a hit is attributable to exactly one engine,
  which makes this a structural guarantee rather than luck — but it was replayed
  rather than argued. On `56c23e1f`: Lane 2 shadow 141 detected / 10 FP / 2
  block-FP and enforce 75 / 2 / 2, with the named `fp-block` and `fp-log` rows
  unchanged; go-ftw log **and** cloud at PL1/PL2/PL4, all six cells identical to
  the committed numbers down to every bucket, `over-block` included. Writing a
  new `recorded_from` onto numbers that did not change is how that field came to
  point at the wrong tree twice, so it still names the run that produced them.

- **Sensitive-data detection now reads request headers.** It scanned the path,
  the query string and the body preview and nothing else, so a private key, an
  AWS credential marker or an operator's own configured word travelling in
  `X-Api-Key`, `Authorization` or any custom header was invisible to it.

  Headers are scanned with **two pattern tiers**, because the two pattern sets
  have opposite false-positive profiles. `Authorization`, `Cookie`,
  `X-Api-Key` and the other headers whose value *is* a credential by
  construction get the built-in patterns only — seven long literals that a JWT
  or a session cookie never contains, so a PEM key pasted into `Authorization`
  is still found while a normal login flow is not flagged. Every other header
  additionally gets the host's configured word list, which is where words like
  `token` and `secret` belong and where they do not fire on every request.

  Bounded: at most 64 headers, 16 KiB per value, 64 KiB per request, values
  over the per-value cap skipped rather than truncated (the rule
  `Lane1BodyBudget` already applies to an over-budget body). Names are
  inspected in sorted order so the caps cut deterministically.

- **The TLS listener speaks HTTP/2.** ALPN now advertises `h2` ahead of
  `http/1.1`, so a browser negotiates HTTP/2 and a client that only speaks
  HTTP/1.1 is still served. Nothing else about the endpoint changes: the same
  routing, the same detectors, the same body inspection, and the same
  certificate.

  It could not be switched on before, because routing read the `Host` header
  and Pingora's h2 server does not write one — it delivers `:authority` in the
  request URI and passes the field map through untouched, so every compliant h2
  request would have routed on the empty string and got a 404. That is the same
  defect HTTP/3 shipped with, and it now has one fix rather than three:
  `gateway::authority::route_authority` decides which site a request addressed,
  for all three protocols. On HTTP/1.1, a request target that carries an
  authority is routed and checked as described under Security.

- **`upstream_ssl` splits "the site is TLS" from "the origin is TLS".** `ssl`
  was answering both questions with one bit. It is the flag ACME issues a
  certificate against — a statement about what clients speak to the site — and
  it was also, on HTTP/1.1 and HTTP/3 alike, the switch that decided whether
  this proxy dialled the origin over TLS. Those are independent in the
  commonest reverse proxy there is: public HTTPS in front, plaintext
  `127.0.0.1:8080` behind. Writing the only thing that expresses the first
  (`ssl = true`) silently asserted the second, and every request to that host
  returned `502 Bad Gateway` with nothing in the log tying the two together.

  `upstream_ssl = false` now gives a TLS site a cleartext origin, and
  `upstream_ssl = true` gives a plaintext site an encrypted one. Both data
  paths read it through one predicate, so they cannot drift apart on the
  question again.

- **The controlled `worker_threads` scaling curve and the SMT control that
  `tests/perf/RESULTS.md` owed are now measured, on one tree and one quiet
  host.** `results/worker-threads-{1,2,4}.json` replace the cross-tree ×2.32
  ratio §1 warned not to read as a scaling factor: four workers are worth
  **×2.0–2.4** over one, never ×4, on every posture and every benign workload,
  with round-to-round spread at or below 2.4%. `results/smt-control-*.json`
  separate why: moving the same four workers from two physical cores
  (CPUs 0–3, SMT siblings) to four physical cores (0,2,4,6) buys **+23% on
  `passthrough` and +33–42% on `full`** and *lowers* CPU µs/req by ~20% at
  unchanged core occupancy, so roughly a fifth of the shortfall is SMT and the
  rest is not. RESULTS.md is not yet rewritten around these files.

### Changed

- **The admin UI lockfile takes the September patch releases.** axios 1.20.0,
  vue 3.5.42, pinia 4.0.3, vite 8.3.0, vue-tsc 3.3.11, postcss 8.5.28 and
  autoprefixer 10.5.6, landed from the Dependabot group after `npm ci`,
  `npm run typecheck` and `npm run build` passed locally; no source change.

- **The dependency tree is clear of the advisories that accumulated while the
  project was idle.** A semver-compatible `cargo update` moves h2 to 0.4.19
  (RUSTSEC-2026-0258), rustls to 0.23.45 (RUSTSEC-2026-0285), wasmtime to
  47.0.4 (RUSTSEC-2026-0222/0223/0268/0269) and replaces the yanked
  chacha20 0.10.1, which is also what the open Dependabot lockfile group would
  have done. The one advisory no upgrade can reach, smartstring
  (RUSTSEC-2026-0249, an unmaintained notice reached only through rhai, the
  custom-rule script engine), is exempted in `deny.toml` with the evaluated and
  rejected removal paths written down, a review date, and the upstream issue
  that retires the entry. The advisory was later withdrawn and this release removes the exemption (see Security).

- **Changelog entries are written as one file per change under `changelog.d/`,
  not appended to `[Unreleased]`.** That section was the single place every
  branch in flight wrote to, so two branches that touched no common source file
  still collided there, and one such collision was committed to `main` with its
  conflict markers intact. A fragment is a plain Markdown file named
  `<category>-<slug>.md` whose body is one bullet; two branches adding entries
  now add two files and git has nothing to reconcile.

  `scripts/changelog.py release <version>` groups the fragments by the category
  in their names, concatenates them verbatim under one `###` heading each, and
  splices the result into `CHANGELOG.md` as a new version section. It runs at
  step 3 of `docs/RELEASING.md`, on the operator's machine, before the tag
  exists — `release.yml` is a six-job pipeline and an assembly step inside it
  would be a seventh way for a release to fail after it had already started
  publishing. Nothing in the release workflow changed.

  towncrier and scriv were the serious alternatives and both would have worked;
  each needs a Python install in CI and a config file re-encoding the heading
  format that `release.yml` already pins, to do a job that is grouping files by
  a filename prefix. towncrier additionally keys fragments on an issue number
  that this changelog has never once cited. changesets wants to own version
  bumping and publishing, which `[workspace.package] version` and the tag-match
  gate already own, and wraps each fragment in YAML front matter; changie and
  reno put the prose inside a YAML scalar, where a forty-line entry stops being
  reviewable. git-cliff generates from commit messages rather than fragments,
  which is a different model — entries here routinely span several commits and
  most commits produce no entry at all.

  The twenty-five entries that were sitting in `[Unreleased]` are now
  twenty-five fragments. Every prose line survives byte for byte; the eight
  `###` headings that section had accumulated — `Added` twice, `Changed` twice,
  `Removed` twice, `Fixed` twice — collapse to four.

- **Every in-code and documentation reference to Pingora source now cites
  0.9.0.** The graceful-upgrade, worker-thread, drain, ALPN, h2 routing,
  upstream-timeout, TLS listener and HTTP/2 attack-surface notes pointed at
  `pingora-core-0.8.1` / `pingora-proxy-0.8.1` line numbers; each was
  re-read against 0.9.0 and re-pointed, and the HTTP/2 note gained the
  per-connection budget Pingora 0.9 applies to streams it rejects at accept.
  One statement changed in substance: the "no SNI" caveat on
  `[proxy] listen_addr_tls` no longer says Pingora's rustls backend cannot
  select a certificate per hostname — since 0.9 it can, through
  `set_cert_resolver` — but that this proxy does not yet wire that hook, so
  one certificate per TLS port remains the contract.

- **A host relying on `ssl` to imply its upstream scheme is named at startup.**
  Leaving `upstream_ssl` unset still falls back to `ssl`, so no existing
  deployment changes behaviour — defaulting to plaintext instead would have
  silently downgraded an origin connection that really was encrypted, and a
  proxy that quietly stops encrypting is worse than a loud 502. The
  compatibility path is now a `WARN` per affected host instead, naming the host
  and the upstream it is about to dial over TLS. Setting `upstream_ssl` either
  way silences it.

- **The performance harness records the load average of every round, and stops
  reporting its own affinity mask as the machine's CPU count.** `tests/perf/run.sh`
  read `/proc/loadavg` once before the matrix and once after, which brackets a
  spike without showing it and cannot say which round was the noisy one; each
  round now carries its own reading into `raw.jsonl` and into `summary.json`,
  reduced to min/median/max across the run. The environment block reported
  `len(sched_getaffinity(0))` as `cpus`, so a harness pinned away from the
  subject's cores printed "12 cpus" beside a CPU model that has 16; `cpus` is now
  the machine and the mask is recorded separately as `harness_cpu_affinity`,
  which matters when the subject is pinned to alternating physical cores and the
  harness must be kept off them.

- **The proxy runs on Pingora 0.9** (0.9.1 in this release; `pingora-core`, `pingora-proxy`,
  `pingora-http`, `pingora-timeout`, all from 0.8.1), and the workspace's own
  `nix` moved from 0.24 to 0.31 so that the tree carries one copy again.
  Nothing in the configuration changes. What an operator can observe does:
  Pingora 0.9 now refuses a request with two `Host` lines, or whose
  absolute-form target authority (HTTP/1.1) or `:authority` (h2) contradicts
  its `Host`, *before* the WAF's `request_filter` runs — with a bodiless 400,
  no `prxwaf_requests_total` row and no WAF log line. The WAF's own refusals
  of the same requests remain as the second layer, and the three E2E scripts
  that exercised them now pin which layer answers. Pingora 0.9 also strips
  hop-by-hop and `Connection`-nominated headers from upstream requests by
  default, which this proxy accepts: the smuggling detector reads the
  downstream headers before that point, and no upstream contract depended on
  `Connection`, `Keep-Alive`, `TE` or `Proxy-*` fields being relayed.

- **Seven Lane 2 rules now ship on.** `nosql.comparison_operator`,
  `nosql.regex_operator`, `nosql.logical_operator`, `nosql.expr_operator`,
  `deser.php_object_injection`, `traversal.sensitive_abs_ops` and
  `xxe.entity_expansion` had `default_on = false`; they now have `true`.

  `docs/lane2-rule-pricing.md` priced all thirty-eight default-off rules one at a
  time against the 390-row corpus. These seven recover eleven attacks between
  them and fire on **none** of the 220 benign rows — not "fired and stayed under
  a threshold", which the false-positive column cannot tell apart from silence,
  but never fired. They shipped off because "pending holdout calibration" was the
  only honest thing to say about a rule nobody could price, and leaving them off
  after the calibration would mean the measurement changed nothing for anyone who
  does not hand-edit a config.

  Shadow detection moves **128 → 139 of 170** (75.29% → 81.76%), and the eleven
  rows are the eleven the sweep named. `nosql_injection` goes 40.0% → 86.7%,
  `deserialization` 86.7% → 100%, `traversal` 90% → 95%, `xxe` 80% → 86.7%; the
  other six families do not move a row. `tests/lane2/baseline.json` is updated to
  the new shadow numbers.

  **Nothing about blocking changes.** Enforce mode is 75 blocked / 2 false
  positives / 2 blocking false positives before and after, byte for byte: every
  one of the seven carries a confidence between 45 and 75 against a
  `block_threshold` of 80, and none corroborates anything that was near the line.
  The lane still ships `log_only` with `rollout_bps = 0`. The benign columns do
  not move either — still 10 false positives, still 2 that would block, still the
  same named rows.

  One consequence the pricing sweep could not have measured: it enabled rules
  through `rules_enabled`, a runtime amendment, while `default_on` is compiled in
  and is read directly by the gate both synthetic-view emitters share. Flipping
  `traversal.sensitive_abs_ops` therefore also means a payload that *decodes* to
  `/etc/hosts` is now worth a blind base64/hex view. That is the gate's invariant
  working — it must never reject a structure a default-on detector accepts — and
  it is why the corpus was re-run against the flip instead of trusting the
  sweep's deltas. On this corpus the widening moved nothing.

  `traversal.sensitive_abs_ops` does now fire on a sentence that merely mentions
  `/etc/hosts` or `/proc/self`. No benign corpus row does, which is why it priced
  at zero, but "not in this corpus" is not "not in any traffic" — so that cost is
  written down as its own test rather than left implicit. Every one of the seven
  is switchable off by key: `rules_disabled = ["traversal.sensitive_abs_ops"]`.

  The rules that stay off stay off on evidence, not caution.
  `traversal.plain_dotdot` costs two false positives for one attack
  `traversal.sensitive_abs_ops` already catches. `ssti.jinja_arith_probe` scores
  `{{7*7}}` at 45 and scores a defensive security article *about* `{{7*7}}` at
  45 — the same number, so there is no threshold that separates them.
  At that point `prx-waf rules semantic` reported 66 rules running and 31 not; with the code-decided rules added (see Added) the inventory is 115 keys, 81 on and 34 off.

### Removed

- **`[content_security.budget] max_list_items` is gone.** It never bounded
  anything: the key was parsed, validated non-zero and compiled into the
  per-request budget, and no code path read it. It is deleted rather than
  wired up, because the only limit it could plausibly have driven —
  the structured extractor's `MAX_VALUE_NODES = 256` — bounds nodes visited
  while walking a single GraphQL argument value, not list items, and adopting
  the key's 1 024 there would have quadrupled an attacker-reachable walk to make
  a name come true. A configuration file that still sets the key loads
  unchanged; the key is ignored, as it always was. Detection is unaffected —
  both the Lane 2 corpus and the go-ftw CRS baselines are unmoved.

- **Two advisory exemptions are gone with the Pingora 0.9 upgrade.**
  RUSTSEC-2024-0437 (`protobuf` v2, reached only through `pingora-core` ->
  `prometheus` 0.13) and RUSTSEC-2025-0069 (`daemonize`, unmaintained, reached
  only through `pingora-core`) are deleted from `deny.toml` and
  `.cargo/audit.toml`: Pingora 0.9.0 moved its Prometheus integration into a
  separate optional crate this workspace does not take and replaced
  `daemonize` with `daemonix`, and `cargo tree -i` no longer matches either
  crate. The two entries the same crate family still needs — `derivative`
  (RUSTSEC-2024-0388, `pingora-core` 0.9.0) and `rustls-pemfile`
  (RUSTSEC-2025-0134, `pingora-rustls` 0.9.0, directly and through
  `rustls-native-certs` 0.7.3) — were re-verified against the new tree and
  the evidence written into the entries; both were re-verified again against
  Pingora 0.9.1 for this release (see Security).

- **The root `Dockerfile` is gone.** It compiled the workspace inside a
  `rust:1.86-slim-bookworm` builder, and nothing in the repository built it —
  no compose file, no workflow, no documented command. Left alone since the
  Phase 5 commit that introduced it, it had stopped working: the dependency
  graph now floors at rustc 1.95 (wasmtime 48, cranelift 0.135, sqlx 0.9), and
  a real `podman build` of it dies with `error: rustc 1.86.0 is not supported by
  the following packages`. Bumping the pin would not have been enough — the
  builder installs no cmake, which `aws-lc-sys` needs, and no Node, so
  `rust-embed` would compile an empty `web/admin-ui/dist` into the binary and
  the admin UI would 404 out of a container reporting itself healthy.

  Building an image from a source checkout is still possible and still
  documented: `cargo build --release` followed by
  `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d
  --build`, which is the path `Dockerfile.prebuilt` serves and which three
  compose files exercise. Released images come from `Dockerfile.release`.

- **The `rsa` crate is out of the dependency graph, and its advisory exemption
  with it.** RUSTSEC-2023-0071 (Marvin timing sidechannel, no fixed release)
  was the longest-argued entry in `deny.toml`: `rsa` arrived through
  jsonwebtoken's `rust_crypto` feature, which bundles it with the HMAC code
  this WAF actually uses and offers no way to take one without the other. The
  admin API now signs and verifies its JWTs through jsonwebtoken's `aws_lc_rs`
  backend instead, which drops `rsa` and twenty-one of its transitive
  dependencies. Nothing new is linked in for it: aws-lc-rs has been in the tree
  since the Pingora TLS backend was wired up.

  Tokens issued by an older build stay valid across the upgrade, and tokens
  issued by this build are accepted by an older one — both backends compute the
  same RFC 7515 HMAC-SHA256, and both directions were tested against a real
  process before the exemption was deleted. Operators need do nothing; no
  re-login, no secret rotation.

- **The `pingora-timeout` workspace dependency is gone.** No crate in the
  workspace referenced it — the upstream timeouts go through `PeerOptions` and
  Pingora's own timers — and `cargo machete` does not audit
  `[workspace.dependencies]`, so the entry had outlived any use unnoticed.

### Fixed

- **A routed absolute-form request reaches the origin in origin-form, with a
  `Host`.** Pingora 0.9 writes the request target to an HTTP/1.1 origin exactly
  as received, so a client sending `GET http://a.example/x HTTP/1.1` had its
  path inspected as `/x` while the origin was handed the whole URL — the same
  bytes on a compliant origin, a different request on one that treats the
  target as a path. The upstream request filter now rewrites the target to its
  path and query and, when the client sent no `Host`, supplies the routed
  authority as `Host` (Pingora's own egress only does that while the target
  still carries an authority). Origin-form, asterisk-form and h2 requests are
  untouched. `tests/e2e-http3-authority.sh` asserts the origin's request line.

  Two smaller tightenings ride along. The routing verdict `request_filter`
  acts on is a pure function with a unit test per verdict, so the wiring from
  the resolver to the two refusals no longer depends on an E2E run to notice a
  change; and an absolute-form request whose `Host` is present but empty or not
  UTF-8 is refused as a contradiction rather than routed on the authority,
  matching the byte comparison Pingora makes one layer down.

- **`{cat,/etc/passwd}` is now attributed to RCE.** A brace expansion on the
  command side is one word to a parser and two words to a shell, and the two
  words are the reader and the file it opens — no space appears in the request
  at all. The existing brace rule only covers the path side (`cat /etc/{passwd,
  shadow}`), so this form was logged as directory traversal. The new rule keeps
  the same bound as its sibling: a reader first, one flat closed group, the
  sensitive path within 64 bytes. Character-splitting spellings (`{c,a,t}`) are
  deliberately not covered — brace expansion yields separate words, so they run
  nothing.

- **A stored certificate now records the validity window the CA issued, not a
  guess.** The row was written with `not_before = now`, `not_after = now + 90
  days` and the literal issuer `"Let's Encrypt"` — a description of what a
  Let's Encrypt certificate typically looks like rather than of the certificate
  in hand. Renewal selection is a comparison against `not_after` and nothing
  else, so any CA issuing a shorter window put the WAF to sleep past the
  expiry: against a CA configured for 30 days, a certificate expiring on
  2026-08-30 was recorded as good until 2026-10-29, and every column still
  looked right for the sixty days it would have served something no client
  accepts.

  The leaf is now parsed with the inspection already used by the TLS listener,
  and validated on the way in, so a certificate that does not match its key
  fails the write instead of surfacing later as a listener that will not start.

- **The lint gate passes on Rust 1.100.** The new `assert_is_empty` lint
  flagged 64 `assert!(x.is_empty())` assertions in the tests, so those
  assertions now compare against an empty value with `assert_eq!` or
  `assert_ne!` and show the offending value when they fail. `redundant_clone` also reached two
  production sites, `tx.clone()` when a cluster peer channel is registered
  and `cert.host_code.clone()` in the certificate renewal loop; both values
  were not used again, so they are now moved instead of cloned, with no
  behaviour change.

- **The lint gate passes on Rust 1.98.** The new `manual_is_variant_and`,
  `chunks_exact_to_as_chunks`, `unused_async_trait_impl` and widened
  `missing_const_for_fn` lints flagged thirteen sites; each is rewritten in
  the idiom the lint asks for (`is_ok_and`, `as_chunks`, `std::future::ready`
  in the test mocks, `const fn`) with no behaviour change. The 8-byte lane
  scan in `contains_marker` loses its unreachable `try_from` fallback because
  `as_chunks` proves the chunk width at compile time.

- **`tests/e2e-cluster.sh` reads the cluster's own answers again.** The script
  probed `/api/cluster/status` without a token, and that route has sat behind
  the admin API's authentication since the cluster work landed, so every role
  read came back as `unknown` and the election assertion failed regardless of
  what the cluster did. It now logs in once (`/api/auth/login`, the
  `access_token` field, `ADMIN_PASSWORD` defaulting to the compose file's
  seed) and sends the token with every status read. The rule-sync step, which
  called `/api/v1/rules` — a path the API never had — is marked as not
  exercised instead of silently skipping; rewriting it against
  `/api/custom-rules` in a way that proves propagation rather than a shared
  database is separate work.

- **A restarted Main can correct its workers again, and a synced config no
  longer disarms enforcement.** Three defects in rule synchronisation, each of
  which reported itself healthy while doing the wrong thing.

  The registry version is a counter that restarts at 1, so a Main that came
  back up reissued a version its workers already held. `delta_since` then
  answered "nothing has changed since 1" — truthfully, for the wrong
  incarnation — and both sides logged a successful sync while the worker went
  on serving the previous Main's state. Since restarting the Main was the only
  way to change Lane 2 configuration, that made the new channel unusable. A
  worker joining a Main now forgets the version it holds; the rules stay live
  and the next pull is a full snapshot. A worker that had somehow advanced past
  the Main is likewise sent a snapshot instead of an empty delta.

  Applying a synced semantic config rebuilt the detection subsystem, and the
  pull loop runs every five seconds. That subsystem anchors the restart shadow
  latch and the detector circuit breaker, both measured in minutes, so
  rebuilding on every tick meant the latch never lifted: a cluster configured
  to enforce would enforce nothing while logging that it did. The config is now
  compared by payload identity, and a genuine change carries `created_at` and
  the breaker's trip state across — resetting the breaker would have turned any
  config write into a way around the one control that stops a misfiring
  detector.

- **A fuzz crash reproducer now survives a job timeout.** The workflow step that
  uploads `fuzz/artifacts/` ran `if: failure()`, which is false while a job is
  being cancelled — so a soak that exceeded `timeout-minutes: 60`, or one killed
  by `cancel-in-progress`, threw away the crashing input. Those are the runs most
  likely to be holding one: a target that crashes late in a 1800-second soak, or
  one that wrote a `crash-*` file and then hung on the next input. The step now
  runs `always()`, and the retention rises from 30 days to 90 — a scheduled run
  reports to no pull request, and the 2026-07-27 soak crash sat unread for over a
  day before anyone looked.

- **`docs/http2-attack-surface.md` describes the h2 options this build really
  passes.** The document said the listener ran with Pingora's built-in
  `default_h2_options()` because `h2_options` was `None`; `main.rs` has always
  passed `Some(build_h2_options(..))`, which starts from those defaults and
  then applies the three `[proxy.http2]` values. The limits it lists were
  right, the reasoning was not. The `h2` line references now all point at the
  locked 0.4.19 rather than a mix of 0.4.15 and 0.4.19, each re-read against
  that source.

- **`cat${IFS}/etc/passwd` now reads as a command execution rather than a path
  disclosure.** The semantic preprocessor's shell de-obfuscation always claimed
  to collapse `${IFS}` to a space, and its replacement step always did — but the
  fast-path guard in front of it tested for the substring `$IFS`, which `${IFS}`
  does not contain, so the braced spelling was declined at the door and no
  normalised view was ever produced. The braced form is the one attackers
  actually send (it needs no separator behind it), and it was reaching the
  detectors as an unadorned `/etc/passwd`: logged, but attributed to directory
  traversal instead of RCE, and invisible entirely when the target was
  `/proc/self/environ`, which no default-on traversal rule covers.

- **`Dockerfile.release` no longer declares a `HEALTHCHECK` that no published
  image has ever had.** `HEALTHCHECK` is a Docker extension: the OCI image
  configuration reserves the `Healthcheck` key without defining it, buildkit
  exports OCI media types for every image result, and the field is dropped on
  the way out. `ghcr.io/sylvode/waf:v0.2.119` was built from a Dockerfile
  that declared one, and the config under its
  `application/vnd.oci.image.index.v1+json` holds no healthcheck anywhere.
  Podman is blunter about the same mechanism and prints "HEALTHCHECK is not
  supported for OCI image format and will be ignored" on every build.

  Keeping the instruction would mean exporting Docker media types, and buildkit
  refuses that for an annotated image — `cannot export annotations with
  "oci-mediatypes=false"` — so the trade is the annotated OCI index the
  release's metadata rides on against a field Kubernetes ignores in favour of
  its own probes. The instruction is gone and the reasoning is written where it
  stood.

  No deployment loses a check. `docker-compose.yml` and
  `docker-compose.firedrill.yml` each define one that curls `/health`; the
  image was rebuilt and brought up under compose to watch the container go
  `starting` → `healthy`. Bare `docker run` never had one, and the README and
  `docs/RELEASING.md` now say to pass `--health-cmd` for it.

- **A per-host sensitive pattern no longer appears in the detection detail.**
  The detail read `Sensitive pattern '<the operator's pattern>' found in …`,
  and it is persisted to `security_events`, shown in the admin UI and pushed
  off the box by the community reporter. For this feature the needle routinely
  *is* the secret — an operator blocking a leaked API key pastes the key in as
  the pattern — so the check re-leaked exactly what it exists to stop. Custom
  hits now report `custom #<n>`, the pattern's 1-based position in the list
  `GET /api/sensitive-patterns` returns in the same order. Built-in hits still
  name the literal; those are compile-time constants in the source.

- **`start_status = false` in the configuration file now closes the site.** It
  never did. `[[hosts]]` entries are deserialized into a struct that had no
  `start_status` field, and serde drops unknown keys without a word, so the key
  parsed cleanly and the host kept its default `true`: an operator who wrote
  `start_status = false` to take a site down got a successful startup and a site
  that carried on serving. The switch worked only through the admin API or a
  direct database row. A closed host answers `503 Service Unavailable` on both
  HTTP/1.1 and HTTP/3, as it always has when the flag came from the database.

---

## [0.2.119] — 2026-07-28

The first release since 0.2.31. Eighty-eight versions of work land together, so
the sections below are long; the four that decide whether this is deployable are
the metrics endpoint, the bounded write path, the graceful upgrade, and the
shell-parser guard.

### Added

- **`run --upgrade`: change the configuration or the binary without dropping
  connections.** A new process takes the listening sockets off the running one
  — the same kernel sockets, same accept queue — serves from them immediately,
  and the outgoing process finishes the requests it had already accepted and
  exits by itself. The port is never unlistened. Previously every change meant a
  restart, and a restart severed everything in flight.

  Pingora carried both halves of this all along; only the receiving half was
  ever armed. What had to be decided here was where the handover socket lives
  (Pingora's shipped default is `/tmp/pingora_upgrade.sock` and the socket is
  chmod `0666` at creation, so in a world-writable directory anyone local can
  intercept the handover and receive the WAF's listening descriptors — prx-waf
  derives a path in a `0700` directory it owns instead, and refuses one it does
  not), and what happens to the three listeners Pingora does not carry.

  Those three — admin API, metrics, HTTP/3 — are unavailable for the length of
  the overlap and come back on the new process; the data plane is unaffected
  throughout. HTTP/3 clients are dropped and reconnect, which QUIC makes
  unavoidable: its connection state lives in the process, not in the socket.
  Both processes hold a database pool during the overlap, so peak connections
  are twice `[storage] max_connections`.

  The order of the two commands matters and the reverse order is an outage.
  Procedure, failure modes, systemd and container notes:
  [`docs/graceful-upgrade.md`](docs/graceful-upgrade.md). New optional setting
  `[proxy] upgrade_sock` / `PRXWAF_UPGRADE_SOCK` moves the socket; unset, it is
  derived and announced at startup.

### Changed

- **Stopping now takes 30 seconds instead of 300.** `[proxy]
  drain_timeout_secs` (new, default 30, `PRXWAF_DRAIN_TIMEOUT_SECS`) is how
  long a process keeps serving already-accepted requests after `SIGTERM` or
  after handing its listeners to a replacement. Pingora's default, which
  prx-waf silently inherited, is 300 seconds — and it is an unconditional
  sleep, not a drain detector, so every stop cost the full five minutes whether
  or not anything was in flight. Under systemd that meant `systemctl stop` hung
  until `TimeoutStopSec` (90s by default) `SIGKILL`ed it, severing exactly the
  connections the wait was for; after a handover it meant five minutes of two
  processes, two database pools and no management API.

  Raise it if you proxy requests that legitimately run longer than 30 seconds,
  and keep it below your supervisor's kill timeout. Set it to 300 to keep the
  old behaviour. It is announced at startup either way.

- **`prxwaf_queue_depth` and `prxwaf_db_pool`: how far behind the write path
  is, before it starts dropping.** The `subsystem="queue"` budget counters are
  trailing indicators — they fire once a queue is already full, which is after
  the interesting part, and a queue that is filling but has not yet overflowed
  produces no signal from them at all. `prxwaf_queue_depth{queue}` is a gauge
  over the five background writers, counting items handed to a writer and not
  yet written; `prxwaf_db_pool{state}` publishes the `sqlx` pool's connection
  and idle counts, sampled once a second. Depth rising against a pool pinned at
  `storage.max_connections` with zero idle is the whole diagnosis in two series,
  and it is what turned §6 of `tests/perf/RESULTS.md` from an open question into
  a measured one. Seven more series, independent of `max_host_labels`.

- **`tests/perf/soak.sh`: a memory-shape harness.** `run.sh` reports the peak
  RSS from a ten-second window, which cannot distinguish a process that settles
  at a working set from one that rises until a queue bound stops it from one
  that rises for as long as traffic arrives — the three have the same first ten
  seconds and completely different operational meanings. `soak.sh` drives one
  posture for minutes and samples RSS, CPU, per-queue depth, pool occupancy, the
  drop counters and the rows that actually reached the database once a second;
  `soak_shape.py` fits the second half of the series and states the rule it used
  so the verdict is arithmetic rather than a shape somebody saw in a graph. It
  can freeze the database mid-run to exercise the overflow policy for real, and
  it stops itself at an RSS ceiling rather than OOM-ing the host.

- **Prometheus metrics on `/metrics`, on by default, bound to
  `127.0.0.1:9127`.** (Not 9090 — that is the port a Prometheus server itself
  listens on, and a node-local Prometheus is the scraper this default is written
  for, so 9090 would collide on exactly the deployment it serves.) The WAF
  previously exported nothing: request rate, block
  rate, detection mix, per-lane detection cost and every budget/degradation
  counter in `docs/dos-budget.md` were readable only by grepping logs, and
  several were not even logged. Seven metrics now cover RED by host and
  decision, detections by phase and action, per-lane inspection cost as a
  histogram, and one counter for every bounded resource that skips, truncates,
  degrades or drops. See [`docs/metrics.md`](docs/metrics.md) and
  `docs/dos-budget.md` §8 for the limit-to-counter mapping.

  **Cardinality is bounded by construction.** Every label except `host` is a
  compile-time enumeration — there is no API that accepts a caller-supplied
  label string — and `host` is capped by `[metrics] max_host_labels` (default
  128), folding into a single `__other__` series past the cap. Client IP, rule
  id, path and user agent are never labels. Total series is
  `28 × max_host_labels + 223`, about 3 800 at the default, and does not move
  with request rate, attack volume or rule-set size.

  The endpoint is **unauthenticated by design** and runs on its own listener
  rather than as a route on the management API: Prometheus has no good way to
  carry a JWT, and reusing the admin token would place a credential that can
  rewrite rules, upload plugins and replace certificates into the monitoring
  system's configuration. The bind address is the access control; a
  non-loopback bind logs a startup warning naming what a reader learns.

  A bind that fails is never fatal — losing observability is bad, losing the
  firewall is worse. It logs one ERROR naming the address, the stage that
  failed, the two settings that move the listener (`[metrics] listen_addr`,
  `PRXWAF_METRICS_LISTEN_ADDR`) and the fact that traffic filtering is
  unaffected, so the line is actionable without reading the source.

  Recording is lock-free — a flat `[AtomicU64]` indexed by the label
  enumeration, one relaxed `fetch_add` per event, with the `host` label resolved
  to an integer once per request through a lock-free interner. With
  `[metrics] enabled = false` nothing is allocated, every record site is one
  `OnceLock` load, and no timing clock is read.

  New dependency: `prometheus-client` (the Prometheus project's own Rust
  client), used only for its registry and text encoder. It adds `dtoa` and
  `itoa` and reuses the `parking_lot`, `syn`, `quote` and `proc-macro2` already
  in the graph.

- **Counters for limits that previously had none.** `docs/dos-budget.md`
  recorded four places as having no metric and, in one case, no log line at all;
  all are now exported: the fail-open body-overflow path
  (`PRXWAF_BODY_INSPECT_OVERFLOW=log`, which forwards everything past 10 MiB
  uninspected), the Lane 1 body-budget skip, all six background-queue drops
  including the cluster peer channel — which was neither counted nor logged,
  despite carrying heartbeats and election messages — and the CrowdSec
  `AppSec` timeout, the most consequential fail-open on the request path.

### Changed

- **rcgen 0.14 replaces the issuer certificate with an `Issuer` value, and the
  cluster CA no longer mints a throwaway certificate to sign node certs.**
  0.14 narrows `CertificateParams::signed_by` from `(key, &Certificate,
  &KeyPair)` to `(key, &Issuer<'_, _>)`, where `Issuer` holds exactly the three
  things signing actually reads: the issuer's distinguished name, its key
  identifier method, and its key usages. `CertificateAuthority::as_rcgen_issuer`
  previously had to self-sign a fresh CA certificate on every node-cert
  issuance purely to have a `Certificate` to hand to `signed_by`; it now returns
  `Issuer::new(params, key)` and that certificate is never built. The signed
  output is unchanged — the DN, key usages and signing key are the same values
  the discarded certificate carried, and the Authority Key Identifier still
  derives from the CA public key. The cluster mTLS integration tests
  (`two_node_heartbeat_exchange`, `mtls_rejects_unknown_cert`) exercise a real
  QUIC handshake against a chain built this way and still pass.

- **Two dependency majors with no call-site change: lz4_flex 0.14 and notify 8.**
  lz4_flex carries the cluster rule-sync snapshots (`sync/rules.rs`), where
  `checked_decompress` reads the four-byte little-endian uncompressed-size
  prefix by hand before letting the decompressor allocate. 0.12 through 0.14
  change nothing about that framing — `block::uncompressed_size` still decodes
  a `u32` from the leading four bytes — so the M-18 bomb bound keeps holding
  and a 0.11 node and a 0.14 node still understand each other's snapshots. What
  the bump buys is upstream's own overflow work: 0.12 fixed integer overflows
  when decoding large payloads, 0.13 fixed `get_maximum_output_size` on 32-bit
  targets, and 0.13.1 fixed a panic in `From<io::Error> for frame::Error`.

  notify drives rules hot-reload (`rules/hot_reload.rs`), which uses only
  `RecommendedWatcher::new`, `watch`, and the three `EventKind` variants — all
  unchanged across 6, 7 and 8. The one default worth checking is symlink
  following, which 8.0 made configurable: `Config::default()` sets
  `follow_symlinks: true`, matching what 6 did unconditionally, so a rules
  directory reached through a symlink still reloads. On Linux the backend is
  `INotifyWatcher` either way; the 8.2.0 fixes are in that backend (report
  `max_user_watches` exhaustion, ignore events for unknown watch descriptors
  instead of reporting them as `Q_OVERFLOW`).

- **`[content_security.lane1] max_body_bytes` now defaults to `65536` instead of
  `0` (unlimited), and an over-budget body now degrades the verdict instead of
  being skipped silently.** Unbounded, the four Lane 1 regex detectors cost
  42.7 ms of CPU on a 64 KiB upload and 258 ms on a 1 MiB body — so a large
  POST, with no evasion and no authentication, was enough to take the process
  down at 93 and 15 requests per second respectively. 64 KiB is the boundary the
  CRS body processors already draw (`MAX_BODY_BYTES`), so both detection chains
  now stop reading a request body at the same size. Measured on a quiet host,
  one config default apart, the bound is worth **×75.5 on a 64 KiB upload and
  ×47.2 on a 1 MiB body** for the `lane1` posture (×45.1 and ×20.4 for the full
  shipping stack); the `passthrough` control does not move, as it should not.
  These supersede the provisional ×41 / ×37 recorded when the default landed,
  which were taken while a second benchmark shared the same cores and were kept
  out of `tests/perf/RESULTS.md` for that reason.

  **This reduces detection coverage.** `sqli` / `xss` / `rce` / `dir_traversal`
  see none of a body over 64 KiB — not a truncated prefix, none of it. If your
  application legitimately posts larger bodies, raise the key to just above
  them. `0` still means unlimited and now logs a startup WARN naming the DoS
  surface it reopens. Skips are counted, WARNed, and marked `degraded` on the
  semantic verdict so an uninspected request cannot be read downstream as an
  inspected one. See `docs/dos-budget.md` §2.2.

- **`rules/` now says which of its directories the engine loads, and the answer
  is one of seven.** `OWASPCheck::new()` reads `rules/owasp-crs/` from a
  hardcoded path and nothing else; the 275 rules under `advanced/`,
  `owasp-api/`, `modsecurity/`, `cve-patches/`, `bot-detection/` and `custom/`
  have never been evaluated by the running proxy. `rules/README.md` claimed
  the opposite ("loaded by the WAF engine at startup") and totalled the
  inventory at 558 rules, which is the number a reader would quote for
  coverage. The enforced number is 285.

  Every one of the 275 was audited against the real loader and against a
  benign-traffic corpus at the shipped defaults, and the finding is that most
  of them must **not** be loaded — not that the loader should be pointed at
  them. `rules/README.md` now carries the per-directory verdict with the
  measured numbers, and each directory's own README opens with it. Highlights,
  all reproduced against the engine rather than read off the YAML:

  - `advanced/` blocks 7 of 52 ordinary business requests. `ADV-SSRF-001`..`004`
    are `field: all` + `critical` + `paranoia: 1`, and `all` covers every
    request **header value**, so any request carrying a private address in
    `X-Forwarded-For` — i.e. every request behind a load balancer — is a 403.
    70 of its 77 rules block on their own.
  - `owasp-api/`'s `API-MASS-001/002/010` block `{"role":"admin"}`,
    `{"role":"system"}` and any body carrying `role` next to `is_admin`: every
    admin panel, every OpenAI-compatible request, every signup form that echoes
    the user object back.
  - 16 of `modsecurity/`'s 46 duplicate a CRS rule or a real subsystem
    (`cc.rs`, `ip_feed.rs`, `sensitive.rs`), and all 12 rules in its
    `data-leakage.yaml` are named "… in response" while reading `field: body`,
    which is the request.
  - `bot-detection/`'s `BOT-CRAWL-009` scores four crawlers that are on the
    engine's own good-bot allowlist, which does not protect them because
    `BotCheck` returning `None` does not short-circuit the pipeline.
  - Several rules across all six can never match, for reasons the schema
    documentation did not state: `field: headers` matches the name and the
    value separately (so a literal `Content-Range:` never appears),
    `field: cookies` yields values only, and `path`/`query`/`body` arrive
    already percent-decoded.

  `configs/default.toml` now states that `[rules]` is read by the CLI
  subcommands and not by the daemon, so an operator does not go looking for the
  switch that turns the other directories on. There isn't one.

  Pinned by `rule_directory_load_status_is_pinned` and
  `advanced_rules_block_ordinary_internal_load_balancer_traffic`. The shipped
  request path is untouched: `rules/owasp-crs/` is byte-identical, every Rust
  change is inside `#[cfg(test)]`, and the release binary rebuilds to the same
  SHA-256.

### Removed

- **`rules/geoip/country-blocklist.yaml`** — its two rules could never have
  loaded. `geo_iso` and `geo_isp` are not fields `Field::parse` knows, `in` is
  not an operator the loader implements, and the OWASP phase cannot reach
  `ctx.geo` at all. Country blocking goes through the custom-rules engine,
  whose `ConditionField` does have the geographic variants and which is
  reachable over `POST /api/custom-rules`; `rules/geoip/README.md` now says so
  instead of documenting five YAML fields that do not exist.
- **`rules/cve-patches/2024-xz-backdoor.yaml`** — CVE-2024-3094 is a pre-auth
  backdoor in `sshd`'s RSA path via `liblzma` and is not reachable over HTTP,
  so the file claimed coverage no HTTP WAF can provide. Its four rules matched,
  respectively, the string `n3t` anywhere in the request, any base64 run of 200+
  characters (every JWT), any URL containing `xz-utils` (every Debian mirror),
  and a `User-Agent` of `xz-exploit`. The same repository already says as much
  in `2024-recent.yaml`'s own comment on CVE-2024-6387.

### Fixed

- **HTTP/3 requests appear on `/metrics`.** The RED series were recorded from
  Pingora's `logging` callback, which the QUIC forwarder never reaches — it does
  not run under Pingora — so every HTTP/3 request was invisible except for one
  413 body counter. A node serving both protocols reported a request rate and a
  block rate that silently omitted one of them. The H3 handler now records from
  a wrapper that all of its return paths pass through, using the HTTP/1.1
  sources for every label: the same decision-to-`action` mapping, so a refusal
  is a `block` on both; the same `resolve_host`, so `max_host_labels` bounds
  HTTP/3 without a second cap and a site reached over both protocols on one port
  lands on one series; the same "status actually written" rule, so an upstream
  502 stays distinguishable from a WAF 403. Refusals that fire before an
  authority is settled on join the `__other__` fold, where their HTTP/1.1
  equivalents already are. No new label and no new metric name: a `proto`
  dimension would double the series count to answer a question the per-host
  dashboards do not ask. `tests/e2e-http3-red-metrics.sh` reconciles a scrape
  against a real QUIC client, outcome by outcome.

- **Sustained attack traffic no longer lets the attacker choose how much memory
  the process uses.** Every enforced detection wrote an `attack_logs` and/or a
  `security_events` row through one `tokio::spawn` per detection. Nothing
  connected the two sides: the request path spawned as fast as the proxy could
  block requests, the pool drained at `storage.max_connections`, and the
  difference accumulated in memory with no ceiling of any kind. Under a
  saturating SQLi flood from a single unauthenticated client this is 557,584
  rows in flight after thirty-one seconds and RSS on a straight line —
  **10.4 GiB per minute, R² 1.000** — which extrapolates to an OOM about three
  minutes in. `tests/perf/RESULTS.md` §6 measured the first ten seconds of that
  curve and said plainly that it could not tell whether it plateaued; §8 now
  answers it with a time series, and the answer was no.

  The two writers now share the bounded-channel discipline the audit log, the
  semantic sink and the community reporter already used: two 4,096-slot MPSC
  channels drained by one background worker, one synchronous `try_send` on the
  request path, no task allocation. Memory in front of the database is a
  constant of the configuration instead of a function of how long the attack has
  been running. The worker also composes one multi-row `INSERT` per drained
  batch rather than 256 round trips, which is what keeps the bound from
  mattering at real rates: measured over twenty minutes of the same flood,
  **RSS holds near 120 MiB and nothing is dropped at all** — every one of
  22,000 blocked requests a second is still recorded.

  **Overflow is loud, and it has to be.** A silently discarded security record
  makes "nothing was detected" and "something was detected and not written down"
  indistinguishable downstream. Two new budget counters,
  `prxwaf_budget_events_total{subsystem="queue", limit="attack_log"}` and
  `{limit="security_event"}`, count exactly the rows given up; the backlog
  before any of it is given up is on the new `prxwaf_queue_depth` gauge; and the
  worker WARNs a running total every thirty seconds. Freezing the database
  mid-flood reconciles exactly: 2,808,798 requests blocked, 1,863,291 rows
  written, 945,507 counted drops, no remainder — and RSS still flat at 114 MiB.

- **HTTP/3 routes on `:authority`, so HTTP/3 works at all.** The H3 listener
  resolved its route from `headers["host"]`, and HTTP/3 has no Host header —
  RFC 9114 §4.3.1 carries the authority in the `:authority` pseudo-header and
  tells a client that sends it to omit Host. `h3` folds `:authority` into the
  request URI and never writes a `host` field, so the lookup always came back
  empty, the router was handed `""`, and every HTTP/3 request answered 404
  whatever route it asked for. `curl --http3` and Chrome were both affected;
  the protocol was inert for anyone who enabled it. It ships disabled and needs
  a certificate to turn on, so a default install was never exposed.

  Routing is no stricter and no looser than before: an authority that matches
  no configured host is still refused with 404 and still reaches no upstream. A
  Host that contradicts `:authority` is now refused outright rather than
  resolved to either side. The routed authority is also what the origin is now
  told, so name-based vhosts behind an H3 route resolve the same site the WAF
  applied its policy to, and it is visible to the detectors as `host`, so a
  rule matching the Host header fires the same on either protocol.
  `tests/e2e-http3-authority.sh` covers both halves with a real QUIC client.

- **`action: log` is no longer silent.** The `Log` arm of `evaluate_rules`
  wrote one `debug!` line and produced no contribution, and the audit log is
  built from the contributions — so a matching `log` rule left no audit-log
  row, no `security_events` row, and at the default log level nothing at all.
  `rules/README.md` told rule authors to "start with `action: log`, monitor
  before blocking", which was an instruction to watch silence; 104 rules across
  the unloaded directories carry it. A `log` match is now recorded with
  `score 0`, which reaches the audit log and nothing else — no anomaly score,
  no verdict, no block. Without this the new `action_override = "log"` would
  have been the same trap wearing a new name.

  No shipped rule takes that branch (all 288 `rules/owasp-crs/` rules are
  `action: block`), so the go-ftw regression numbers are unchanged.

- **Request bodies are now routed by the same body-processor table upstream
  uses, instead of every body being handed to 154 rules that never asked for
  one.** The converter mapped `XML:/*` to the whole body unconditionally, so a
  JSON, plain-text or any-content-type body was scanned by every rule whose
  upstream target mentions XML. Of the 167 rules whose field carries `body`,
  **154 got it only from that mapping**; just 13 (920260, 921110, 931110 and
  the 944 family) really read `REQUEST_BODY` upstream.

  Narrowing `XML:/*` alone would have been a net loss, and finding that out is
  what this change turned on: upstream does not cover JSON through `XML:/*` at
  all. It covers it with a JSON body processor that flattens each leaf into
  `ARGS` — `modsecurity.conf` rule 200001, present in the very image the CRS
  regression suite scores against. So the fix is the whole table, not one
  entry: XML selects on rule 200000's content types and yields `XML:/*` as one
  concatenated text value plus `XML://@*` per attribute (matching
  `xmlNodeGetContent`, which excludes element names); JSON flattens to `ARGS`
  with v2's dotted paths; multipart contributes its non-file parts, as it
  already did.

  go-ftw, CRS v4.25.0, 4674 tests. Log mode — the rule-id-accurate measure —
  **2779 → 2782 / 3742 → 3746 / 4222 → 4229** at PL1/PL2/PL4 with **zero
  tests going from pass to fail**, checked as a per-id set difference. Cloud
  mode drops 91/99/1, and every one of those was cross-checked against log
  mode: none is lost detection. 104 of the 105 at PL1 fail in log mode both
  before and after — the rule under test never fired, and the earlier cloud
  "pass" was a 403 from an unrelated false positive, exactly the noise this
  file's own header warns about. Over-blocks fall at every level in both
  modes: log 26/32/34 → 25/31/33, cloud 95/248/311 → 86/235/298.

  Real WAF, enforcing: benign probes blocked went **1/6/6 → 0/3/4** at
  PL1/PL2/PL4, with the shipped default now at zero. Ten attack probes —
  SQLi and XSS through query, urlencoded body and JSON body, log4shell in an
  XML attribute, SSRF in an XML text node, RCE in a multipart form field,
  traversal in a query — are 403 at every level before and after.

  One honest narrowing: a body with no `Content-Type`, or one outside the four
  processors, is now seen through the CRS lane only by those 13 `REQUEST_BODY`
  rules. That matches upstream, where the gap is covered by 920420's
  content-type allow-list rather than by scanning everything, and prx-waf's own
  Lane 1 detectors still read the raw body regardless.

### Added

- **`[proxy] worker_threads` — the proxy data plane is no longer pinned to one
  core.** `Server::new(None)` took Pingora's `ServerConf::default()`, whose
  `threads: 1` sized the runtime every request is accepted, inspected and
  relayed on. Measured under saturation, the process held 13 OS threads and
  consumed 0.99 cores on a 16-core host, and no configuration key could change
  it; `README.md` documented a `worker_threads` key that the config struct
  carried but nothing ever read.

  It is read now. **Unset — the shipped default — the data plane follows the
  CPUs the process may use**, so an existing install gets its machine on the
  next restart without editing anything. `0` says that explicitly, `N > 0` fixes
  the count, and `PRXWAF_WORKER_THREADS` overrides it for images that serve
  several CPU budgets. The count comes from
  `std::thread::available_parallelism`, which honours the cgroup CPU quota and
  the process's CPU affinity mask — **in a container that is the quota, not the
  host's core count**, which is the number that can actually do work but will
  not match `nproc` on the host. Startup logs the effective count and where it
  came from; a single-threaded data plane on a wider host, however it arose,
  is a `WARN` naming the ceiling.

  `tests/perf/RESULTS.md` has since been re-recorded on a quiet host and is
  multi-threaded throughout. On four workers pinned to two physical cores the
  process consumes **3.88 cores** against 0.99, and proxy-only throughput on a
  small GET goes **24,987 → 58,078 rps**. The gain is sublinear, and part of the
  reason is measured rather than guessed: per-request CPU rises from 40 to
  67 µs, so the multi-threaded runtime costs about **+68% CPU per request**. How
  much of the rest is SMT and how much is contention is not yet separated — the
  controlled 1 / 2 / 4-thread sweep is listed there as not measured. One
  second-order effect is not an improvement: attack-driven memory growth rose
  from 420–750 MiB to ~4 GiB in ten seconds, because blocked requests are now
  produced 2–3× faster while the 20-connection database pool behind them is
  unchanged.

- **The CRS rules this WAF runs are now visible, and each of them can be turned
  down or off without a restart.** `OWASPCheck` compiled 285 rules out of 288
  declared and exposed nothing but the counts: there was no way to ask which
  rules were enforced, and no way to stop one of them firing short of editing
  `rules/owasp-crs/` and shipping a new deployment. The `rule_overrides` table
  migration 0007 created had no reader and no writer in any release, and
  `RulesManagement.vue` was unrouted because the endpoints it called did not
  exist — it invented four demo rules on the 404.

  `GET /api/rules/registry` now lists every enforced rule from the live checker
  — id, name, category, severity, paranoia, phase, declared action, source file
  and its effective state — alongside the load summary (declared vs enforced,
  every rejected rule and why, unreadable sources, degraded flag).
  `/api/rules/overrides` writes the two things the request path can carry out:

  - `enabled = false` — the rule is not evaluated. It cannot match, cannot
    score and produces no log line. Every write that produces one comes back
    with a `warning` field saying so in as many words.
  - `action_override = "log"` — the rule keeps running and every match is
    written to the audit log, but it contributes nothing to the anomaly score.
    This is the tuning tool.

  Overrides are global by default and can be scoped to one host
  (`host_code`), layering on top of the global decision the way
  `log_only_mode` is per-host. They are published to the request path through
  an `ArcSwapOption` as a dense per-rule state slice indexed by the rule's
  position, so a request pays one wait-free atomic load and one already-loaded
  byte per rule — and with no override configured, one atomic load and nothing
  else. Nothing is recompiled; an override changes how an already-compiled rule
  is treated.

  `prx-waf rules list` / `info` now report the rule set the daemon actually
  compiles, with each rule's effective state, instead of the CLI-only
  `RuleManager` registry the serving process never builds. `prx-waf rules
  enable` / `disable` used to resolve the id and then exit non-zero with "not
  implemented"; they write the database now, take `--host`, `--note`,
  `--log-only` and `--clear`, and refuse an id that is not in the loaded set.

  Migration 0016 makes the table safe to read: `UNIQUE (rule_id, host_id)` did
  not constrain the global rows at all, because Postgres treats NULLs as
  distinct, so one rule could carry any number of contradictory global
  overrides.

- **Bot detection is configurable at runtime.** `checks/bot.rs` was two
  compile-time `RegexSet`s, so the only way to block a User-Agent was to edit
  Rust and ship a binary. It now carries a second, operator-owned layer backed
  by the `bot_patterns` table — which migration 0007 created and nothing had
  ever read or written.

  A pattern added through `POST /api/bot-patterns` or `prx-waf bot add` is
  compiled, published to the request path through an `ArcSwapOption`, and
  matching on the **next request**; no restart, no reload of anything else. The
  request-path read is wait-free, and with no operator patterns configured it is
  one atomic load — the cost a deployment that never opens the page has always
  paid. Nothing is ever compiled on the request path: a pattern is compiled when
  it is saved (an invalid regex is a `400` naming the syntax error, never a
  stored row that fails later) and again when the set is rebuilt.

  Operator patterns are **additive**. Precedence is operator `allow` → operator
  `block` → built-in allow → built-in block, so a whitelist can clear a false
  positive the built-ins produce, and an explicit block overrides the
  search-engine bypass. Switching an individual built-in off is not possible;
  that is what `rule_overrides` is for and it remains unimplemented.

  Because operators supply the regexes, the set is bounded on the three axes
  that matter: 500 bytes per pattern, 512 enabled patterns, and a 64 KiB
  compiled-program budget per pattern (16 MiB combined). The `regex` crate does
  not backtrack, so matching is linear in the User-Agent length and independent
  of the pattern count; the limits exist to refuse patterns that ask for an
  enormous automaton, not to bound match time.

  The built-in catalogue is now data (`BUILTIN_GOOD_BOTS` / `BUILTIN_BAD_BOTS`)
  rather than an inline array of pattern strings, so the API, the admin UI and
  `prx-waf bot list` enumerate the same 32 signatures (19 allow, 13 block) the
  `RegexSet`s are built from — the listed catalogue is the running one by
  construction. Detection ids are unchanged (`BOT-001`…); operator hits report
  `BOT-USER-<id>`.

  `GET /api/bot-patterns/test?user_agent=…` evaluates a UA with the engine's own
  matcher. The admin page used to test in the browser with JavaScript's
  `RegExp`, which cannot parse the inline `(?i)` every shipped pattern starts
  with, and so reported "no match" for User-Agents the WAF blocks.

  Migration 0015 adds `bot_patterns.name`: 0007 shipped the table with a
  500-character `pattern` and a free-form `description` and no label.

- **The `audit_log` table finally has a writer, and the admin UI a page to read
  it.** The table, a `create_audit_log` function, a `GET /api/audit-log`
  handler and a 365-day retention policy had all been in place; the function
  had zero callers, so the endpoint could only ever answer `{"entries":[]}`.

  A middleware now records every state-changing admin call — who, what, from
  which address, and whether it succeeded. It sits **outside** `require_admin`
  and inside `require_auth`, so a *refused* attempt is recorded too; an audit
  trail that logs only successes hides the events most worth reviewing. Reads
  are not recorded (a dashboard polling `GET /api/status` would bury
  everything), and request bodies are never recorded — certificate private
  keys, bouncer keys, SMTP passwords and webhook URLs travel in them.

  This is not duplicated by the other trails: `security_events` and
  `attack_logs` record what traffic did, `crowdsec_events` what an external
  decision source did, and `waf-engine`'s same-named `audit_log` is a
  ModSecurity-format file recording which CRS rules a *request* matched. None
  of them answers who unblocked an IP or deleted a host — and that is the one
  question whose evidence outlives the change it describes.

### Changed

- `GET /api/audit-log` moves from the read-only route group to the admin
  group. It is a roster of administrator usernames and their source addresses,
  which is precisely what someone holding a low-privilege account wants next.
  It was harmless in the read-only group only because it returned nothing.

### Removed

- **Two admin pages that could not work are no longer reachable**: Rule Sources
  and Rule Manager. (Bot Detection was unrouted alongside them and is routed
  again above, now that it has a backend.) Their routes existed and their
  screens rendered, but no backend route did — `/api/bot-patterns`,
  `/api/rule-sources`, `/api/rules/registry`, `/api/rules/reload` and
  `/api/rules/import` all answer 404 — so each fell back to hardcoded demo
  data, and Rule Sources' built-in counts were simply invented (15/31/19
  against a real 32 bot and 36 scanner patterns). All three also called bare
  `axios` rather than the configured instance, so they carried no JWT and
  would have been rejected even if the routes had existed.

  The cause is one level down: `waf_engine::RuleManager`, the subsystem behind
  all three, is never constructed by the daemon — every reference to it is in a
  CLI subcommand. The whole `[rules]` config section is therefore dead for a
  running WAF. What actually enforces is `OWASPCheck::new()`, loading from the
  hardcoded `rules/owasp-crs`, and a compile-time `RegexSet` in `checks/bot.rs`
  with no runtime configurability at all. The `bot_patterns`, `rule_sources`
  and `rule_overrides` tables from migration 0007 have no Rust reader or
  writer either.

  The screens are kept on disk with a header explaining what connecting them
  would require, and unknown routes now redirect to the dashboard so an old
  bookmark does not land on a blank page.

- **Seven CLI subcommands stop reporting success for work they never did**:
  `bot add`, `bot remove`, `sources add`, `sources remove`, `sources update`,
  `sources sync`, and `rules enable`/`disable`. They printed a confirmation and
  exited 0; `bot add` additionally told the operator to drop a YAML file into
  `rules/`, which the daemon never reads. Each now explains what does work
  instead — custom rules, which are stored in the database and do reach the
  engine — and exits non-zero. `sources list` and `rules list` do real work and
  are untouched.

  `bot add` and `bot remove` are implemented for real above and write to
  `bot_patterns`; they say plainly that an already-running proxy keeps its
  snapshot until `POST /api/reload` or a restart, which is the difference
  between them and the admin API. `bot list` and `bot test` now read the
  running semantics — the built-in catalogue plus the operator rows, with
  precedence applied — instead of the `rules/` YAML catalogue the daemon never
  loads.

- **Notifications actually fire now.** Everything around
  `dispatch_notification` existed — config table, encrypted storage, rate
  limiter, webhook and email channels, `notification_log`, retention pruning,
  the UI with a working "test send" — and the function had **zero callers**. An
  operator could configure alerting, watch the test succeed, and never receive
  a single real one.

  `attack_detected`, `cert_expiry` and `backend_down` are wired. The event type
  and its transport live in `waf-common`, the only crate every layer can see,
  so no crate gained a dependency edge and neither `waf-engine` nor `gateway`
  was touched: every enforced block already converges on two `waf-storage`
  writes that are themselves off the hot path. Publishing is a synchronous
  `try_send` on a bounded channel that never awaits and never allocates — a
  wedged webhook endpoint cannot reach request handling — and an overflow is
  counted and logged rather than dropped in silence.

- `high_traffic` is **not** implemented and is now disabled in the UI rather
  than offered. There is no request counter to build it on:
  `AppState::increment_requests` and `increment_blocked` have no callers
  despite the comment saying the proxy layer increments them,
  `StatsCollector` has none either, and `stats_timeseries` aggregates security
  events, i.e. attacks rather than traffic. Leaving it selectable would be the
  same defect this change exists to fix.

### Fixed

- **The notification rate limiter ignored the interval it was configured
  with.** `is_rate_limited` hardcoded five minutes while `rate_limit_secs` sat
  in the database and was displayed in the UI. It was also keyed on the channel
  alone, so a flood against one host silenced alerts for every other host
  sharing that channel — an operator watching ten sites through one webhook
  would hear about the first one attacked and nothing more. It now honours the
  stored interval and buckets per (config, host), with a bound and a sweep so
  the map cannot grow without limit.

- **A notification title could inject SMTP headers.** The title reaches the
  `Subject:` header and is built from attacker-controlled request data, so a CR
  or LF in a path would have split the header. Control characters are stripped
  from titles; message bodies keep `\n` and lose everything else.

- **An ordinary file upload is no longer an attack.** A multipart file part's
  *content* was going into the surface the `ARGS`/`REQUEST_BODY` rules read, so
  the SQLi and XSS patterns ran over PDF and JPEG bytes. Measured against a
  real WAF in enforcing mode: at **PL1** a plain PDF was answered 403 by
  932130/941100/941130 and a JPEG by 933210/932130/942190; at **PL2** eight of
  nine benign uploads were blocked by **20 distinct rules**. The engine-level
  diagnostics name the bytes: CRS-942120 matched `<<` in `%PDF-1.7…<</Length 3
  0 R/Filter/FlateDeco`, CRS-942440 matched a NUL in `����\0\x10JFIF`,
  CRS-942200 matched a whole CSV row. Those byte sequences are unavoidable in
  binary content, not a coincidence — the surface was defined wrong, and it was
  never only the three rules first reported.

  No engine this rule set targets lets a file's bytes reach an `ARGS`-family
  variable. ModSecurity v2 sorts parts on whether `filename=` is present and
  `multipart_get_arguments()` has no file branch at all; Coraza sends file
  parts to a temp file or `io.Discard`; v3 does route them away too, and its
  additional raw `REQUEST_BODY` is the long-open defect ModSecurity#2146,
  reported against exactly this symptom. CRS asserts it in its own corpus:
  `942540.yaml` test 6 uploads a `text/markdown` part reading `my name is
  'foo'; and I work on CRS.` and requires 942540 **not** to fire — which also
  rules out the tempting half-measure of still scanning "text-like" uploads by
  Content-Type, since the file CRS insists must go unscanned is text.

  The split follows the origin's own parse — `filename=` is what puts a part in
  PHP's `$_FILES` instead of `$_POST`, and Rails, Django, multer and Spring key
  off it too — so a payload moved into a file part is one the application will
  never evaluate as a parameter. What it becomes instead is a stored file, and
  that is the `FILES` rules' job; they are untouched. A part whose
  `Content-Disposition` is too malformed to yield a filename is not treated as
  a file and keeps its payload on the surface.

  go-ftw, CRS v4.25.0, 4674 tests: log mode unchanged at 2779/3742/4222 with
  an **empty set difference** in the failing test ids at every paranoia level —
  removing an entire detection surface cost nothing on the corpus it was
  supposed to serve. Cloud mode moves 6 tests, each accounted for: PL2/PL4 gain
  920121-5, 933110-29 and 942540-6, all three CRS negative tests that upload
  attack-looking content and assert no rule fires; PL1 loses 933111-1/-2/-3,
  which is not lost detection — 933111 is a PL3 rule that cannot fire at PL1,
  those requests were being 403'd by the false positive itself, and cloud mode
  cannot tell one blocker from another. They pass at cloud PL2, cloud PL4 and
  log PL4, where 933111 is in scope and catches them through `FILES` as
  upstream does.

  Benign regression, enforcing, all three paranoia levels: pdf, jpg, xlsx, csv,
  a CJK filename, multi-file plus text fields, an empty file input and the CRS
  markdown case all answer 200 with no rule matched. Twelve upload attacks —
  php/jsp webshell names, `.htaccess`, traversal, double extension, SQLi and
  XSS in the filename, webshells in ordinary fields, a bogus boundary — all
  still 403. `php-webshell-name` used to match 933100/933110/933130/933160 and
  now matches only **933110**, the one rule upstream reads `FILES` for: the
  reason it blocks changed from coincidence to the upstream semantics.

### Security

- **The RUSTSEC-2023-0071 exemption is now argued against jsonwebtoken 11.0.0
  source, line by line.** It is the only entry in `deny.toml` whose case is
  "compiled but unreachable" rather than "not in the graph", so the rsa Marvin
  timing sidechannel — which has no fixed release upstream — rests entirely on
  waf-api never reaching an RSA private-key operation. That claim had only been
  checked against 10.4.0. Re-checked against 11.0.0: `from_secret` hardcodes
  `AlgorithmFamily::Hmac` behind a private field on both the encoding and
  decoding side, `decode()` rejects a mismatched `alg` header before the
  verifier factory is invoked, and `Validation::default()` is still exactly
  `[HS256]`. 11.0 is strictly tighter than 10.4: the four algorithm checks used
  to sit behind `validate_signature`, which `insecure_disable_signature_
  validation()` could switch off; that field and method are gone and the checks
  are unconditional.

  Recorded alongside it: `jws::decode` does *not* pre-check the allow-list
  before constructing a verifier, so switching to it would put attacker-chosen
  `alg` in front of the RSA verifier. Nothing in this repo uses it, and the
  exemption's reasoning now says so explicitly.

### Changed

- **jsonwebtoken 10 → 11.** `Validation` is built with struct-update syntax
  instead of field reassignment; the lint only started firing because the
  private `validate_signature` field that suppressed it was removed.
- **wasmtime 44 → 47.** No API used by `plugins/manager.rs` changed signature.
  47 enables the GC and exception-handling proposals by default, which would
  widen the bytecode a plugin may contain, but `config.rs:2519-2520` gates both
  on the `gc` Cargo feature and this build sets `default-features = false`, so
  the accepted set is unchanged. The four WASI advisories fixed in 45/46 do not
  apply — `wasmtime-wasi` is not in the tree.

### Added

- **A real multipart/form-data part parser, exposing `FILES`, `FILES_NAMES`
  and `MULTIPART_PART_HEADERS`.** Nine CRS rules that had been refused at load
  time now compile and enforce: 920120, 920121, 922120, 922130, 932180,
  933110, 933111, 933220, 944140. The two `[unsupported-field]` startup
  warnings for `unmapped_files` (5 rules) and
  `unmapped_multipart_part_headers` (2 rules) are gone. Enforced rules:
  **276 → 285** (226 request-phase, 59 response-phase).

  go-ftw v1.3.0 against CRS v4.25.0, log mode, 4674 tests, zero exclusions:
  **2744 → 2779 / 3701 → 3742 / 4176 → 4222** at PL1 / PL2 / PL4
  (89.35% → **90.33%**). Over-blocks unchanged at all three levels (26/32/34),
  verified as a per-test-id set difference rather than a count.

  The gain is +46, not the +100 the previous round predicted. That estimate
  counted each rule's whole ftw case list; in fact 57 of those cases exercise
  the `REQUEST_HEADERS:X-Filename` branch of the same rules — an upload
  filename passed as a custom header by Nginx/IIS upload modules — which needs
  a general `REQUEST_HEADERS:<name>` accessor, not a multipart parser. Of the
  cases that do go through a multipart upload, 38 of 38 now pass. 922110 (17
  cases) and 922100 (2) remain out of reach: both read `TX:` collections
  populated by another rule's `setvar`, which this engine has no store for.

  The parser is a new attack surface and is bounded accordingly:
  `MAX_BOUNDARY_LEN` 70 (RFC 2046 §5.1.1), `MAX_PARTS` 256 (each part is
  scanned like an ARGS member, so it matches `MAX_FORM_ARGS`),
  `MAX_PART_HEADER_BYTES` 8 KiB and `MAX_PART_HEADER_LINES` 32. Parts borrow
  from the body window rather than copying — which makes this cheaper than
  what it replaces, since `RequestView::new` used to run
  `String::from_utf8_lossy` over every body including binary uploads.
  "Not multipart" and "malformed multipart" are kept distinct, because
  detecting the malformed case is what rules like 920120 exist for.

### Fixed

- **A declared multipart boundary that the body never uses no longer hides the
  body from every body rule.** `multipart_payloads` returned an empty string
  for that combination, so setting a bogus `boundary=` on any request made its
  entire body invisible to inspection. A parse that yields no part now falls
  back to the whole body.

### Security

- **Three advisory exemptions retired instead of renewed.** A
  semver-compatible `cargo update` fixes RUSTSEC-2026-0190 (anyhow 1.0.104) and
  RUSTSEC-2026-0097 (rand 0.8.7), and drops RUSTSEC-2026-0173 outright: getset
  0.1.7 no longer pulls `proc-macro-error2` under the
  `pingora-cache → cf-rustracing-jaeger → local-ip-address → neli` chain, so
  the crate leaves the dependency graph. cargo-deny 0.20.2 — the version
  `cargo-deny-action@v2` actually pins, not the weaker 0.19.x a local
  `cargo install` leaves behind — reported all three as
  `advisory-not-detected` before they were deleted. Four remain, every one of
  them upstream-unfixable and argued by reachability.

- **`deny.toml` is now the single source of truth for advisory exemptions.** It
  and `.cargo/audit.toml` had drifted apart, and nothing would have reported
  it: cargo-deny fails on `unsound = "workspace"` while cargo-audit's
  `severity_threshold` + `[output] deny` never consider unsound at all, so an
  unsound-only exemption had to exist in one file and was invisible to the
  other. cargo-audit cannot read `deny.toml` and has no include mechanism, so
  the duplication is forced by the tooling; `.cargo/audit.toml` is now a bare
  ID mirror pointing back, and the `ignore-expiry` job fails the build if the
  two sets diverge.

### Changed

- **Four low-risk dependency majors:** tower-http 0.7, base64 0.23, wasmtime 44
  (fixes GHSA-p8xm-42r7-89xg, a panic when allocating a table larger than the
  host address space; the two WASI advisories in that release do not apply —
  `wasmtime-wasi` is not in the tree) and x509-parser 0.18.

  x509-parser 0.18 adds `GeneralName::Invalid` so a malformed SAN entry no
  longer aborts parsing. In `node_id_from_cert_der()` that turns a
  fail-closed into a fail-open: a leaf whose SAN holds one bad entry used to be
  rejected outright, and now the bad entry is skipped and a later well-formed
  DNS SAN still yields a node id. The `if let GeneralName::DNSName(..)` match
  compiles unchanged, so neither the compiler nor any test can catch it — it is
  recorded in `Cargo.toml` next to the version. It is bounded by rustls having
  already path-validated the leaf against our own single-level cluster CA,
  which only ever mints certificates through `NodeCertificate::generate`.

### Fixed

- **The CrowdSec bouncer no longer starts fail-open when LAPI is unreachable.**
  The decision cache is in-memory and starts empty on every process start, and
  `init_crowdsec` handed the first pull to `tokio::spawn` and returned. When
  that pull failed — container start order, a network blip, CrowdSec not up yet
  — the only trace was a `warn!`, the cache stayed empty, and `CrowdSecChecker`
  answered `None` for *every* IP: all previously banned clients allowed
  through, for as long as LAPI stayed down.

  Decisions are now mirrored into `crowdsec_decisions` (created by migration
  `0006`, written by nothing until now) and the still-valid rows are restored
  **before `init_crowdsec` returns**, i.e. before the proxy binds its
  listeners — restoring from the spawned task would leave the same race.
  Verified end to end against a real Postgres and a killed LAPI: same process,
  same database, `persist_decisions = true` answers **403 CrowdSec Ban**,
  `false` answers **200 from the origin**.

  A restored decision cannot resurrect a ban lifted while the process was
  down. Deletions in the LAPI stream are removed from the mirror by
  `(scope, value)` — the key the cache itself removes on — and every successful
  *full* pull replaces the mirror inside one transaction and evicts every
  restored cache entry the pull did not confirm.

  Also fixed in the same path: after a failed startup pull the sync loop fell
  through to *incremental* pulls, so the first success carried only the deltas
  of the last few seconds and established an incomplete baseline as if it were
  complete. Every pull is now retried as a full pull until one succeeds. A
  failed pull with an empty cache is logged at `error!` naming the fail-open
  consequence, rather than at `warn!` alongside routine polling noise.

  `crowdsec.persist_decisions` (default on) turns the mirror off for read-only
  databases or when banned client IPs must not be stored;
  `storage.crowdsec_decision_retention_days` already bounds retention.

### Added

- **Negated CRS rule heads are converted instead of dropped.**
  `modsec2yaml.py` matched `^(@\w+)` at the head of a `SecRule`, so the
  fourteen upstream rules whose head is `!@rx` / `!@within` / `!@eq` never
  reached the engine — even though `Condition.negate` had always been able to
  evaluate them, and even though one of them (CRS-954130) had previously been
  emitted as `operator: regex, value: '!@rx ^404$'`: a pattern matching that
  literal text, which could never fire. The `!` is now parsed as part of the
  operator and emitted as `negate: true`.

  Negation is only emitted for variables this engine reproduces byte for byte.
  Inverting an operator inverts the safety of every surface approximation the
  converter is otherwise allowed to make: CRS-920100 asserts that the whole
  request line is well formed, the nearest engine field (`path_raw`) holds no
  method and no protocol, so the anchored pattern never matches and the negated
  rule would have fired on *every request*. Twelve of the fourteen are
  therefore refused by name — visible in the startup WARN rather than silently
  gone — and two are shipped: **CRS-920470** (illegal `Content-Type` header)
  and **CRS-954130** (IIS information leakage, `RESPONSE_STATUS !@rx ^404$`
  chained to an ASP.NET stack trace). Enforced rules: **274 → 276** (217
  request-phase, 59 response-phase).

  go-ftw v1.3.0 against CRS v4.25.0: log mode **2739 → 2743 / 3696 → 3700 /
  4171 → 4175** at PL1 / PL2 / PL4 (89.24% → 89.32%), cloud mode **3184 → 3188
  / 3749 → 3753 / 3993 → 3997**. No test regressed in either mode; the two
  cloud-mode over-block entries that appear at PL2/PL4 are 403 before and after
  the change, by a different rule, and only moved bucket because the rule they
  name now exists.

- **The CRS response rules actually run.** `RESPONSE_BODY` and
  `RESPONSE_STATUS` are engine fields, `OWASPCheck` implements `ResponseCheck`,
  and `main.rs` registers it on the response pipeline — the three things that
  were missing between a response-inspection channel that existed and 58 CRS
  rules that had nothing to look at. Enforced rules: **216 → 274** (216
  request-phase, unchanged; 58 response-phase, new).

  Scored the way upstream scores it, which is *not* the way the request phase
  is scored. CRS 950–956 only ever `setvar:tx.outbound_anomaly_score_plN`; the
  single rule that acts is `959100`, against
  `tx.outbound_anomaly_score_threshold` = **4**, not the inbound 5. So the
  response phase gets its own accumulator and its own threshold
  (`owasp.outbound_anomaly_score_threshold`). Reusing the request-phase logic
  would have made every 95x rule its own verdict — considerably more aggressive
  than upstream, on the phase where a false positive breaks a page the origin
  considers correct.

  The verdict line is logged as `[id "959100"]`
  `Outbound Anomaly Score Exceeded (Total Score: N)`, upstream's wording, which
  is what the CRS corpus asserts on.

  **Enforcement stays opt-in.** The default is observe: log the finding, deliver
  the response. `PRXWAF_RESPONSE_INSPECT_MODE=enforce` withholds the bytes and
  aborts the stream instead (it cannot answer 403 reliably — see
  `crates/gateway/src/response.rs`).

- **Rule-hit audit log (`[audit_log]`, off by default).** `security_events`
  records the verdict — one row, one rule, the heaviest contributor. Since
  anomaly scoring landed, a request can match three rules and still be allowed,
  and nothing recorded it. The audit log writes one line per matched CRS rule
  plus one for the anomaly-score verdict, in ModSecurity's bracketed
  `[id "942100"] [msg "..."] [severity "..."] [score "..."]` error-log shape, so
  a threshold or a paranoia level can be tuned from evidence.

  Enabling it opens a file, so it is opt-in. Writes go through a bounded
  channel to a single background task — the request path never waits on the
  disk, and a flood drops records (counted, logged) rather than applying
  back-pressure to traffic. Only request *metadata* is recorded (client IP,
  host, method, URI path — the set `attack_logs` already stores); the query
  string is opt-in via `include_query` and the matched data is never written.
  Every attacker-controlled value is sanitised before it reaches a line, so a
  crafted URI cannot forge a log line or a rule id. `max_size_mb` /
  `keep_rotations` bound the disk cost and the lifetime of that metadata.

- **`audit_log.marker_header`** echoes a chosen request header to the log and
  suppresses that request's own rule lines — the same contract as upstream CRS's
  test-marker rule `999999` with `ctl:ruleRemoveById=1-999999`. Setting it to
  `X-CRS-Test` is what lets `go-ftw` run against prx-waf in **log mode**.

- **`[[hosts]] log_only_mode`** in the config file. Detect but do not enforce
  (`SecRuleEngine DetectionOnly`). The flag already existed on API-created
  hosts; it was unreachable from a config file.

### Fixed

- **`crs_id` was silently discarded.** Every generated file in
  `rules/owasp-crs/` carries `crs_id: 942100`, and the CRS rule struct had no
  such field, so serde dropped all of it — leaving the engine unable to name a
  rule the way every other CRS tool does. It is now parsed (and recovered from
  the `CRS-` prefix for files that predate the key).

### Changed

- **Enforceable CRS rules: 274 of 284** (9 rejected at load and named
  individually in the startup `WARN`, plus one field/operator mismatch). Was
  216 of 328 while the response rules were rejected as unevaluable, and 215
  before per-parameter `ARGS` — evaluating `ARGS` per parameter made
  `CRS-942130`'s chained `TX:1 @streq %{TX.2}` mean what upstream means (the
  equality is only a tautology when the head sees a whole query string, where
  the `name=value` separator forms it by itself), so that rule is enforced
  instead of refused. The declared count fell from 328 to 284 because an
  earlier converter generation shipped the 950/951/955 sets **twice**
  (`CRS-95xxxx` and `CRS-RESP-95xxxx`); the duplicates were dropped, so no
  response rule can contribute its severity to the outbound score twice.
  `RESPONSE-953/954/956` are now generated by `modsec2yaml.py` like the rest,
  which adds `953101`. `954130` is not converted: its `!@rx` head is a gap in
  the converter, which now says so on stderr instead of dropping it silently
  (the previous generation emitted it with `!@rx ^404$` as the *regex*, a rule
  that could never match). The counts are asserted in
  `waf-engine::checks::owasp::tests::shipped_crs_inventory_is_fully_accounted_for`,
  which is the number to quote; the figures in the released sections below
  are the state as of those releases.

- **The CRS regression harness (`tests/ftw/`) runs in either mode.**
  `MODE=log` (new default) runs the corpus as written with the WAF in
  DetectionOnly and takes its verdicts from rule ids in the audit log — the
  posture ModSecurity v2 + CRS and Coraza are measured in. `MODE=cloud` keeps
  the previous status-code behaviour. Measured at `c3eb2dd`, CRS v4.25.0,
  4674 tests: log mode **57.15% / 77.41% / 87.57%** at PL1/PL2/PL4, cloud mode
  68.12% / 80.21% / 85.43%. `baseline.json` is keyed by mode, and CI runs both.

  With the response phase wired: log mode **58.60% / 79.08% / 89.24%**
  (+68 / +78 / +78 tests, all of them response-phase, zero tests lost). Cloud
  mode is unchanged at 68.12% / 80.21% / 85.43% — by construction, since the
  default observe posture never changes a status code and cloud mode reads
  nothing else. `PRXWAF_RESPONSE_INSPECT_MODE=enforce` takes cloud PL4 to
  86.01% (+27, zero lost), which is a note in `baseline.json` and not the gate.

- **`tests/ftw/classify.py` no longer files response-phase failures under
  `not-implemented`.** Its reason — "the engine never feeds it a response body"
  — has stopped being true, and a bucket that absorbs every response failure
  would hide the regressions the harness exists to catch. They are now counted
  as ordinary missed detections / over-blocks / paranoia-scope exclusions.

---

## [0.2.31] — 2026-07-25

This release finishes the retention rollout (all nine accumulating tables
now covered), closes further CRS/regex decoding gaps, rewrites Lane 1's
structural shell-injection judgment (false positives on ordinary traffic
drop sharply), and fixes a licensing gap. It does **not** contain the
cluster or notification changes below — those already shipped in 0.2.29
and 0.2.30; see those sections if you are jumping straight to 0.2.31 from
an older release.

### Security

- **Regex-based CRS rules bypassed via encoding.** 308 of 352 shipped CRS
  operators are regex, and regex was matched against the raw, undecoded
  request while only `@pm`/SQLi/XSS operators saw decoded input.
  `${jndi:` written as `%24%7Bjndi%3A`, a double-encoded payload, and an
  encoded `php://` wrapper all passed the entire regex ruleset before this
  fix; confirmed 200 → 403 against a running proxy for all three. Decoding
  is now chosen per request surface to match how the origin parses it —
  path, query, body and cookies decode; headers, User-Agent and Referer
  intentionally do not (decoding those introduces its own false
  positives, e.g. a Referer carrying a literal `%5B0%5D`).
- **Chained CRS rules only evaluated their first condition.** 18 shipped
  rules are chains upstream (a match followed by further conditions on
  the same value or a capture group); the converter kept only the head,
  so every one was looser than intended — `CRS-944110` reduced to "any
  log line mentioning the Java runtime", `CRS-931130` to "any parameter
  holding `scheme://`" (i.e. any OAuth `redirect_uri`). Chains are now
  evaluated in full; a condition the engine cannot express rejects the
  whole rule by name instead of running a weakened head.
- **CRS transformation (`t:`) directives were parsed and discarded.**
  Rules were evaluated against an approximated surface instead of the
  form they actually target, causing both false negatives (`t:lowercase`
  never applied, so a real `InvokerTransformer` went undetected on 46
  rules while its lowercase spelling did not) and false positives
  (`CRS-920230`, which expects a double-decoded value, instead fired on
  plain `q=100%25`). Rules now apply their declared transformation chain,
  in order, before matching; an unsupported transformation is rejected by
  name at load time rather than silently approximated.
- **Shell-injection detection missed common obfuscation.** Lane 1 (the
  regex/structural checkers) matched injected command chains as literal
  text, so brace expansion (`cat /etc/{passwd,shadow}`) and ANSI-C
  quoting (`$'\x63\x61\x74'`, `${!x}`) were invisible to all three
  detection layers. These are now expanded/decoded the way a shell would
  before matching (brace expansion bounded to 16 results, compared
  against the same sensitive-path list as before — the match surface does
  not widen). A new structural rule also catches bare command-separator
  chains (`;`, `&&`, `|` followed by a lowercase executor with arguments)
  that keyword lists missed; a single match of this rule alone cannot
  trigger a block (weighted at exactly half of the block threshold).

### Changed (breaking / behavior)

- **`LICENSE` renamed to `LICENSE-APACHE`; `LICENSE-MIT` added.** The
  crate has advertised `MIT OR Apache-2.0` since the first release but
  the repository only ever shipped the Apache text under a bare
  `LICENSE`. Any tooling or automation that reads the license by the
  literal path `LICENSE` will break — update references to
  `LICENSE-APACHE` (or `LICENSE-MIT`, now present for the first time).
- **Lane 1 structural checkers rewritten to judge shape, not vocabulary
  — false-positive rate on ordinary traffic drops sharply.** A live-proxy
  probe of 60 ordinary business requests found 35 answered with 403
  before this release: `TRAV-007` blocked any absolute path containing a
  common directory name (so a site serving `/home` or
  `/dev/api/v1/status` blocked its own routes), and `RCE-001` treated any
  separator next to a case-insensitive word from its list as command
  injection — flagging `name | id | email` field lists, markdown inline
  code, `$(document).ready()`, book titles containing "JavaScript", and
  ordinary curl examples in documentation. The same 60-request probe now
  returns 1 false positive. Detection did not get weaker: `?id=1; DROP
  TABLE users--`, previously missed entirely, is now caught, and a
  50-probe attack corpus has zero misses. **If anything downstream was
  written to tolerate or work around the old over-blocking behavior of
  Lane 1, that workaround is no longer needed and that traffic now passes
  through as normal.**
- **Retention pruning now covers all nine accumulating tables** (up from
  five as of 0.2.30): `crowdsec_decisions`, `refresh_tokens`,
  `notification_log` and `request_stats` are newly covered. Each keys on
  the column that reflects when the row actually stopped mattering
  (`expires_at` for decisions/tokens, `period_start` for stats); a
  revoked refresh token is deleted immediately regardless of its window,
  and a decision with no known expiry is left untouched rather than
  guessed at. As with the tables added in earlier releases, defaults are
  configurable under `[storage]` and `0` retains a table's history
  indefinitely.
- CRS rules now carry their declared surface's transformation and
  decoding behavior; the total number of rules the engine can enforce is
  unchanged by this release (215 of 328 as of 0.2.31, see 0.2.30 — it is
  216 since the per-parameter `ARGS` change, recorded under Unreleased),
  but which specific traffic those rules match against has changed per
  the Security entries above — expect some previously-passing encoded or
  obfuscated payloads to now be caught, and some previously-blocked
  plain-text lookalikes to now pass.

### Fixed

- CI's database-dependent `waf-storage` test suites (retention,
  observation round-trip, INET address handling) are now actually
  executed against a real Postgres instance in CI. They previously
  existed only as `#[ignore]`d tests that no CI job invoked — including
  the retention logic shipped across 0.2.29–0.2.31, which had never run
  anywhere but a developer's machine before this fix.

### Performance

- Encoded-traffic detection got cheaper after the transformation-chain
  fix above, since a request is now matched against exactly one derived
  form instead of approximated across three: five-layer-encoded input
  drops from 3.27ms to 0.37ms. Plain-text requests cost about 11% more,
  reflecting the lowercasing/command-line-folding work that was
  previously being skipped rather than performed.
- The brace-expansion/quoting decode step for shell-injection detection
  is a word-at-a-time scan (a naive byte-by-byte scan cost 125µs on a
  2 KB query, judged too expensive); plain-text cost from this change was
  not separately measured but is reported as not measurable in the
  20-benign-probe verification run.

---

## [0.2.30] — 2026-07-25

### Security

- **Cluster election forgery.** Any node holding a valid cluster
  certificate could broadcast a fabricated, unsigned election result
  (`term: u64::MAX`, itself as winner, no real votes) and be accepted as
  the cluster main — whatever it then pushed (rules, configuration)
  passed the existing "is this the main" gate, letting one compromised
  worker rewrite the WAF policy of the entire cluster. A result is now
  accepted only if the receiving node itself voted for the winner in
  that exact term, the winner is a declared member, and the provable
  votes reach a real majority; an unverifiable-but-plausible claim can
  make an incumbent main step down without adopting the claimant's term
  (a re-join loop then recovers the legitimate main), but can never grant
  authority outright. Terms can no longer be pinned at `u64::MAX`
  (advances are capped at 1024 per message), non-main nodes can no
  longer answer join requests with a CA key, and node certificates now
  declare key usage and EKU. **Breaking:** join tokens now carry a format
  version, and tokens minted before this release (v1) are rejected
  outright with "unsupported join token version" — **re-issue join
  tokens for any node you plan to add to a cluster after upgrading.**
  New tokens also carry a per-token nonce with server-side replay
  tracking and can be bound to a specific node id. A minority-split
  forgery against nodes that genuinely voted for the attacker is still
  possible; closing that needs signed quorum certificates and is not
  done in this release.
- **CRS `Field::All` header over-matching.** 170 CRS rules were scoped to
  scan every request header (`Field::All`) because the rule converter
  fell back to that whenever it could not map an upstream variable, even
  though only 22 of those rules actually target `REQUEST_HEADERS`. A
  live-proxy probe found 9 of 11 ordinary requests blocked at paranoia
  level 1 as a result — `CRS-941130` fires on the word "xhtml", which
  every browser sends via `Accept: application/xhtml+xml`; `CRS-933150`
  fires on the PHP function name `urlencode`, which every form POST
  sends via `Content-Type: application/x-www-form-urlencoded`. A browser
  could not load a page through this WAF with `owasp_set` enabled. Rules
  are now scoped per-rule against upstream CRS v4.25.0 (no rule gained a
  surface it did not already have); 8 rules whose upstream variable the
  engine cannot reach at all (upload filenames, multipart part headers, a
  header-count test, two chained capture comparisons) are now rejected by
  name instead of scanning everything, and the converter no longer falls
  back to `Field::All` for an unmapped variable. Verified against a
  running proxy: false positives 9 → 0, all 13 attack probes still
  blocked. **Enforceable CRS rules move from 224 to 215 of 328** as a
  result of this fix (113 rules were from then on explicitly rejected at
  load and named individually in a startup `WARN`, versus the previous
  silent mismatch). Both figures are the state as of 0.2.30; the current
  count is under Unreleased.

### Changed (breaking / behavior)

- **Retention pruning extended from one table to five.** Added
  `security_events`, `attack_logs`, `audit_log`, and `crowdsec_events` —
  none of which previously had any pruning caller, so a default
  deployment retained every client IP address indefinitely. Default
  windows: 90 days for the attack-telemetry pair (kept in sync, since
  they're two views of the same incident), 365 days for the audit trail,
  30 days for the CrowdSec echo (its authoritative copy lives in the
  LAPI). Configurable under `[storage]`; deletes run in bounded batches
  against the `created_at` index so a large existing backlog does not
  hold the database for minutes on first run. Four more tables were
  covered in 0.2.31 (see that section) and one more (`semantic_observations`)
  already had its own pruner as of 0.2.29.

---

## [0.2.29] — 2026-07-25

### Added

- Tag-triggered release pipeline: builds the Admin UI, gates on
  fmt/clippy/test, cross-builds for x86_64 and aarch64, and publishes
  signed release tarballs with a CycloneDX SBOM and SLSA build
  provenance (cosign keyless signing via GitHub OIDC — no long-lived
  signing key is stored in the repository).
- `SECURITY.md` disclosure channel and response timeline (previously the
  project had none), plus OpenSSF Scorecard and Dependabot workflows.
- `CHANGELOG.md` entries reconstructed for 0.2.1 through 0.2.28; every
  prior release had been folded into a single "Unreleased" section with
  no per-version notes for the new release pipeline to extract from.

### Security

- **Three request-parsing bypasses of the detection pipeline:**
  - Repeated headers were flattened with last-value-wins, so only the
    final value of a duplicated header name reached the detectors.
    Header values are now folded the way the origin reassembles them,
    bounded at 64 values and 32 KiB per name; a request that exceeds
    that bound, or carries a duplicate `Host` header, is now refused
    rather than silently truncated. `X-Forwarded-For` is now read across
    every occurrence of the header instead of only the last one.
  - A payload split across two `Cookie` header lines was scanned as if
    only the second line existed, while the origin reassembles both per
    RFC 6265.
  - URL whitelist matching decoded the path once and never normalized
    dot segments, so `/static/..%2f..%2f..%2fetc/passwd` matched a
    `/static` whitelist prefix and skipped every detection phase. Paths
    are now decoded to a fixed point and normalized per RFC 3986; a path
    whose structure changes under decoding no longer qualifies as
    whitelist-eligible at all. **Breaking:** whitelisting a URL no longer
    skips CrowdSec, the community blocklist, GeoIP, or rate limiting —
    only WAF rule matching is skipped for a whitelisted path. Previously
    all four checks were bypassed, which made any whitelisted prefix a
    free denial-of-service channel; deployments that whitelisted a path
    expecting it to also skip rate limiting will now see that path rate
    limited.
- **Body inspection changed from a partial preview to full windowed
  inspection.** Bodies were previously inspected for their first 64 KiB
  only, with the remainder forwarded unread — 64 KiB of filler could hide
  an attack payload placed after it. Bodies are now inspected in
  overlapping windows across their full length, with bytes withheld from
  the origin until their window is confirmed clean. **Breaking:** by
  default, a body larger than 10 MiB is now rejected with `413` rather
  than let through uninspected; configurable via
  `PRXWAF_BODY_INSPECT_MAX_BYTES` (byte ceiling, `0` = unlimited) and
  `PRXWAF_BODY_INSPECT_OVERFLOW` (`reject`, the default, or `log`).
  **Deployments that accept uploads larger than 10 MiB must review this
  setting before upgrading**, or those uploads will start being
  rejected.
- Lane 2 (the semantic engine) could be switched off by an attacker via
  two counters under their control: a degraded request zeroed its whole
  verdict instead of abstaining only on the unchecked part, and token
  normalization split on whitespace before truncating to 64 bytes — which
  does nothing for headers, query strings or cookies (no whitespace), so
  the entire value was one token and only its first 64 bytes were ever
  seen. Header-scope views now use an 8 KiB per-token / 32 KiB per-view
  ceiling; body scope keeps its 64-byte cap. A degraded request now
  abstains on the unchecked part rather than discarding signals Lane 1
  already observed.
- **Notification channel credentials were stored and served in
  plaintext.** SMTP passwords, webhook secrets and Telegram bot tokens
  were stored as plaintext in `config_json`, and `list_notifications`
  returned the column verbatim to any authenticated user. A Telegram
  transport failure was worse than the column itself: the rendered
  request URL (containing `bot<TOKEN>`) was logged to `notification_log`
  and shown in the Admin UI. Credentials are now encrypted at rest with
  the same master-key path CrowdSec uses; API responses carry a
  `password_set` boolean instead of the value, and transport failures
  report a category only. Existing plaintext rows are upgraded
  transparently on next save. **Breaking:** both notification routes
  move from the `readonly` role group to `admin` — a `user`-role token
  that previously had read access to notification configuration now
  gets `403`.
- `waf-api` error handlers in the tunnels, CrowdSec, security, and
  notifications routes previously returned raw `e.to_string()` values,
  which for SQL errors exposed table/column/constraint names and for
  CrowdSec exposed the internal LAPI address. These now go through
  `ApiError`; input-validation error text is unaffected.
- Of 328 shipped CRS (OWASP Core Rule Set) rules, only 248 could ever
  match — rules naming a field with no accessor, or using an unsupported
  operator, compiled successfully and were counted as active but every
  match arm tested them with `is_some_and`, so they were permanently
  false and mostly logged nothing. Unsupported fields/operators are now
  rejected explicitly at load with a startup warning naming the rule and
  the reason; three new operators (`pm_from_file`, `contains_any`,
  `equals`) and five new fields were also implemented, taking active
  rules to 279 (re-scoped down in later releases as further gaps were
  found — see 0.2.30 and 0.2.31 for the current count).
- 54 `RESPONSE-95x` CRS rules across six rule files, plus `CRS-950100`,
  were tagged with the wrong field (`field: body` / `field: all`) so
  patterns meant to catch error text leaking out of an origin server
  instead ran against incoming request data — a request body starting
  with a shebang, the text "we call SQLBindCol here", or posting
  `<title>Tiny File Manager</title>` were all blocked at paranoia level
  1, and any request whose body was 500–599 bytes was blocked outright
  by `CRS-950100`. These 55 rules are now correctly scoped to
  `response_body`/`response_status`, which the engine does not yet
  evaluate — they are rejected at load with a startup warning rather
  than misfiring. Active CRS rules go from 279 to 224 (further re-scoped
  in 0.2.30 — see that section for the number that ships). The root
  cause was in the rule converter, which mapped any unrecognized
  ModSecurity variable to the widest possible scan; the missing
  variables are mapped explicitly now.
- The startup log claiming Lane 2 enforcement "would be treated as
  log_only" was stale — it no longer reflected the enforce-block code
  path that had already landed, so an operator turning enforcement on
  could be told they were still in shadow mode while requests could
  already be answered with `403`. Startup now reports the resolved
  per-family mode, the canary and circuit-breaker gates, and a verdict
  line stating whether the process can block and what is preventing it.
  Semantic observations gained a retention pruner (default 30 days,
  configurable, `0` retains indefinitely) — the table previously had no
  cleanup caller and grew without bound.

### Fixed

- The build-status badge in `README.md` was a static "build passing"
  image that stayed green through 40 consecutive failing CI runs. It now
  points at the real GitHub Actions workflow status, plus a badge for
  the new security-audit workflow.

---

## [0.2.28] — 2026-07-25

### Fixed

- Fixed a clean-checkout build failure in `waf-api`: the embedded admin-UI
  asset directory was entirely excluded by `.gitignore`, so a fresh clone
  failed to compile before the frontend was built. CI now builds the
  frontend before `cargo build`, so release binaries embed the real Admin UI
  instead of a placeholder.

---

## [0.2.27] — 2026-07-25

### Fixed

- Fixed a clippy lint failure (`question_mark`) introduced by a newer Rust
  toolchain that could block CI's lint gate from ever reaching the
  test/build/db-parity jobs. No runtime behavior change.

---

## [0.2.26] — 2026-07-24

### Security

- Closed false-negative gaps in the structural SSTI and LDAP-injection
  detectors, and a reflected-XSS gap involving window-scoped event-handler
  payloads reparsed inside an HTML frameset.
- Request bodies encoded as UTF-16 with a byte-order mark are now
  transcoded to UTF-8 before inspection — previously such bodies (including
  XXE payloads) could bypass detection entirely.

---

## [0.2.25] — 2026-07-24

### Added

- A read-only Admin UI panel for Lane 2 semantic-detection telemetry
  (shadow-mode observations), so operators can review what the semantic
  engine would have detected or blocked before switching an attack family
  from shadow to enforce.

---

## [0.2.24] — 2026-07-24

### Changed

- Internal quality hardening for the Lane 2 semantic engine: fixed edge
  cases in the confidence-scoring boundary math and added a large
  blind-negative regression corpus and table-driven detector tests. No
  detection behavior change for previously-passing traffic.

---

## [0.2.23] — 2026-07-24

### Security

- Closed detection gaps (false negatives) in the structural deserialization,
  XPath-injection, and LDAP-injection detectors, and widened the SQLi
  information-disclosure rule to recognize probes against any database
  catalog view, not just `information_schema`.
- base64-wrapped deserialization and XXE payloads were previously held back
  from detection by an over-cautious confidence gate; they now surface
  correctly.

### Fixed

- Reduced false positives in the same batch of deserialization,
  XPath-injection, and LDAP-injection detectors.

---

## [0.2.22] — 2026-07-24

### Added

- A new shadow-only detector for HTTP request-smuggling patterns
  (conflicting/ambiguous `Content-Length` / `Transfer-Encoding` framing),
  evaluated at the gateway header phase as part of the Lane 2 semantic
  engine.

---

## [0.2.21] — 2026-07-24

### Added

- A new opt-in structural detector for unsafe deserialization payloads
  (e.g. Java/PHP/Python serialized-object injection), part of the Lane 2
  semantic engine. Shadow-only and off by default, like the other Lane 2
  detectors.

---

## [0.2.20] — 2026-07-24

### Added

- A new opt-in structural detector for XPath injection, part of the Lane 2
  semantic engine.

---

## [0.2.19] — 2026-07-24

### Added

- A new opt-in structural detector for LDAP injection, part of the Lane 2
  semantic engine.

---

## [0.2.18] — 2026-07-24

### Security

- Extended the RCE detector to catch command execution via interpreter
  "exec flags" (e.g. `python -c`, `perl -e`), a pattern it previously
  missed.

### Fixed

- Narrowed two SQLi false-positive sources: legitimate `information_schema`
  queries and hex-literal values were being flagged.
- Per-host defense configuration (which detectors and enforcement modes
  apply to a given host) is now correctly wired through the full runtime
  request path — some code paths previously ignored per-host overrides.

---

## [0.2.17] — 2026-07-24

### Added

- A new opt-in structural detector for Server-Side Template Injection
  (SSTI), part of the Lane 2 semantic engine.

---

## [0.2.16] — 2026-07-24

### Added

- A new opt-in structural detector for NoSQL injection (e.g. MongoDB
  operator injection), part of the Lane 2 semantic engine. Operator-key
  extraction is restricted to an allowlist, and the higher-risk `$expr`
  operator ships disabled by default to limit false positives.

---

## [0.2.15] — 2026-07-24

### Added

- A new opt-in structural detector for XML External Entity (XXE)
  injection, part of the Lane 2 semantic engine.

---

## [0.2.14] — 2026-07-23

### Added

- The Lane 2 semantic engine now parses structured request bodies
  (JSON/XML/GraphQL/form fields) field by field instead of treating the
  body as an opaque blob, improving detection accuracy for attacks
  embedded in structured payloads.

### Security

- Fixed a stack-overflow denial-of-service in GraphQL body parsing,
  triggerable by deeply nested queries; nesting depth is now bounded by an
  accurate lexer-level guard.
- XML numeric character references (e.g. `&#x27;`) in request bodies are
  now decoded before semantic inspection, closing an encoding-based
  evasion gap.

---

## [0.2.13] — 2026-07-23

### Added

- Automatic retention pruning for stored Lane 2 semantic-detection
  observations, preventing unbounded database growth.

---

## [0.2.12] — 2026-07-23

### Added

- A shell-AST (Bash-parser-based) RCE detector that corroborates the
  existing RCE detection signals for higher-confidence blocking decisions.

### Security

- Fixed a stack-overflow denial-of-service in the new shell-AST parser,
  triggerable by deeply nested command substitution in request content;
  parsing is now depth-guarded.

---

## [0.2.11] — 2026-07-23

### Security

- Fixed missed detections (false negatives) in the semantic XSS detector:
  certain event-handler payloads reparsed inside an HTML frameset were not
  caught, and a base64-decode path mishandled the `+` character.

### Fixed

- Fixed a false-positive source in the semantic XSS detector where
  frameset-suffix reparsing could be tricked by HTML comment/RCDATA/RAWTEXT
  wrapping into flagging benign content.

---

## [0.2.10] — 2026-07-23

### Added

- The Lane 2 semantic engine (SQL injection, RCE, path traversal, XSS) can
  now actually block matching requests instead of only logging them.
  Blocking is opt-in: the shipped default configuration remains shadow-only
  (`log_only`). Operators enable blocking globally via
  `content_security.enforcement_mode = "enforce"`, or per attack family via
  the new `enforcement_overrides` setting (e.g. enforce SQL injection only,
  keep the rest in shadow).

### Security

- A block decision backed solely by a "blind"/synthetic detection view
  (no directly observable evidence) is downgraded to a log event, so
  ambiguous provenance can never single-handedly trigger a block.

---

## [0.2.9] — 2026-07-23

### Added

- A second XSS signal source (JavaScript-token analysis) that corroborates
  with the existing DOM-based XSS detector for higher-confidence
  detection. Shadow-only, like the rest of the Lane 2 engine at this
  point.

---

## [0.2.8] — 2026-07-23

### Added

- A DOM-aware (HTML5-parser-based) semantic XSS detector, part of the
  Lane 2 engine. Shadow-only and off by default.

---

## [0.2.7] — 2026-07-23

### Fixed

- Fixed host create/update passing `remote_ip` as plain text instead of
  casting it to the database's `inet` type, which could fail or silently
  mis-store the value.

---

## [0.2.6] — 2026-07-23

### Added

- The Lane 2 SQL-injection detector now also runs a full SQL-parser
  (AST-based) analysis pass for higher-confidence detection, in addition
  to its existing structural checks. Still shadow-only.

---

## [0.2.5] — 2026-07-23

### Added

- Two more opt-in Lane 2 semantic detectors: remote command execution
  (RCE) and path traversal. Same shadow-only, off-by-default posture as
  the SQL-injection detector.

---

## [0.2.4] — 2026-07-22

### Fixed

- Per-host `log_only_mode` (shadow mode) set via the Admin API or config
  was not actually applied to the running host configuration on create,
  update, or startup — it now takes effect immediately.

---

## [0.2.3] — 2026-07-22

### Changed

- The shipped `configs/default.toml` now enables the Lane 2 semantic
  SQL-injection detector by default, in shadow mode (`log_only`) — it
  observes and logs matches but never blocks traffic. A fresh install with
  no config file still ships with it off. Measured zero false positives
  and full detection on the project's internal bypass corpus before this
  default flip.

---

## [0.2.2] — 2026-07-22

### Added

- A new opt-in structural SQL-injection detector, the first real detector
  in a new "Lane 2" semantic content-security engine that sits alongside
  the existing regex-based rules. Disabled by default; when enabled it
  only observes and logs matches — it never blocks.

---

## [0.2.1] — 2026-07-22

A large security-hardening release consolidating a full-codebase audit
(7 crates, ~27K LOC) together with several new features. The headline fix
is the WAF detection pipeline not running at all for GET/bodyless
requests — see the notes below before upgrading, several conditions now
refuse to start the process.

### Security

#### WAF detection engine

- Fixed WAF inspection never running on GET / bodyless requests: the
  per-request context was only ever built in the upstream-selection phase,
  which runs *after* the request-filter phase — so the request filter
  always saw no context and let every request without a body through with
  zero checks (SQL injection, XSS, RCE, path traversal, IP/URL
  blocklists, rate limiting, and GeoIP were all bypassed). Detection now
  runs during the request-filter phase; empty-body POST/PUT requests are
  now inspected too. **This is the most impactful fix in this release.**
- Aligned the HTTP/3 request path with HTTP/1.1: unknown hosts no longer
  pass through unchecked, backend selection now honours per-host routing
  instead of a hardcoded loopback target, and request/response headers are
  no longer silently dropped.
- Header-based attacks were previously invisible to the WAF: a curated set
  of request headers (User-Agent, Referer, X-Forwarded-For, etc.) is now
  scanned for SQL injection/XSS/RCE; directory-traversal detection is
  unified to also cover the request body and cookies with recursive
  decoding.
- The configured CrowdSec AppSec `failure_action` (Block/Log/Allow) is now
  honoured instead of always treating an unavailable AppSec backend as
  allow. Note that the default is still `allow`, and that fallback is
  currently silent — set `failure_action` explicitly if you need to know
  when AppSec protection is unavailable.
- The SQL injection, XSS, RCE, directory-traversal, scanner and bot
  detectors now fail closed instead of open when their pattern set fails
  to compile, as does GeoIP when it cannot resolve a client's country in
  allow-only mode. The OWASP ruleset loader and the sensitive-data
  detector still fail open on a load error.
- URL blocklist entries and the custom-rule `Path` field are now matched
  against the decoded path as well as the raw one, closing a single-encoded
  bypass (e.g. `/%61dmin`). Decoding is applied once, so double-encoded
  paths (`/%2561dmin`) are not yet covered, and custom-rule fields other
  than `Path` are still matched against raw values.
- Custom rules now honour their configured `action` (Allow/Log/Block)
  instead of always blocking on match; custom-rule regexes are precompiled
  once at load time instead of per request.
- Fixed connection-rate-limit counting each request-with-body twice (once
  at the header phase, once at the body phase), which had halved the
  effective rate limit for POST/PUT traffic.
- `X-Forwarded-For` now uses the right-most (server-appended) entry
  instead of the client-controlled left-most one, closing an IP-spoofing
  gap in IP-based rules and rate limiting.
- Non-default ports are now rejected on the bare-host routing fallback,
  closing a host/port routing ambiguity.
- Deprecated the DNS-rebinding-vulnerable bare URL validator as a
  regression-guard only; production SSRF-guarded call sites (webhooks,
  remote rule sources) already use the IP-pinned variant.

#### Admin API

- Added RBAC: write/sensitive Admin API routes are now gated by an
  admin-only check. A logged-in but non-admin user can no longer delete
  hosts, issue cluster join tokens, upload WASM plugins, or change
  CrowdSec configuration.
- Startup now rejects a weak `JWT_SECRET` (empty, shorter than 32
  characters, a known placeholder value, or low entropy).
- Added end-to-end TOTP two-factor authentication (RFC 6238, ±1 time-step
  window, constant-time comparison, replay protection) with a two-step
  self-service enable/verify/disable flow.
- Tightened CORS: an empty `cors_origins` no longer allows any origin.
- The Admin API no longer leaks internal/database error detail to
  clients; details are logged server-side instead.
- Added a global request body size limit and a 16 MiB cap on WASM plugin
  uploads.
- The login/logout/refresh endpoints are now covered by the admin IP
  allowlist (`/health` stays unguarded for liveness probes).
- Tunnel auth tokens are now compared in constant time; the
  `Authorization` header is preferred over the `?token=` query parameter
  for tunnel WebSocket auth (query-parameter auth is now deprecated).

#### Cluster

- Cluster protocol messages are now bound to the authenticated mTLS peer
  certificate, preventing a peer from forging another node's ID in
  heartbeats or election votes.
- The join token is now actually validated on the main node before
  accepting a join request (it was previously never checked in
  production); encrypted CA-key replication is now gated behind an
  explicit opt-in, default off.
- Added a frame-size cap on the cluster transport to prevent an
  out-of-memory DoS from an oversized length-prefixed frame.
- Election quorum now uses a fixed, configured member set instead of the
  live (evictable) peer view, closing a split-brain window during network
  partitions.
- CA-key and encrypted-field-at-rest key derivation moved from unsalted
  single-round SHA-256 to Argon2id with a random per-blob salt (legacy
  blobs remain decryptable for migration).
- Cluster lz4 snapshot decompression is now capped at 256 MiB to prevent
  a decompression-bomb DoS.

#### Storage / community threat intel

- Fixed CrowdSec configuration "upsert" silently inserting a duplicate row
  instead of updating — every CrowdSec configuration change had
  previously been a silent no-op, and reads always returned the oldest
  row.
- Community blocklist integration hardening: initialization now fails
  closed when a configured signing key is invalid; per-detection signal
  reporting moved off unbounded background tasks onto a bounded queue to
  prevent a task-spawn storm under DDoS; community-server HTTP responses
  are now streamed with an 8 MiB cap instead of buffered fully in memory;
  blocklist snapshots are now verified with Ed25519 signatures before use.
- Community delta-sync hardening: delta payloads now use the
  cryptographically verified payload field instead of trusting the
  top-level unsigned JSON, closing a signature-replay/tampering gap; size
  limits were added to the version and signing-key responses.

### Added

- ACME auto-TLS: certificates for configured SSL hosts are now
  automatically issued and renewed, and the ACME HTTP-01 challenge path is
  actually served.
- Self-service TOTP endpoints: `POST /api/account/totp/{setup,verify,disable}`.
- An environment-variable override layer for security-critical settings
  (`DATABASE_URL`, `PRXWAF_TRUST_PROXY_HEADERS`, `PRXWAF_TRUSTED_PROXIES`,
  `PRXWAF_CLUSTER_JOIN_TOKEN`, `PRXWAF_CLUSTER_MEMBERS`,
  `PRXWAF_CLUSTER_SEEDS`, `PRXWAF_CLUSTER_REPLICATE_CA_KEY`,
  `PRXWAF_CLUSTER_AUTO_GENERATE`, `PRXWAF_CLUSTER_CA_PASSPHRASE`) so
  operators can configure everything without touching TOML. A new
  `.env.example` documents them, and the shipped `docker-compose.yml` /
  `docker-compose.cluster.yml` no longer ship a default `JWT_SECRET`.
- Opt-in IP-feed threat intelligence: ingest external CIDR blocklists
  (ET Open, the Tor exit-node list, Spamhaus DROP) on a per-feed schedule
  with SSRF-guarded, IP-pinned fetching. Disabled by default; shipped
  config includes license-annotated examples for each feed.
- Multi-backend load balancing: a per-host backend pool with
  least-connections selection and health checking, wired into the request
  path (existing single `remote_host`/`remote_port` setups are
  unaffected).
- Response caching: cacheable upstream responses are now cached, with a
  cache key that includes scheme/host/port/method/path/query and
  `Accept-Encoding`, and a hard rejection of any response carrying
  `Set-Cookie` to prevent session-data leakage across requests.
- Cluster data-plane sync: admin rule/config edits on the main node now
  broadcast to workers and are consumed on the worker request path,
  letting a database-less worker enforce custom/IP/URL/sensitive rules
  purely from cluster sync.

### Changed

- Config defaults: OWASP CRS and GeoIP detection are now enabled out of
  the box (OWASP CRS at the lowest false-positive paranoia level, with
  graceful degradation when rule files are absent), and the default
  Admin API rate limit is more generous. CrowdSec and HTTP/3 now
  auto-enable when their required configuration is present, instead of
  needing a separate explicit switch.
- `MASTER_KEY` (encryption at rest) now requires at least 32 characters,
  raised from 16; the cluster CA passphrase keeps its existing 16-character
  minimum.
- Multi-node clusters now require a configured `join_token` — a join
  request without a valid token is rejected by the main node.
- Combining `cluster.crypto.auto_generate=true` with a non-empty `seeds`
  list is now a startup error instead of a silent hang (each node would
  otherwise mint its own untrusted CA and the cluster could never form).
- `trust_proxy_headers=true` with an empty `trusted_proxies` now refuses
  to start instead of only logging a warning.

### Fixed

- ACME certificate download could previously hang indefinitely on a
  slow/unresponsive CA; it now times out after 60 seconds and marks the
  certificate as errored.
- The rustls `ring` crypto provider is now installed explicitly at
  startup, fixing cluster mTLS and HTTP/3 failing to start in some
  deployments.

---

## [0.2.0] — 2026-03-27

### Security

- Eliminate 8 `panic!` calls in LazyLock regex initializers — replaced with
  `tracing::error!` + safe degradation (`RegexSet::empty()`) so a malformed
  compiled-in pattern never crashes the process.
- Add SSRF protection for Webhook and CrowdSec URLs with dual-mode validation
  (`url_validator.rs`): `validate_public_url()` resolves DNS and rejects RFC-1918
  / loopback / link-local / multicast addresses; `validate_scheme_only()` for
  contexts where DNS resolution is not yet available.
- Implement DNS rebinding guard using `resolve_to_addrs()` IP pinning — the
  resolved address set is cached and re-validated on each outbound connection to
  defeat time-of-check / time-of-use DNS rebinding attacks.
- Add iterative URL decoding (`url_decode_recursive`) to prevent double / triple
  encoding bypass of WAF rules (e.g., `%2527` → `%27` → `'`).
- Harden remote rule fetching: redirect following disabled, 30 s connect/read
  timeout enforced, response body capped at 10 MB.
- Add Admin API security middleware: IP allowlist enforcement, per-IP rate
  limiting, and strict security response headers (`X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy`).
- Add login rate limiting (per-IP, configurable) and WebSocket upgrade IP
  allowlist to the Admin UI server.
- Fix cluster peer registration fencing: stale peer records are evicted before a
  new node with the same ID is accepted, preventing split-brain from rapid
  restart cycles.
- Fix XFF trusted-proxy CIDR validation: malformed CIDR strings in
  `trusted_proxies` now produce a config error at startup instead of a runtime
  panic.
- Fix rule deletion memory sync: rule removal now performs an atomic swap of the
  in-memory `RuleRegistry` so in-flight requests never observe a partially
  updated rule set.

### Added

- `detect_sqli` and `detect_xss` operators via the `libinjectionrs` pure-Rust
  crate — OWASP CRS core rules `CRS-942100` (SQL injection) and `CRS-941100`
  (XSS) are now fully evaluated at runtime instead of being silently skipped.
- Async `load_remote_sources()` method on `RuleRegistry` / `RemoteUrl` rule
  sources: remote rule sets are fetched in the background after startup so cold
  boot latency is unaffected.
- `url_validator` module (`waf-engine/src/security/url_validator.rs`) exposing
  `validate_public_url()` and `validate_scheme_only()`.
- `.cargo/audit.toml` policy file that suppresses known upstream transitive
  dependency advisories originating from the Pingora crate family (documented
  with justification comments).
- 116 new regression tests (suite total: 243) covering SSRF validation, encoding
  bypass, SQLi/XSS detection, cluster fencing, and dependency-upgrade
  compatibility.

### Changed

#### Dependency Upgrades

- **wasmtime**: 23.0.3 → 43.0.0 — resolves 5 published CVEs in the WASM
  runtime.
- **axum**: 0.7 → 0.8.8; **axum-extra**: 0.9 → 0.12 — aligns with the current
  stable axum ecosystem.
- **tower**: 0.4 → 0.5.3; **tower-http**: 0.5 → 0.6.8.
- **jsonwebtoken**: 9 → 10, switching to the `rust_crypto` backend to remove
  the OpenSSL dependency from the JWT path.
- **reqwest**: 0.12 → 0.13.
- **tokio-tungstenite**: 0.23 → 0.26.
- **toml**: 0.8 → 1.1.
- **serde_yaml**: deprecated 0.9 → **serde_yaml_ng** 0.10.
- **rustls-pemfile**: unmaintained crate replaced with the built-in PEM parser
  from **rustls-pki-types**.
- **sqlx**: set `default-features = false` to drop the unused `rsa` transitive
  dependency from the build graph.

### Fixed

- Remote URL rule sources were silently skipped in `load_all()` due to a missing
  async dispatch path — they are now loaded via `load_remote_sources()` after
  startup and on each scheduled refresh.
- OWASP CRS rules that use the `detect_sqli` / `detect_xss` operators were
  silently skipped because the operator was unregistered — the `libinjectionrs`
  integration now registers both operators at engine initialisation.
- Dead peer automatic eviction in cluster mode: peers that fail the phi-accrual
  threshold and do not reconnect within the configured grace period are now
  removed from the peer table and from the Admin UI node list.

---

## [0.1.0-rc.1] — 2026-03-16

### Added

#### Cluster — Full QUIC mTLS mesh (P1–P5 complete)

- **waf-cluster crate**: New crate implementing the full cluster protocol.

- **P1 — Transport & Certificates**
  - QUIC mTLS server/client (`transport/server.rs`, `transport/client.rs`) using
    quinn 0.11 + rustls 0.23 + rcgen 0.13 — reusing patterns from `gateway/http3.rs`.
  - Ed25519 cluster CA generation via `rcgen` (`crypto/ca.rs`).
  - Per-node certificate signing (`crypto/node_cert.rs`).
  - AES-GCM CA key storage for encrypted replication to workers (`crypto/store.rs`).
  - HMAC-SHA256 join token generation and validation (`crypto/token.rs`).
  - Length-prefixed JSON frame codec over QUIC streams (`transport/frame.rs`).
  - Static seed discovery from `ClusterConfig.seeds` (`discovery.rs`).
  - Heartbeat sender (periodic) and heartbeat tracker per peer (`health/`).

- **P2 — Rule & Config Sync**
  - `RuleChangelog` ring buffer (500-entry VecDeque) on main for incremental sync.
  - Full rule snapshot: serialize `RuleRegistry` → lz4-compressed JSON.
  - Incremental sync: workers send `RuleSyncRequest { current_version }` and receive
    only changed entries since their last known version.
  - Config sync protocol (TOML string) over a dedicated stream.
  - Attack event batching on workers with periodic flush to main.
  - `StorageMode` enum: `Full` (DB available) / `ForwardOnly` (writes forwarded).
  - `PendingForwards` for in-flight API write forwarding from workers to main.

- **P3 — Raft-lite Election & Failover**
  - `ElectionManager`: in-memory Raft-lite state machine (term, vote, timeout).
  - Phi-accrual failure detector (Cassandra-style) per-peer (`health/detector.rs`).
  - Role transitions: `Worker → Candidate → Main` and `Main → Worker`.
  - Split-brain prevention: fencing tokens + quorum requirement (N/2+1 votes).
  - CA key replication: encrypted CA key distributed to workers in `JoinResponse`.
  - CLI subcommands: `status`, `nodes`, `token generate`, `promote`, `demote`, `remove`.
  - 20 cluster tests across election, heartbeat, mTLS, and sync scenarios.

- **P4 — Admin UI Cluster Panel**
  - REST API under `/api/cluster/*` (5 endpoints: status, nodes, node detail,
    token generate, node remove).
  - `AppState.cluster_state: Option<Arc<NodeState>>` (None = standalone mode).
  - Four Vue 3 + Tailwind cluster views: Overview, Node Detail, Tokens, Sync Status.
  - i18n keys for English, Chinese, Russian, and Georgian.

- **P5 — Integration Test & Docker (this release)**
  - `docker-compose.cluster.yml`: 3-node cluster (1 main + 2 workers) using
    the existing `Dockerfile.prebuilt` pattern. Nodes communicate on port 16851
    via an internal `cluster_net` Docker network.
  - `tests/e2e-cluster.sh`: end-to-end test script verifying:
    - All 3 nodes healthy
    - Rule created on main syncs to workers within 15s
    - Election completes after stopping the main (new main elected)
    - Node rejoin after restart
  - `configs/cluster-node-{a,b,c}.toml`: per-node configuration files for the
    3-node docker-compose setup.
  - `docs/cluster-guide.md`: quick-start guide, full configuration reference,
    certificate management, troubleshooting, and architecture notes.
  - `cluster cert-init` CLI command: generates cluster CA + per-node certs
    offline for pre-provisioned deployments (`prx-waf cluster cert-init --nodes
    node-a,node-b,node-c --output-dir /certs`).
  - `ClusterCryptoConfig.ca_key` field: path to the CA private key file (main
    node only; empty on workers).
  - `CertificateAuthority::from_cert_pem()`: load CA cert without private key
    (used by worker nodes that only need to verify peer certs, not sign new ones).
  - Hostname resolution for cluster seeds: seeds can now be specified as
    `hostname:port` (e.g., `"node-a:16851"`) instead of requiring IP addresses —
    critical for docker-compose DNS names.
  - `auto_generate = false` path in `ClusterNode::run()`: loads certificates from
    files instead of always generating ephemeral in-memory certs.

### Changed

- `waf-common::config::ClusterCryptoConfig`: added `ca_key` field (empty default —
  fully backward-compatible with existing configs).
- `waf-cluster::crypto::ca::CertificateAuthority::as_rcgen_issuer()`: now returns
  an error if called on a cert-only instance (constructed via `from_cert_pem`).
- `waf-cluster::ClusterNode::run()`: restructured to support both in-memory cert
  generation (`auto_generate = true`) and file-based loading (`auto_generate = false`).
  NodeState is now created before cert setup to resolve `node_id` first.
- Cluster seed parsing: migrated from `str::parse::<SocketAddr>()` to
  `tokio::net::lookup_host()` for DNS/hostname support.

### Architecture Notes

- All cluster inter-node traffic runs over QUIC (UDP port 16851) with mutual TLS.
- Workers maintain an in-memory `RuleRegistry` populated via cluster sync.
  No SQLite required — workers operate database-free if needed.
- The entire cluster feature adds exactly **one new workspace dependency**: `lz4_flex`
  (all other deps — quinn, rustls, rcgen — were already in the workspace).
- WASM plugins are not synced to worker nodes in v1 (documented limitation).
- Standalone mode (no `[cluster]` section) continues to work with zero behavior change.

---

## [0.0.x] — Prior Releases

Phase 1–7 internal development milestones. Cluster P1–P4 completed 2026-03-16.

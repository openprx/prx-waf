# Metrics

What prx-waf exports on `/metrics`, what each series answers, and — the part
that decides whether you can run this in production — exactly how many series it
can produce.

The endpoint is **on by default** and bound to **`127.0.0.1:9127`**. It carries
no credential. Both of those are deliberate; see [Exposure](#exposure).

For how these series line up against the process log — which words match, which
events one surface carries and the other does not, and why — see
[`docs/logs-and-metrics.md`](logs-and-metrics.md).

---

## The endpoint

```
[metrics]
enabled = true
listen_addr = "127.0.0.1:9127"
max_host_labels = 128
```

| Key | Env override | Default |
|---|---|---|
| `enabled` | `PRXWAF_METRICS_ENABLED` | `true` |
| `listen_addr` | `PRXWAF_METRICS_LISTEN_ADDR` | `127.0.0.1:9127` |
| `max_host_labels` | `PRXWAF_METRICS_MAX_HOST_LABELS` | `128` (clamped at 4096) |

```
curl -s http://127.0.0.1:9127/metrics
```

**Why 9127 and not 9090.** 9090 is the port a Prometheus server itself listens
on, and the scraper this default is written for is a node-local Prometheus — so
a 9090 default collides on exactly the deployment it was meant to serve, and
whichever process starts second loses the bind. 9091 is pushgateway, so it is
out for the same reason. If your site standard is 9090 anyway, set `listen_addr`
explicitly; nothing else depends on the number.

A scrape config that works out of the box on a node-local agent:

```yaml
scrape_configs:
  - job_name: prx-waf
    static_configs:
      - targets: ['127.0.0.1:9127']
```

Startup logs one line stating the bind scope and the cardinality bound, so
"where is it and how big is it" is answerable from the log rather than from the
config file. A non-loopback bind logs it as a **warning**.

If the listener cannot bind — the usual cause being another process on the port
— the WAF logs one ERROR naming the address, the two settings that move the
listener and the fact that traffic filtering is unaffected, and **keeps
running**. Losing observability is bad; losing the firewall is worse. Recording
continues in memory, so the counters are correct the moment something can scrape
them again; only the scrape path is missing.

---

## Cardinality

This is the first thing to look at, not the last. A WAF's natural labels —
client IP, rule id, request path, user agent — are unbounded or effectively so,
and a label whose values an attacker chooses is a way to make the monitoring
system the outage instead of the thing that reports it.

**Every label except `host` is a compile-time enumeration.** There is no API in
`waf-common::metrics` that accepts a caller-supplied label string, so this is a
structural property and not a review convention.

**A client never chooses a `host` value.** The label is the *configured* host a
request routed to, interned only after routing succeeded, never the `Host` or
`:authority` the client sent. Three values are fixed and always exported:

| `host` value | What it counts |
|---|---|
| a configured host | requests that routed to it, whatever spelling of it the client sent (`site.example` and `site.example:80` are one series) |
| `__unrouted__` | requests whose `Host` / `:authority` matched no configured host (the 404s); the log line names the host |
| `__other__` | configured hosts past `max_host_labels`, and requests refused before an authority was settled on (a duplicate `Host`, an over-long header fold, a contradicting `:authority`), the refusal of an unsupported request target, and the `/health` and ACME challenge answers, which never reach routing |
| `__invalid__` | configured hosts whose name is not hostname, IP-literal and port syntax (ASCII letters, digits, `-`, `_`, `.`; an IPv4 address; an IPv6 literal; an optional `:port`), or that start with `__` |

So no label value can contain `"`, `\` or a newline, whatever a client sends,
and from prometheus-client 0.25.2 on the library escapes those three as well.

**`host` is bounded by `max_host_labels`.** Configured hosts are interned when
they are registered, so they hold their slots, and their series at zero, from
the first scrape. The first *N* distinct configured hosts get their own series;
every one after that is folded into `host="__other__"`. The series count is
therefore a function of the setting, not of the traffic — a client sending a
million distinct `Host` headers adds to `__unrouted__` and produces no label
value at all, which the test suite asserts directly.

The first time a hostname is actually turned away, **the log says so once** —
one WARN naming the bound and the settings that move it, emitted from the scrape
handler rather than from the request path. Without it, a node fronting more
sites than the bound reads `__other__` as a small tail forever. It never names
what is inside the fold; naming it is what the bound exists to prevent.

Two known properties of the bound, both by design for now:

- **Host slots are never released.** The table is append-only. If an admin
  creates and deletes more than `max_host_labels` distinct site names over the
  life of the process, later new sites fold into `__other__` until a restart.
  Renaming a site takes a new slot too, and the old name keeps its own.
  At startup, hosts loaded from the database register before hosts from the
  config file, so when the two together exceed the bound it is the config-file
  hosts that fold.
- **One series per hostname, across ports.** A site served on several ports
  under one hostname shares one `host` series; the port is not part of the
  label.

### Worst case, exactly

| Metric | Label combinations | Series each | Total |
|---|--:|--:|--:|
| `prxwaf_requests_total` | `(H+3) × 5` actions | 1 | `5H + 15` |
| `prxwaf_responses_total` | `(H+3) × 5` classes | 1 | `5H + 15` |
| `prxwaf_request_duration_seconds` | `H+3` hosts | 19 (16 buckets + `+Inf` + sum + count) | `19H + 57` |
| `prxwaf_detections_total` | 26 phases × 4 actions | 1 | 104 |
| `prxwaf_degraded_requests_total` | — | 1 | 1 |
| `prxwaf_inspection_duration_seconds` | 3 lanes | 21 (18 buckets + `+Inf` + sum + count) | 63 |
| `prxwaf_budget_events_total` | 79 `(subsystem, limit)` pairs | 1 | 79 |
| `prxwaf_request_body_bytes_total` | 5 classes | 1 | 5 |
| `prxwaf_queue_depth` | 5 queues | 1 | 5 |
| `prxwaf_db_pool` | 2 states | 1 | 2 |
| `prxwaf_challenge_events_total` | 4 events | 1 | 4 |
| `prxwaf_challenge_clearance_checks_total` | 3 results | 1 | 3 |
| `prxwaf_challenge_solve_seconds` | — | 12 (9 buckets + `+Inf` + sum + count) | 12 |
| `prxwaf_storage_write_duration_seconds` | 5 queues | 17 (14 buckets + `+Inf` + sum + count) | 85 |
| `prxwaf_storage_write_rows_total` | 5 queues × 2 results | 1 | 10 |
| `prxwaf_queue_capacity` | 5 queues | 1 | 5 |
| `prxwaf_retention_deleted_rows_total` | 9 tables | 1 | 9 |
| `prxwaf_storage_alert` | 4 alerts | 1 | 4 |

Total = **`29H + 478`**, where `H` = `max_host_labels`: 29 series for each of
the `H` host slots and for each of the three fixed values `__other__`,
`__unrouted__` and `__invalid__`, plus 391 without a host label. The two
numbers are `waf_common::metrics::SERIES_PER_HOST` and `SERIES_FIXED`, and
`docs/capabilities.json` carries them (`metrics`), so
`scripts/capabilities.py check` fails when this page or the README quotes
another formula.

| `max_host_labels` | Series |
|--:|--:|
| 0 (fold everything) | 478 |
| 4 | 594 |
| 16 | 942 |
| **128 (default)** | **4 190** |
| 4096 (the clamp) | 119 262 |

Not in the formula: `prxwaf_tls_certificate_not_after_seconds`, one series
per certificate the TLS listeners serve (at most 1024), which scales with
certificates rather than with hosts or traffic and is empty when no TLS
listener runs.

The rows up to 128 are measured, not only calculated: the `waf-common` unit
test `the_documented_series_count_is_the_exposition` builds the registry in
process with each bound, resolves three more hostnames than the bound admits,
and counts the sample lines of the exposition — **exactly 478, 594, 942 and
4 190 series**, the host label values plus the three fixed values, with the
extra hostnames folded into `__other__`. A family, label value or bucket added
without updating the formula there fails that test.

A **100-host deployment at the default** produces about **3 380 series** — the
order of magnitude of a single small exporter, and roughly what one `node_exporter`
emits. Nothing in that number moves with request rate, attack volume, distinct
client IPs, distinct paths or rule-set size.

The clamp at 4096 exists so a typo (`max_host_labels = 1000000`) fails as a
capped setting rather than as an allocation.

**Deliberately absent** (each of these was considered and refused):

| Label | Why not |
|---|---|
| `client_ip` | unbounded, attacker-chosen — the textbook way to kill a TSDB |
| `rule_id` | 291 CRS rules × host × action. Per-rule attribution lives in `security_events` and the audit log, which are queryable and bounded by retention |
| `path` / `url` | unbounded, attacker-chosen |
| `user_agent` | unbounded, attacker-chosen |
| `country` | ~250 values × host, and it answers a question the access logs answer |
| full status code | bounded, but ~60 codes × host to say what the class says |

---

## The metrics

### RED

```
prxwaf_requests_total{host, action}      action = allow | block | log_only | redirect | challenge
prxwaf_responses_total{host, status}     status = 1xx | 2xx | 3xx | 4xx | 5xx
prxwaf_request_duration_seconds{host}    histogram, 0.5 ms … 60 s
```

`requests` counts the WAF's **decision**; `responses` counts the status actually
written downstream. They differ in the two cases that matter: a `log_only`
detection is an allow that still detected something, and an upstream 502 is a
`allow` decision with a 5xx response. Both series are needed to tell those
apart.

Counted exactly once per request, from Pingora's `logging` callback, which runs
on every completion path including the ones where the WAF wrote the response
itself. A request decided in the header phase and again per body window
contributes one.

The duration histogram starts before host routing, so it covers ACME probes,
404s for unrouted hosts and refusals — not only the requests that reached an
upstream. The 404s for unrouted hosts are counted under `host="__unrouted__"`,
and `host="__other__"` also collects requests refused before a host was
resolved at all (an over-long header fold, a duplicate `Host`).

**HTTP/3 is in these series too, on the same labels.** The QUIC forwarder does
not run under Pingora and has no `logging` callback, so it records from a
wrapper around its request handler — the one place all of its return paths pass
through — but everything downstream of that is shared: the same
decision-to-`action` mapping, the same `resolve_host` and therefore the same
`max_host_labels` bound, the same "status actually written" rule. An HTTP/3 404
for an unrouted authority is `action="block"` with a 4xx on
`host="__unrouted__"` exactly as the HTTP/1.1 one is, and a site reached over
both protocols lands on one series, its configured name. HTTP/3 refusals that fire before an authority is settled on — a
duplicate `Host`, an over-long fold, an `:authority` its `Host` line
contradicts — join the `__other__` fold alongside their HTTP/1.1 equivalents.
`tests/e2e-http3-red-metrics.sh` reconciles a scrape against a real QUIC client
request by request.

**There is no `proto` label, and no HTTP/3-specific metric names.** A protocol
dimension would double the `28(H + 3)` host-labelled series above — about 3 700 more at the default — to
answer a question the per-host SLO dashboards do not ask, and would halve the
sample count behind every per-host quantile. The protocol-specific failure
modes that do need separating have their own unlabelled counters:
`prxwaf_budget_events_total{subsystem="http3_body", limit="buffer_ceiling"}`,
and the `waf.upstream_timeout` log target, which the HTTP/3 forwarder shares
with the Pingora path. If you need per-protocol RED, run separate listeners in
separate processes rather than paying the cardinality on every deployment that
does not.

Block rate: `sum(rate(prxwaf_requests_total{action="block"}[5m])) / sum(rate(prxwaf_requests_total[5m]))`

### Detections

```
prxwaf_detections_total{phase, action}
```

26 phases (`sql_injection`, `xss`, `rce`, `owasp`, `crowdsec`, `nosql_injection`,
`ssti`, …) × 4 actions (`block`, `log_only`, `redirect`, `challenge`). This is the mix — what is being caught, by which layer,
and whether it is being blocked or only recorded.

Reading it against `prxwaf_requests_total` is the intended use: Lane 2 ships in
shadow (`rollout_bps = 0`), so its detections all appear as `log_only`, and the
ratio of Lane 2 `log_only` volume to Lane 1 `block` volume on the same traffic
is what a rollout decision is made from.

A whitelist hit is **not** counted. It short-circuits the pipeline but detects
nothing, and counting it would make the block-rate ratio meaningless.

### Layer cost

```
prxwaf_inspection_duration_seconds{lane}    lane = lane1 | crs | lane2
```

Histogram, 1 µs … 1 s. Bucket bounds are chosen for this workload, not the
library's defaults — those start at 5 ms, which would put every clean small
request in the first bucket.

The three chains share no work, and their cost ordering **inverts with body
size**: in the measurement in [`tests/perf/RESULTS.md`](../tests/perf/RESULTS.md)
CRS was the cheapest layer on a 64 KiB upload and the most expensive on a 1 MiB
body, because its raw-body scan reads every window. That measurement predates
the CRS streaming body scanner, which reads JSON, XML and multipart bodies of
any size window by window (there is no 64 KiB stop), and Lane 1 reading data
bodies up to `[content_security.body] max_data_bytes`; both must be
re-measured.
Deciding which layer to turn off needs the individual figure.

Observed **per request phase**, so a request with a body contributes two
observations to each active lane (header phase and body phase).

### Coverage loss

```
prxwaf_degraded_requests_total
prxwaf_budget_events_total{subsystem, limit}
```

`degraded` means part of a request was never inspected. `budget_events` says
which bound was responsible. One family with 78 `(subsystem, limit)` pairs
rather than 78 metric names, because the question is always the same shape.

The full mapping — every bounded resource, its exceed behaviour and its counter
— is in [`docs/dos-budget.md`](dos-budget.md), §8.

```
prxwaf_request_body_bytes_total{class}    class = parsed | multipart_fields | multipart_files | text | opaque
```

The request-body bytes read on hosts that inspect bodies, each byte once (the
4 KiB the gateway repeats between windows is not counted again), by the class
the body was given at its first window: `parsed` (a JSON or XML document, or an
urlencoded form), `multipart_fields` and `multipart_files` (the two parts of a
multipart body), `text` (any other body that is not opaque) and `opaque` (a
body of an `opaque_types` type, or an untyped body of a request other than a
`POST` whose first window holds a NUL byte, that does not open a JSON or XML
document). Not
coverage loss: it is the traffic to size `max_data_bytes` from, which counts
every class but `multipart_files` and `opaque`. Bytes past the limit of a
request forwarded under `allow` are counted too; a refused request stops at the
window that crossed it.

Worth alerting on from day one:

| Series | Why |
|---|---|
| `{subsystem="request_body", limit="data_limit_reject"}` and `{limit="data_limit_forward"}` | request bodies over `[content_security.body] max_data_bytes` (1 MiB of JSON, XML, form or text; multipart file payloads and `opaque_types` bodies do not count): refused with `413` `BODY-LIMIT-001`, or forwarded under `over_data_limit = "allow"` with the four pattern detectors stopped at the limit and the request `degraded`. Each counted once per request. A steady rate means an application whose real bodies exceed the limit (raise it, globally or per host) or someone probing it |
| `{subsystem="request_body", limit="charset"}` | requests whose `Content-Type` `charset` the WAF cannot read as every origin may (a name on neither charset table, two `charset` parameters, a hidden, escaped or non-ASCII one), or a UTF-16 or UTF-32 body no chain on its host reads in every byte order an origin may (a CRS-only host): refused with `403` `BODY-CHARSET-001` on every host that reads bodies, or logged on a `log_only` host; counted once per request. A steady rate from one client is probing; from many, a client library that spells its charset in a way no table lists (`docs/dos-budget.md` §2.2) |
| `{subsystem="lane1_body", limit="max_body_bytes"}` | opaque bodies (`opaque_types`), and the raw copies of multipart bodies, over 64 KiB are not scanned raw by `sqli`/`xss`/`rce`/`dir_traversal`; a multipart body's fields still are. Counts detector invocations. A steady rate means uploads larger than the budget, which is expected on a site that takes them |
| `{subsystem="structured_body"}` | a JSON or XML body routed by its `Content-Type` could not be fully inspected: refused with `403` `BODY-200002` (`limit` names the reason), or forwarded under `uninspectable_body = "allow"` (`opt_out_allow`). A steady rate of a reason means clients whose bodies the scanner cannot read, or someone probing it |
| `{subsystem="lane1_header", limit="max_header_scan_bytes"}` and `{subsystem="lane1", limit="deadline_ms"}` | requests the four pattern detectors refused rather than read: `431` `LANE1-001`, the path, query, cookie and scanned headers with their decoded copies over `[content_security.lane1] max_header_scan_bytes`; `403` `LANE1-002`, the request's Lane 1 time over `deadline_ms`, which can refuse only a request that has already scanned 64 KiB of Lane 1 targets (a fixed scanned-bytes floor, summed over the four detectors, not a configuration key; a smaller request is never refused for time). Each is counted once per request; in a `log_only` host the request is logged instead. A steady rate of either means real traffic at the bound (raise the key, or set it to `0` to switch the limit off) or someone probing it; `deadline_ms` counts CPU time, so a loaded or CPU-throttled host does not by itself refuse benign requests; where the thread CPU clock cannot be read it is wall time and the load logs a WARN |
| `{subsystem="lane2_budget", limit="deadline_ms"}` | requests whose Lane 2 deadline expired before the lane finished. Lane 1 and CRS still decided them, but in `enforce` mode each one is a request Lane 2 could not block. `limit="header_deadline_ms"` is the header phase running out of its slice, which leaves the body its share |
| `{subsystem="queue", limit="attack_log"}` and `{limit="security_event"}` | the WAF blocked a request and could not write the row proving it. Detection is unaffected; your evidence of it is not — this is the one drop an attacker benefits from |
| `{subsystem="queue", ...}` (the rest) | audit records, Lane 2 observations or notifications are being dropped |
| `{subsystem="upstream_response", limit="unverified_upgrade"}` | an origin answered `101` without completing the client's WebSocket handshake, or with the request or its response not on HTTP/1.1, and the gateway answered `502` instead of opening a tunnel. An origin that reflects a status code was made to switch protocols; past the switch the bytes would have been uninspected |
| `{subsystem="request_headers", limit="non_utf8_value"}` | request header lines whose value is not valid UTF-8. They are inspected (decoded byte for byte as Latin-1), not dropped, so this is not coverage loss. Almost every client sends ASCII, so a burst from one client is worth a look; a low background rate is legacy clients sending Latin-1. `{subsystem="response_headers", limit="non_utf8_value"}` is the same count for inspected responses |

### Cluster election and sync

Seven series under `subsystem="cluster"` count refusals and changes in the
cluster's control plane. They are not budget overruns; they share the family
because each is a compile-time `(subsystem, limit)` pair and the question
("how often did this happen") has the same shape. Each event is also logged at
WARN (role and Main changes always; refusals rate-limited per peer).

| `limit` | Counts |
|---|---|
| `role_change` | this node's own role changed (Main, Worker, Candidate) |
| `main_change` | the Main this node follows changed |
| `vote_denied` | a vote or pre-vote was refused because this node is the Main or hears a live Main |
| `election_result_rejected` | a Main claim (election result, announcement, join proof) was refused |
| `join_response_refused` | a join answer arrived with no request outstanding on that link, or without a valid proof |
| `role_claim_ignored` | a peer's heartbeat claimed the Main role without that peer being the verified Main |
| `synced_allow_refused` | a synced allow rule was dropped by the breadth guard (`cluster.accept_broad_synced_allow`) |

Outside a planned failover, any growth of `main_change`, `vote_denied`,
`election_result_rejected` or `join_response_refused` deserves a look; see
[`docs/cluster-security-defaults.md`](cluster-security-defaults.md) §4.

### Custom-rule scripts

`{subsystem="custom_rule", limit="script_failure"}` counts custom-rule script
evaluations that ended in anything other than a boolean or `()` (an `if`
without `else`, which counts as no match). Each is also logged at WARN, at most
once a minute per rule, with the rule id, name and action, a `class` field,
the failures since the last line and an escaped excerpt of the error:

| `class` | What failed | Block, Challenge, Log | Allow |
|---|---|---|---|
| `failure` | a sandbox limit (a string over 1 MiB, an array or map over 65,536 entries, the operation limit) or an error the request data may cause: a number that does not parse, an index past the end, a method or property of a missing value, a function given arguments of the wrong type, `parse_json` on text that is not standard JSON | **matches** (fails closed, so a request cannot switch the rule off) | does not match |
| `missing_name` | a function name no function has, a number of arguments no function of that name takes, a variable other than the request fields, a property no type has (in a script that cannot build a map), or a closure that uses a variable it captured while that variable is in use | does not match, as before | does not match |
| `result_type` | a result that is neither a boolean nor `()` | does not match | does not match |

A new rule is refused when its script, run once on a plain `GET /`, hits a
missing name, returns a non-boolean, exceeds the validation budget, or (for a
detecting rule) fails; that run is not counted. A stored script is only
compiled at load, never run. A steady rate of `class=failure` from one
detecting rule means it matches the requests its script fails on: often an
unguarded call such as `query.parse_int()` on an empty query. A steady rate of
`class=missing_name` or `class=result_type` means part of the script never
takes effect.

### Rate-limit policies

`{subsystem="rate_limit", limit="key_evicted"}` counts keys (clients or
identities) a rate-limit policy dropped because it already tracked `max_keys`
of them. An evicted key starts again with a full bucket, so a steady rate
during an attack means some clients' limits are being reset: raise `max_keys`
for that policy, or look for a client minting keys. See
[`docs/rate-limits.md`](rate-limits.md).

### Interactive challenge

```
prxwaf_challenge_events_total{event}             event = issued | solved | failed | non_interactive
prxwaf_challenge_clearance_checks_total{result}  result = valid | expired | rejected
prxwaf_challenge_solve_seconds                   histogram, 0.25 s to 300 s
```

`issued` counts challenge pages answered, `solved` verified solutions (each
sets a clearance cookie), `failed` refused solutions, and `non_interactive`
matching requests that got the site's non-interactive policy instead of the
page. The completion rate is `solved / issued`; a falling rate with steady
`issued` means browsers are not finishing (difficulty too high, JavaScript
blocked) or the traffic is not browsers. `clearance_checks` counts cookies
checked on requests that matched a challenge rule: `rejected` rising is
replayed or forged cookies (another network, another user agent, another
site). `solve_seconds` is the time from the page to its verified solution,
the delay a real visitor pays. A request answered with the page or the
verification counts as `prxwaf_requests_total{action="challenge"}`. See
[`docs/challenge.md`](challenge.md).

### The write path behind the detection

```
prxwaf_queue_depth{queue}   queue = attack_log | security_event
                                  | semantic_observations | semantic_events
                                  | audit_log
prxwaf_db_pool{state}       state = connections | idle
```

Both are **gauges**, and they exist because the `subsystem="queue"` counters
above are trailing indicators: they fire only once a queue is already full, so a
queue that is filling — which is what memory growth under attack looks like from
the inside — produces no signal from them at all.

`queue_depth` counts **items handed to a background writer and not yet written**.
Every detection this WAF blocks costs two database rows, and those rows are
written off the request path; the depth is how far behind that write path has
fallen. `db_pool` says whether the pool is why:
`connections` pinned at `storage.max_connections` with `idle` at zero is
saturation, and a `queue_depth` rising against a saturated pool is the whole
diagnosis in two series.

The pair an operator should graph together is `prxwaf_queue_depth{queue="attack_log"}`
against `prxwaf_budget_events_total{subsystem="queue", limit="attack_log"}`: the
first is how much is waiting, the second is how much was given up on. Neither
number alone distinguishes "the WAF is not detecting anything" from "the WAF is
detecting and cannot write it down", and those two states must never look alike.

`db_pool` is sampled once a second by a background task rather than recorded at
a call site, because occupancy is a level and not an event. A scrape therefore
reads a value at most one second old.

### Storage capacity

```
prxwaf_storage_write_duration_seconds{queue}       histogram, 0.5 ms .. 10 s
prxwaf_storage_write_rows_total{queue, result}     result = ok | error
prxwaf_queue_capacity{queue}                       gauge
prxwaf_retention_deleted_rows_total{table}         table = the 9 retention tables
prxwaf_storage_alert{alert}                        alert = queue_backlog | queue_drops
                                                         | write_errors | database_size
```

Per event type (the same five `queue` values as `queue_depth`), how long one
write takes — a multi-row insert of up to 256 rows for `attack_log` and
`security_event`, one row for the two semantic queues, one append for the
audit-log file — and how many rows were written or lost. A write latency that
climbs is the early warning; `queue_depth` over `queue_capacity` is how much
room is left before `prxwaf_budget_events_total{subsystem="queue"}` starts
counting drops. `queue_capacity` is `0` for a queue that is not built (the
audit-log file writer when `[audit_log]` is off).

`retention_deleted_rows_total` counts what the retention pruner removed per
table (`[storage] *_retention_days`), so "is retention keeping up" is a rate
next to the table's insert rate rather than a log grep.

`storage_alert` is `1` while an alert is raised. A monitor evaluates them every
`[storage] storage_monitor_interval_secs` (60): `queue_backlog` when a queue
holds at least `alert_queue_backlog_percent` (80) of its capacity,
`queue_drops` and `write_errors` when rows were dropped or failed since the
previous check, `database_size` when the database is at least
`alert_database_size_mb` (off by default). The same alerts are the `warnings`
of `GET /api/system/readiness`; they never change the readiness verdict. A
raised alert logs one WARN and a cleared one an INFO. With `[metrics] enabled
= false` only `database_size` can be evaluated, because the other three read
these counters.

The disk side is an admin endpoint, `GET /api/system/storage/capacity`, not a
series: per table, rows, bytes, average row size, rows in the last hour,
events per second and the projected bytes per day and at the retention
window's steady state. See [`docs/storage.md`](storage.md).

### TLS certificates

```
prxwaf_tls_certificate_not_after_seconds{name, source}
    source = proxy_files | http3_files | site_files | certificates_table
```

A **gauge**: the notAfter of each certificate the TLS listeners serve, in Unix
seconds, refreshed whenever the certificate index is reloaded. `name` is the
site host for a site's own files, else the first name the leaf covers.
`prxwaf_tls_certificate_not_after_seconds - time() < 14 * 86400` is an expiry
alert that also covers certificates no ACME renews. See
[tls-certificates.md](tls-certificates.md).

---

## Cost

Recording is designed to be free enough not to need a decision. Every counter is
a slot in a flat `[AtomicU64]` indexed by its label enumeration, so an increment
is one relaxed `fetch_add` on a slot no other label combination shares — no
lock, no allocation, no shared cache line beyond the one slot. The `host` label
resolves to an integer once per request through a lock-free open-addressed table
and is then carried on the request context.

With `enabled = false` nothing is allocated and every record site is one acquire
load of a `OnceLock` and a predictable branch. The timing clocks are behind the
same gate, so a process with metrics off does not call `clock_gettime` at all.

Measured overhead is in [`tests/perf/RESULTS.md`](../tests/perf/RESULTS.md) under
the `*-nometrics` postures, which are byte-identical configurations with
recording off.

Requests refused at the transport because the whole head is over the limit
(HTTP/1.1, HTTP/2 and HTTP/3 alike) are not counted in these metrics.

---

## Exposure

The endpoint is **unauthenticated**, and that is the smaller of two evils rather
than an oversight. Prometheus has no good way to carry a JWT; hanging `/metrics`
off the management API would push operators into configuring the **admin** token
— which can rewrite WAF rules, upload WASM plugins, mint cluster-join tokens and
replace TLS certificates — as a scrape credential, stored in the monitoring
system's config and copied into every relabel debugging session. An
unauthenticated socket on loopback has a strictly smaller blast radius than a
powerful credential in the wrong place.

**The bind address is the access control.** What a reader gets is per-host
request volume, block rate and detection counts by phase: a map of the sites
this WAF fronts, how busy each is, and which attacks against them are currently
landing. That is reconnaissance. The full configured site list is visible from the very
first scrape, before any request arrives, because configured hosts are
registered with their series at zero; under the documented loopback-only
exposure that is expected. Widen `listen_addr` only behind a firewall you
control — startup warns when you do, and names what leaks.

In Docker, the bind and the port publish are separate decisions. A loopback bind
inside the container plus `"0.0.0.0:9127:9127"` in the compose file is
network-wide exposure, and this process cannot see the second half.

If you do not want the endpoint at all, `enabled = false` removes the listener
and the recording. Startup will warn that the process is unobservable, because
it is.

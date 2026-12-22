# Audit export, redaction, deletion on request and the deletion ledger

This page covers what leaves the WAF about requests and administrators, in
which shape, without which fields, and how event data is deleted and the
deletion shown. The export endpoint itself (paging, cursor, CSV) is in
[storage.md](storage.md#export); who may call what is in
[access-control.md](access-control.md).

## What is exported

| `type` | Contents | Permission |
| --- | --- | --- |
| `attack_logs` | Requests refused by an IP or URL list (the block side of the admin and cluster-synced lists, and the threat-intelligence IP feeds): client, method, host, path, query, rule, action, phase, detail | `site_export` (operator) |
| `security_events` | Every other detection, blocked or logged (Lane 1, the OWASP CRS, custom rules, rate limits, bot, geo, API schema, sensitive data, ...): client, method, path without the query string, rule, action, detail | `site_export` |
| `semantic_observations` | Lane 2 observations: client, request id, score, recommendation, de-identified signals | `site_export` |
| `audit_log` | Admin API calls, refused ones included, sign-ins, approvals, exports, erasures | `site_audit` (site admin) |

A team member exports the rows of its own sites only; an account with a
global role exports every site. Every export is in the audit trail
(`storage.export`) with the table, time range, format, schema, sites and the
redaction applied, written before the first byte is sent; an export whose
audit row cannot be written is refused.

There is no per-request access log table: requests that pass without a
detection are counted (`request_stats`, Prometheus) but not stored one by
one, so they cannot be exported. Each refused or logged request is one row
in exactly one of the two event tables: `security_events` for detections
(most of them), `attack_logs` for list blocks. Export `security_events` for
the detections; on a site without IP or URL block lists `attack_logs` stays
empty.

## The standard schema: an ECS subset

The default `schema=ecs` maps each row to an
[Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html)
8.11 event. Only the fields below are used; every field a table uses is
present in every row (`null` when empty), so CSV columns are stable.
`schema=raw` returns the table's own columns instead, redacted the same way.

| ECS field | `attack_logs` | `security_events` | `semantic_observations` | `audit_log` |
| --- | --- | --- | --- | --- |
| `@timestamp` | `created_at` | `created_at` | `created_at` | `created_at` |
| `ecs.version` | `8.11.0` | same | same | same |
| `event.id` | `id` | `id` | `id` | `id` |
| `event.kind` | `alert` | `alert` | `event` | `event` |
| `event.category` | `web`, `intrusion_detection` | same | `intrusion_detection` | `configuration`, `iam` |
| `event.type` | `denied` | `info` | `info` | `change` |
| `event.dataset` | `prx_waf.attack_logs` | `prx_waf.security_events` | `prx_waf.semantic_observations` | `prx_waf.audit_log` |
| `event.action` | `action` | `action` | `recommendation` | `action` |
| `event.outcome` | `failure` for block, deny, challenge, drop, redirect; else `success` | same | `unknown` | `failure` for a status of 400 or more |
| `event.risk_score` | — | — | `request_score` | — |
| `observer.product`, `observer.type` | `Sylvode WAF`, `waf` | same | same | same |
| `client.ip`, `source.ip` | `client_ip` | `client_ip` | `client_ip` | `ip_addr` |
| `http.request.method` | `method` | `method` | — | — |
| `http.request.id` | — | — | `req_id` | — |
| `url.domain` | `host` | — | — | — |
| `url.path`, `url.query` | `path`, `query` | `path`, — | — | — |
| `rule.id`, `rule.name` | `rule_id`, `rule_name` | `rule_id`, `rule_name` | —, `primary_family` | — |
| `user.name` | — | — | — | `admin_username` |
| `message` | `detail` | `detail` | — | — |
| `labels.host_code` | `host_code` | `host_code` | `host_code` | `host_code` |

Fields ECS has no place for stay under `prx_waf.*`: `prx_waf.table`,
`prx_waf.phase`, `prx_waf.geo`, `prx_waf.request_headers`,
`prx_waf.semantic.{scope,pipeline,degraded,exhausted,observations}`,
`prx_waf.resource.{type,id}` and `prx_waf.detail` (the audit detail). In CSV
the ECS structure is flattened to dotted columns (`event.action`); a
`prx_waf.*` JSON value is one cell.

OCSF was considered; ECS was chosen because the common log pipelines
(Elastic, OpenSearch, Splunk's and Datadog's ECS mappings, Vector, Logstash)
ingest it without a custom parser, and because the four tables map onto a
small, stable subset.

## Redaction

```toml
[privacy]
redact_headers = ["authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"]
redact_params  = ["password", "passwd", "pwd", "pass", "secret", "client_secret", "token",
                  "access_token", "refresh_token", "id_token", "api_key", "apikey", "session",
                  "sessionid", "session_id", "jsessionid", "phpsessid", "otp", "totp_code",
                  "credit_card", "card_number", "cvv"]
ipv4_prefix = 32      # 24 keeps 203.0.113.0 of 203.0.113.77
ipv6_prefix = 128     # 48 keeps the /48
at_storage = false    # true: redact before writing, too
```

The values shown are the defaults. Every export is redacted, raw or ECS:

* **Headers** (`request_headers`, and any JSON object at any depth): the value
  of a listed header or parameter name becomes `[REDACTED]`.
* **Query strings** (`query`, the query part of `path`): the value of a listed
  parameter (compared after percent-decoding the name) becomes `[REDACTED]`;
  the rest of the string is kept byte for byte. Only `attack_logs` rows
  store a query string; a `security_events` row keeps the path alone, so a
  secret in the query of a detected request is not stored there at all,
  and one quoted in its `detail` is redacted as free text.
* **Free text** (`detail`, the audit detail): `name=value`, `"name": "value"`,
  `"name": value` and, for headers, `Name: value` up to the end of the line,
  for every listed name, so a detection message that quotes the matched
  request keeps the evidence and loses the secret.
* **Client addresses**: truncated to `ipv4_prefix` / `ipv6_prefix` bits (an
  IPv4-mapped IPv6 address as IPv4). The audit trail's `ip_addr` too.

Names compare case-insensitively and match whole names only (`mytoken` is
not `token`). Redaction cannot recognise a secret under a name it was not
given; extend the lists for your applications' parameter names.

With `at_storage = true` the same redaction runs before `attack_logs`,
`security_events` and `semantic_observations` rows are written, so the
database never holds the values. The trade-off: an operator investigating an
incident sees truncated addresses, and erasure by client address only
matches the stored (truncated) form. The live WebSocket streams and
notifications carry what was stored.

## Deletion on request

```http
POST /api/storage/erase
{"client_ip": "198.51.100.23", "host_code": "shop", "dry_run": true}
```

| Field | |
| --- | --- |
| `client_ip` | Delete the events of this address (canonical form; IPv4-mapped is IPv4). |
| `from`, `to` | RFC 3339 time range, `from` inclusive, `to` exclusive. Either may be open. |
| `host_code` | Only this site. Without it, every site, which needs a global role. |
| `tables` | `attack_logs`, `security_events`, `semantic_observations`; default all three. |
| `dry_run` | Count what would be deleted; delete nothing. |

At least an address or a time bound is required. It needs `site_erase` (site
admin) on the site named, or a global site admin for every site, and can be
put behind two-person approval (`[approvals] actions = ["storage.erase"]`).
Only a real erasure is held for approval: a dry run deletes nothing and
answers at once with its counts, and a request the endpoint refuses (no
address or time bound, a table it does not erase) is refused at once too.
Rows are deleted in bounded batches like a retention sweep; afterwards the
rows still matching are counted (`remaining_rows`, `0` is a verified
deletion), and the answer, the deletion ledger and the audit trail
(`storage.erase`, or `storage.erase_preview` for a dry run) record it. The
address itself is not repeated in the answer or the audit trail.

`audit_log` is not erasable on request: it is the record of administrative
actions, this erasure included, and is removed only by its retention window
(`audit_log_retention_days`). Its `ip_addr` and `admin_username` are personal
data of administrators; set that window accordingly.

## The deletion ledger

`GET /api/storage/deletions?limit=` (site admin) lists, newest first, every
deletion of event data:

| Field | |
| --- | --- |
| `reason` | `retention` (a sweep) or `request` (an erasure) |
| `table_name` | The table |
| `host_codes` | The sites of an erasure; `null` for every site |
| `client_ip_sha256` | SHA-256 (hex) of the address an erasure named, never the address |
| `time_from`, `time_to` | The erasure's range; for a sweep `time_to` is the cutoff |
| `deleted_rows`, `remaining_rows` | What was deleted, and what still matched afterwards |
| `requested_by`, `approval_id` | The account (or `retention`), and the approval it ran under |

To prove an address was erased, hash it the same way and look it up:

```bash
printf '%s' 198.51.100.23 | sha256sum
```

A team's site admin sees the erasures confined to its sites; retention
sweeps and erasures over every site need a global role. Retention windows per
table are in [storage.md](storage.md#retention); every sweep that deleted
rows is in the ledger with its cutoff and the rows it left behind (not zero
only when the sweep stopped at its per-sweep batch cap).

## Not covered

* Certification (SOC 2, ISO 27001 and the like) is a process around the
  product and is not part of it.
* No per-request access log is stored, so none is exported (see above).
* Redaction at storage does not reach rows already stored; erase or let
  retention remove them.

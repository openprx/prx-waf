# Storage: write path, retention, capacity, alerts and export

Every detection costs database rows, written off the request path by bounded
background writers; a retention pruner deletes them again. This page is how to
see whether that loop keeps up, how much disk it needs, and how to take the
events out.

## The write path

Five queues stand between the request path and storage. Each is a bounded
channel of 4096 items with one writer task; a full channel drops the item and
counts it, and the request is never slowed down by a slow database.

| `queue` | Rows | Written as |
|---|---|---|
| `attack_log` | `attack_logs` | multi-row insert, up to 256 rows |
| `security_event` | `security_events` | multi-row insert, up to 256 rows |
| `semantic_observations` | `semantic_observations` | one row per insert |
| `semantic_events` | Lane 2 shadow `security_events` | one row per insert |
| `audit_log` | the `[audit_log]` file | one append per request |

Per queue `/metrics` carries (see [`metrics.md`](metrics.md#storage-capacity)):

- `prxwaf_queue_depth` and `prxwaf_queue_capacity`: how full it is;
- `prxwaf_storage_write_duration_seconds`: the latency of each write;
- `prxwaf_storage_write_rows_total{result="ok"|"error"}`: rows written and
  rows lost to a failed write;
- `prxwaf_budget_events_total{subsystem="queue", limit=<queue>}`: rows dropped
  because the queue was full.

## Retention

Each event table has its own window in `[storage]` and one pruner task deletes
expired rows in batches (`retention_prune_interval_hours`,
`retention_prune_batch_size`):

| Key | Table | Default |
|---|---|--:|
| `semantic_observation_retention_days` | `semantic_observations` (and their labels) | 30 |
| `security_event_retention_days` | `security_events` | 90 |
| `attack_log_retention_days` | `attack_logs` | 90 |
| `audit_log_retention_days` | `audit_log` | 365 |
| `crowdsec_event_retention_days` | `crowdsec_events` | 30 |
| `crowdsec_decision_retention_days` | `crowdsec_decisions` (after expiry) | 3 |
| `refresh_token_retention_days` | `refresh_tokens` (after expiry; revoked at once) | 7 |
| `notification_log_retention_days` | `notification_log` | 30 |
| `request_stats_retention_days` | `request_stats` | 180 |

`0` keeps a table forever and warns at startup. What each sweep removed is
`prxwaf_retention_deleted_rows_total{table}`, and every sweep that deleted
rows is a row of the deletion ledger (`GET /api/storage/deletions`, reason
`retention`) with the cutoff and the rows it left behind, so a deletion can be
shown, not only counted. Deletion on request (by client address or time
range) is in [audit-export.md](audit-export.md).

## Capacity estimate

`GET /api/system/storage/capacity` (admin) measures every table above:

| Field | Meaning |
|---|---|
| `estimated_rows` | `pg_class.reltuples` (an exact count while the table was never analysed) |
| `total_bytes` | `pg_total_relation_size`: heap, indexes and TOAST |
| `avg_row_bytes` | `total_bytes / estimated_rows` |
| `rows_last_hour` | rows with `created_at` in the last hour |
| `events_per_second` | `rows_last_hour / 3600` |
| `projected_bytes_per_day` | `rows_last_hour × 24 × avg_row_bytes` |
| `retention_days` | the configured window |
| `projected_steady_bytes` | `projected_bytes_per_day × retention_days`: the size the table settles at; `null` when it is kept forever |

and the totals: `database_bytes` (`pg_database_size`), `events_per_second`,
`projected_bytes_per_day`, `projected_steady_bytes`, `unbounded_tables` (the
tables kept forever, which grow without bound), the five queues with depth,
capacity and rows written and failed since start, and the current storage
warnings.

The projection is the last hour carried forward. Size the disk on a busy hour,
and leave headroom for what a percentage of bloat and the WAL add on top;
`avg_row_bytes` already includes the indexes.

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:16827/api/system/storage/capacity | jq '.data | {database_bytes, events_per_second, projected_bytes_per_day, projected_steady_bytes}'
```

## Alerts

A monitor runs every `storage_monitor_interval_secs` (default 60, clamped to
5..3600) and raises:

| Alert | When | Setting |
|---|---|---|
| `queue_backlog` | a queue holds at least this share of its capacity | `alert_queue_backlog_percent = 80` (`0` off) |
| `queue_drops` | rows were dropped from a full queue since the previous check | — |
| `write_errors` | a background write failed since the previous check | — |
| `database_size` | the database is at least this big | `alert_database_size_mb = 0` (off) |

A raised alert is `prxwaf_storage_alert{alert} 1`, an entry in the `warnings`
of `GET /api/system/readiness` (admin), and one WARN in the log; clearing logs
an INFO. Warnings never change the readiness verdict: a node with a backlog
still serves traffic. With `[metrics] enabled = false` only `database_size` is
evaluated, because the other three read the metric counters.

## Export

`GET /api/storage/export` streams one page of an event table. It needs the
`site_export` permission (operator), and `site_audit` (site admin) for
`audit_log`; a team member gets the rows of its own sites only (see
[access-control.md](access-control.md)):

| Parameter | |
|---|---|
| `type` | `security_events` (detections), `attack_logs` (IP and URL list blocks), `semantic_observations` or `audit_log` ([audit-export.md](audit-export.md#what-is-exported)) |
| `from`, `to` | RFC 3339; `from` inclusive, `to` exclusive; default the last 24 hours |
| `format` | `ndjson` (default; one event per line) or `csv` (RFC 4180, header row) |
| `schema` | `ecs` (default; the ECS subset of [audit-export.md](audit-export.md)) or `raw` (the table's own columns) |
| `limit` | rows in this page, 1..100000, default 10000 |
| `after` | `<created_at>,<id>` of the last row of the previous page |

Rows come in `(created_at, id)` order. A page shorter than `limit` is the last
one; otherwise ask for the next with `after` set to the `created_at` and `id`
of the last row you received (URL-encode the `+` of the time zone, or write the
time in `Z`). The cursor is a keyset, so a page costs an index range scan
wherever it is, and rows written meanwhile never shift a later page.

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:16827/api/storage/export?type=security_events&from=2026-12-14T00:00:00Z&to=2026-12-15T00:00:00Z&limit=50000" \
  > security_events-1.ndjson
tail -1 security_events-1.ndjson | jq -r '"\(.["@timestamp"]),\(.event.id)"'   # the next `after`
```

In CSV a text cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage
return gets a leading `'`, so a spreadsheet shows request data instead of
running it. ECS events are flattened to dotted columns (`event.action`,
`url.path`); custom JSON values (headers, observations) are their JSON text.

Every exported row is redacted by `[privacy]` first, whatever the schema:
sensitive headers and parameters lose their values and client addresses can
be truncated (see [audit-export.md](audit-export.md)).

The export carries client addresses, paths and request headers. Each request
is written to `audit_log` (`storage.export`, with the table, range, format,
schema, limit, cursor, the sites exported and what was redacted) before the first byte is sent, and refused if that write
fails. At most two exports stream at once; a third gets `429`. The page is read
in chunks of 1000 rows by separate statements, so no transaction stays open
while a slow client reads. A database error mid-stream ends the transfer
without its final chunk, so the client sees a truncated download rather than a
page that looks complete.

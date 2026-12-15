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
  series bound is now `29 × max_host_labels + 478` (4 190 at the default), and
  the capability manifest carries it. `GET /api/system/storage/capacity`
  estimates per table the rows, bytes, average row size, events per second and
  the projected disk per day and at the retention window's steady state.
  `GET /api/storage/export` streams attack logs, security events, semantic
  observations or the audit log over a time range as NDJSON or CSV (with
  spreadsheet formulas neutralised), in pages with a keyset cursor; it is
  admin-only, audit-logged before the first byte, and limited to two at once.
  See `docs/storage.md`.

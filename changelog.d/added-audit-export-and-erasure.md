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

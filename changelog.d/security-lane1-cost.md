- **A crafted request can no longer hold a proxy worker in the pattern
  detectors for as long as it likes, or repeat that work for every part of a
  large upload.** The SQL injection, XSS, command injection and path traversal
  pattern rules scanned the request's headers again for every 64 KiB of the
  body, and nothing bounded how much header data they read or how long they
  ran on one request. A request's headers are now scanned once and not again
  for each body window when they were found clean, with detection results
  unchanged. Two new limits bound the remaining work and refuse rather than
  skip, so that no request is let through uninspected:
  `[content_security.lane1] max_header_scan_bytes` (default 262144: the bytes
  these rules read from the path, query, cookie and the inspected headers,
  counting decoded forms; a larger request is refused with 431, rule
  `LANE1-001`, counted as
  `prxwaf_budget_events_total{subsystem="lane1_header",limit="max_header_scan_bytes"}`)
  and `[content_security.lane1] deadline_ms` (default 50: the rules' time per
  request; when it passes the request is refused with 403, rule `LANE1-002`,
  counted as `{subsystem="lane1",limit="deadline_ms"}`). In `log_only` hosts
  both are logged instead of refused. Setting either key to 0 switches it off.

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

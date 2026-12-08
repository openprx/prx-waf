- **A crafted request can no longer hold a proxy worker for hundreds of
  milliseconds in the HTML analyser.** The content-security lane parses every
  field that looks like markup into an HTML tree, and the tree builder's cost
  grows with how deeply the markup nests, not just with its length: a request
  with seven headers of nested `<div>` tags held a worker thread for about
  150 ms, and about 230 ms when the markup ended in `<template>`. The lane is on
  by default and parses in `log_only` mode too, so any client able to send a
  request could stall the proxy with a few of them in flight. A linear pre-scan
  now declines any field with more than 256 tags before it is parsed (counted
  as `prxwaf_budget_events_total{subsystem="lane2_detector",limit="input_cap"}`),
  the walk over the parsed tree is linear, and the lane's work per request is
  capped by a new `[content_security.budget] lane2_deadline_ms` (default 5),
  checked between views and detectors. When it passes, the rest of the lane's
  work for that request is skipped and the request is marked degraded; the
  pattern rules and the OWASP CRS still inspect and decide the request in
  `log_only` and in `enforce` mode. Header fields now have their own, lower
  caps: `max_header_field_input_bytes` (default 8192; a longer header field is
  left to the pattern rules and the CRS, counted as `field_input_bytes` and
  marked degraded), `max_header_ast_attempts` (default 3) and
  `max_header_html_parse_attempts` (default 3). Separately, the gateway's
  32 KiB limit on one header's folded value now also applies to a header sent
  on a single line, measured after a non-UTF-8 value is widened for
  inspection, and such a request is refused with 431 like an oversized folded
  header.

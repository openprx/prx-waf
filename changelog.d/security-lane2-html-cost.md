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
  field found now takes about 4.2 ms, stated as about 4.5 ms, including the
  parser work the budget does not charge: its run to the next tag after the
  budget is spent, tags it ignores and short attribute values. The engine now
  depends on `html5ever` 0.39 directly, the version `scraper` already uses;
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

- **CRS now inspects JSON and XML request bodies in full, whatever their size,
  and refuses a structured body it cannot inspect.** Depending on its size,
  encoding details and `Content-Type`, a structured request body could escape
  part of the CRS inspection of its parsed members. A streaming scanner now
  carries the JSON and XML parse from one inspection window to the next, so
  every member reaches CRS up to the body ceiling; it reads the lenient JSON
  that origins accept (BOM, comments, `NaN`, lone surrogates, trailing data),
  routes `application/*+json` and `text/json` as JSON, and reads a body with no
  or an unclaimed `Content-Type` (`text/plain`, `application/octet-stream`) as
  JSON when it starts like JSON. The native detectors also read every body with
  its JSON escapes decoded. **Behaviour changes:** a JSON or XML body routed by
  its `Content-Type` that cannot be fully inspected (a syntax error inside the
  document, nesting deeper than 512, UTF-16/32, an XML construct over 64 KiB)
  is now answered with `403`, rule `BODY-200002`, where it used to reach the
  origin; a host in `log_only_mode` logs it instead, and the new key
  `[content_security] uninspectable_body = "allow"` (default `"block"`)
  forwards such bodies, counted and logged. Large JSON and XML bodies, and JSON
  sent as `text/plain` or without a type, are now seen by CRS, which can surface
  CRS false positives that only small bodies used to show; the existing rule
  overrides and the per-host CRS switch apply. At paranoia level 2 or higher,
  very large JSON arrays (more than 512 leaves per 64 KiB window) are inspected
  as one combined value and can trigger paranoia 2 rules on benign data; keep
  such endpoints at paranoia 1 or add a path-scoped exclusion. **Metrics:** the
  `crs_body_processor` series `json_body_bytes`, `xml_body_bytes`,
  `json_parse_input_depth`, `json_depth`, `xml_events` and `xml_text_bytes` are
  removed; `json_args` and `xml_attrs` now count windows whose members were
  folded; the new `structured_body` series are `json_syntax`, `json_depth`,
  `json_encoding`, `xml_syntax`, `xml_markup_bytes`, `xml_encoding`,
  `window_desync`, `opt_out_allow`, `sniffed_fallback` and `json_tolerated`.

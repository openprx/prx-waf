- **Escapes inside quoted cookie values are now decoded for inspection.**
  Python frameworks such as Django and Flask strip the double quotes from a
  quoted cookie value and decode its backslash escapes, octal and single
  character alike, before the application reads it, so a value written that
  way reached the origin in a form neither detection lane inspected. A quoted
  cookie value that holds a backslash now also reaches the CRS
  (`REQUEST_COOKIES`) and the native detectors (cookie) unquoted, and that
  form JSON-unescaped once. Unquoted values and quoted values without a
  backslash are unchanged. The native detectors' copies count against
  `content_security.lane1.max_header_scan_bytes`. No configuration change.

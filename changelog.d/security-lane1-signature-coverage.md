- **The built-in command-injection, SQL-injection, XSS and path-traversal
  detectors now catch several common evasions of their signatures, including
  in request bodies the OWASP CRS rules do not parse.** The command-injection
  detector missed some separators and shell quoting a shell ignores. The SQL
  injection, XSS and traversal detectors missed a few standard variants of
  shapes they already covered. A `text/plain` body is inspected only by these
  detectors, so a payload in such a body reached the origin even when CRS
  would have blocked the same payload in a query string. Each new shape is
  scoped to the structure of an injected value: field lists, multi-line
  prose, quoted CSV, JSON and markup without event handlers still pass.
  The converted OWASP CRS rules were checked against the signed upstream
  v4.25.0 release and keep every transformation upstream applies. The
  per-rule record is now committed as `rules/owasp-crs/upstream-transforms.tsv`
  and enforced by a test. Upstream rules that use `multiMatch`, which the
  engine does not implement, are listed by that test. The added checks cost
  about 10% more CPU in the SQL-injection detector and about 5% more in the
  XSS detector on large bodies; the command-injection and traversal detectors
  are unchanged. No configuration change is needed.

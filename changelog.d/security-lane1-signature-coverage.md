- **The built-in command-injection, SQL-injection, XSS and path-traversal
  detectors now catch several common evasions of their signatures, including
  in request bodies the OWASP CRS rules do not parse.** The command-injection
  detector missed some separators, and shell quoting and empty expansions a
  shell ignores. The SQL injection, XSS and traversal detectors missed a few
  standard variants of shapes they already covered. A `text/plain` body that
  does not start like JSON or XML is inspected only by these detectors, so a
  payload in such a body reached the origin even when CRS would have blocked
  the same payload in a query string.
  Each new shape is scoped to the structure of an injected value: field
  lists, multi-line prose, quoted CSV, JSON and markup without event handlers
  still pass.
  The converted OWASP CRS rules were checked against the signed upstream
  v4.25.0 release and keep every transformation upstream applies. The
  per-rule record is now committed as `rules/owasp-crs/upstream-transforms.tsv`
  and enforced by a test. The added checks cost up to 16% more CPU in the
  SQL-injection detector and about 5% more in the XSS detector on large
  bodies. The command-injection detector as a whole costs about 2.7 times as
  much on benign JSON bodies (still under 1 ms per 64 KiB) and 30–90% more on
  adversarial input; only its main pattern set is unchanged. The traversal
  detector is unchanged. No configuration change is needed.

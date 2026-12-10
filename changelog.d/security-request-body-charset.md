- **A request whose `charset` the WAF cannot read as every origin may is now
  refused on every host that reads bodies.** A `Content-Type`'s `charset` is
  read by one rule for whole bodies, multipart requests and parts, by positive
  match: a name in the ASCII-compatible table is read as bytes, a UTF-16 or
  UTF-32 name as text, an empty `charset` as none. Anything else was read by
  guesswork that origins do not share: an unknown name (one with a suffix,
  or with a space or any byte but letters, digits, `-`, `_` and `.` inside
  it, included), two `charset` parameters, a `charset` the RFC 9110 parameter
  reader does not see, no media type, a backslash in the value, or a byte
  outside printable ASCII. These are now refused with `403` (rule
  `BODY-CHARSET-001`, or `BODY-200003` reason `part_charset` for a multipart
  request), in the header phase before the body is sent, and counted as
  `prxwaf_budget_events_total{subsystem="request_body",limit="charset"}`; a
  `log_only` host logs the request once, with its first body window. A
  request the CRS refuses first keeps the CRS rule. On a host that runs the
  CRS without any Lane 1 detector, a UTF-16 or UTF-32 body that the JSON or
  XML scanner cannot read in every byte order an origin may (a body not
  routed as JSON or XML, or one under a bare `utf-16`) is refused too
  (reason `uncovered`). A JSON or XML body whose byte-order mark contradicts
  the order its `charset` fixes is refused as uninspectable (`BODY-200002`)
  on hosts with the CRS. **Behaviour change:** hosts with Lane 1 but not the
  CRS now refuse unusual names they did not refuse before (`utf8mb4`,
  `ISO8859_1`, vendor labels), and, as hosts with the CRS already do, every
  multipart request that fails strict validation (`BODY-200003` with its
  reason) and every XML body whose own encoding is off the XML allowlist
  (UTF-32, EBCDIC, an `encoding` such as `windows-1252` or `Shift_JIS`) or
  whose DOCTYPE declares an entity or an attribute list or names an external
  subset (`BODY-200002`, reasons `xml_encoding` and `xml_entity`, under the
  existing `uninspectable_body` switch); CRS-only hosts refuse .NET
  `Encoding.Unicode` JSON (`charset=utf-16`); `log_only_mode` is the escape,
  and there is no new key. Not covered: an origin's configured default
  charset for undeclared bodies, a charset an application takes from
  outside the `Content-Type`, a multipart part an application decodes
  through a typed converter from its own bytes, and a field part's
  `Content-Transfer-Encoding` on hosts without CRS-922120; see
  `docs/dos-budget.md` §2.2.

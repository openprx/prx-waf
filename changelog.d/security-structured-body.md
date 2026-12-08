- **CRS now inspects JSON and XML request bodies of any size, and refuses a
  structured body it cannot inspect.** Depending on its size, encoding,
  dialect and `Content-Type`, a structured request body could escape part of
  the CRS inspection of its parsed members. A streaming scanner now carries
  the JSON and XML parse from one inspection window to the next, so members
  reach CRS up to the body ceiling. It reads the lenient JSON that origins
  accept (BOM, comments, `NaN`, lone surrogates, trailing data, JSON5
  escapes) and inspects comment text too; it transcodes UTF-16 and UTF-32
  bodies, and also inspects the UTF-8 reading of a body whose encoding only
  its zero bytes suggest, when that reading starts like JSON; it routes
  `application/*+json` (except envelope streams of the streaming RPC types
  `application/connect+json`, `application/grpc+json` and
  `application/grpc-web+json`, which are read as text; see R11) and
  `text/json` as JSON; and it reads
  a body with no or an unclaimed `Content-Type` (`text/plain`,
  `application/octet-stream`) as JSON or XML when it starts like one, and a
  JSON body sent with an XML type as JSON. Where the JSON cannot be parsed, CRS
  reads the rest of the body as text, and XML markup that cannot be parsed is
  read as text too. XML attribute values, namespace declarations and DTD
  attribute defaults are now inspected by the same rules as element text,
  which upstream CRS does not do. The
  native detectors also read every body with its JSON escapes decoded, and a
  UTF-16 or UTF-32 body transcoded. **Behaviour changes:** a JSON or XML body
  routed by its `Content-Type` that cannot be fully inspected (a syntax error
  inside the document, nesting deeper than 512, a `charset` other than UTF-8,
  US-ASCII or UTF-16/32 (for XML, ISO-8859-1 instead of UTF-32), a UTF-16 or
  UTF-32 JSON body with neither a byte-order mark nor a matching `charset`, an
  XML encoding outside the same list, an XML construct over 64 KiB, a DOCTYPE
  that declares an entity or an attribute list) is now answered with `403`,
  rule `BODY-200002`, where it
  used to reach the origin; a host in `log_only_mode` logs it instead, and the
  new key `[content_security] uninspectable_body = "allow"` (default
  `"block"`) forwards such bodies, counted and logged. Large JSON and XML
  bodies, JSON or XML sent as `text/plain` or without a type, and XML
  attribute values are now seen by CRS, which can surface CRS false positives
  that only small bodies used to show; the existing rule overrides and the
  per-host CRS switch apply. At paranoia level 2 or higher, very large JSON
  arrays (more than 512 leaves per 64 KiB window) are inspected as one
  combined value and can trigger paranoia 2 rules on benign data; keep such
  endpoints at paranoia 1 or add a path-scoped exclusion. **Metrics:** the
  `crs_body_processor` series `json_body_bytes`, `xml_body_bytes`,
  `json_parse_input_depth`, `json_depth`, `xml_events` and `xml_text_bytes` are
  removed; `json_args` and `xml_attrs` now count windows whose members were
  folded; the new `structured_body` series are `json_syntax`, `json_depth`,
  `charset`, `xml_syntax`, `xml_markup_bytes`, `xml_encoding`, `xml_entity`,
  `window_desync`, `opt_out_allow`, `sniffed_fallback` and `json_tolerated`.

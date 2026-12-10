- **The sqli, xss, rce and traversal detectors now read every window of a
  request body up to 1 MiB of data, and a larger body is refused with 413.**
  They used to skip a body over `lane1.max_body_bytes` (64 KiB) and mark the
  request degraded. The new `[content_security.body]` table bounds the work
  instead: `max_data_bytes` (default 1048576) counts every byte of a JSON, XML,
  form or text body, but not the payload of multipart file parts, bodies of an
  `opaque_types` type such as images, archives, `application/octet-stream`,
  gRPC (`application/grpc`, `application/grpc+*`, `application/grpc-web*`) or
  `application/x-protobuf`, or bodies sent without a `Content-Type` by a
  request other than a `POST` whose first 64 KiB hold a NUL byte (binary
  content). The CRS reads such bodies only through its 13 rules that read
  `REQUEST_BODY`. An untyped `POST` body is always read as text, since Rack and
  WebOb parse it as a form; a binary upload sent as an untyped `POST` over
  64 KiB is therefore read by these detectors in every window and counted, and
  clients should send a `Content-Type` with binary uploads. A body typed as
  text, a form, JSON, XML or multipart is never treated as binary, nor is a
  body that opens a JSON or XML document, nor one whose subtype ends in `+json`
  or `+xml` (`application/grpc+json` is read as text). **Behaviour change:** no
  `opaque_types` entry matches a `+json` or `+xml` subtype, neither the
  shipped `image/*` nor an operator's `image/svg+xml`, so SVG is no longer
  opaque: SVG bodies are counted against `max_data_bytes` and read by these
  detectors in every window. `opaque_types` entries are `type/subtype`,
  `type/*` or `type/prefix*`. A body with more data than `max_data_bytes` is
  refused with 413 (rule `BODY-LIMIT-001`): in the header
  phase when its declared length is already over and its `Content-Type` (or,
  untyped, its `POST` method) fixes it as data, otherwise at the window that
  crosses the limit. It is counted under
  `prxwaf_budget_events_total{subsystem="request_body",limit="data_limit_reject"}`;
  a `log_only` host logs it and still runs the CRS on that window.
  **Behaviour change:** an application that posts larger data bodies must raise
  `max_data_bytes`, globally or per host (`defense_config.max_data_body_bytes`),
  or set `over_data_limit = "allow"`, which forwards such bodies with these
  detectors stopped at the limit, the CRS reading on, and the request counted
  and marked degraded. `prxwaf_request_body_bytes_total{class}` shows the body
  traffic to size the limit from. The Lane 1 deadline now grows by
  `deadline_ms_per_mib` (default 240 ms) per MiB of body read, so a large benign
  body is not refused for its size; `lane1.max_body_bytes` now applies only to
  opaque bodies and the raw copies of multipart bodies, whose fields are read in
  every window, together with a copy of them with JSON escapes decoded. A
  UTF-16 or UTF-32 body, marked or declared by its `charset`, is decoded in
  every window in the encodings its first window decides, and each decoded
  form also URL-decoded and JSON-unescaped, as the raw body is. A request or
  part whose `charset` the WAF cannot read as every origin may is refused on
  every host; a UTF-16 or UTF-32 charset whose byte order origins disagree on
  is read in both orders. A body is decoded in one byte order only when its
  `charset` fixes it and a byte order mark, if any, agrees; otherwise, as for
  a bare `charset=utf-16`, an alias origins read in different orders, or a
  mark against the order named, it is decoded in every order an origin may
  read, routed as JSON or XML or not. The
  `configs/default.toml` comment that said the CRS body processors stop at
  64 KiB was wrong and is corrected.

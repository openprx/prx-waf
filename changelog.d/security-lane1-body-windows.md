- **The sqli, xss, rce and traversal detectors now read every window of a
  request body up to 1 MiB of data, and a larger body is refused with 413.**
  They used to skip a body over `lane1.max_body_bytes` (64 KiB) and mark the
  request degraded. The new `[content_security.body]` table bounds the work
  instead: `max_data_bytes` (default 1048576) counts every byte of a JSON, XML,
  form or text body, but not the payload of multipart file parts, bodies of an
  `opaque_types` type such as images, archives, `application/octet-stream`,
  gRPC (`application/grpc`, `application/grpc+*`, `application/grpc-web*`) or
  `application/x-protobuf`, or bodies sent without a `Content-Type` whose first
  64 KiB hold a NUL byte (binary content). A body typed as text, a form, JSON,
  XML or multipart is never treated as binary, and a body that opens a JSON or
  XML document never is. `opaque_types` entries are `type/subtype`, `type/*`
  or `type/prefix*`. A body with more data than `max_data_bytes` is refused
  with 413 (rule `BODY-LIMIT-001`), in the header
  phase when its declared length is already over, and counted under
  `prxwaf_budget_events_total{subsystem="request_body",limit="data_limit_reject"}`.
  **Behaviour change:** an application that posts larger data bodies must raise
  `max_data_bytes`, globally or per host (`defense_config.max_data_body_bytes`),
  or set `over_data_limit = "allow"`, which forwards such bodies with these
  detectors stopped at the limit, the CRS reading on, and the request counted
  and marked degraded. `prxwaf_request_body_bytes_total{class}` shows the body
  traffic to size the limit from. The Lane 1 deadline now grows by
  `deadline_ms_per_mib` (default 240 ms) per MiB of body read, so a large benign
  body is not refused for its size; `lane1.max_body_bytes` now applies only to
  opaque bodies and the raw copies of multipart bodies, whose fields are read in
  every window, together with a copy of them with JSON escapes decoded. The
  `configs/default.toml` comment that said the CRS body processors stop at
  64 KiB was wrong and is corrected.

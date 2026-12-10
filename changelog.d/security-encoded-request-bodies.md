- **A request body in a content coding is refused with `415` instead of being
  forwarded uninspected.** A body sent with `Content-Encoding: gzip`, `deflate`,
  `br` or any coding other than `identity` was inspected as encoded bytes,
  which no detector can read, while an origin that decodes request bodies acted
  on the plain text. Such a request is now answered `415 Unsupported Media
  Type` with `Accept-Encoding: identity` after the header checks and before any
  of the body reaches the origin, on HTTP/1.1, HTTP/2 and HTTP/3, and counted
  as a block. `[proxy] request_content_encoding = "passthrough"` restores the
  old forwarding for an origin that needs compressed uploads; startup warns
  while it is set.

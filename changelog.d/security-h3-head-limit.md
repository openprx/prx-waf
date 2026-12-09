- **HTTP/3 request heads are now limited.** Only deployments with
  `[http3] enabled = true` (off by default) were affected. The HTTP/3 listener
  applied no limit to the decoded request head, which HTTP/1.1 and HTTP/2 do.
  HTTP/3 now applies the same setting as HTTP/2,
  `[proxy.http2] max_header_list_size_bytes` (default 64 KiB), to the decoded
  request head, and refuses an over-limit head with 431 before inspection and
  before any upstream request. No configuration change is needed; raise the
  setting if clients legitimately send larger heads.

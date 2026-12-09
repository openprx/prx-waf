- **HTTP/3 request heads are now bounded.** Only deployments with
  `[http3] enabled = true` (off by default) were affected. The HTTP/3 listener
  accepted a request head of any size, so a client could make the WAF buffer,
  decode and inspect an arbitrarily large header block on every request, which
  HTTP/1.1 and HTTP/2 refuse. HTTP/3 now applies the same limit as HTTP/2,
  `[proxy.http2] max_header_list_size_bytes` (default 64 KiB), and answers
  431 before any inspection or upstream call. No configuration change is needed;
  raise the setting if clients legitimately send larger heads.

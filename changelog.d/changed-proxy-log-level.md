- **Request logging costs less: the per-request "Proxying host → upstream"
  line is at `debug`, and client values in WARN lines are bounded.** At the
  shipped `RUST_LOG=info` the proxying line was one line per request, so a
  request flood was also a log flood; raise the gateway's log level to `debug`
  to see it again. Refusal WARNs (an unrouted or closed host, a blocked
  request, a refused body) are written before any rate limit, and used to copy
  the client's `Host`, `:authority`, path or header name whole, up to the size
  of a request head. Each such value is now written as its first 256 bytes,
  with control characters, quotes and backslashes escaped, followed by
  `...(N bytes)` when it was longer. Ordinary hosts and paths read as before.

- **The forwarding headers an origin receives are now the WAF's own, and the
  client's path and host override headers are dropped.** The gateway used to
  forward a client's `X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto`
  unchanged and add none of its own, so an origin that learns the client
  address from them (allowlists, rate limits, audit logs) learned whatever the
  client wrote. It also forwarded `X-Original-URL`, `X-Rewrite-URL`,
  `X-Forwarded-Host` and `Forwarded`, which several frameworks and servers read
  as the request's real path or host, while the detectors inspected the request
  line and `Host`. Now `X-Forwarded-For` is the connection's peer address (a
  peer listed in `trusted_proxies` keeps its chain, with itself appended),
  `X-Real-IP` is the client address the WAF acted on, and `X-Forwarded-Proto` is
  this hop's scheme (or a trusted proxy's); the four override headers are
  removed unless `[proxy] forward_client_host_headers = true`. The same rules
  apply on HTTP/1.1, HTTP/2 and HTTP/3. See Breaking Changes for what to check
  on the origin.

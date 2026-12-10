- **Origins receive different request headers, and some requests are
  refused.** Check four things before upgrading. An origin that reads
  `X-Forwarded-Host`, `Forwarded`, `X-Original-URL`, `X-Rewrite-URL`,
  `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Ssl`,
  `X-Forwarded-Scheme`, `X-Forwarded-Server`, `X-Host`, `X-Original-Host`,
  `X-HTTP-Host-Override`, `Front-End-Https` or `X-Url-Scheme` sent by clients
  no longer receives them, nor any spelling of them with `_`, `.` or another
  byte that is not a letter or digit for `-`; set
  `[proxy] forward_client_host_headers = true` if it needs them. An origin that takes
  the client address from `X-Forwarded-For` or `X-Real-IP` must trust them from
  the WAF's address (for example nginx `set_real_ip_from`, Express `trust
  proxy`); behind a trusted front proxy (`trust_proxy_headers = true`) the
  chain now ends with that proxy's address, and `True-Client-IP`, `Client-IP`,
  `X-Client-IP` and `X-Cluster-Client-IP` no longer arrive from any peer.
  Clients that upload with `Content-Encoding` other than `identity` get `415`;
  set `[proxy] request_content_encoding = "passthrough"` if your origin needs
  them. A
  WebSocket upgrade request that declares a body gets `400`, and an origin's
  `101` that does not complete the client's WebSocket handshake
  (`Upgrade: websocket` and the matching `Sec-WebSocket-Accept`), or that is
  not an HTTP/1.1 response to an HTTP/1.1 request, gets the client a `502`.

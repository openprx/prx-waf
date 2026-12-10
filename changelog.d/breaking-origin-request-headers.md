- **Origins receive different request headers, and encoded request bodies are
  refused.** Check three things before upgrading. An origin that reads
  `X-Forwarded-Host`, `Forwarded`, `X-Original-URL` or `X-Rewrite-URL` sent by
  clients no longer receives them; set `[proxy] forward_client_host_headers =
  true` if it needs them. An origin that takes the client address from
  `X-Forwarded-For` or `X-Real-IP` must trust them from the WAF's address
  (for example nginx `set_real_ip_from`, Express `trust proxy`); behind a
  trusted front proxy the chain now ends with that proxy's address. Clients
  that upload with `Content-Encoding` other than `identity` get `415`; set
  `[proxy] request_content_encoding = "passthrough"` if your origin needs them.

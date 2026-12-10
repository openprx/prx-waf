- **The forwarding headers an origin receives are now the WAF's own, and the
  client's path, host, port and scheme override headers are dropped.** The
  gateway used to forward a client's `X-Forwarded-For`, `X-Real-IP` and
  `X-Forwarded-Proto` unchanged and add none of its own, so an origin that
  learns the client address from them (allowlists, rate limits, audit logs)
  learned whatever the client wrote. It also forwarded headers that frameworks
  read as the request's real path, host, port or scheme, while the detectors
  inspected the request line and `Host`. Now `X-Forwarded-For` is the
  connection's peer address (with `trust_proxy_headers = true`, a peer inside
  `trusted_proxies` keeps its chain, with itself appended), `X-Real-IP` is the
  client address the WAF acted on, and `X-Forwarded-Proto` is this hop's
  scheme (or such a trusted proxy's). The client-IP aliases `True-Client-IP`,
  `Client-IP`, `X-Client-IP` and `X-Cluster-Client-IP` are never forwarded.
  `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Host`, `Forwarded`,
  `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Ssl`,
  `X-Forwarded-Scheme`, `X-Forwarded-Server`, `X-Host`, `X-Original-Host`,
  `X-HTTP-Host-Override`, `Front-End-Https` and `X-Url-Scheme` are removed
  unless `[proxy] forward_client_host_headers = true`; with that set, a
  request carrying one of them bypasses the response cache, whose key does not cover them
  (`prxwaf_budget_events_total{subsystem="response_cache",
  limit="routing_header_bypass"}`). Every name is matched in any case and with
  every byte other than a letter or digit read as `-`, since CGI-style origins
  read `X_Forwarded_For` as the same header as `X-Forwarded-For`, and PHP and
  Apache 2.2 read `X.Forwarded.For` so too. The same rules apply on HTTP/1.1,
  HTTP/2 and HTTP/3. See Breaking Changes for what to check on the origin.

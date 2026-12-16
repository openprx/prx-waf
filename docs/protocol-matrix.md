# Protocol feature matrix: HTTP/1.1, HTTP/2, HTTP/3

HTTP/1.1 and HTTP/2 are served by the Pingora proxy service (`WafProxy`);
HTTP/3 by the QUIC listener (`gateway::http3`). Both are given **one site
runtime** at startup: the same host router, WAF engine, backend pool registry,
response cache, response-phase detectors, upstream timeouts and request
hygiene. A site behaves the same whichever protocol a client speaks; this page
lists every place where it does not, and why.

The combinations marked **refused** are rejected when the configuration loads,
never silently half-applied. Everything else in the table is supported.

## Matrix

| Feature | HTTP/1.1 | HTTP/2 | HTTP/3 | Notes |
|---|---|---|---|---|
| Listener | `[proxy] listen_addr` (plaintext), `listen_addr_tls` | `listen_addr_tls` (ALPN `h2`) | `[http3] listen_addr` (QUIC) | |
| TLS certificate | SNI index | SNI index | SNI index | One shared index, live updates ([tls-certificates.md](tls-certificates.md)) |
| Site routing | `Host` / absolute-form target | `:authority` | `:authority` | One resolver (`gateway::authority`) |
| Header-phase detection | yes | yes | yes | Same engine call |
| Body-phase detection | streamed, windowed | streamed, windowed | buffered, windowed | Same windows, overlap and ceiling. HTTP/3 buffers the body first and refuses one over 10 MiB with 413 |
| Request body content coding | refused (415) unless `passthrough` | same | same | `[proxy] request_content_encoding` |
| Forwarding headers, client routing headers | written / dropped | same | same | `[proxy] forward_client_host_headers` |
| Client address | TCP peer, or the right-most `X-Forwarded-For` from a `trusted_proxies` peer | same | QUIC peer | A trusted front proxy reaches the WAF over TCP; a QUIC peer is always the client, so `X-Forwarded-For` is never read on HTTP/3 |
| Smuggling detection (log only) | yes | yes | yes | |
| Backend pool | pick | pick | pick | One selection (`LoadBalancer::pick`): strategy, health state, resolved addresses, Least-Connections slots |
| Unresolvable upstream | 502 | 502 | 502 | Reported, rate-limited |
| Upstream TLS (`upstream_ssl`, else `ssl`) | yes | yes | yes | SNI is the upstream's configured name on all three |
| Upstream certificate verification | always | always | unless `[http3] upstream_tls_verify = false` | That switch is for development against self-signed origins and only affects HTTP/3 |
| `[proxy.upstream_timeouts]` connect, total_connect, read, idle | yes | yes | yes | Mapping onto reqwest in [dos-budget.md](dos-budget.md) §5.1 |
| `[proxy.upstream_timeouts] write_ms` | yes | yes | **refused** | reqwest has no per-write timer; see below |
| Response cache | yes | yes | yes | One key space: an HTTPS client of any protocol hits a page another stored (`x-cache: HIT`). Plaintext HTTP/1.1 and h2c use the `http` scheme in the key |
| Response-phase detectors (observe) | yes | yes | yes | Same checks, gate and windows |
| Response-phase detectors (enforce) | 403, or the connection is cut when the head has already been sent | same | always 403 | HTTP/3 buffers the whole response, so nothing of a flagged response is sent |
| Response relay | streamed | streamed | buffered | |
| WebSocket | yes | not offered | not offered | `Upgrade` exists only in HTTP/1.1; extended CONNECT (RFC 8441 / RFC 9220) is not served. Known limitation: with several megabytes in flight, a connection can stall for good, open but silent, when one endpoint does not read while its own write is blocked; endpoints that read and write independently are not affected ([dos-budget.md](dos-budget.md) §5.1) |
| ACME HTTP-01 | plaintext only | — | — | The challenge is plain HTTP by definition |
| `GET /health` | 200 | 200 | 200 | Answered before routing |
| Request metrics (`prxwaf_requests_total` and family) | yes | yes | yes | Same series; no protocol label |
| Attack and security-event logs | yes | yes | yes | Written by the engine |
| `Request completed` debug line | yes | yes | yes | |
| Request head limit | Pingora's | `[proxy.http2] max_header_list_size_bytes` | same knob as HTTP/2 | |
| Graceful upgrade (`run --upgrade`) | connections handed over | same | connections dropped | QUIC connection state lives in the process; clients reconnect |
| Upstream retries | idempotent request on a failed reused connection | same | none beyond reqwest's pool | |

## Refused combinations

| Combination | Refused at | Why |
|---|---|---|
| `[proxy.upstream_timeouts] write_ms > 0` with HTTP/3 enabled (`[http3] enabled = true`, or `cert_pem` and `key_pem` both set) | config load (`AppConfig::validate`); the HTTP/3 listener also refuses to start with it | The HTTP/3 forwarder dials upstreams with reqwest, which has no write timeout. Accepting the setting would bound HTTP/1.1 and h2 and quietly not HTTP/3. `read_ms` and `connect_ms` bound a stalled upstream on every protocol. |

No site setting (config file `[[hosts]]` or the admin API) is protocol
specific: every one of them applies to HTTP/1.1, h2 and HTTP/3 alike, so no
site write is refused for a protocol reason. In particular the response cache
is shared, so a cached site needs no HTTP/3 exception.

## Tests

`crates/gateway/tests/protocol_parity.rs` serves one site over HTTP/1.1, h2c
and HTTP/3 with a three-member round-robin pool and checks that each protocol
splits 30 requests 10/10/10, blocks the same attack with 403 without reaching
an origin, and runs the response detectors on its responses; that HTTP/3
answers a flagged response 403 in enforce mode; that a page cached over HTTP/3
is a hit over HTTPS/1.1 and the other way round; and that the HTTP/3 listener
refuses `write_ms`.

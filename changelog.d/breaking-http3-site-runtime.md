- **HTTP/3 now serves a site with the same runtime as HTTP/1.1 and HTTP/2,
  and `[proxy.upstream_timeouts] write_ms` with HTTP/3 enabled is refused at
  config load.** The HTTP/3 forwarder dialled each site's `remote_host`
  directly: a site's backend pool, the response cache and the response-phase
  detectors were all skipped on HTTP/3. It now picks the upstream through the
  same pool selection (strategies, health state, resolved addresses), reads
  and stores the shared response cache (one key space, so a page cached over
  HTTPS/1.1 is a hit over HTTP/3 and the other way round), runs the same
  response checks (in enforce mode a flagged response is a 403), answers
  `GET /health`, and writes the same `Request completed` line. `write_ms` has
  no equivalent in the HTTP/3 forwarder and used to be warned about and not
  enforced; a configuration that sets it while HTTP/3 is enabled now fails to
  load. Remove `write_ms` (`read_ms` and `connect_ms` bound a stalled upstream
  on every protocol) or turn HTTP/3 off. The full protocol matrix is in
  `docs/protocol-matrix.md`.

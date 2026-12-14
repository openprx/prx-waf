- **The TLS listeners now pick a certificate per name (SNI) and pick up
  certificate changes without a restart.** One certificate used to serve the
  whole HTTPS port, read once at startup, so a second site's certificate was
  never shown and an ACME renewal or an uploaded certificate waited for the
  next restart. HTTPS (HTTP/1.1 and h2) and HTTP/3 now serve one shared index
  built from `[proxy] tls_cert_pem`, `[http3] cert_pem`, every site's
  `cert_file` / `key_file` and the `certificates` table: an exact name wins,
  then a one-label wildcard, then the default certificate (also used without
  SNI). The index is swapped atomically after ACME issuance or renewal, after
  certificate and site writes through the admin API, and when files change
  (`[proxy] tls_reload_interval_secs`, default 60). A replacement that does
  not load keeps the previous certificate serving and logs an ERROR. New
  gauge `prxwaf_tls_certificate_not_after_seconds`, a WARN and an expiry
  notification for file-served certificates too. The upload answer's
  `activation` now reports whether the row is served. The TLS port is bound
  when a certificate loads or ACME is enabled. See `docs/tls-certificates.md`.

# TLS certificates: sources, SNI selection and live updates

Every TLS listener of the WAF — `[proxy] listen_addr_tls` (HTTP/1.1 and h2)
and the HTTP/3 QUIC listener — serves one shared **certificate index**. rustls
asks the index for a certificate on every handshake, by the name the client
sent (SNI). The index is rebuilt and swapped in one step whenever a
certificate changes, so no change needs a restart.

## Sources

| Source | Configured by | Indexed under |
|---|---|---|
| Configured files | `[proxy] tls_cert_pem` / `tls_key_pem` | the names the leaf covers |
| HTTP/3 files | `[http3] cert_pem` / `key_pem` | the names the leaf covers |
| Site files | a site's `cert_file` / `key_file` (config file or admin API) | the site's host, and the names the leaf covers |
| Certificate table | ACME issuance and renewal, `POST /api/certificates` | the names the leaf covers |

"The names the leaf covers" are its subjectAltName DNS entries, or its common
name when it has none. A certificate file may hold a chain, leaf first; a
table row's `chain_pem` is appended to its `cert_pem` the same way. Each file
is capped at 1 MiB.

Every source needs both halves: a certificate without its key (or the other
way round) is refused and named in an ERROR line.

## Selection (SNI)

A client's SNI is compared without regard to ASCII case and without a trailing
dot:

1. an exact name;
2. else a wildcard one label up: `*.example.com` covers `a.example.com`, not
   `example.com` and not `a.b.example.com` (RFC 6125 §6.4.3);
3. else the **default certificate**, which is also what a client that sends no
   SNI gets (a client connecting by IP address, for example).

When several certificates cover one name, the first of these wins:

1. one that has not expired;
2. configured files (any of the three file sources) over the certificate table;
3. the one that expires last — so a renewal replaces the certificate it renews
   as soon as it is stored;
4. source order (`[proxy]` files, `[http3]` files, site files, table), then
   position, which makes the choice stable.

The default certificate is the `[proxy] tls_cert_pem` pair, else the `[http3]`
pair, else — among the certificates that win a name of their own — the one
that sorts first by (not expired, configured over table, first name). A
certificate that a renewal replaced is therefore not served at all, not even as
the default.

A site's `cert_file` that does not cover the site's own host is still served
for that host (that is what was configured), and a WARN says the leaf does not
cover the name, because clients will refuse it.

## Live updates

The index is reloaded:

- every `[proxy] tls_reload_interval_secs` (default 60; `0` turns the timer
  off). This is what picks up a file replaced on disk, by certbot or a deploy
  tool. A source whose bytes did not change is not parsed again, and the index
  is swapped only when something changed;
- right after ACME issues or renews a certificate;
- right after `POST /api/certificates` and `DELETE /api/certificates/{id}`;
- after every admin API site write (a site's `cert_file` / `key_file` may have
  changed).

The upload answer's `activation` says what the listeners do with the row now:

```json
"activation": { "served": true, "names": ["shop.example"], "default": false }
"activation": { "served": false, "reason": "another certificate is preferred ..." }
```

### A broken replacement keeps the previous certificate

If a source's new material does not load — a PEM that does not parse, a key
that is not the certificate's, a file that cannot be read — the certificate it
loaded last **keeps serving**, and the failure is logged at ERROR once per
distinct failure (not once per poll). A source that never loaded is simply not
served. While the `certificates` table cannot be read (a database outage), the
certificates loaded from it keep serving and a WARN says so.

Replace certificate files atomically (write a new file and rename it over the
old one) so a reload never reads a half-written file; if it does, the previous
certificate keeps serving and the next poll picks up the complete one.

## When the TLS port is bound

`[proxy] listen_addr_tls` is bound when at least one certificate loads at
startup, or when ACME is enabled (the first certificate it issues is served as
soon as it is stored; until then handshakes fail). Otherwise the port is left
unbound and the startup line says why. HTTP/3 starts under the same condition.
A malformed address, or the same address as `[proxy] listen_addr`, is refused
at startup with a WARN.

## Expiry monitoring

- **Gauge** `prxwaf_tls_certificate_not_after_seconds{name, source}`: the
  notAfter (Unix seconds) of every certificate the listeners serve. `source` is
  `proxy_files`, `http3_files`, `site_files` or `certificates_table`; `name` is
  the site host for site files, else the first name the leaf covers. At most
  1024 series. Alert with, for example,
  `prxwaf_tls_certificate_not_after_seconds - time() < 14 * 86400`.
- **Log**: a WARN for every served certificate within
  `[notifications] cert_expiry_warn_days` of expiry (or already expired), once
  per remaining-day count.
- **Notifications**: the certificate expiry monitor alerts on table rows (as
  before) and on certificates served from files; a site's own files alert
  under the site's code, so a channel scoped to that site hears about them.

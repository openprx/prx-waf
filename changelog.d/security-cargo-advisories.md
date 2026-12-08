- **Every dependency advisory except the `wasmtime` family is cleared or
  exempted with a dated reason.** A semver-compatible lockfile update moves
  `serde_json` (floor now 1.0.157, which fixes a process abort on a crafted
  JSON body of about 54 KiB), `lettre`, `rustls`, `rustls-webpki`,
  `webpki-root-certs`, `quinn-proto`, `quinn-udp`, `url`, `ctutils`,
  `libsqlite3-sys`, `zstd`, `tokio` and `rustix` past their published
  advisories, together with Pingora 0.9.1, which tokio 1.54 needs. The same
  update replaces the yanked `pin-project-lite` 0.2.17; that release was
  yanked, not named in an advisory.
  `cargo audit` and `cargo deny` now report only `wasmtime` (fixed by the
  separate wasmtime upgrade) plus dated exemptions for `chrono`,
  `unsafe-libyaml` and `curve25519-dalek`. The last one is not affected in
  stable builds: its vulnerable AVX-512 backend is compiled only by a nightly
  compiler. The withdrawn RUSTSEC-2026-0249 exemption is removed and the two
  older exemptions are re-verified and re-dated.

  `sqlx` now enables its rustls TLS feature (ring provider, webpki roots), and
  this changes how database connections behave. With the default
  `sslmode=prefer`, a Postgres server that supports TLS is now used over TLS,
  without certificate verification, and a failed TLS handshake is a connection
  error instead of a fall back to cleartext. `sslmode=require` and the
  `verify-*` modes, which used to refuse to start, now work. Use
  `sslmode=verify-full` for a remote database: it is the only mode that
  authenticates the server. `lettre` enables its rustls feature, matching the
  `ring` provider the binary installs; nothing uses it yet. `rustls` is held
  at 0.23.47 because 0.23.48 deprecates the `ring` default provider that the
  process and its tests install. `ip2region` is pinned to a fixed commit
  instead of tracking `master`, and the unused `mime_guess` dependency is
  removed.

  `http` moves to 1.6, whose string-to-header conversions now reject non-ASCII
  characters. No shipped rule or setting produces a redirect verdict, so this
  release changes no response; a redirect target with raw non-ASCII characters
  could not be sent as a `Location` header and must be percent-encoded.

  Tests gain a `Database` that never connects (behind a `test-support`
  feature that release builds do not enable), a smoke test that builds the
  engine from `configs/default.toml` with the OWASP CRS loaded and blocks a
  plain SQL injection, and regression tests for the `serde_json` abort.
